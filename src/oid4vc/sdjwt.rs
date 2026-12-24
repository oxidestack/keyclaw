//! SD-JWT issuance (`org.keycloak.sdjwt`: `IssuerSignedJWT`, `SdJwt`, `DisclosureSpec`) as
//! `SdJwtCredentialBuilder` drives it: every subject claim not kept visible becomes an undisclosed claim with a random
//! salt, decoys are added (the configured number, else `SdJwt.DEFAULT_NUMBER_OF_DECOYS`), and the issuer-signed JWT's
//! `_sd` holds the sorted digests.

use super::signing::{self, SignError, Signer};
use super::{BuildConfig, CredentialBody, VerifiableCredential, member, spaced_text};
use crate::crypto::b64url;
use crate::json::Json;

/// `SdJwt.DEFAULT_NUMBER_OF_DECOYS`.
pub const DEFAULT_NUMBER_OF_DECOYS: usize = 5;
/// `OID4VCConstants.SD_HASH_DEFAULT_ALGORITHM`.
pub const DEFAULT_HASH: &str = "sha-256";
/// `OID4VCConstants.SDJWT_DELIMITER`.
pub const DELIMITER: char = '~';

/// An `IssuerSignedJWT` before signing, with the disclosures `SdJwt` will append.
#[derive(Debug, Clone)]
pub struct IssuerSignedJwt {
    /// `withJwsType`, defaulting to `dc+sd-jwt`.
    pub typ: String,
    pub hash_alg: String,
    /// The claims in the order the claim set held them, each undisclosed one with its salt.
    pub claims: Vec<(String, Json, Option<String>)>,
    /// The decoys' salts.
    pub decoys: Vec<String>,
    /// The `x5c` header, base64 DER (set by `SdJwtCredentialSigner`).
    pub x5c: Vec<String>,
}

/// `SdJwtUtils.randomSalt`: 16 random bytes, base64url without padding.
pub fn random_salt() -> String {
    b64url(&crate::crypto::random_bytes(16))
}

/// `HashUtils.hash(hashAlg, data)` for the SD-JWT hash names keyclaw supports.
fn hash(alg: &str, data: &[u8]) -> Result<Vec<u8>, SignError> {
    use sha2::Digest;
    // `MessageDigest.getInstance`: the algorithm names are case-insensitive.
    Ok(match alg.to_ascii_lowercase().as_str() {
        "sha-256" | "sha256" => sha2::Sha256::digest(data).to_vec(),
        "sha-384" | "sha384" => sha2::Sha384::digest(data).to_vec(),
        "sha-512" | "sha512" => sha2::Sha512::digest(data).to_vec(),
        other => {
            return Err(SignError::Unported(format!(
                "SD-JWT hash {other} is not ported"
            )));
        }
    })
}

/// `Disclosable.getDisclosureString`: base64url of `[salt, name, value]` as the spaced printer writes it.
pub fn disclosure(salt: &str, name: &str, value: &Json) -> String {
    let mut text = String::new();
    spaced_text(
        &Json::Array(vec![
            Json::String(salt.to_owned()),
            Json::String(name.to_owned()),
            value.clone(),
        ]),
        &mut text,
    );
    b64url(text.as_bytes())
}

/// `Disclosable.getDisclosureDigest`: base64url of the hash of the disclosure string.
pub fn disclosure_digest(alg: &str, disclosure: &str) -> Result<String, SignError> {
    Ok(b64url(&hash(alg, disclosure.as_bytes())?))
}

/// `SdJwtCredentialBuilder.buildCredentialBody`.
pub fn build(vc: &VerifiableCredential, config: &BuildConfig) -> CredentialBody {
    let mut claims: Vec<(String, Json, Option<String>)> = vc
        .subject
        .iter()
        .map(|(k, v)| {
            let salt = (!config.sd_jwt_visible_claims.contains(k)).then(random_salt);
            (k.clone(), v.clone(), salt)
        })
        .collect();
    let mut put = |name: &str, value: Json| match claims.iter_mut().find(|(k, _, _)| k == name) {
        Some(slot) => slot.1 = value,
        None => claims.push((name.to_owned(), value, None)),
    };
    let text = |v: &Option<String>| v.clone().map_or(Json::Null, Json::String);
    put("iss", text(&config.credential_issuer));
    put("vct", text(&config.credential_type));
    if member(&vc.subject, "exp").is_none()
        && let Some(exp) = vc.expiration_date
    {
        put("exp", Json::Number(exp.to_string()));
    }
    let decoys = (0..config.number_of_decoys.max(0))
        .map(|_| random_salt())
        .collect();
    CredentialBody::SdJwt(IssuerSignedJwt {
        typ: config
            .token_jws_type
            .clone()
            .unwrap_or_else(|| "dc+sd-jwt".into()),
        hash_alg: config
            .hash_algorithm
            .clone()
            .unwrap_or_else(|| DEFAULT_HASH.into()),
        claims,
        decoys,
        x5c: Vec::new(),
    })
}

impl IssuerSignedJwt {
    /// `IssuerSignedJWT.generatePayloadString`: `_sd` (the undisclosed claims' and decoys' digests, sorted) and
    /// `_sd_alg` when there is any, then the visible claims; with the disclosure strings in claim order.
    pub fn payload(&self) -> Result<(Json, Vec<String>), SignError> {
        let mut digests = Vec::new();
        let mut disclosures = Vec::new();
        for (name, value, salt) in &self.claims {
            if let Some(salt) = salt {
                let d = disclosure(salt, name, value);
                digests.push(disclosure_digest(&self.hash_alg, &d)?);
                disclosures.push(d);
            }
        }
        // `DecoyEntry.getDisclosureDigest`: the hash of the salt itself.
        for salt in &self.decoys {
            digests.push(b64url(&hash(&self.hash_alg, salt.as_bytes())?));
        }
        digests.sort();
        let mut payload = Vec::new();
        if !digests.is_empty() {
            payload.push((
                "_sd".to_owned(),
                Json::Array(digests.into_iter().map(Json::String).collect()),
            ));
            payload.push(("_sd_alg".to_owned(), Json::String(self.hash_alg.clone())));
        }
        payload.extend(
            self.claims
                .iter()
                .filter(|(_, _, salt)| salt.is_none())
                .map(|(k, v, _)| (k.clone(), v.clone())),
        );
        Ok((Json::Object(payload), disclosures))
    }

    /// `SdJwtCredentialBody.sign`: `SdJwt.Builder.build` (default decoys when there are none) and `toSdJwtString`:
    /// the issuer-signed JWT, each disclosure, and an empty key-binding JWT, joined by `~`.
    pub fn sign(&mut self, signer: &Signer) -> Result<String, SignError> {
        if self.decoys.is_empty() {
            self.decoys = (0..DEFAULT_NUMBER_OF_DECOYS)
                .map(|_| random_salt())
                .collect();
        }
        let (payload, disclosures) = self.payload()?;
        let header = signing::header(&signer.algorithm, Some(&self.typ), &signer.kid, &self.x5c);
        let mut out = signing::compact(signer, &header, &payload)?;
        for d in disclosures {
            out.push(DELIMITER);
            out.push_str(&d);
        }
        out.push(DELIMITER);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disclosure_is_the_spaced_array() {
        let d = disclosure("salt", "test", &Json::String("test".into()));
        let text = crate::crypto::b64url_decode(&d).expect("b64");
        assert_eq!(text, br#"["salt", "test", "test"]"#);
    }

    #[test]
    fn payload_sorts_digests_and_keeps_visible_claims() {
        let jwt = IssuerSignedJwt {
            typ: "dc+sd-jwt".into(),
            hash_alg: DEFAULT_HASH.into(),
            claims: vec![
                ("a".into(), Json::String("x".into()), Some("s1".into())),
                ("iss".into(), Json::String("did:web:test.org".into()), None),
            ],
            decoys: vec!["d1".into(), "d2".into()],
            x5c: Vec::new(),
        };
        let (payload, disclosures) = jwt.payload().expect("payload");
        let members = payload.members().expect("object");
        assert_eq!(members[0].0, "_sd");
        assert_eq!(
            members[1],
            ("_sd_alg".into(), Json::String("sha-256".into()))
        );
        assert_eq!(members[2].0, "iss");
        let Json::Array(sd) = &members[0].1 else {
            panic!()
        };
        assert_eq!(sd.len(), 3);
        let mut sorted = sd.clone();
        sorted.sort_by_key(Json::to_text);
        assert_eq!(&sorted, sd);
        assert_eq!(disclosures.len(), 1);
        let digest = disclosure_digest(DEFAULT_HASH, &disclosures[0]).expect("digest");
        assert!(sd.contains(&Json::String(digest)));
    }
}
