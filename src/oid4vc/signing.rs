//! `org.keycloak.protocol.oid4vc.issuance.signing`: the credential signers of the JWT-VC, SD-JWT VC and LDP-VC
//! formats, over the realm's keys.

use super::{BuildConfig, CredentialBody, VerifiableCredential};
use crate::crypto::{self, b64url};
use crate::json::{Json, json_string};
use crate::realm::{Key, Material, Realm};

/// How signing a credential fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// `CredentialSignerException` with its message.
    Signer(String),
    /// A path keyclaw does not port yet (Keycloak's own exception there has no serialized form here).
    Unported(String),
}

/// `Ed255192018Suite.PROOF_TYPE`.
pub const ED25519_2018: &str = "Ed25519Signature2018";

/// `SignatureSignerContext` of `AbstractCredentialSigner.getSigner`: the key and the `kid` it signs as.
pub struct Signer {
    pub key: Key,
    pub kid: String,
    pub algorithm: String,
}

impl Signer {
    /// `getCertificateChain()` of `AsymmetricSignatureSignerContext`: the key's certificate (keyclaw loads no
    /// `certificateChain`); none for a symmetric key.
    pub fn certificate_chain(&self) -> Vec<Vec<u8>> {
        self.key
            .certificate()
            .map(|c| vec![c.der.clone()])
            .unwrap_or_default()
    }

    /// `sign(data)`: the JWS signature of `data`.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignError> {
        signature(&self.key, &self.algorithm, data).ok_or_else(|| {
            SignError::Unported(format!("signing with {} is not ported", self.algorithm))
        })
    }
}

/// The JWS signature of `input` with `key` as `alg` (`RS*`, `PS*`, `ES*` on the key's curve, `HS*`, `EdDSA`).
fn signature(key: &Key, alg: &str, input: &[u8]) -> Option<Vec<u8>> {
    match &key.material {
        Material::Rsa { key, .. } => key.sign_jws(alg, input),
        Material::Secret(secret) => match alg {
            "HS256" => Some(crate::oidc::jose::hmac_sha256(secret, input)),
            "HS384" => Some(crate::oidc::jose::hmac_sha384(secret, input)),
            "HS512" => Some(crate::oidc::jose::hmac_sha512(secret, input)),
            _ => None,
        },
        Material::Ec { key, .. } => {
            let size = match alg {
                "ES256" => 32,
                "ES384" => 48,
                "ES512" => 66,
                _ => return None,
            };
            if size != key.curve.size {
                return None;
            }
            Some(key.sign_jws(&crypto::jws_digest(alg, input)?))
        }
        Material::Okp { key, .. } if alg == "EdDSA" => key.sign(input),
        Material::Okp { .. } => None,
    }
}

/// The algorithms a `SignatureProvider` exists for (`session.getProvider(SignatureProvider.class, alg)`).
fn signature_provider(alg: &str) -> bool {
    matches!(
        alg,
        "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "ES512"
            | "HS256"
            | "HS384"
            | "HS512"
            | "EdDSA"
    )
}

/// `AbstractCredentialSigner.getSigner`: the configured algorithm, the key `signingKeyId` names for it (the active
/// one when no id is configured), under `overrideKeyId` when one is configured.
pub async fn signer(realm: &Realm, config: &BuildConfig) -> Result<Signer, SignError> {
    let Some(alg) = config.signing_algorithm.as_deref() else {
        return Err(SignError::Signer(format!(
            "A signing algorithm must be configured for credential {}",
            config.credential_id.as_deref().unwrap_or("null")
        )));
    };
    let key = match config.signing_key_id.as_deref() {
        // `KeyManager.getActiveKey`, which adds a fallback key when there is none.
        None => Some(
            crate::realm::keys::active_or_fallback(realm, "SIG", alg)
                .await
                .map_err(SignError::Unported)?,
        ),
        // `KeyManager.getKey(realm, kid, SIG, alg)`.
        Some(kid) => realm
            .keys
            .iter()
            .find(|k| k.kid == kid && k.key_use == "SIG" && k.algorithm == alg)
            .cloned(),
    };
    let Some(key) = key else {
        return Err(SignError::Signer(format!(
            "No key for id {} and algorithm {alg} available.",
            config.signing_key_id.as_deref().unwrap_or("null")
        )));
    };
    if !signature_provider(alg) {
        return Err(SignError::Unported(format!(
            "no SignatureProvider for {alg}"
        )));
    }
    let kid = config
        .override_key_id
        .clone()
        .unwrap_or_else(|| key.kid.clone());
    Ok(Signer {
        key,
        kid,
        algorithm: alg.to_owned(),
    })
}

/// `JWSBuilder.encodeHeader` with `typ`, `kid` and `x5c` as `JWSBuilder.header(JWSHeader)` sets them.
pub fn header(alg: &str, typ: Option<&str>, kid: &str, x5c: &[String]) -> String {
    let mut h = format!("{{\"alg\":{}", json_string(alg));
    if let Some(t) = typ {
        h.push_str(&format!(",\"typ\" : {}", json_string(t)));
    }
    h.push_str(&format!(",\"kid\" : {}", json_string(kid)));
    if !x5c.is_empty() {
        let certs: Vec<String> = x5c.iter().map(|c| json_string(c)).collect();
        h.push_str(&format!(",\"x5c\" : [{}]", certs.join(",")));
    }
    h.push('}');
    h
}

/// `JWSBuilder.EncodingBuilder.sign`: a compact JWS of `claims` (written by Jackson) under `header`.
pub fn compact(signer: &Signer, header: &str, claims: &Json) -> Result<String, SignError> {
    let payload = claims.to_text();
    let input = format!(
        "{}.{}",
        b64url(header.as_bytes()),
        b64url(crate::oidc::jose::jackson_text(&payload).as_bytes())
    );
    let sig = signer.sign(input.as_bytes())?;
    Ok(format!("{input}.{}", b64url(&sig)))
}

/// `JwtCredentialSigner.signCredential`.
pub async fn sign_jwt(
    realm: &Realm,
    body: &CredentialBody,
    config: &BuildConfig,
) -> Result<String, SignError> {
    let CredentialBody::Jwt { typ, claims } = body else {
        return Err(SignError::Signer(
            "Credential body unexpectedly not of type JwtCredentialBody".into(),
        ));
    };
    let signer = signer(realm, config).await?;
    compact(
        &signer,
        &header(&signer.algorithm, typ.as_deref(), &signer.kid, &[]),
        claims,
    )
}

/// `SdJwtCredentialSigner.signCredential`: the signer first, then the `x5c` header from its certificate chain.
pub async fn sign_sd_jwt(
    realm: &Realm,
    body: &mut CredentialBody,
    config: &BuildConfig,
) -> Result<String, SignError> {
    let CredentialBody::SdJwt(jwt) = body else {
        return Err(SignError::Signer(
            "Credential body unexpectedly not of type SdJwtCredentialBody".into(),
        ));
    };
    let signer = signer(realm, config).await?;
    let chain = signer.certificate_chain();
    if !chain.is_empty() {
        jwt.x5c = chain.iter().map(|der| crypto::b64(der)).collect();
    }
    jwt.sign(&signer)
}

/// `LDCredentialSigner.PROOF_PURPOSE_ASSERTION`.
pub const PROOF_PURPOSE_ASSERTION: &str = "assertionMethod";

/// `LDCredentialSigner.signCredential`: the credential with an `Ed25519Signature2018` proof added under `proof`
/// (`addProof`). The signature is the key's over the SHA-256 of the credential's URDNA2015 N-Quads
/// ([`super::ld::canonical_nquads`]); `created` is `now` (seconds, the `TimeProvider`'s).
pub async fn sign_ld(
    realm: &Realm,
    body: &CredentialBody,
    config: &BuildConfig,
    now: i64,
) -> Result<VerifiableCredential, SignError> {
    let CredentialBody::Ld(vc) = body else {
        return Err(SignError::Signer(
            "Credential body unexpectedly not of type LDCredentialBody".into(),
        ));
    };
    let key_id = config
        .override_key_id
        .clone()
        .or_else(|| config.signing_key_id.clone());
    // `getLinkedDataCryptographicSuite`: the signer, then the proof type.
    let signer = signer(realm, config).await?;
    let proof_type = config.ldp_proof_type.as_deref();
    if proof_type != Some(ED25519_2018) {
        return Err(SignError::Signer(format!(
            "Proof Type {} is not supported.",
            proof_type.unwrap_or("null")
        )));
    }
    // `Ed255192018Suite.getSignature`: transform, digest, sign.
    let nquads = super::ld::canonical_nquads(&vc.to_json().to_text()).map_err(|e| {
        SignError::Signer(match e {
            super::ld::TransformError::JsonLd(_) => {
                "Was not able to create a JsonLD Document from the serialized string.".into()
            }
            super::ld::TransformError::NoObject => "Was not able to get the expanded json.".into(),
        })
    })?;
    let digest = <sha2::Sha256 as sha2::Digest>::digest(nquads.as_bytes());
    let signature = signer.sign(&digest)?;
    // `LdProof` as `JsonSerialization.mapper` writes it: declared order, nulls left out, `created` a `Date` in
    // epoch milliseconds.
    let mut proof = vec![
        ("type".to_owned(), Json::String(ED25519_2018.into())),
        ("created".to_owned(), Json::Number((now * 1000).to_string())),
        (
            "proofPurpose".to_owned(),
            Json::String(PROOF_PURPOSE_ASSERTION.into()),
        ),
    ];
    if let Some(kid) = key_id {
        proof.push(("verificationMethod".to_owned(), Json::String(kid)));
    }
    proof.push((
        "proofValue".to_owned(),
        // `Base64.getUrlEncoder()`: URL alphabet, padded.
        Json::String(base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE,
            &signature,
        )),
    ));
    let mut signed = vc.clone();
    signed.additional.retain(|(k, _)| k != "proof");
    signed
        .additional
        .push(("proof".to_owned(), Json::Object(proof)));
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_jws_builders() {
        assert_eq!(
            header("RS256", Some("JWT"), "k", &[]),
            r#"{"alg":"RS256","typ" : "JWT","kid" : "k"}"#
        );
        assert_eq!(
            header("RS256", None, "k", &["AA".into(), "BB".into()]),
            r#"{"alg":"RS256","kid" : "k","x5c" : ["AA","BB"]}"#
        );
    }
}
