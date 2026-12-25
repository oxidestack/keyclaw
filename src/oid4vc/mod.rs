//! OpenID for Verifiable Credential Issuance (`org.keycloak.protocol.oid4vc`, 26.5.3): the credential model as
//! Jackson writes it, the credential builders and signers (`issuance.credentialbuilder`, `issuance.signing`), the
//! issuer metadata's encryption part (`OID4VCIssuerWellKnownProvider`) and the target-role mapper.
//!
//! The HTTP endpoints that put these on the wire (credential, well-knowns) are handled elsewhere; today the old suite's
//! run-on-server lambdas are the only callers.

pub mod attestation;
pub mod authorization_details;
pub mod credential;
mod encryption;
pub mod http;
pub mod issuer_metadata;
pub mod ld;
pub mod offer;
pub mod role_mapper;
pub mod sdjwt;
pub mod signing;
pub mod well_known;

use crate::json::{Json, json_string};
use crate::realm::Realm;

/// `CredentialBuildConfig`: what the builders and signers read of a credential configuration.
#[derive(Debug, Clone, Default)]
pub struct BuildConfig {
    pub credential_id: Option<String>,
    pub credential_issuer: Option<String>,
    pub credential_type: Option<String>,
    pub token_jws_type: Option<String>,
    pub hash_algorithm: Option<String>,
    pub number_of_decoys: i32,
    pub sd_jwt_visible_claims: Vec<String>,
    pub signing_key_id: Option<String>,
    pub signing_algorithm: Option<String>,
    pub override_key_id: Option<String>,
    pub ldp_proof_type: Option<String>,
}

/// `VerifiableCredential` (VCDM 1.1 fields). Instants are epoch seconds: the callers only make whole-second ones.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiableCredential {
    pub context: Vec<String>,
    pub types: Vec<String>,
    /// The issuer URI (`setIssuer(Object)` of a string).
    pub issuer: Option<String>,
    pub issuance_date: Option<i64>,
    pub id: Option<String>,
    pub expiration_date: Option<i64>,
    /// Milliseconds of the issuance and expiration instants (`Instant.ofEpochMilli`); `0` for whole seconds.
    pub fraction_ms: u32,
    /// `CredentialSubject.getClaims()`: a `HashMap`, so its order is no contract.
    pub subject: Vec<(String, Json)>,
    /// `@JsonAnyGetter` properties (`proof`).
    pub additional: Vec<(String, Json)>,
}

impl Default for VerifiableCredential {
    fn default() -> Self {
        VerifiableCredential {
            context: vec![VC_CONTEXT_V1.to_owned()],
            types: Vec::new(),
            issuer: None,
            issuance_date: None,
            id: None,
            expiration_date: None,
            fraction_ms: 0,
            subject: Vec::new(),
            additional: Vec::new(),
        }
    }
}

/// `VerifiableCredential.VC_CONTEXT_V1`, the model's default `@context`.
pub const VC_CONTEXT_V1: &str = "https://www.w3.org/ns/credentials/v1";

impl VerifiableCredential {
    /// The credential as `JsonSerialization.mapper` writes it: declared fields in order except `@context` (renamed by
    /// `@JsonProperty`, which Jackson places after the implicitly named ones), nulls left out, the `@JsonAnyGetter`
    /// properties last. Recorded from the oracle's classes (`tests/fixtures/oid4vc/*.json`).
    pub fn to_json(&self) -> Json {
        let strings =
            |v: &[String]| Json::Array(v.iter().map(|s| Json::String(s.clone())).collect());
        let mut m = vec![("type".to_owned(), strings(&self.types))];
        let mut opt = |name: &str, value: Option<Json>| {
            if let Some(v) = value {
                m.push((name.to_owned(), v));
            }
        };
        opt("issuer", self.issuer.clone().map(Json::String));
        let fraction = self.fraction_ms;
        let dated = |seconds: i64| {
            if fraction == 0 {
                instant(seconds)
            } else {
                Json::Number(format!("{seconds}.{fraction:03}000000"))
            }
        };
        opt("issuanceDate", self.issuance_date.map(dated));
        opt("id", self.id.clone().map(Json::String));
        opt("expirationDate", self.expiration_date.map(dated));
        m.push((
            "credentialSubject".to_owned(),
            Json::Object(self.subject.clone()),
        ));
        m.push(("@context".to_owned(), strings(&self.context)));
        m.extend(self.additional.iter().cloned());
        Json::Object(m)
    }

    /// The subject claim `name`.
    pub fn claim(&self, name: &str) -> Option<&Json> {
        member(&self.subject, name)
    }
}

/// A member of an object's members.
pub fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// An `Instant` of whole seconds as Jackson's `InstantSerializer` writes it with `WRITE_DATES_AS_TIMESTAMPS` and
/// nanoseconds on (`DecimalUtils.toBigDecimal`): `10.000000000`, `0.0` for the epoch.
pub fn instant(seconds: i64) -> Json {
    Json::Number(if seconds == 0 {
        "0.0".to_owned()
    } else {
        format!("{seconds}.000000000")
    })
}

/// The epoch seconds of a JSON number written by [`instant`] (or a plain integer).
pub fn instant_seconds(value: &Json) -> Option<i64> {
    match value {
        Json::Number(n) => n.split('.').next()?.parse().ok(),
        _ => None,
    }
}

/// `TimeClaimNormalizer` of the realm (`oid4vci.time.claims.strategy`, `.randomize.window.seconds`, `.round.unit`).
pub fn normalize_time(realm: &Realm, seconds: i64) -> i64 {
    let attr = |n: &str| realm.attribute(n).map(|v| v.trim().to_ascii_uppercase());
    match attr("oid4vci.time.claims.strategy").as_deref() {
        Some("RANDOMIZE") => {
            let window = attr("oid4vci.time.randomize.window.seconds")
                .and_then(|w| w.parse::<i64>().ok())
                .filter(|w| *w > 0)
                .unwrap_or(86_400);
            let draw =
                u64::from_be_bytes(crate::crypto::random_bytes(8).try_into().unwrap_or([0; 8]));
            seconds - (draw % (window as u64 + 1)) as i64
        }
        Some("ROUND") => {
            let unit = match attr("oid4vci.time.round.unit").as_deref() {
                Some("MINUTE") => 60,
                Some("HOUR") => 3_600,
                Some("DAY") => 86_400,
                _ => 1,
            };
            seconds.div_euclid(unit) * unit
        }
        _ => seconds,
    }
}

/// `CredentialBody`: what a builder made for its format's signer.
#[derive(Debug, Clone)]
pub enum CredentialBody {
    /// `JwtCredentialBody`: the JWS type and the token's claims.
    Jwt { typ: Option<String>, claims: Json },
    /// `SdJwtCredentialBody`.
    SdJwt(sdjwt::IssuerSignedJwt),
    /// `LDCredentialBody`.
    Ld(VerifiableCredential),
}

/// `CredentialBuilderUtils.createCredentialId`: the credential's id, else a new `urn:uuid:`.
fn credential_id(vc: &VerifiableCredential) -> String {
    vc.id
        .clone()
        .unwrap_or_else(|| format!("urn:uuid:{}", crate::crypto::uuid_v4()))
}

/// `JwtCredentialBuilder.buildCredentialBody` with a `TimeProvider` at `now` and the realm's `TimeClaimNormalizer`.
pub fn build_jwt(
    realm: &Realm,
    now: i64,
    vc: &mut VerifiableCredential,
    config: &BuildConfig,
) -> CredentialBody {
    vc.issuer = Some(
        config
            .credential_issuer
            .clone()
            .unwrap_or_else(|| "null".into()),
    );
    let nbf = vc
        .issuance_date
        .unwrap_or_else(|| normalize_time(realm, now));
    // `JsonWebToken` as Jackson writes it: the implicitly named `exp`, `nbf`, `iat` first, then the `@JsonProperty`
    // ones (`jti`, `iss`, `aud`, `sub`, `typ`, `azp`), then the other claims.
    let mut claims = Vec::new();
    if let Some(exp) = vc.expiration_date {
        claims.push(("exp".to_owned(), Json::Number(exp.to_string())));
    }
    claims.push(("nbf".to_owned(), Json::Number(nbf.to_string())));
    claims.push(("jti".to_owned(), Json::String(credential_id(vc))));
    claims.push((
        "iss".to_owned(),
        Json::String(vc.issuer.clone().unwrap_or_default()),
    ));
    if let Some(id) = vc.claim("id") {
        claims.push(("sub".to_owned(), Json::String(java_to_string(id))));
    }
    claims.push(("vc".to_owned(), vc.to_json()));
    CredentialBody::Jwt {
        typ: config.token_jws_type.clone(),
        claims: Json::Object(claims),
    }
}

/// `LDCredentialBuilder.buildCredentialBody`: the credential with the configured issuer.
pub fn build_ld(mut vc: VerifiableCredential, config: &BuildConfig) -> CredentialBody {
    vc.issuer = Some(
        config
            .credential_issuer
            .clone()
            .unwrap_or_else(|| "null".into()),
    );
    CredentialBody::Ld(vc)
}

/// `Object.toString()` of a claim value: a string as is, anything else as its JSON text.
pub fn java_to_string(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        other => other.to_text(),
    }
}

/// JSON text with Jackson's `MinimalPrettyPrinter` as `SdJwtUtils.ArraySpacedPrettyPrinter` overrides it: `, ` between
/// array elements and object members, `: ` after a name.
pub fn spaced_text(value: &Json, out: &mut String) {
    match value {
        Json::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                spaced_text(v, out);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (i, (k, v)) in members.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_string(k));
                out.push_str(": ");
                spaced_text(v, out);
            }
            out.push('}');
        }
        other => other.write(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_are_jackson_decimals() {
        assert_eq!(instant(10).to_text(), "10.000000000");
        assert_eq!(instant(0).to_text(), "0.0");
        assert_eq!(instant_seconds(&instant(10)), Some(10));
    }

    #[test]
    fn credential_json_follows_the_model_order() {
        let vc = VerifiableCredential {
            types: vec!["VerifiableCredential".into()],
            issuer: Some("did:web:test.org".into()),
            id: Some("urn:uuid:1".into()),
            expiration_date: Some(20),
            subject: vec![("test".into(), Json::String("test".into()))],
            ..Default::default()
        };
        assert_eq!(
            vc.to_json().to_text(),
            r#"{"type":["VerifiableCredential"],"issuer":"did:web:test.org","id":"urn:uuid:1","expirationDate":20.000000000,"credentialSubject":{"test":"test"},"@context":["https://www.w3.org/ns/credentials/v1"]}"#
        );
    }

    #[test]
    fn spaced_printer_spaces_arrays_and_members() {
        let v = Json::Array(vec![
            Json::String("s".into()),
            Json::String("n".into()),
            Json::Object(vec![(
                "a".into(),
                Json::Array(vec![Json::Bool(true), Json::Null]),
            )]),
        ]);
        let mut out = String::new();
        spaced_text(&v, &mut out);
        assert_eq!(out, r#"["s", "n", {"a": [true, null]}]"#);
    }
}
