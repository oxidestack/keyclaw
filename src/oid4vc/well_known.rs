//! `OID4VCIssuerWellKnownProvider`'s encryption metadata: what the issuer metadata's `credential_response_encryption`
//! advertises, from the realm's keys and attributes. The `/.well-known/openid-credential-issuer` endpoint itself is
//! not served here.

use crate::json::Json;
use crate::realm::{Material, Realm};

/// `OID4VCIssuerWellKnownProvider.ATTR_ENCRYPTION_REQUIRED`.
pub const ATTR_ENCRYPTION_REQUIRED: &str = "oid4vci.encryption.required";
/// `OID4VCIssuerWellKnownProvider.ATTR_REQUEST_ZIP_ALGS`.
pub const ATTR_REQUEST_ZIP_ALGS: &str = "oid4vci.request.zip.algorithms";

/// `OID4VCIssuerWellKnownProvider.getSupportedEncryptionAlgorithms`: `CryptoUtils.getSupportedAsymmetricEncryptionAlgorithms`
/// (the algorithms of the realm's asymmetric `ENC` keys, distinct, in key order), else `RSA-OAEP` and
/// `RSA-OAEP-256` when the realm holds an RSA `ENC` key.
pub fn supported_encryption_algorithms(realm: &Realm) -> Vec<String> {
    let enc = || realm.keys.iter().filter(|k| k.key_use == "ENC");
    let mut algs: Vec<String> = Vec::new();
    for k in enc().filter(|k| !matches!(k.material, Material::Secret(_))) {
        if !k.algorithm.is_empty() && !algs.contains(&k.algorithm) {
            algs.push(k.algorithm.clone());
        }
    }
    if algs.is_empty() && enc().any(|k| k.key_type == "RSA") {
        algs = vec!["RSA-OAEP".into(), "RSA-OAEP-256".into()];
    }
    algs
}

/// `getSupportedZipAlgorithms`: `DEF` when the realm attribute lists it; `None` (left out) when the attribute is unset.
pub fn zip_algorithms(realm: &Realm) -> Option<Vec<String>> {
    let algs = realm
        .attribute(ATTR_REQUEST_ZIP_ALGS)
        .filter(|a| !a.is_empty())?;
    Some(
        algs.split(',')
            .map(str::trim)
            .filter(|a| *a == "DEF")
            .map(str::to_owned)
            .collect(),
    )
}

/// `isEncryptionRequired`.
pub fn encryption_required(realm: &Realm) -> bool {
    realm
        .attribute(ATTR_ENCRYPTION_REQUIRED)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `getCredentialResponseEncryption` as Jackson writes `CredentialResponseEncryptionMetadata` (`NON_NULL`).
pub fn credential_response_encryption(realm: &Realm) -> Json {
    let list = |v: Vec<String>| Json::Array(v.into_iter().map(Json::String).collect());
    let mut m = vec![
        (
            "alg_values_supported".to_owned(),
            list(supported_encryption_algorithms(realm)),
        ),
        (
            "enc_values_supported".to_owned(),
            list(vec!["A256GCM".into()]),
        ),
    ];
    if let Some(zip) = zip_algorithms(realm) {
        m.push(("zip_values_supported".to_owned(), list(zip)));
    }
    m.push((
        "encryption_required".to_owned(),
        Json::Bool(encryption_required(realm)),
    ));
    Json::Object(m)
}
