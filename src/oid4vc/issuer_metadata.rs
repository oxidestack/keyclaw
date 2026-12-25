//! `OID4VCIssuerWellKnownProvider` (26.5.3): the `openid-credential-issuer` document, `CredentialIssuer` as Jackson
//! writes it (`NON_NULL`), plain or signed as the `application/jwt` form the realm attributes ask for.
//!
//! The credential configurations come from the realm's `oid4vc` client scopes (`SupportedCredentialConfiguration.parse`
//! over a `CredentialScopeModel`): the scope's `vc.*` attributes, its display and the claims of its `oid4vc` mappers
//! that go into the metadata.

use crate::json::{Json, parse};
use crate::oid4vc::{signing, well_known};
use crate::realm::model::ProtocolMapper;
use crate::realm::{ClientScope, Realm};

/// `SIGNED_METADATA_ENABLED_ATTR`, `SIGNED_METADATA_LIFESPAN_ATTR`, `SIGNED_METADATA_ALG_ATTR`.
const SIGNED_ENABLED: &str = "oid4vci.signed_metadata.enabled";
const SIGNED_LIFESPAN: &str = "oid4vci.signed_metadata.lifespan";
const SIGNED_ALG: &str = "oid4vci.signed_metadata.alg";
/// `OID4VCIConstants.SIGNED_METADATA_JWT_TYPE`.
const SIGNED_METADATA_JWT_TYPE: &str = "openidvci-issuer-metadata+jwt";
/// `OID4VCIConstants.BATCH_CREDENTIAL_ISSUANCE_BATCH_SIZE`.
const BATCH_SIZE: &str = "batch_credential_issuance.batch_size";

/// `CryptoUtils.getSupportedAsymmetricSignatureAlgorithms`: the asymmetric `SignatureProvider` ids in the factory
/// map's iteration order (the order the oracle answers; no contract, kept for byte equality).
pub const ASYMMETRIC_ALGORITHMS: [&str; 10] = [
    "PS384", "RS384", "EdDSA", "ES384", "ES256", "RS256", "ES512", "PS256", "PS512", "RS512",
];

fn strings(items: impl IntoIterator<Item = impl Into<String>>) -> Json {
    Json::Array(items.into_iter().map(|s| Json::String(s.into())).collect())
}

/// Java's `String.split(",")`: trailing empty strings dropped, an empty input gives one empty string.
pub fn java_split(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s.split(',').map(str::to_owned).collect();
    if s.is_empty() {
        return parts;
    }
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

/// A scope attribute (`ClientScopeModel.getAttribute`).
fn attr<'a>(scope: &'a ClientScope, name: &str) -> Option<&'a str> {
    scope.attributes.get(name).map(String::as_str)
}

/// A list attribute split as `CredentialScopeModel` does, with the scope's name as the default.
fn list_attr(scope: &ClientScope, name: &str) -> Vec<String> {
    attr(scope, name)
        .map(java_split)
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| vec![scope.name.clone()])
}

/// The text a `String` property takes from a JSON scalar (Jackson coerces numbers and booleans; `null` is no value).
fn text_of(v: &Json) -> Result<Option<String>, ()> {
    match v {
        Json::Null => Ok(None),
        Json::String(s) => Ok(Some(s.clone())),
        Json::Number(n) => Ok(Some(n.clone())),
        Json::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(()),
    }
}

/// A bean with only string properties, `FAIL_ON_UNKNOWN_PROPERTIES`: the members in `names` order, nulls left out.
fn string_bean(v: &Json, names: &[&str]) -> Result<Json, ()> {
    let members = match v {
        Json::Object(m) => m,
        _ => return Err(()),
    };
    let mut found: Vec<Option<String>> = vec![None; names.len()];
    for (k, v) in members {
        let i = names.iter().position(|n| n == k).ok_or(())?;
        found[i] = text_of(v)?;
    }
    Ok(Json::Object(
        names
            .iter()
            .zip(found)
            .filter_map(|(n, v)| v.map(|v| ((*n).to_owned(), Json::String(v))))
            .collect(),
    ))
}

/// `DisplayObject.parse`: the scope's `vc.display` as a list of display objects; a blank or broken value gives none.
fn display(scope: &ClientScope) -> Option<Vec<Json>> {
    let text = attr(scope, "vc.display").filter(|d| !d.trim().is_empty())?;
    let items = match parse(text)? {
        Json::Array(items) => items,
        _ => return None,
    };
    let mut out = Vec::new();
    for item in &items {
        // `DisplayObject`: name, locale, logo, description, background_color, text_color, background_image.
        let members = match item {
            Json::Object(m) => m,
            Json::Null => {
                continue;
            }
            _ => return None,
        };
        let mut get = |name: &str| members.iter().find(|(k, _)| k == name).map(|(_, v)| v);
        let logo = get("logo").map(|l| match l {
            Json::Null => Ok(None),
            l => string_bean(l, &["uri", "alt_text"]).map(Some),
        });
        let background = get("background_image").map(|l| match l {
            Json::Null => Ok(None),
            l => string_bean(l, &["uri"]).map(Some),
        });
        let flat: Vec<(String, Json)> = members
            .iter()
            .filter(|(k, _)| k != "logo" && k != "background_image")
            .cloned()
            .collect();
        let flat = string_bean(
            &Json::Object(flat),
            &[
                "name",
                "locale",
                "description",
                "background_color",
                "text_color",
            ],
        )
        .ok()?;
        let flat = flat.members()?;
        let flat_at = |n: &str| flat.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        let mut o = Vec::new();
        for n in ["name", "locale"] {
            if let Some(v) = flat_at(n) {
                o.push((n.to_owned(), v));
            }
        }
        if let Some(l) = logo {
            if let Some(l) = l.ok()? {
                o.push(("logo".to_owned(), l));
            }
        }
        for n in ["description", "background_color", "text_color"] {
            if let Some(v) = flat_at(n) {
                o.push((n.to_owned(), v));
            }
        }
        if let Some(b) = background {
            if let Some(b) = b.ok()? {
                o.push(("background_image".to_owned(), b));
            }
        }
        out.push(Json::Object(o));
    }
    Some(out)
}

/// `OID4VCMapper.includeInMetadata` and `getMetadataAttributePath` of the mapper provider `mapper` for `format`, or
/// `None` when the provider is no `OID4VCMapper` (or names no claim).
pub fn mapper_metadata(mapper: &ProtocolMapper, format: &str) -> Option<(bool, Vec<String>)> {
    let id = mapper.mapper.as_str();
    let default_included = match id {
        "oid4vc-user-attribute-mapper"
        | "oid4vc-static-claim-mapper"
        | "oid4vc-subject-id-mapper"
        | "oid4vc-target-role-mapper" => true,
        "oid4vc-generated-id-mapper"
        | "oid4vc-issued-at-time-claim-mapper"
        | "oid4vc-vc-type-mapper"
        | "oid4vc-context-mapper" => false,
        _ => return None,
    };
    let included = mapper
        .config("vc.include_in_metadata")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(default_included);
    let prefix: Vec<String> = match format {
        "jwt_vc" | "ldp_vc" => vec!["credentialSubject".to_owned()],
        _ => Vec::new(),
    };
    let with_prefix = |last: String| {
        let mut p = prefix.clone();
        p.push(last);
        p
    };
    let path = match id {
        "oid4vc-vc-type-mapper" => vec!["type".to_owned()],
        "oid4vc-context-mapper" => vec!["@context".to_owned()],
        "oid4vc-subject-id-mapper" => with_prefix("id".to_owned()),
        "oid4vc-generated-id-mapper" => {
            with_prefix(mapper.config("claim.name").unwrap_or("id").to_owned())
        }
        "oid4vc-target-role-mapper" => {
            with_prefix(mapper.config("claim.name").unwrap_or("roles").to_owned())
        }
        _ => with_prefix(
            mapper
                .config("claim.name")
                .or_else(|| mapper.config("userAttribute"))?
                .to_owned(),
        ),
    };
    Some((included, path))
}

/// `Claims.parse`: one `Claim` per `oid4vc` mapper that is an `OID4VCMapper` and goes into the metadata.
fn claims(scope: &ClientScope, format: &str) -> Vec<Json> {
    let mut out = Vec::new();
    for m in scope.mappers.iter().filter(|m| m.protocol == "oid4vc") {
        let Some((true, path)) = mapper_metadata(m, format) else {
            continue;
        };
        let mut claim = vec![
            ("path".to_owned(), strings(path)),
            (
                "mandatory".to_owned(),
                Json::Bool(
                    m.config("vc.mandatory")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true")),
                ),
            ),
        ];
        if let Some(d) = m.config("vc.display").filter(|d| !d.trim().is_empty())
            && let Some(Json::Array(items)) = parse(d)
        {
            let shown: Option<Vec<Json>> = items
                .iter()
                .map(|i| string_bean(i, &["name", "locale"]).ok())
                .collect();
            if let Some(shown) = shown {
                claim.push(("display".to_owned(), Json::Array(shown)));
            }
        }
        out.push(Json::Object(claim));
    }
    out
}

/// `KeyAttestationsRequired.parse` of a scope: present only when `vc.key_attestations_required` is true.
pub(crate) fn key_attestations_required(
    scope: &ClientScope,
) -> Option<super::attestation::Required> {
    attr(scope, "vc.key_attestations_required")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        .then(|| super::attestation::Required {
            key_storage: attr(scope, "vc.key_attestations_required.key_storage").map(java_split),
            user_authentication: attr(scope, "vc.key_attestations_required.user_authentication")
                .map(java_split),
        })
}

/// `SupportedCredentialConfiguration.parse`, written as Jackson writes it.
fn supported_configuration(scope: &ClientScope) -> (String, Json) {
    let id = attr(scope, "vc.credential_configuration_id")
        .unwrap_or(&scope.name)
        .to_owned();
    let format = attr(scope, "vc.format").unwrap_or("dc+sd-jwt").to_owned();
    let global = || strings(ASYMMETRIC_ALGORITHMS);
    let signing = match attr(scope, "vc.credential_signing_alg").filter(|a| !a.trim().is_empty()) {
        Some(a) => strings([a]),
        None => global(),
    };
    // `KeyAttestationsRequired.parse`: only when `vc.key_attestations_required` is true.
    let key_attestations = attr(scope, "vc.key_attestations_required")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        .then(|| {
            let mut m = Vec::new();
            if let Some(s) = attr(scope, "vc.key_attestations_required.key_storage") {
                m.push(("key_storage".to_owned(), strings(java_split(s))));
            }
            if let Some(s) = attr(scope, "vc.key_attestations_required.user_authentication") {
                m.push(("user_authentication".to_owned(), strings(java_split(s))));
            }
            Json::Object(m)
        });
    // `ProofTypesSupported.parse`: one entry per `ProofValidator` provider.
    let proof_type = || {
        let mut m = vec![("proof_signing_alg_values_supported".to_owned(), global())];
        if let Some(k) = &key_attestations {
            m.push(("key_attestations_required".to_owned(), k.clone()));
        }
        Json::Object(m)
    };
    let mut metadata = Vec::new();
    if let Some(d) = display(scope).filter(|d| !d.is_empty()) {
        metadata.push(("display".to_owned(), Json::Array(d)));
    }
    let cl = claims(scope, &format);
    if !cl.is_empty() {
        metadata.push(("claims".to_owned(), Json::Array(cl)));
    }
    let mut m = vec![
        ("id".to_owned(), Json::String(id.clone())),
        ("format".to_owned(), Json::String(format)),
        ("scope".to_owned(), Json::String(scope.name.clone())),
        (
            "cryptographic_binding_methods_supported".to_owned(),
            strings(["jwk"]),
        ),
        (
            "credential_signing_alg_values_supported".to_owned(),
            signing,
        ),
        (
            "vct".to_owned(),
            Json::String(
                attr(scope, "vc.verifiable_credential_type")
                    .unwrap_or(&scope.name)
                    .to_owned(),
            ),
        ),
        (
            "credential_definition".to_owned(),
            Json::Object(vec![
                (
                    "type".to_owned(),
                    strings(list_attr(scope, "vc.supported_credential_types")),
                ),
                (
                    "@context".to_owned(),
                    strings(list_attr(scope, "vc.credential_contexts")),
                ),
            ]),
        ),
        (
            "proof_types_supported".to_owned(),
            Json::Object(vec![
                ("attestation".to_owned(), proof_type()),
                ("jwt".to_owned(), proof_type()),
            ]),
        ),
    ];
    if !metadata.is_empty() {
        m.push(("credential_metadata".to_owned(), Json::Object(metadata)));
    }
    (id, Json::Object(m))
}

/// `getSupportedCredentials`: by credential configuration id, the first scope of an id winning.
fn supported_credentials(realm: &Realm) -> Json {
    let mut out: Vec<(String, Json)> = Vec::new();
    for scope in realm
        .client_scopes
        .iter()
        .filter(|s| s.protocol.as_deref() == Some("oid4vc"))
    {
        let (id, v) = supported_configuration(scope);
        if !out.iter().any(|(k, _)| *k == id) {
            out.push((id, v));
        }
    }
    Json::Object(out)
}

/// `getSupportedCredentials` in order: the credential configuration ids with their metadata.
pub fn configurations(realm: &Realm) -> Vec<(String, Json)> {
    match supported_credentials(realm) {
        Json::Object(members) => members,
        _ => Vec::new(),
    }
}

/// `getBatchCredentialIssuance`: the realm attribute when it is an integer of at least 2.
fn batch(realm: &Realm) -> Option<Json> {
    let n = batch_size(realm.attribute(BATCH_SIZE)?)?;
    Some(Json::Object(vec![(
        "batch_size".to_owned(),
        Json::Number(n.to_string()),
    )]))
}

/// The batch size a realm attribute value gives (`Integer.parseInt`, at least 2).
pub fn batch_size(value: &str) -> Option<i32> {
    value.parse::<i32>().ok().filter(|n| *n >= 2)
}

/// `buildJwks`: the realm's public keys with `use=enc`, the symmetric ones left out.
pub fn encryption_jwks(realm: &Realm) -> Vec<Json> {
    let Some(Json::Object(members)) = parse(&crate::realm::http::jwks_body(realm)) else {
        return Vec::new();
    };
    let Some((_, Json::Array(keys))) = members.into_iter().find(|(k, _)| k == "keys") else {
        return Vec::new();
    };
    keys.into_iter()
        .filter(|k| {
            let m = k.members().unwrap_or(&[]);
            let get = |n: &str| {
                m.iter().find(|(k, _)| k == n).and_then(|(_, v)| match v {
                    Json::String(s) => Some(s.as_str()),
                    _ => None,
                })
            };
            get("use") == Some("enc") && get("kty").is_some_and(|t| t != "oct")
        })
        .collect()
}

/// The document: `getIssuerMetadata`, as the members of `CredentialIssuer` in field order. `Err` is the uncaught
/// exception's text (the answer is then the 500).
pub fn credential_issuer(realm: &Realm, issuer: &str) -> Result<Vec<(String, Json)>, String> {
    let required = well_known::encryption_required(realm);
    let mut response = well_known::credential_response_encryption(realm);
    // `getCredentialRequestEncryption`.
    let keys = encryption_jwks(realm);
    let zip = well_known::zip_algorithms(realm);
    let request = if keys.is_empty() {
        if required {
            return Err("java.lang.IllegalStateException: Missing encryption keys for required credential_request_encryption.".to_owned());
        }
        None
    } else {
        let mut m = vec![(
            "jwks".to_owned(),
            Json::Object(vec![("keys".to_owned(), Json::Array(keys))]),
        )];
        m.push(("enc_values_supported".to_owned(), strings(["A256GCM"])));
        if let Some(z) = zip {
            m.push(("zip_values_supported".to_owned(), strings(z)));
        }
        m.push(("encryption_required".to_owned(), Json::Bool(required)));
        Some(m)
    };
    // The coupling rule: response encryption without request encryption is not required (a required one with no keys
    // is the error above, so `required` is false here).
    if request.is_none() {
        set_member(&mut response, "encryption_required", Json::Bool(false));
    }
    let mut m = vec![
        (
            "credential_issuer".to_owned(),
            Json::String(issuer.to_owned()),
        ),
        (
            "credential_endpoint".to_owned(),
            Json::String(format!("{issuer}/protocol/oid4vc/credential")),
        ),
        (
            "nonce_endpoint".to_owned(),
            Json::String(format!("{issuer}/protocol/oid4vc/nonce")),
        ),
        ("authorization_servers".to_owned(), strings([issuer])),
    ];
    if let Some(b) = batch(realm) {
        m.push(("batch_credential_issuance".to_owned(), b));
    }
    m.push((
        "credential_configurations_supported".to_owned(),
        supported_credentials(realm),
    ));
    m.push(("credential_response_encryption".to_owned(), response));
    if let Some(r) = request {
        m.push(("credential_request_encryption".to_owned(), Json::Object(r)));
    }
    Ok(m)
}

fn set_member(v: &mut Json, name: &str, value: Json) {
    if let Json::Object(m) = v
        && let Some(slot) = m.iter_mut().find(|(k, _)| k == name)
    {
        slot.1 = value;
    }
}

/// `getMetadataResponse`: the signed form when `Accept` names `application/jwt` and the realm enables it and the
/// signing succeeds, else the JSON. Returns the body and whether it is the JWT.
pub async fn response(
    realm: &Realm,
    issuer: &str,
    accept: Option<&str>,
) -> Result<(String, bool), String> {
    let members = credential_issuer(realm, issuer)?;
    let prefer_jwt = accept.is_some_and(|a| a.contains("application/jwt"));
    let enabled = realm
        .attribute(SIGNED_ENABLED)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if prefer_jwt
        && enabled
        && let Some(jws) = signed(realm, issuer, &members)
    {
        return Ok((jws, true));
    }
    Ok((Json::Object(members).to_text(), false))
}

/// `generateSignedMetadata`: `None` falls back to the JSON.
fn signed(realm: &Realm, issuer: &str, members: &[(String, Json)]) -> Option<String> {
    // `getSigningAlgorithm`.
    let alg = match realm.attribute(SIGNED_ALG) {
        Some(a) if ASYMMETRIC_ALGORITHMS.contains(&a) => a,
        Some(_) => return None,
        None => "RS256",
    };
    let key = realm.active_key("SIG", alg)?.clone();
    let now = crate::clock::current_time();
    let mut claims = Vec::new();
    if let Some(l) = realm.attribute(SIGNED_LIFESPAN) {
        let lifespan: i64 = l.trim().parse().ok()?;
        claims.push(("exp".to_owned(), Json::Number((now + lifespan).to_string())));
    }
    claims.push(("iat".to_owned(), Json::Number(now.to_string())));
    claims.push(("iss".to_owned(), Json::String(issuer.to_owned())));
    claims.push(("sub".to_owned(), Json::String(issuer.to_owned())));
    claims.extend(members.iter().cloned());
    let signer = signing::Signer {
        kid: key.kid.clone(),
        key,
        algorithm: alg.to_owned(),
    };
    let chain: Vec<String> = signer
        .certificate_chain()
        .iter()
        .map(|d| crate::crypto::b64(d))
        .collect();
    let header = signing::header(alg, Some(SIGNED_METADATA_JWT_TYPE), &signer.kid, &chain);
    signing::compact(&signer, &header, &Json::Object(claims)).ok()
}

#[cfg(test)]
mod tests {
    use super::java_split;

    #[test]
    fn split_as_java() {
        assert_eq!(java_split(""), vec![""]);
        assert_eq!(java_split(",a,,b,,"), vec!["", "a", "", "b"]);
        assert_eq!(java_split("a,b"), vec!["a", "b"]);
        assert!(java_split(",").is_empty());
    }
}
