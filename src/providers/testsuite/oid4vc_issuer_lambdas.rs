//! `signing.OID4VCIssuerWellKnownProviderTest`'s run-on-server lambdas (`javap -p` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`), matched by capturing class and synthetic method name:
//!
//! - `testUnsignedMetadata`, `testSignedMetadata`, `testUnsignedMetadataWhenSignedDisabled`,
//!   `testSignedMetadataWithInvalidLifespan`, `testSignedMetadataWithInvalidAlgorithm`: the realm attributes of the
//!   signed metadata set (`realm.setAttribute`, committed with the request's transaction);
//! - `testSignedMetadata$f5bcc992$1(byte[], byte[])`: the JWS signature verified with the realm's active `RS256` key;
//! - `testCredentialIssuerMetadataFields`: the realm's encryption attributes set, then `getIssuerMetadata()` read back;
//! - `compareClaims$b97e4c00$1`, `compareMetadataToClientScope$afb7d8cc$1`: the metadata's claims and proof types
//!   against the scope's mappers and the global algorithms;
//! - `testBatchSizeValidation$ddf54dfe$1`: `getBatchCredentialIssuance` of a realm holding the attribute.
//!
//! The bodies' JUnit 4 assertions are kept with their messages; list-valued fields are compared as sets where the
//! test uses `containsInAnyOrder`.

use crate::java::jser::Value;
use crate::json::{Json, parse};
use crate::oid4vc::issuer_metadata::{self, ASYMMETRIC_ALGORITHMS};
use crate::providers::run_on_server::{Outcome, Thrown};
use crate::realm::Realm;
use crate::realm::model::ProtocolMapper;
use crate::store::{self, Write};

const CLASS: &str =
    "org.keycloak.testsuite.oid4vc.issuance.signing.OID4VCIssuerWellKnownProviderTest";

const NONCE_CLASS: &str = "org.keycloak.testsuite.oid4vc.issuance.signing.NonceEndpointTest";

const SIGNED_ENABLED: &str = "oid4vci.signed_metadata.enabled";
const SIGNED_ALG: &str = "oid4vci.signed_metadata.alg";
const SIGNED_LIFESPAN: &str = "oid4vci.signed_metadata.lifespan";

/// What the lambda does.
enum Step {
    /// `realm.setAttribute(..)` for each pair.
    Attributes(&'static [(&'static str, &'static str)]),
    /// `testCredentialIssuerMetadataFields`.
    IssuerFields,
    /// `testSignedMetadata`'s verification of `(signature input, signature)`.
    Verify(Vec<u8>, Vec<u8>),
    /// `compareClaims(format, claims, mappers)`.
    Claims(String, String, String),
    /// `compareMetadataToClientScope`'s server block.
    ProofTypes(String, Option<String>, Vec<String>),
    /// `NonceEndpointTest.testGetCNonce`: `cNonceHandler.verifyCNonce(nonce, [credential endpoint], {source_endpoint})`.
    Nonce(String),
    /// `testBatchSizeValidation(batchSize, shouldBePresent, expectedValue)`.
    Batch(String, bool, Option<i64>),
}

const ON: (&str, &str) = (SIGNED_ENABLED, "true");

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Step> {
    if capturing == NONCE_CLASS && method == "lambda$testGetCNonce$79858754$1" {
        return match args {
            [Value::Str(nonce)] => Some(Step::Nonce(nonce.clone())),
            _ => None,
        };
    }
    if capturing != CLASS {
        return None;
    }
    let no_args = args.is_empty();
    Some(match method {
        "lambda$testUnsignedMetadata$26a8868a$1"
        | "lambda$testUnsignedMetadataWhenSignedDisabled$26a8868a$1"
            if no_args =>
        {
            Step::Attributes(&[(SIGNED_ENABLED, "false")])
        }
        "lambda$testSignedMetadata$26a8868a$1" if no_args => {
            Step::Attributes(&[ON, (SIGNED_ALG, "RS256"), (SIGNED_LIFESPAN, "3600")])
        }
        "lambda$testSignedMetadataWithInvalidLifespan$26a8868a$1" if no_args => {
            Step::Attributes(&[ON, (SIGNED_ALG, "RS256"), (SIGNED_LIFESPAN, "invalid")])
        }
        "lambda$testSignedMetadataWithInvalidAlgorithm$26a8868a$1" if no_args => {
            Step::Attributes(&[ON, (SIGNED_ALG, "INVALID_ALG"), (SIGNED_LIFESPAN, "3600")])
        }
        "lambda$testCredentialIssuerMetadataFields$26a8868a$1" if no_args => Step::IssuerFields,
        "lambda$testSignedMetadata$f5bcc992$1" => match args {
            [input, signature] => Step::Verify(bytes(input)?, bytes(signature)?),
            _ => return None,
        },
        "lambda$compareClaims$b97e4c00$1" => match args {
            [Value::Str(claims), Value::Str(mappers), Value::Str(format)] => {
                Step::Claims(format.clone(), claims.clone(), mappers.clone())
            }
            _ => return None,
        },
        "lambda$compareMetadataToClientScope$afb7d8cc$1" => match args {
            [Value::Str(proofs), key_attestations, algs] => Step::ProofTypes(
                proofs.clone(),
                match key_attestations {
                    Value::Null => None,
                    v => Some(v.as_str()?.to_owned()),
                },
                string_list(algs)?,
            ),
            _ => return None,
        },
        "lambda$testBatchSizeValidation$ddf54dfe$1" => match args {
            [Value::Str(size), present, expected] => Step::Batch(
                size.clone(),
                match boxed(present, "java.lang.Boolean")? {
                    Value::Bool(b) => *b,
                    _ => return None,
                },
                match expected {
                    Value::Null => None,
                    v => match boxed(v, "java.lang.Integer")? {
                        Value::Int(n) => Some(*n),
                        _ => return None,
                    },
                },
            ),
            _ => return None,
        },
        _ => return None,
    })
}

/// A `byte[]` argument.
fn bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Array { class, items } if class == "[B" => items
            .iter()
            .map(|i| match i {
                Value::Int(n) => Some(*n as u8),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// A `java.util.List<String>` serialized as `java.util.ArrayList` (`new ArrayList<>(..)`, `Collectors.toList()`).
fn string_list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Object {
            class, annotations, ..
        } if class == "java.util.ArrayList" => annotations
            .iter()
            .filter(|a| !matches!(a, Value::Block(_)))
            .map(|a| a.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn boxed<'a>(v: &'a Value, class: &str) -> Option<&'a Value> {
    match v {
        Value::Object { class: c, .. } if c == class => v.field("value"),
        _ => None,
    }
}

pub(super) async fn run(
    request: &crate::http1::Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Outcome, String>> {
    let step = recognise(capturing, method, args)?;
    let current = crate::realm::realm_by_id(&realm.id);
    let realm = current.as_deref().unwrap_or(realm);
    let done = match step {
        Step::Attributes(attrs) => set_attributes(realm, attrs).await.map(|_| ()),
        Step::IssuerFields => issuer_fields(request, realm).await,
        Step::Verify(input, signature) => verify(realm, &input, &signature),
        Step::Claims(format, claims, mappers) => claims_match(&format, &claims, &mappers),
        Step::ProofTypes(proofs, key_attestations, algs) => {
            proof_types(&proofs, key_attestations.as_deref(), &algs)
        }
        Step::Batch(size, present, expected) => batch(&size, present, expected),
        Step::Nonce(nonce) => verify_nonce(request, realm, &nonce),
    };
    Some(match done {
        Ok(()) => Ok(Outcome::Nothing),
        Err(Stop::Thrown(t)) => Ok(Outcome::Exception(t.body())),
        Err(Stop::Server(e)) => Err(e),
    })
}

pub(super) enum Stop {
    Thrown(Thrown),
    Server(String),
}

impl From<Thrown> for Stop {
    fn from(t: Thrown) -> Stop {
        Stop::Thrown(t)
    }
}

/// JUnit 4's `assertTrue(message, condition)`.
fn assert_true(message: &str, ok: bool) -> Result<(), Thrown> {
    if ok {
        Ok(())
    } else {
        Err(Thrown::Assertion(message.to_owned()))
    }
}

/// JUnit 4's `assertEquals(message, expected, actual)`.
fn assert_equals(
    message: &str,
    ok: bool,
    expected: impl std::fmt::Display,
    actual: impl std::fmt::Display,
) -> Result<(), Thrown> {
    if ok {
        Ok(())
    } else {
        let head = if message.is_empty() {
            String::new()
        } else {
            format!("{message} ")
        };
        Err(Thrown::Assertion(format!(
            "{head}expected:<{expected}> but was:<{actual}>"
        )))
    }
}

/// `RealmModel.setAttribute(name, value)` for each pair, committed, the realm cache reloaded.
pub(super) async fn set_attributes(realm: &Realm, attrs: &[(&str, &str)]) -> Result<(), Stop> {
    let mut writes = Vec::new();
    for (name, value) in attrs {
        writes.push(Write::Delete {
            table: "realm_attribute",
            key: vec![
                ("realm_id", serde_json::json!(realm.id)),
                ("name", serde_json::json!(name)),
            ],
        });
        writes.push(Write::Insert {
            table: "realm_attribute",
            values: vec![
                ("name", serde_json::json!(name)),
                ("realm_id", serde_json::json!(realm.id)),
                ("value", serde_json::json!(value)),
            ],
        });
    }
    store::backend()
        .execute(&writes)
        .await
        .map_err(|e| Stop::Server(format!("{e:?}")))?;
    crate::realm::reload()
        .await
        .map_err(|e| Stop::Server(format!("{e:?}")))?;
    Ok(())
}

fn member<'a>(v: &'a Json, name: &str) -> Option<&'a Json> {
    v.members()?.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn list_contains(v: Option<&Json>, item: &str) -> bool {
    matches!(v, Some(Json::Array(a)) if a.iter().any(|i| matches!(i, Json::String(s) if s == item)))
}

/// `testCredentialIssuerMetadataFields`: `getCredentialIssuer(session)` sets the realm's encryption attributes, then
/// reads `getIssuerMetadata()`.
async fn issuer_fields(request: &crate::http1::Request, realm: &Realm) -> Result<(), Stop> {
    set_attributes(
        realm,
        &[
            ("oid4vci.encryption.required", "true"),
            ("oid4vci.request.zip.algorithms", "DEF"),
            ("batch_credential_issuance.batch_size", "10"),
        ],
    )
    .await?;
    let current = crate::realm::realm_by_id(&realm.id);
    let realm = current.as_deref().unwrap_or(realm);
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map_err(|e| Stop::Server(e.exception()))?
        .to_string();
    let doc =
        Json::Object(issuer_metadata::credential_issuer(realm, &issuer).map_err(Stop::Server)?);
    let encryption = member(&doc, "credential_response_encryption");
    let Some(encryption) = encryption else {
        return Err(Thrown::AssertionNoMessage.into());
    };
    assert_true(
        "",
        list_contains(member(encryption, "alg_values_supported"), "RSA-OAEP"),
    )
    .map_err(|_| Thrown::AssertionNoMessage)?;
    assert_true(
        "Supported encryption methods should include A256GCM",
        list_contains(member(encryption, "enc_values_supported"), "A256GCM"),
    )?;
    assert_true(
        "zip_values_supported should be present",
        member(encryption, "zip_values_supported").is_some(),
    )?;
    assert_true(
        "",
        member(encryption, "encryption_required") == Some(&Json::Bool(true)),
    )
    .map_err(|_| Thrown::AssertionNoMessage)?;
    let request_encryption = member(&doc, "credential_request_encryption");
    assert_true(
        "credential_request_encryption should be present",
        request_encryption.is_some(),
    )?;
    let re = request_encryption.unwrap_or(&Json::Null);
    assert_true(
        "Supported encryption methods should include A256GCM",
        list_contains(member(re, "enc_values_supported"), "A256GCM"),
    )?;
    assert_true(
        "zip_values_supported should be present",
        member(re, "zip_values_supported").is_some(),
    )?;
    assert_true(
        "encryption_required should be true",
        member(re, "encryption_required") == Some(&Json::Bool(true)),
    )?;
    let batch = member(&doc, "batch_credential_issuance").and_then(|b| member(b, "batch_size"));
    assert_equals(
        "",
        batch == Some(&Json::Number("10".into())),
        10,
        batch.map(Json::to_text).unwrap_or_else(|| "null".into()),
    )?;
    let jwks = member(re, "jwks");
    assert_true("", jwks.is_some()).map_err(|_| Thrown::NullPointer)?;
    let keys = match jwks.and_then(|j| member(j, "keys")) {
        Some(Json::Array(k)) => k.as_slice(),
        _ => &[],
    };
    assert_equals("", keys.len() == 4, 4, keys.len())?;
    for jwk in keys {
        assert_true("JWK must have kid", member(jwk, "kid").is_some())?;
        assert_true("JWK must have alg", member(jwk, "alg").is_some())?;
        let u = member(jwk, "use").map(Json::to_text);
        assert_equals(
            "JWK must have use=enc",
            u.as_deref() == Some("\"enc\""),
            "enc",
            u.as_deref().unwrap_or("null"),
        )?;
    }
    Ok(())
}

/// `testSignedMetadata`'s verification with the realm's active `RS256` key.
fn verify(realm: &Realm, input: &[u8], signature: &[u8]) -> Result<(), Stop> {
    let key = realm.active_key("SIG", "RS256");
    assert_true("Active signing key should exist", key.is_some())?;
    let valid = match key.map(|k| &k.material) {
        Some(crate::realm::Material::Rsa { key, .. }) => key.verify_jws("RS256", input, signature),
        _ => false,
    };
    assert_true("JWS signature should be valid", valid)?;
    Ok(())
}

/// The mappers of a `ProtocolMapperRepresentation` list as the model reads them.
fn mappers(text: &str) -> Option<Vec<ProtocolMapper>> {
    let Json::Array(items) = parse(text)? else {
        return None;
    };
    items
        .iter()
        .map(|m| {
            let text = |n: &str| match member(m, n) {
                Some(Json::String(s)) => s.clone(),
                _ => String::new(),
            };
            let config = match member(m, "config") {
                Some(Json::Object(c)) => c
                    .iter()
                    .filter_map(|(k, v)| match v {
                        Json::String(s) => Some((k.clone(), s.clone())),
                        _ => None,
                    })
                    .collect(),
                _ => Default::default(),
            };
            Some(ProtocolMapper {
                id: text("id"),
                name: text("name"),
                protocol: text("protocol"),
                mapper: text("protocolMapper"),
                config,
            })
        })
        .collect()
}

fn path_of(claim: &Json) -> Vec<String> {
    match member(claim, "path") {
        Some(Json::Array(p)) => p
            .iter()
            .filter_map(|s| match s {
                Json::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `compareClaims`'s server block: each `oid4vc` mapper of the scope against the claims of the metadata.
fn claims_match(format: &str, claims: &str, mapper_list: &str) -> Result<(), Stop> {
    let Some(Json::Array(claims)) = parse(claims) else {
        return Err(Stop::Server("unreadable claims".into()));
    };
    let mappers = mappers(mapper_list).ok_or_else(|| Stop::Server("unreadable mappers".into()))?;
    for m in mappers.iter().filter(|m| m.protocol == "oid4vc") {
        let (included, path) = issuer_metadata::mapper_metadata(m, format).ok_or_else(|| {
            Stop::Server("java.lang.ClassCastException: not an OID4VCMapper".into())
        })?;
        let claim = claims.iter().find(|c| path_of(c) == path);
        if !included {
            assert_true(
                &format!(
                    "This claim should not be included in the metadata-config! expected null, but was:<{}>",
                    claim.map(Json::to_text).unwrap_or_default()
                ),
                claim.is_none(),
            )?;
            continue;
        }
        assert_true(
            "There should be a claim matching the protocol-mappers config!",
            claim.is_some(),
        )?;
        let claim = claim.unwrap_or(&Json::Null);
        let mandatory = member(claim, "mandatory") == Some(&Json::Bool(true));
        let expected = m
            .config("vc.mandatory")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        assert_equals("", mandatory == expected, expected, mandatory)?;
        let shown = |v: &Json| -> Vec<String> {
            match v {
                Json::Array(a) => {
                    let mut s: Vec<String> = a.iter().map(Json::to_text).collect();
                    s.sort();
                    s
                }
                _ => Vec::new(),
            }
        };
        match m.config("vc.display").and_then(parse) {
            None | Some(Json::Null) => assert_true("", member(claim, "display").is_none())
                .map_err(|_| Thrown::AssertionNoMessage)?,
            Some(expected) => {
                let actual = member(claim, "display");
                let Some(actual) = actual else {
                    return Err(Thrown::NullPointer.into());
                };
                let (e, a) = (shown(&expected), shown(actual));
                assert_equals("", e.len() == a.len(), e.len(), a.len())?;
                assert_true("", e == a)?;
            }
        }
    }
    Ok(())
}

/// `compareMetadataToClientScope`'s server block: the proof types read back equal `ProofTypesSupported.parse` and the
/// credential signing algorithms are the global asymmetric ones.
fn proof_types(proofs: &str, key_attestations: Option<&str>, algs: &[String]) -> Result<(), Stop> {
    let actual = parse(proofs).ok_or_else(|| Stop::Server("unreadable proof types".into()))?;
    let jwt = member(&actual, "jwt").ok_or(Thrown::NullPointer)?;
    let actual_algs = member(jwt, "proof_signing_alg_values_supported").cloned();
    let key_attestations = key_attestations.map(parse);
    let entry = || {
        let mut m = vec![(
            "proof_signing_alg_values_supported".to_owned(),
            actual_algs.clone().unwrap_or(Json::Null),
        )];
        if let Some(Some(k)) = &key_attestations {
            m.push(("key_attestations_required".to_owned(), k.clone()));
        }
        Json::Object(m)
    };
    let canonical = |j: &Json| j.value();
    let same = match &actual {
        Json::Object(m) => {
            m.len() == 2
                && ["attestation", "jwt"].iter().all(|k| {
                    member(&actual, k).is_some_and(|v| canonical(v) == canonical(&entry()))
                })
        }
        _ => false,
    };
    assert_true(
        "expected:<ProofTypesSupported> but was:<ProofTypesSupported>",
        same,
    )?;
    let mut have: Vec<&str> = algs.iter().map(String::as_str).collect();
    let mut want: Vec<&str> = ASYMMETRIC_ALGORITHMS.to_vec();
    have.sort_unstable();
    want.sort_unstable();
    assert_true("Expected: iterable with items in any order", have == want)?;
    Ok(())
}

/// `testBatchSizeValidation`: `getBatchCredentialIssuance` of a realm holding `size`.
fn batch(size: &str, present: bool, expected: Option<i64>) -> Result<(), Stop> {
    let result = issuer_metadata::batch_size(size);
    if present {
        assert_true(
            &format!("batch_credential_issuance should be present for batch size {size}"),
            result.is_some(),
        )?;
        let want = expected.map(|n| n.to_string()).unwrap_or_default();
        let got = result.map(|n| n.to_string()).unwrap_or_default();
        assert_equals(
            &format!("batch_credential_issuance should have correct batch size for {size}"),
            want == got,
            want,
            got,
        )?;
    } else {
        assert_true(
            &format!(
                "batch_credential_issuance should be null for invalid batch size {size} expected null, but was:<batch>"
            ),
            result.is_none(),
        )?;
    }
    Ok(())
}

/// `JwtCNonceHandler.verifyCNonce`: the signature with one of the realm's keys, the expiry, the audience and the
/// `source_endpoint` claim.
fn verify_nonce(request: &crate::http1::Request, realm: &Realm, nonce: &str) -> Result<(), Stop> {
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map_err(|e| Stop::Server(e.exception()))?
        .to_string();
    let verified = realm
        .keys
        .iter()
        .find_map(|k| crate::oidc::jose::verify(nonce, k));
    let Some((_, claims)) = verified else {
        return Err(Stop::Server(
            "org.keycloak.common.VerificationException: Invalid c_nonce signature".into(),
        ));
    };
    let expires = claims.get("exp").and_then(serde_json::Value::as_i64);
    if expires.is_none_or(|e| e < crate::clock::current_time()) {
        return Err(Stop::Server(
            "org.keycloak.common.VerificationException: c_nonce expired".into(),
        ));
    }
    let credential = format!("{issuer}/protocol/oid4vc/credential");
    let audience_ok = match claims.get("aud") {
        Some(serde_json::Value::String(a)) => *a == credential,
        Some(serde_json::Value::Array(a)) => a.iter().any(|a| a.as_str() == Some(&credential)),
        _ => false,
    };
    let source_ok = claims
        .get("source_endpoint")
        .and_then(serde_json::Value::as_str)
        == Some(&format!("{issuer}/protocol/oid4vc/nonce"));
    if !audience_ok || !source_ok {
        return Err(Stop::Server(
            "org.keycloak.common.VerificationException: c_nonce does not match the request".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_follow_the_mappers_that_go_into_the_metadata() {
        let mappers = r#"[
            {"id":"1","name":"a","protocol":"oid4vc","protocolMapper":"oid4vc-user-attribute-mapper","consentRequired":false,"config":{"claim.name":"email","userAttribute":"email"}},
            {"id":"2","name":"b","protocol":"oid4vc","protocolMapper":"oid4vc-generated-id-mapper","config":{"claim.name":"jti"}},
            {"id":"3","name":"c","protocol":"oid4vc","protocolMapper":"oid4vc-issued-at-time-claim-mapper","config":{"claim.name":"iat","truncateToTimeUnit":null}},
            {"id":"4","name":"d","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{}}
        ]"#;
        let claims = r#"[{"path":["email"],"mandatory":false}]"#;
        assert!(claims_match("dc+sd-jwt", claims, mappers).is_ok());
        let missing = r#"[]"#;
        assert!(claims_match("dc+sd-jwt", missing, mappers).is_err());
        let extra = r#"[{"path":["email"],"mandatory":false},{"path":["jti"],"mandatory":false}]"#;
        assert!(claims_match("dc+sd-jwt", extra, mappers).is_err());
        // The format puts the claims of a jwt_vc under credentialSubject.
        let jwt = r#"[{"path":["credentialSubject","email"],"mandatory":false}]"#;
        assert!(claims_match("jwt_vc", jwt, mappers).is_ok());
    }

    #[test]
    fn batch_sizes_are_validated_as_the_provider_does() {
        assert!(batch("5", true, Some(5)).is_ok());
        assert!(batch("1", false, None).is_ok());
        assert!(batch("invalid", false, None).is_ok());
        assert!(batch("-1", false, None).is_ok());
        assert!(batch("2", false, None).is_err());
    }
}
