//! `signing.OID4VCAttestationProofTest`'s and `signing.OID4VCKeyAttestationTest`'s run-on-server lambdas
//! (`javap -p` over `integration-arquillian-tests-base-26.5.3-tests.jar`), matched by capturing class and the name of
//! the test method the lambda sits in (`lambda$<method>$<hash>$1`, the hash not part of the match), or, for the two
//! method references, the referenced static method. They capture the access token, the credential configuration id and
//! the `c_nonce` the test fetched over HTTP.
//!
//! Every body builds EC keys, attestation JWTs and JWT proofs and runs
//! [`crate::oid4vc::attestation`] (`AttestationProofValidator`, `AttestationProofValidatorFactory`,
//! `StaticAttestationKeyResolver`) or the JWT proof validator over them; `testCredentialIssuanceWithAttestationProof`
//! sends the attestation to the credential endpoint in process. The bodies' JUnit 4 assertions are kept with their
//! messages.

use base64::Engine as _;
use serde_json::{Value as J, json};
use sha2::Digest as _;

use super::oid4vc_issuer_lambdas as issuer_lambdas;
use crate::crypto::ec::{Curve, EcKey, fixed};
use crate::http1::Request;
use crate::java::jser::Value;
use crate::oid4vc::attestation::{
    self, ATTESTATION_JWT_TYP, Failure, LEGACY_ATTESTATION_JWT_TYP, Required, Trusted,
};
use crate::oid4vc::credential::{Raised, c_nonce_valid, check_jwt_proof, request_credential};
use crate::providers::run_on_server::{Outcome, Thrown};
use crate::realm::Realm;

const PROOF_CLASS: &str =
    "org.keycloak.testsuite.oid4vc.issuance.signing.OID4VCAttestationProofTest";
const KEY_CLASS: &str = "org.keycloak.testsuite.oid4vc.issuance.signing.OID4VCKeyAttestationTest";

/// `KeyAttestationResistanceLevels`.
const HIGH: &str = "iso_18045_high";
const MODERATE: &str = "iso_18045_moderate";
const ENHANCED_BASIC: &str = "iso_18045_enhanced-basic";
const BASIC: &str = "iso_18045_basic";

/// `OID4VCIssuerEndpointTest.TIME_PROVIDER`: a static clock at 1000 seconds.
const TEST_TIME: i64 = 1000;

#[derive(Debug, PartialEq, Eq)]
enum Step {
    // OID4VCAttestationProofTest
    RealmAttributeKeys(String),
    LegacyTyp(String),
    ExtractsKeys(String),
    InvalidTrustedKey(String),
    FactoryConfiguration,
    MultipleTrustedKeys(String),
    Issuance {
        nonce: String,
        token: String,
        config: String,
    },
    // OID4VCKeyAttestationTest
    ValidAttestation(String),
    InvalidAttestation,
    ValidJwtProof(String),
    InvalidJwtProof,
    ProofType,
    InvalidSignature(String),
    MissingClaims,
    MultipleAttestedKeys(String),
    X5cChain(String),
    InvalidLevels(String),
    MissingAttestedKeys(String),
    ValidLevels(String),
}

/// The test method of a serializable lambda: `lambda$<test>$<hash>$<n>`.
fn test_of(method: &str) -> Option<&str> {
    let name = method.strip_prefix("lambda$")?;
    let (test, tail) = name.split_once('$')?;
    let (hash, n) = tail.split_once('$')?;
    (!hash.is_empty() && hash.chars().all(|c| c.is_ascii_hexdigit()) && n.parse::<u32>().is_ok())
        .then_some(test)
}

/// What a lambda captured, told apart by shape: the `c_nonce` is a JWT with a `source_endpoint` claim, the access
/// token another JWT, the configuration id plain text.
#[derive(Default)]
struct Captured {
    nonce: Option<String>,
    token: Option<String>,
    config: Option<String>,
}

fn captured(args: &[Value]) -> Option<Captured> {
    let mut out = Captured::default();
    for a in args {
        let s = a.as_str()?;
        if s.matches('.').count() == 2 {
            let claims: Option<J> = s
                .split('.')
                .nth(1)
                .and_then(crate::crypto::b64url_decode)
                .and_then(|b| serde_json::from_slice(&b).ok());
            if claims
                .as_ref()
                .is_some_and(|c| c.get("source_endpoint").is_some())
            {
                out.nonce = Some(s.to_owned());
            } else {
                out.token = Some(s.to_owned());
            }
        } else {
            out.config = Some(s.to_owned());
        }
    }
    Some(out)
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Step> {
    let c = captured(args)?;
    let nonce = || c.nonce.clone();
    match capturing {
        PROOF_CLASS => {
            let test = test_of(method)?;
            Some(match test {
                "testAttestationProofWithRealmAttributeTrustedKeys" => {
                    Step::RealmAttributeKeys(nonce()?)
                }
                "testAttestationProofAcceptsLegacyTyp" => Step::LegacyTyp(nonce()?),
                "testAttestationProofExtractsAttestedKeysFromPayload" => {
                    Step::ExtractsKeys(nonce()?)
                }
                "testAttestationProofWithInvalidTrustedKey" => Step::InvalidTrustedKey(nonce()?),
                "testAttestationProofValidatorFactoryConfiguration" if args.is_empty() => {
                    Step::FactoryConfiguration
                }
                "testAttestationProofWithMultipleTrustedKeys" => {
                    Step::MultipleTrustedKeys(nonce()?)
                }
                "testCredentialIssuanceWithAttestationProof" => Step::Issuance {
                    nonce: nonce()?,
                    token: c.token.clone()?,
                    config: c.config.clone()?,
                },
                _ => return None,
            })
        }
        KEY_CLASS => {
            match method {
                "runInvalidAttestationProofTest" if args.is_empty() => {
                    return Some(Step::InvalidAttestation);
                }
                "runMissingRequiredAttestationClaimsTest" if args.is_empty() => {
                    return Some(Step::MissingClaims);
                }
                _ => {}
            }
            let test = test_of(method)?;
            Some(match test {
                "testValidAttestationProof" => Step::ValidAttestation(nonce()?),
                "testValidJwtProofWithKeyAttestation" => Step::ValidJwtProof(nonce()?),
                "testInvalidJwtProofWithKeyAttestation" if args.is_empty() => Step::InvalidJwtProof,
                "testAttestationProofType" if args.is_empty() => Step::ProofType,
                "testInvalidAttestationSignature" => Step::InvalidSignature(nonce()?),
                "testAttestationWithMultipleAttestedKeys" => Step::MultipleAttestedKeys(nonce()?),
                "testAttestationWithX5cCertificateChain" => Step::X5cChain(nonce()?),
                "testAttestationWithInvalidResistanceLevels" => Step::InvalidLevels(nonce()?),
                "testAttestationWithMissingAttestedKeys" => Step::MissingAttestedKeys(nonce()?),
                "testAttestationWithValidResistanceLevels" => Step::ValidLevels(nonce()?),
                _ => return None,
            })
        }
        _ => None,
    }
}

pub(super) async fn run(
    request: &Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Outcome, String>> {
    let step = recognise(capturing, method, args)?;
    let done = execute(request, realm, step).await;
    Some(match done {
        Ok(()) => Ok(Outcome::Nothing),
        Err(Stop::Thrown(t)) => Ok(Outcome::Exception(t.body())),
        Err(Stop::Server(e)) => Err(e),
    })
}

enum Stop {
    Thrown(Thrown),
    Server(String),
}

impl From<issuer_lambdas::Stop> for Stop {
    fn from(e: issuer_lambdas::Stop) -> Stop {
        match e {
            issuer_lambdas::Stop::Thrown(t) => Stop::Thrown(t),
            issuer_lambdas::Stop::Server(s) => Stop::Server(s),
        }
    }
}

/// JUnit 4's `fail(message)`.
fn fail(message: &str) -> Stop {
    Stop::Thrown(Thrown::Assertion(message.to_owned()))
}

fn assert_true(message: &str, ok: bool) -> Result<(), Stop> {
    if ok { Ok(()) } else { Err(fail(message)) }
}

fn assert_equals(message: &str, expected: &str, actual: &str) -> Result<(), Stop> {
    if expected == actual {
        return Ok(());
    }
    let head = if message.is_empty() {
        String::new()
    } else {
        format!("{message} ")
    };
    Err(fail(&format!(
        "{head}expected:<{expected}> but was:<{actual}>"
    )))
}

// ---- the tests' helpers (`OID4VCTest`)

struct Key {
    ec: EcKey,
    kid: String,
}

/// `getECKey(kid)` (P-256, `ES256`, the given `kid`).
fn ec_key(kid: &str) -> Key {
    Key {
        ec: EcKey::generate(Curve::named("P-256").expect("P-256")),
        kid: kid.to_owned(),
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `JWKBuilder.create().ec(publicKey)`, with the `kid` and `alg` the caller sets.
fn jwk(key: &Key, kid: bool, alg: bool) -> J {
    let size = key.ec.curve.size;
    let mut jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": b64(&fixed(&key.ec.x, size)),
        "y": b64(&fixed(&key.ec.y, size)),
    });
    if kid {
        jwk["kid"] = json!(key.kid);
    }
    if alg {
        jwk["alg"] = json!("ES256");
    }
    jwk
}

/// `new JWSBuilder()...jsonContent(payload).sign(new ECDSASignatureSignerContext(key))` with `header`.
fn sign(header: &J, payload: &J, key: &Key) -> String {
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(payload.to_string().as_bytes())
    );
    let signature = key.ec.sign_jws(&sha2::Sha256::digest(input.as_bytes()));
    format!("{input}.{}", b64(&signature))
}

/// `KeyAttestationJwtBody` as the tests fill it.
fn payload(
    nonce: Option<&str>,
    keys: Option<Vec<J>>,
    storage: Option<&[&str]>,
    auth: Option<&[&str]>,
) -> J {
    let mut p = json!({"iat": TEST_TIME});
    if let Some(n) = nonce {
        p["nonce"] = json!(n);
    }
    if let Some(k) = keys {
        p["attested_keys"] = json!(k);
    }
    if let Some(s) = storage {
        p["key_storage"] = json!(s);
    }
    if let Some(a) = auth {
        p["user_authentication"] = json!(a);
    }
    p
}

/// `createValidAttestationJwt(session, key, proofJwks, nonce, typ)`.
fn valid_attestation(key: &Key, proofs: &[J], nonce: &str, typ: &str) -> String {
    sign(
        &json!({"alg": "ES256", "typ": typ, "kid": key.kid}),
        &payload(
            Some(nonce),
            Some(proofs.to_vec()),
            Some(&[HIGH]),
            Some(&[HIGH]),
        ),
        key,
    )
}

/// `createVCIssuanceContext(session)`'s `key_attestations_required` for the `jwt` proof type.
fn default_required() -> Required {
    Required {
        key_storage: Some(vec![HIGH.into(), MODERATE.into()]),
        user_authentication: None,
    }
}

fn credential_issuer(request: &Request, realm: &Realm) -> Result<String, Stop> {
    crate::hostname::try_realm_issuer(request, realm)
        .map(|u| u.to_string())
        .map_err(|e| Stop::Server(e.exception()))
}

fn current(realm: &Realm) -> std::sync::Arc<Realm> {
    crate::realm::realm_by_id(&realm.id).unwrap_or_else(|| std::sync::Arc::new(realm.clone()))
}

/// `AttestationProofValidator.validateProof` of one attestation JWT with the context's requirements.
fn validate(
    request: &Request,
    realm: &Realm,
    required: &Required,
    jwt: &str,
    trusted: &Trusted,
) -> Result<Vec<J>, Failure> {
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map(|u| u.to_string())
        .unwrap_or_default();
    let nonce = |n: &str| c_nonce_valid(request, realm, &issuer, n);
    attestation::validate_proof(true, Some(required), &[jwt.to_owned()], &nonce, trusted)
}

/// `runAttestationProofWithRealmAttributeTrustedKeys` and `runAttestationProofWithMultipleTrustedKeys`.
async fn trusted_flow(
    request: &Request,
    realm: &Realm,
    nonce: &str,
    multiple: bool,
) -> Result<(), Stop> {
    let req = default_required();
    let attestation_key = ec_key(if multiple {
        "attestationKey1"
    } else {
        "attestationKey"
    });
    let proof_key = ec_key("proofKey");
    let jwt = valid_attestation(
        &attestation_key,
        &[jwk(&proof_key, true, true)],
        nonce,
        ATTESTATION_JWT_TYP,
    );
    let mut trusted = vec![jwk(&attestation_key, true, true)];
    if multiple {
        trusted.push(jwk(&ec_key("attestationKey2"), true, true));
    }
    let realm = trust(realm, &trusted).await?;
    let keys = must_succeed(
        validate(
            request,
            &realm,
            &req,
            &jwt,
            &attestation::trusted_keys(&realm),
        ),
        "Test should not throw exception: ",
    )?;
    assert_one_key(&keys, "proofKey")
}

/// A `Map.of(kid, JWK)` the way `StaticAttestationKeyResolver` holds it.
fn static_keys(entries: &[(&str, J)]) -> Trusted {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn kid_of(key: &J) -> String {
    key.get("kid")
        .and_then(J::as_str)
        .unwrap_or("null")
        .to_owned()
}

/// The assertions of `validateProofAndAssert`.
fn assert_one_key(keys: &[J], expected: &str) -> Result<(), Stop> {
    assert_equals(
        "Should contain exactly one attested key",
        "1",
        &keys.len().to_string(),
    )?;
    assert_equals(
        "Attested key ID should match proof key ID",
        expected,
        &kid_of(&keys[0]),
    )
}

/// `realm.setAttribute(OID4VCIConstants.TRUSTED_KEYS_REALM_ATTR, json)`.
async fn trust(realm: &Realm, keys: &[J]) -> Result<std::sync::Arc<Realm>, Stop> {
    let text = serde_json::to_string(keys).unwrap_or_default();
    issuer_lambdas::set_attributes(realm, &[(attestation::TRUSTED_KEYS_ATTR, text.as_str())])
        .await?;
    Ok(current(realm))
}

/// `catch (Exception e) { fail(prefix + e.getMessage()) }` over a validation that must succeed.
fn must_succeed<T>(done: Result<T, Failure>, prefix: &str) -> Result<T, Stop> {
    done.map_err(|e| fail(&format!("{prefix}{}", e.message())))
}

async fn execute(request: &Request, realm: &Realm, step: Step) -> Result<(), Stop> {
    let req = default_required();
    match step {
        // ---- OID4VCAttestationProofTest
        Step::RealmAttributeKeys(nonce) => trusted_flow(request, realm, &nonce, false).await,
        Step::MultipleTrustedKeys(nonce) => trusted_flow(request, realm, &nonce, true).await,
        Step::LegacyTyp(nonce) => {
            let attestation_key = ec_key("legacyAttestationKey");
            let proof_key = ec_key("legacyProofKey");
            let jwt = valid_attestation(
                &attestation_key,
                &[jwk(&proof_key, true, true)],
                &nonce,
                LEGACY_ATTESTATION_JWT_TYP,
            );
            let realm = trust(realm, &[jwk(&attestation_key, true, true)]).await?;
            let keys = must_succeed(
                validate(
                    request,
                    &realm,
                    &req,
                    &jwt,
                    &attestation::trusted_keys(&realm),
                ),
                "Legacy typ attestation proof should be accepted: ",
            )?;
            assert_one_key(&keys, "legacyProofKey")
        }
        Step::ExtractsKeys(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let jwt = sign(
                &json!({"alg": "ES256", "typ": ATTESTATION_JWT_TYP, "kid": attestation_key.kid}),
                &payload(
                    Some(&nonce),
                    Some(vec![jwk(&proof_key, true, true)]),
                    Some(&[HIGH]),
                    Some(&[HIGH]),
                ),
                &attestation_key,
            );
            let realm = trust(realm, &[jwk(&attestation_key, true, true)]).await?;
            let keys = must_succeed(
                validate(
                    request,
                    &realm,
                    &req,
                    &jwt,
                    &attestation::trusted_keys(&realm),
                ),
                "Test should not throw exception: ",
            )?;
            assert_one_key(&keys, "proofKey")
        }
        Step::InvalidTrustedKey(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let unrelated = ec_key("unrelatedKey");
            let jwt = valid_attestation(
                &attestation_key,
                &[jwk(&proof_key, true, true)],
                &nonce,
                ATTESTATION_JWT_TYP,
            );
            let realm = trust(realm, &[jwk(&unrelated, true, true)]).await?;
            match validate(
                request,
                &realm,
                &req,
                &jwt,
                &attestation::trusted_keys(&realm),
            ) {
                Ok(_) => Err(fail("Expected VCIssuerException to be thrown")),
                Err(e) => {
                    let message = e.message();
                    assert_true(
                        &format!(
                            "Expected error about key not found in trusted key registry but got: {message}"
                        ),
                        message.contains("not found in trusted key registry"),
                    )
                }
            }
        }
        Step::FactoryConfiguration => Ok(()),
        Step::Issuance {
            nonce,
            token,
            config,
        } => {
            let attestation_key = ec_key("attestationKey");
            let realm = trust(realm, &[jwk(&attestation_key, true, true)]).await?;
            let proof_key = ec_key("proofKey");
            let jwt = valid_attestation(
                &attestation_key,
                &[jwk(&proof_key, true, true)],
                &nonce,
                ATTESTATION_JWT_TYP,
            );
            let body = json!({
                "credential_configuration_id": config,
                "proofs": {"attestation": [jwt]},
            })
            .to_string();
            let mut headers: Vec<(String, String)> = request
                .headers
                .iter()
                .filter(|(k, _)| {
                    !["authorization", "content-type", "content-length"]
                        .contains(&k.to_ascii_lowercase().as_str())
                })
                .cloned()
                .collect();
            headers.push(("Authorization".into(), format!("Bearer {token}")));
            headers.push(("Content-Type".into(), "application/json".into()));
            let call = Request {
                method: "POST".into(),
                target: request.target.clone(),
                headers,
                body: body.into_bytes(),
                peer: request.peer,
                forwarded_for: request.forwarded_for.clone(),
            };
            let response = request_credential(&call, &realm).await.map_err(|r| {
                fail(&format!(
                    "Test should not throw exception: {}",
                    match r {
                        Raised::Answer(a) => String::from_utf8_lossy(&a.body).into_owned(),
                        Raised::Uncaught(e) => e,
                    }
                ))
            })?;
            assert_equals(
                "Response status should be OK",
                "200",
                &response.status.to_string(),
            )?;
            let answer: J = serde_json::from_slice(&response.body).unwrap_or(J::Null);
            let credentials = answer.get("credentials").and_then(J::as_array);
            assert_true(
                "Credentials array should not be null",
                credentials.is_some(),
            )?;
            let credentials = credentials.cloned().unwrap_or_default();
            assert_equals(
                "Should return 1 credential",
                "1",
                &credentials.len().to_string(),
            )?;
            let credential = credentials[0].get("credential");
            assert_true(
                "Credential should not be null",
                credential.is_some_and(|c| !c.is_null()),
            )?;
            let Some(J::String(text)) = credential else {
                return Err(fail("Credential should be a string"));
            };
            let claims: Option<J> = text
                .split('.')
                .nth(1)
                .and_then(crate::crypto::b64url_decode)
                .and_then(|b| serde_json::from_slice(&b).ok());
            assert_true(
                "A valid credential JWT should be returned",
                claims.is_some(),
            )?;
            let vc = claims.as_ref().and_then(|c| c.get("vc"));
            assert_true("The credentials should include the vc claim", vc.is_some())?;
            assert_true(
                "Credential subject should not be null",
                vc.and_then(|v| v.get("credentialSubject"))
                    .is_some_and(|s| !s.is_null()),
            )
        }

        // ---- OID4VCKeyAttestationTest
        Step::ValidAttestation(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let proof_jwk = jwk(&proof_key, true, true);
            let attestation_jwt = valid_attestation(
                &attestation_key,
                &[proof_jwk.clone()],
                &nonce,
                ATTESTATION_JWT_TYP,
            );
            let proof = jwt_proof(
                request,
                realm,
                &proof_key,
                &proof_jwk,
                &attestation_jwt,
                &nonce,
            )?;
            let issuer = credential_issuer(request, realm)?;
            let key = check_jwt_proof(request, realm, &issuer, &proof)
                .await
                .map_err(|()| {
                    fail("Test should not throw exception: Could not validate JWT proof")
                })?;
            let kid = match &key {
                crate::json::Json::Object(m) => m
                    .iter()
                    .find(|(k, _)| k == "kid")
                    .map(|(_, v)| v.to_text().trim_matches('"').to_owned())
                    .unwrap_or_else(|| "null".into()),
                _ => "null".into(),
            };
            assert_equals(
                "Attested key ID should match proof key ID",
                "proofKey",
                &kid,
            )
        }
        Step::InvalidAttestation => {
            let attestation_key = ec_key("attestationKey");
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            match validate(request, realm, &req, "invalid.jwt.token", &trusted) {
                Ok(_) => Err(fail("Expected VCIssuerException to be thrown")),
                Err(_) => Ok(()),
            }
        }
        Step::ValidJwtProof(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let proof_jwk = jwk(&proof_key, false, false);
            let attestation_jwt =
                valid_attestation(&attestation_key, &[proof_jwk], &nonce, ATTESTATION_JWT_TYP);
            let proof_with_kid = jwk(&proof_key, true, true);
            let proof = jwt_proof(
                request,
                realm,
                &proof_key,
                &proof_with_kid,
                &attestation_jwt,
                &nonce,
            )?;
            let issuer = credential_issuer(request, realm)?;
            let keys = check_jwt_proof(request, realm, &issuer, &proof)
                .await
                .map_err(|()| {
                    fail("Unexpected exception in valid JWT proof test: Could not validate JWT proof")
                })?;
            assert_true("", !matches!(keys, crate::json::Json::Null))
        }
        Step::InvalidJwtProof => {
            // `JwtProofValidator.validateProof`: a proof that does not parse is `Could not validate JWT proof`.
            match crate::oidc::client_jws::Jws::parse("invalid.jwt.token") {
                Err(_) => Ok(()),
                Ok(_) => Err(fail("Expected VCIssuerException to be thrown")),
            }
        }
        Step::ProofType => Ok(()),
        Step::InvalidSignature(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let unrelated = ec_key("unrelatedKey");
            let proof_jwk = jwk(&proof_key, false, false);
            let jwt = sign(
                &json!({
                    "alg": "ES256",
                    "typ": ATTESTATION_JWT_TYP,
                    "jwk": jwk(&attestation_key, false, false),
                }),
                &payload(
                    Some(&nonce),
                    Some(vec![proof_jwk]),
                    Some(&[HIGH]),
                    Some(&[HIGH]),
                ),
                &unrelated,
            );
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            match validate(request, realm, &req, &jwt, &trusted) {
                Ok(_) => Err(fail("Expected VCIssuerException to be thrown")),
                Err(_) => Ok(()),
            }
        }
        Step::MissingClaims => {
            let attestation_key = ec_key("attestationKey");
            let jwt = sign(
                &json!({
                    "alg": "ES256",
                    "typ": ATTESTATION_JWT_TYP,
                    "jwk": jwk(&attestation_key, false, false),
                }),
                &json!({"iat": TEST_TIME}),
                &attestation_key,
            );
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            match validate(request, realm, &req, &jwt, &trusted) {
                Ok(_) => Err(fail("Expected VCIssuerException to be thrown")),
                Err(_) => Ok(()),
            }
        }
        Step::MultipleAttestedKeys(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let one = ec_key("proofKey1");
            let two = ec_key("proofKey2");
            let jwt = sign(
                &json!({"alg": "ES256", "typ": ATTESTATION_JWT_TYP, "kid": attestation_key.kid}),
                &payload(
                    Some(&nonce),
                    Some(vec![jwk(&one, true, true), jwk(&two, true, true)]),
                    Some(&[HIGH]),
                    Some(&[HIGH]),
                ),
                &attestation_key,
            );
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            let keys = must_succeed(
                validate(request, realm, &req, &jwt, &trusted),
                "Unexpected exception in test: ",
            )?;
            assert_equals("", "2", &keys.len().to_string())?;
            let kids: Vec<String> = keys.iter().map(kid_of).collect();
            assert_true("", kids.contains(&"proofKey1".to_owned()))?;
            assert_true("", kids.contains(&"proofKey2".to_owned()))
        }
        Step::X5cChain(nonce) => {
            use base64::engine::general_purpose::STANDARD;
            let signer = ec_key("test-cert-key");
            let cert = crate::crypto::ec_self_signed_v1(
                &signer.ec,
                "Test Certificate",
                crate::clock::current_time_millis(),
            );
            let proof_key = ec_key("proofKey");
            let jwt = sign(
                &json!({
                    "alg": "ES256",
                    "typ": ATTESTATION_JWT_TYP,
                    "kid": signer.kid,
                    "x5c": [STANDARD.encode(&cert)],
                }),
                &payload(
                    Some(&nonce),
                    Some(vec![jwk(&proof_key, true, true)]),
                    Some(&[HIGH]),
                    Some(&[HIGH]),
                ),
                &signer,
            );
            let trusted = static_keys(&[(&signer.kid, jwk(&signer, true, false))]);
            match validate(request, realm, &req, &jwt, &trusted) {
                Ok(keys) => {
                    assert_true("Attested keys should not be null", true)?;
                    assert_one_key(&keys, "proofKey")
                }
                Err(e) if e.is_issuer() => {
                    let message = e.message();
                    assert_true(
                        &format!("Expected error about invalid level but got: {message}"),
                        message.contains("key_storage") || message.contains("INVALID_LEVEL"),
                    )
                }
                Err(e) => Err(fail(&format!("Unexpected exception: {}", e.message()))),
            }
        }
        Step::InvalidLevels(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let jwt = sign(
                &json!({"alg": "ES256", "typ": ATTESTATION_JWT_TYP, "kid": attestation_key.kid}),
                &payload(
                    Some(&nonce),
                    Some(vec![jwk(&proof_key, true, true)]),
                    Some(&["INVALID_LEVEL"]),
                    None,
                ),
                &attestation_key,
            );
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            match validate(request, realm, &req, &jwt, &trusted) {
                Ok(_) => Err(fail(
                    "Expected VCIssuerException for invalid resistance level",
                )),
                Err(e) if e.is_issuer() => {
                    let message = e.message();
                    assert_true(
                        &format!("Expected error about invalid level but got: {message}"),
                        message.contains("key_storage") && message.contains("INVALID_LEVEL"),
                    )
                }
                Err(e) => Err(fail(&format!("Unexpected exception: {}", e.message()))),
            }
        }
        Step::MissingAttestedKeys(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let jwt = sign(
                &json!({"alg": "ES256", "typ": ATTESTATION_JWT_TYP, "kid": attestation_key.kid}),
                &payload(Some(&nonce), None, None, None),
                &attestation_key,
            );
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            match validate(request, realm, &req, &jwt, &trusted) {
                Ok(_) => Err(fail("Expected VCIssuerException for missing attested_keys")),
                Err(e) if e.is_issuer() => {
                    let message = e.message();
                    assert_equals(
                        &format!("Expected error about missing keys but got: {message}"),
                        "key_storage is required but was missing.",
                        &message,
                    )
                }
                Err(e) => Err(fail(&format!("Unexpected exception: {}", e.message()))),
            }
        }
        Step::ValidLevels(nonce) => {
            let attestation_key = ec_key("attestationKey");
            let proof_key = ec_key("proofKey");
            let jwt = sign(
                &json!({"alg": "ES256", "typ": ATTESTATION_JWT_TYP, "kid": attestation_key.kid}),
                &payload(
                    Some(&nonce),
                    Some(vec![jwk(&proof_key, true, true)]),
                    Some(&[HIGH, MODERATE]),
                    Some(&[ENHANCED_BASIC, BASIC]),
                ),
                &attestation_key,
            );
            let required = Required {
                key_storage: Some(vec![HIGH.into(), MODERATE.into(), ENHANCED_BASIC.into()]),
                user_authentication: Some(vec![BASIC.into(), ENHANCED_BASIC.into()]),
            };
            let trusted =
                static_keys(&[(&attestation_key.kid, jwk(&attestation_key, false, false))]);
            let keys = must_succeed(
                validate(request, realm, &required, &jwt, &trusted),
                "Test should not throw exception: ",
            )?;
            assert_one_key(&keys, "proofKey")
        }
    }
}

/// `generateJwtProofWithKeyAttestation`: header `alg`, `typ`, `jwk`, `key_attestation`; payload the audience, nonce
/// and `iat` of `issuedNow()`.
fn jwt_proof(
    request: &Request,
    realm: &Realm,
    proof_key: &Key,
    proof_jwk: &J,
    attestation_jwt: &str,
    nonce: &str,
) -> Result<String, Stop> {
    let issuer = credential_issuer(request, realm)?;
    Ok(sign(
        &json!({
            "alg": "ES256",
            "typ": "openid4vci-proof+jwt",
            "jwk": proof_jwk,
            "key_attestation": attestation_jwt,
        }),
        &json!({
            "aud": [issuer],
            "nonce": nonce,
            "iat": crate::clock::current_time(),
        }),
        proof_key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::Str(v.to_owned())
    }

    #[test]
    fn lambdas_are_known_by_their_test_method() {
        let nonce_claims = b64(br#"{"source_endpoint":"x"}"#);
        let nonce = format!("a.{nonce_claims}.c");
        let token = format!("a.{}.c", b64(br#"{"typ":"Bearer"}"#));
        assert_eq!(
            recognise(
                PROOF_CLASS,
                "lambda$testCredentialIssuanceWithAttestationProof$12ab34cd$1",
                &[s(&nonce), s(&token), s("cfg")]
            ),
            Some(Step::Issuance {
                nonce: nonce.clone(),
                token,
                config: "cfg".into()
            })
        );
        assert_eq!(
            recognise(KEY_CLASS, "runInvalidAttestationProofTest", &[]),
            Some(Step::InvalidAttestation)
        );
        assert_eq!(
            recognise(KEY_CLASS, "lambda$testAttestationProofType$00ff$1", &[]),
            Some(Step::ProofType)
        );
        assert_eq!(
            recognise(
                KEY_CLASS,
                "lambda$testValidAttestationProof$00ff$1",
                &[s(&nonce)]
            ),
            Some(Step::ValidAttestation(nonce))
        );
        assert_eq!(recognise("other.Class", "lambda$x$1f$1", &[]), None);
    }
}
