//! `signing.OID4VCIssuerEndpointEncryptionTest`'s run-on-server lambdas (`javap -p` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`), matched by capturing class and the name of the test method the
//! lambda sits in (`lambda$<method>$<hash>$1`; the hash is not part of the match). Each is static and captures only the
//! bearer token and the credential configuration id or scope name:
//!
//! - `testRequestCredentialWithEncryption`: a request whose `credential_response_encryption` names a fresh RSA JWK; the
//!   answer is `application/jwt`, a JWE the private key decrypts to a credential response;
//! - `testEncryptedCredentialRequest`, `testEncryptedCredentialRequestWithCompression`: the realm's attributes require
//!   encryption (they are left on the realm, as the lambdas leave them), the request is a JWE for the realm's `ENC`
//!   key (compressed with `DEF` in the second), the response encrypted to a fresh JWK;
//! - `testUnencryptedRequestWhenEncryptionRequired`, `testRequestCredentialWithMissingResponseEncryptionWhenRequired`:
//!   a plain request refused with `INVALID_ENCRYPTION_PARAMETERS`, the attributes removed again;
//! - `testRequestCredentialWithIncompleteEncryptionParams`, `...UnsupportedResponseEncryption`,
//!   `...UnsupportedResponseCompression`, `...InvalidJWK`: the refusals of the response encryption parameters.
//!
//! `OID4VCIssuerEndpoint.requestCredential` is [`crate::oid4vc::credential::request_credential`], called with a request
//! made of the lambda's own (host, bearer token, payload). The bodies' JUnit 4 assertions are kept with their messages.

use std::io::Write as _;

use base64::Engine as _;
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value as J, json};

use super::oid4vc_issuer_lambdas as issuer;
use crate::http1::{Request, Response};
use crate::java::jser::Value;
use crate::oid4vc::credential::{Raised, request_credential};
use crate::oid4vc::issuer_metadata::encryption_jwks;
use crate::oidc::authorize::request_jwe::ContentEncryption;
use crate::oidc::authorize::response_jwe::encode_jwe;
use crate::oidc::client_jws::{java_b64url_decode, jwk_key};
use crate::providers::run_on_server::{Outcome, Thrown};
use crate::realm::Realm;
use crate::store::{self, Write};

const CLASS: &str =
    "org.keycloak.testsuite.oid4vc.issuance.signing.OID4VCIssuerEndpointEncryptionTest";

const REQUIRED: &str = "oid4vci.encryption.required";
const REQUEST_ENC: &str = "oid4vci.request.enc.algorithms";
const REQUEST_ZIP: &str = "oid4vci.request.zip.algorithms";

/// The lambda: the test method it sits in and what it captured.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Response {
        token: String,
        config: String,
    },
    UnencryptedWhenRequired {
        token: String,
    },
    Encrypted {
        token: String,
        config: String,
        zip: bool,
    },
    Incomplete {
        token: String,
    },
    UnsupportedEnc {
        token: String,
    },
    UnsupportedZip {
        token: String,
    },
    InvalidJwk {
        token: String,
        config: String,
    },
    MissingResponse {
        token: String,
        scope: String,
    },
}

/// The token is the captured string that is a JWT; the other string is the one the body reads second.
fn strings(args: &[Value]) -> Option<Vec<&str>> {
    args.iter().map(Value::as_str).collect()
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Step> {
    if capturing != CLASS {
        return None;
    }
    let name = method.strip_prefix("lambda$")?;
    let (test, tail) = name.split_once('$')?;
    // `<hash>$<n>`: a serializable lambda, not a nested `lambda$test$0`.
    let (hash, n) = tail.split_once('$')?;
    if hash.is_empty() || !hash.chars().all(|c| c.is_ascii_hexdigit()) || n.parse::<u32>().is_err()
    {
        return None;
    }
    let s = strings(args)?;
    // `getBearerToken` answers a JWT: tell the token from the other captured text by its shape.
    let split = |s: &[&str]| -> Option<(String, String)> {
        match s {
            [a, b] if a.matches('.').count() == 2 => Some(((*a).to_owned(), (*b).to_owned())),
            [a, b] if b.matches('.').count() == 2 => Some(((*b).to_owned(), (*a).to_owned())),
            _ => None,
        }
    };
    let one = |s: &[&str]| -> Option<String> {
        match s {
            [t] => Some((*t).to_owned()),
            _ => None,
        }
    };
    Some(match test {
        "testRequestCredentialWithEncryption" => {
            let (token, config) = split(&s)?;
            Step::Response { token, config }
        }
        "testUnencryptedRequestWhenEncryptionRequired" => {
            Step::UnencryptedWhenRequired { token: one(&s)? }
        }
        "testEncryptedCredentialRequest" => {
            let (token, config) = split(&s)?;
            Step::Encrypted {
                token,
                config,
                zip: false,
            }
        }
        "testEncryptedCredentialRequestWithCompression" => {
            let (token, config) = split(&s)?;
            Step::Encrypted {
                token,
                config,
                zip: true,
            }
        }
        "testRequestCredentialWithIncompleteEncryptionParams" => {
            Step::Incomplete { token: one(&s)? }
        }
        "testRequestCredentialWithUnsupportedResponseEncryption" => {
            Step::UnsupportedEnc { token: one(&s)? }
        }
        "testRequestCredentialWithUnsupportedResponseCompression" => {
            Step::UnsupportedZip { token: one(&s)? }
        }
        "testRequestCredentialWithInvalidJWK" => {
            let (token, config) = split(&s)?;
            Step::InvalidJwk { token, config }
        }
        "testRequestCredentialWithMissingResponseEncryptionWhenRequired" => {
            let (token, scope) = split(&s)?;
            Step::MissingResponse { token, scope }
        }
        _ => return None,
    })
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

impl From<Thrown> for Stop {
    fn from(t: Thrown) -> Stop {
        Stop::Thrown(t)
    }
}

/// JUnit 4's `fail(message)` (`AssertionError`).
fn fail(message: &str) -> Stop {
    Stop::Thrown(Thrown::Assertion(message.to_owned()))
}

/// JUnit 4's `assertTrue(message, condition)`.
fn assert_true(message: &str, ok: bool) -> Result<(), Stop> {
    if ok { Ok(()) } else { Err(fail(message)) }
}

/// JUnit 4's `assertEquals(message, expected, actual)`.
fn assert_equals(
    message: &str,
    expected: impl std::fmt::Display + PartialEq<String>,
    actual: String,
) -> Result<(), Stop> {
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

/// `realm.setAttribute(name, value)` for each pair, committed, the realm cache reloaded.
async fn set_attributes(realm: &Realm, attrs: &[(&str, &str)]) -> Result<(), Stop> {
    issuer::set_attributes(realm, attrs)
        .await
        .map_err(|e| match e {
            issuer::Stop::Thrown(t) => Stop::Thrown(t),
            issuer::Stop::Server(s) => Stop::Server(s),
        })
}

fn current(realm: &Realm) -> std::sync::Arc<Realm> {
    crate::realm::realm_by_id(&realm.id).unwrap_or_else(|| std::sync::Arc::new(realm.clone()))
}

/// `realm.removeAttribute(name)` for each name, committed, the realm cache reloaded.
async fn remove_attributes(realm: &Realm, names: &[&str]) -> Result<(), Stop> {
    let writes: Vec<Write> = names
        .iter()
        .map(|name| Write::Delete {
            table: "realm_attribute",
            key: vec![("realm_id", json!(realm.id)), ("name", json!(name))],
        })
        .collect();
    store::backend()
        .execute(&writes)
        .await
        .map_err(|e| Stop::Server(format!("{e:?}")))?;
    crate::realm::reload()
        .await
        .map_err(|e| Stop::Server(format!("{e:?}")))?;
    Ok(())
}

/// A JWT's payload as JSON.
fn payload(jwt: &str) -> Option<J> {
    let part = jwt.split('.').nth(1)?;
    serde_json::from_slice(&java_b64url_decode(part).ok()?).ok()
}

/// `BigInteger.toByteArray()` of a positive number: big-endian with a leading zero when the top bit is set.
fn to_byte_array(be: &[u8]) -> Vec<u8> {
    let first = be
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(be.len().saturating_sub(1));
    let mut b = be[first..].to_vec();
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        b.insert(0, 0);
    }
    b
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `generateRsaJwkWithPrivateKey`: a 2048-bit key and its JWK (`kty`, `use`, `alg`, `n`, `e`).
fn rsa_jwk() -> Result<(rsa::PrivateKey, J), Stop> {
    let private = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).map_err(|e| {
        Stop::Server(format!(
            "java.lang.RuntimeException: Failed to generate JWK: {e}"
        ))
    })?;
    let public = private.to_public_key();
    let jwk = json!({
        "kty": "RSA",
        "use": "enc",
        "alg": "RSA-OAEP",
        "n": b64url(&to_byte_array(&public.n().to_be_bytes())),
        "e": b64url(&to_byte_array(&public.e().to_be_bytes())),
    });
    Ok((private, jwk))
}

/// The lambda's `Request`: the run-on-server request's host, a POST with the bearer token.
fn endpoint_request(request: &Request, token: &str, content_type: &str, body: &str) -> Request {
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
    headers.push(("Content-Type".into(), content_type.into()));
    Request {
        method: "POST".into(),
        target: request.target.clone(),
        headers,
        body: body.as_bytes().to_vec(),
        peer: request.peer,
        forwarded_for: request.forwarded_for.clone(),
    }
}

/// `issuerEndpoint.requestCredential(payload)`.
async fn call(
    request: &Request,
    realm: &Realm,
    token: &str,
    content_type: &str,
    body: &str,
) -> Result<Response, Raised> {
    let realm = current(realm);
    request_credential(
        &endpoint_request(request, token, content_type, body),
        &realm,
    )
    .await
}

/// The `ErrorResponse` of a `BadRequestException`: `(error, error_description)`.
fn bad_request(raised: Raised) -> Result<(Option<String>, Option<String>), Stop> {
    match raised {
        Raised::Answer(r) if r.status == 400 => {
            let body: J = serde_json::from_slice(&r.body).unwrap_or(J::Null);
            let text = |n: &str| body.get(n).and_then(J::as_str).map(str::to_owned);
            Ok((text("error"), text("error_description")))
        }
        Raised::Answer(r) => Err(Stop::Server(format!(
            "jakarta.ws.rs.WebApplicationException: HTTP {}",
            r.status
        ))),
        Raised::Uncaught(e) => Err(Stop::Server(e)),
    }
}

fn header<'r>(r: &'r Response, name: &str) -> Option<&'r str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The refusal a request must end in: `Expected BadRequestException ...`.
async fn expect_bad_request(
    request: &Request,
    realm: &Realm,
    token: &str,
    body: &str,
    expected: &str,
) -> Result<(Option<String>, Option<String>), Stop> {
    match call(request, realm, token, "application/json", body).await {
        Ok(_) => Err(fail(expected)),
        Err(raised) => bad_request(raised),
    }
}

const INVALID: &str = "INVALID_ENCRYPTION_PARAMETERS";

/// `assertEquals(INVALID_ENCRYPTION_PARAMETERS, error.getError())`.
fn assert_invalid(error: &Option<String>) -> Result<(), Stop> {
    assert_equals(
        "",
        INVALID.to_owned(),
        error.clone().unwrap_or_else(|| "null".into()),
    )
}

/// The assertions on a decrypted credential response of the first three lambdas.
fn check_decrypted(private: &rsa::PrivateKey, encrypted: &str) -> Result<(), Stop> {
    let parts: Vec<&str> = encrypted.split('.').collect();
    assert_equals(
        "Response should be a JWE",
        "5".to_owned(),
        parts.len().to_string(),
    )?;
    let decode = |s: &str| {
        java_b64url_decode(s).map_err(|e| fail(&format!("Failed to decrypt JWE response: {e}")))
    };
    let header: J = serde_json::from_slice(&decode(parts[0])?).unwrap_or(J::Null);
    let wrapped = decode(parts[1])?;
    let cek = match header.get("alg").and_then(J::as_str) {
        Some("RSA-OAEP-256") => private.decrypt(rsa::Oaep::<rsa::sha2::Sha256>::new(), &wrapped),
        _ => private.decrypt(rsa::Oaep::<sha1_0_11::Sha1>::new(), &wrapped),
    }
    .map_err(|e| fail(&format!("Failed to decrypt JWE response: {e}")))?;
    let plain = ContentEncryption::A256Gcm
        .decrypt(
            &cek,
            parts[0].as_bytes(),
            &decode(parts[2])?,
            &decode(parts[3])?,
            &decode(parts[4])?,
        )
        .ok_or_else(|| fail("Failed to decrypt JWE response: mac check in GCM failed"))?;
    let plain = if header.get("zip").and_then(J::as_str) == Some("DEF") {
        use std::io::Read as _;
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(plain.as_slice())
            .read_to_end(&mut out)
            .map_err(|e| fail(&format!("Failed to decrypt JWE response: {e}")))?;
        out
    } else {
        plain
    };
    let response: J = serde_json::from_slice(&plain).unwrap_or(J::Null);
    let credentials = response.get("credentials").filter(|c| !c.is_null());
    assert_true(
        "Decrypted response should contain a credential",
        credentials.is_some(),
    )?;
    let jwt = credentials
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("credential"))
        .and_then(J::as_str)
        .unwrap_or_default();
    let token = payload(jwt);
    assert_true(
        "A valid credential string should have been responded",
        token.is_some(),
    )?;
    let subject = token
        .as_ref()
        .and_then(|t| t.get("vc"))
        .and_then(|vc| vc.get("credentialSubject"));
    assert_true(
        "The static claim should be set.",
        subject.is_some_and(|s| s.get("scope-name").is_some()),
    )
}

fn deflate(plain: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = encoder.write_all(plain);
    encoder.finish().unwrap_or_default()
}

async fn execute(request: &Request, realm: &Realm, step: Step) -> Result<(), Stop> {
    match step {
        Step::Response { token, config } => {
            let (private, jwk) = rsa_jwk()?;
            let body = json!({
                "credential_configuration_id": config,
                "credential_response_encryption": {"jwk": jwk, "enc": "A256GCM"},
            })
            .to_string();
            let response = call(request, realm, &token, "application/json", &body)
                .await
                .map_err(raised)?;
            successful(
                &response,
                "The credential request should be answered successfully.",
            )?;
            check_decrypted(&private, &String::from_utf8_lossy(&response.body))
        }
        Step::UnencryptedWhenRequired { token } => {
            set_attributes(realm, &[(REQUIRED, "true"), (REQUEST_ENC, "A256GCM")]).await?;
            let body = json!({"credential_identifier": "test-credential"}).to_string();
            let done = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to unencrypted request when encryption is required",
            )
            .await;
            remove_attributes(realm, &[REQUIRED, REQUEST_ENC]).await?;
            let (error, description) = done?;
            assert_invalid(&error)?;
            assert_equals(
                "",
                "Encryption is required but request is not a valid JWE: Not a JWE String"
                    .to_owned(),
                description.unwrap_or_else(|| "null".into()),
            )
        }
        Step::Encrypted { token, config, zip } => {
            let mut attrs = vec![(REQUIRED, "true"), (REQUEST_ENC, "A256GCM")];
            if zip {
                attrs.push((REQUEST_ZIP, "DEF"));
            }
            set_attributes(realm, &attrs).await?;
            let realm = current(realm);
            let (private, jwk) = rsa_jwk()?;
            let body = json!({
                "credential_configuration_id": config,
                "credential_response_encryption": {"jwk": jwk, "enc": "A256GCM"},
            })
            .to_string();
            let key = encryption_jwks(&realm)
                .into_iter()
                .next()
                .ok_or_else(|| fail("Test failed with exception: java.lang.RuntimeException: No encryption key found"))?;
            let key = jwk_key(&key.value()).ok_or_else(|| {
                fail("Test failed with exception: java.lang.RuntimeException: No encryption key found")
            })?;
            let alg = key.algorithm.clone().unwrap_or_default();
            let content = if zip {
                deflate(body.as_bytes())
            } else {
                body.clone().into_bytes()
            };
            let jwe = encode_jwe(&alg, "A256GCM", zip.then_some("DEF"), &key, &content)
                .map_err(|e| fail(&format!("Test failed with exception: {e}")))?;
            let response = call(request, &realm, &token, "application/jwt", &jwe)
                .await
                .map_err(raised)?;
            successful(
                &response,
                if zip {
                    "Encrypted compressed request should be processed successfully"
                } else {
                    "Encrypted request should be processed successfully"
                },
            )?;
            check_decrypted(&private, &String::from_utf8_lossy(&response.body))
        }
        Step::Incomplete { token } => {
            let body = json!({
                "credential_identifier": "test-credential",
                "credential_response_encryption": {
                    "jwk": {"kty": "RSA", "n": "test-n", "e": "AQAB"},
                },
            })
            .to_string();
            let (error, description) = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to missing encryption parameter 'enc'",
            )
            .await?;
            assert_invalid(&error)?;
            assert_true(
                "Error message should specify missing parameter 'enc'",
                description
                    .as_deref()
                    .is_some_and(|d| d.contains("Missing required parameters: enc")),
            )
        }
        Step::UnsupportedEnc { token } => {
            let (_, jwk) = rsa_jwk()?;
            let body = json!({
                "credential_identifier": "test-credential",
                "credential_response_encryption": {"jwk": jwk, "enc": "A128GCM"},
            })
            .to_string();
            let (error, description) = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to unsupported encryption algorithm",
            )
            .await?;
            assert_invalid(&error)?;
            assert_true(
                "",
                description
                    .as_deref()
                    .is_some_and(|d| d.contains("Unsupported content encryption algorithm")),
            )
        }
        Step::UnsupportedZip { token } => {
            let (_, jwk) = rsa_jwk()?;
            let body = json!({
                "credential_identifier": "test-credential",
                "credential_response_encryption": {
                    "jwk": jwk,
                    "enc": "A256GCM",
                    "zip": "UNSUPPORTED-ZIP",
                },
            })
            .to_string();
            let (error, _) = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to unsupported compression algorithm",
            )
            .await?;
            assert_invalid(&error)
        }
        Step::InvalidJwk { token, config } => {
            let body = json!({
                "credential_configuration_id": config,
                "credential_response_encryption": {
                    "jwk": {"kty": "RSA", "alg": "RSA-OAEP-256", "e": "AQAB"},
                    "enc": "A256GCM",
                },
            })
            .to_string();
            let (error, description) = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to invalid JWK missing modulus",
            )
            .await?;
            assert_invalid(&error)?;
            let actual = description.unwrap_or_else(|| "null".into());
            assert_true(
                &format!("Error should mention invalid JWK. Actual: {actual}"),
                actual.contains("Invalid JWK"),
            )
        }
        Step::MissingResponse { token, scope } => {
            set_attributes(realm, &[(REQUIRED, "true")]).await?;
            let body = json!({"credential_identifier": scope}).to_string();
            let done = expect_bad_request(
                request,
                realm,
                &token,
                &body,
                "Expected BadRequestException due to missing request encryption when required",
            )
            .await;
            remove_attributes(realm, &[REQUIRED]).await?;
            let (error, description) = done?;
            assert_invalid(&error)?;
            assert_equals(
                "",
                "Encryption is required but request is not a valid JWE: Not a JWE String"
                    .to_owned(),
                description.unwrap_or_else(|| "null".into()),
            )
        }
    }
}

/// An exception `requestCredential` threw that the test does not catch.
fn raised(r: Raised) -> Stop {
    match r {
        Raised::Answer(r) => Stop::Server(format!(
            "jakarta.ws.rs.WebApplicationException: HTTP {} {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        )),
        Raised::Uncaught(e) => Stop::Server(e),
    }
}

/// The 200 and `application/jwt` assertions.
fn successful(r: &Response, message: &str) -> Result<(), Stop> {
    assert_equals(message, "200".to_owned(), r.status.to_string())?;
    assert_equals(
        "Response should be JWT type for encrypted responses",
        "application/jwt".to_owned(),
        header(r, "Content-Type").unwrap_or("null").to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::Str(v.to_owned())
    }

    #[test]
    fn a_lambda_is_known_by_its_test_method_not_its_hash() {
        let token = "a.b.c";
        let args = [s(token), s("cfg")];
        let name = "lambda$testRequestCredentialWithEncryption$0a1b2c3d$1";
        assert_eq!(
            recognise(CLASS, name, &args),
            Some(Step::Response {
                token: token.into(),
                config: "cfg".into()
            })
        );
        // The scope name comes before the token in the capture order of the last lambda; either way works.
        let args = [s("scope"), s(token)];
        assert_eq!(
            recognise(
                CLASS,
                "lambda$testRequestCredentialWithMissingResponseEncryptionWhenRequired$1f$2",
                &args
            ),
            Some(Step::MissingResponse {
                token: token.into(),
                scope: "scope".into()
            })
        );
        // A nested, non-serializable lambda is no site.
        assert_eq!(
            recognise(CLASS, "lambda$testEncryptedCredentialRequest$0", &args),
            None
        );
        assert_eq!(recognise("other.Class", name, &args), None);
    }

    #[test]
    fn the_byte_array_of_a_big_integer_has_a_sign_byte() {
        assert_eq!(to_byte_array(&[0, 0, 0x80]), vec![0, 0x80]);
        assert_eq!(to_byte_array(&[0, 0x7f]), vec![0x7f]);
    }
}
