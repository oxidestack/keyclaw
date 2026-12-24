//! The OID4VC classes' run-on-server lambdas, matched by capturing class and synthetic method name
//! (`javap -p` over `integration-arquillian-tests-base-26.5.3-tests.jar`). Each is static and captures nothing but
//! `OID4VCTargetRoleMapperTest.testRoleMapping`'s bearer token:
//!
//! - `signing.JwtCredentialSignerTest`, `SdJwtCredentialSignerTest`: `testSignJwtCredential` /
//!   `testSignSDJwtCredential` (build, sign, verify with the realm's first key, then the claims) per case, the
//!   wrong-body, unknown-key and unsupported-algorithm cases (a `CredentialSignerException`), and the SD-JWT `x5c` case;
//! - `signing.LDCredentialSignerTest`: the wrong-body, unknown-key and unsupported-proof-type cases, and the four
//!   `testLdpSigned*` cases (`testSignLdCredential` with claims: an `Ed25519Signature2018` proof);
//! - `OID4VCIWellKnownProviderTest.assertOnlyAsymmetricIncluded`: the response-encryption algorithms;
//! - `mappers.OID4VCTargetRoleMapperTest.testRoleMapping`: the target-role mapper over the token's session user.
//!
//! The bodies' JUnit 4 assertions are kept with their messages; set-valued fields are compared as sets (collection
//! order is no contract).

use serde_json::Value as J;

use crate::java::jser::Value;
use crate::json::Json;
use crate::oid4vc::signing::{self, ED25519_2018, SignError};
use crate::oid4vc::{
    self, BuildConfig, CredentialBody, VerifiableCredential, instant, role_mapper, sdjwt,
    well_known,
};
use crate::providers::run_on_server::{Outcome, Thrown, exception};
use crate::realm::Realm;

const SIGNING: &str = "org.keycloak.testsuite.oid4vc.issuance.signing.";
const WELL_KNOWN: &str = "org.keycloak.testsuite.oid4vc.issuance.OID4VCIWellKnownProviderTest";
const ROLE_MAPPER: &str =
    "org.keycloak.testsuite.oid4vc.issuance.mappers.OID4VCTargetRoleMapperTest";

// `SerializationUtil.encodeException(new CredentialSignerException("@@0@@"))` (keycloak-services 26.5.3,
// serialVersionUID -600555610460781535, stack trace emptied, OpenJDK 25), without the "EXCEPTION:" prefix.
const CREDENTIAL_SIGNER: &str = "rO0ABXNyAEdvcmcua2V5Y2xvYWsucHJvdG9jb2wub2lkNHZjLmlzc3VhbmNlLnNpZ25pbmcuQ3JlZGVudGlhbFNpZ25lckV4Y2VwdGlvbveqZdqqngQhAgAAeHIAGmphdmEubGFuZy5SdW50aW1lRXhjZXB0aW9unl8GRwo0g+UCAAB4cgATamF2YS5sYW5nLkV4Y2VwdGlvbtD9Hz4aOxzEAgAAeHIAE2phdmEubGFuZy5UaHJvd2FibGXVxjUnOXe4ywMABEwABWNhdXNldAAVTGphdmEvbGFuZy9UaHJvd2FibGU7TAANZGV0YWlsTWVzc2FnZXQAEkxqYXZhL2xhbmcvU3RyaW5nO1sACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHEAfgAIdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4";

/// `OID4VCTest.CONTEXT_URL`, `TEST_DID`, `TEST_TYPES`, `TEST_ISSUANCE_DATE` (seconds).
const CONTEXT_URL: &str = "https://www.w3.org/2018/credentials/v1";
const TEST_DID: &str = "did:web:test.org";
const TEST_TYPE: &str = "VerifiableCredential";
const TEST_ISSUANCE_DATE: i64 = 1000;
const SD_TYPE: &str = "https://credentials.example.com/test-credential";

/// The claims a case passes to `getTestCredential`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claims {
    /// `Map.of()`.
    None,
    /// `id`, `test`, `arrayClaim`.
    Basic,
    /// `Basic` and `issuanceDate` = `Instant.ofEpochSecond(10)`.
    Dated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Jwt,
    SdJwt,
    Ld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// `testUnsupportedCredentialBody`: the signer of `Format` given another format's body.
    WrongBody(Format),
    /// `testSignJwtCredential(session, kid, alg, claims)`; `no_key` signs with `no-such-key`.
    Jwt {
        no_key: bool,
        alg: &'static str,
        claims: Claims,
    },
    /// `testSignSDJwtCredential(session, kid, overrideKid, alg, claims, decoys, visibleClaims)`.
    SdJwt {
        no_key: bool,
        override_kid: Option<&'static str>,
        alg: &'static str,
        claims: Claims,
        decoys: i32,
        visible: &'static [&'static str],
    },
    /// `testSdJwtCredentialContainsX5cHeader`.
    SdJwtX5c,
    /// `testSignLdCredential(session, kid, Map.of(), null, proofType)`.
    Ld {
        no_key: bool,
        proof: &'static str,
    },
    /// `testSignLdCredential(session, getKeyIdFromSession(session), claims, overrideKeyId, PROOF_TYPE)`.
    LdSigned {
        claims: Claims,
        override_kid: Option<&'static str>,
    },
    WellKnown,
    RoleMapping,
}

const fn sd(
    no_key: bool,
    override_kid: Option<&'static str>,
    alg: &'static str,
    claims: Claims,
    decoys: i32,
) -> Step {
    Step::SdJwt {
        no_key,
        override_kid,
        alg,
        claims,
        decoys,
        visible: &[],
    }
}

/// (class after `SIGNING` or in full, synthetic method, step).
static TABLE: &[(&str, &str, Step)] = &[
    (
        "JwtCredentialSignerTest",
        "testUnsupportedCredentialBody",
        Step::WrongBody(Format::Jwt),
    ),
    (
        "JwtCredentialSignerTest",
        "testUnsupportedAlgorithm",
        Step::Jwt {
            no_key: false,
            alg: "unsupported-algorithm",
            claims: Claims::None,
        },
    ),
    (
        "JwtCredentialSignerTest",
        "testFailIfNoKey",
        Step::Jwt {
            no_key: true,
            alg: "RS256",
            claims: Claims::None,
        },
    ),
    (
        "JwtCredentialSignerTest",
        "testRsaSignedCredentialWithOutIssuanceDate",
        Step::Jwt {
            no_key: false,
            alg: "RS256",
            claims: Claims::Basic,
        },
    ),
    (
        "JwtCredentialSignerTest",
        "testRsaSignedCredentialWithIssuanceDate",
        Step::Jwt {
            no_key: false,
            alg: "RS256",
            claims: Claims::Dated,
        },
    ),
    (
        "JwtCredentialSignerTest",
        "testRsaSignedCredentialWithoutAdditionalClaims",
        Step::Jwt {
            no_key: false,
            alg: "RS256",
            claims: Claims::None,
        },
    ),
    (
        "SdJwtCredentialSignerTest",
        "testUnsupportedCredentialBody",
        Step::WrongBody(Format::SdJwt),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testUnsupportedAlgorithm",
        sd(false, None, "unsupported-algorithm", Claims::None, 0),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testFailIfNoKey",
        sd(true, None, "RS256", Claims::None, 0),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testRsaSignedCredentialWithClaims",
        sd(false, None, "RS256", Claims::Basic, 0),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testRsaSignedCredentialWithVisibleClaims",
        Step::SdJwt {
            no_key: false,
            override_kid: None,
            alg: "RS256",
            claims: Claims::Basic,
            decoys: 0,
            visible: &["test"],
        },
    ),
    (
        "SdJwtCredentialSignerTest",
        "testRsaSignedCredentialWithClaimsAndDecoys",
        sd(false, None, "RS256", Claims::Basic, 6),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testRsaSignedCredentialWithKeyId",
        sd(
            false,
            Some("did:web:test.org#key-id"),
            "RS256",
            Claims::Basic,
            0,
        ),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testRsaSignedCredentialWithoutAdditionalClaims",
        sd(false, None, "RS256", Claims::None, 0),
    ),
    (
        "SdJwtCredentialSignerTest",
        "testSdJwtCredentialContainsX5cHeader",
        Step::SdJwtX5c,
    ),
    (
        "LDCredentialSignerTest",
        "testUnsupportedCredentialBody",
        Step::WrongBody(Format::Ld),
    ),
    (
        "LDCredentialSignerTest",
        "testUnsupportedLdpType",
        Step::Ld {
            no_key: false,
            proof: "UnsupportedSignatureType",
        },
    ),
    (
        "LDCredentialSignerTest",
        "testFailIfNoKey",
        Step::Ld {
            no_key: true,
            proof: ED25519_2018,
        },
    ),
    (
        "LDCredentialSignerTest",
        "testLdpSignedCredentialWithOutIssuanceDate",
        Step::LdSigned {
            claims: Claims::Basic,
            override_kid: None,
        },
    ),
    (
        "LDCredentialSignerTest",
        "testLdpSignedCredentialWithIssuanceDate",
        Step::LdSigned {
            claims: Claims::Dated,
            override_kid: None,
        },
    ),
    (
        "LDCredentialSignerTest",
        "testLdpSignedCredentialWithCustomKid",
        Step::LdSigned {
            claims: Claims::Dated,
            override_kid: Some("did:web:test.org#the-key-id"),
        },
    ),
    (
        "LDCredentialSignerTest",
        "testLdpSignedCredentialWithoutAdditionalClaims",
        Step::LdSigned {
            claims: Claims::None,
            override_kid: None,
        },
    ),
    (WELL_KNOWN, "assertOnlyAsymmetricIncluded", Step::WellKnown),
];

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<(Step, Option<String>)> {
    if capturing == ROLE_MAPPER && method == "lambda$testRoleMapping$d86a6bdf$1" {
        return match args {
            [Value::Str(token)] => Some((Step::RoleMapping, Some(token.clone()))),
            _ => None,
        };
    }
    let test = method
        .strip_prefix("lambda$")?
        .strip_suffix("$26a8868a$1")?;
    if !args.is_empty() {
        return None;
    }
    TABLE
        .iter()
        .find(|(class, m, _)| {
            *m == test && (capturing == *class || capturing.strip_prefix(SIGNING) == Some(*class))
        })
        .map(|(_, _, step)| (*step, None))
}

/// How a body stops: a JUnit failure, a `CredentialSignerException`, or a server error (500).
enum Stop {
    Thrown(Thrown),
    Signer(String),
    Server(String),
}

impl From<Thrown> for Stop {
    fn from(t: Thrown) -> Stop {
        Stop::Thrown(t)
    }
}

impl From<SignError> for Stop {
    fn from(e: SignError) -> Stop {
        match e {
            SignError::Signer(m) => Stop::Signer(m),
            SignError::Unported(m) => Stop::Server(m),
        }
    }
}

pub(super) async fn run(
    request: &crate::http1::Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Outcome, String>> {
    let (step, token) = recognise(capturing, method, args)?;
    // The context realm as it stands now (keys added since the request's snapshot included).
    let current = crate::realm::realm_by_id(&realm.id);
    let realm = current.as_deref().unwrap_or(realm);
    let done = match step {
        Step::RoleMapping => {
            Box::pin(role_mapping(request, realm, token.as_deref().unwrap_or(""))).await
        }
        _ => Box::pin(body(realm, step)).await,
    };
    Some(match done {
        Ok(()) => Ok(Outcome::Nothing),
        Err(Stop::Thrown(t)) => Ok(Outcome::Exception(t.body())),
        Err(Stop::Signer(m)) => Ok(Outcome::Exception(exception(CREDENTIAL_SIGNER, &m))),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// JUnit 4's `assertEquals(message, expected, actual)` / `assertTrue(message, condition)`: `fail(format(...))`.
fn check(
    message: &str,
    ok: bool,
    expected: impl std::fmt::Display,
    actual: impl std::fmt::Display,
) -> Result<(), Thrown> {
    if ok {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "{message} expected:<{expected}> but was:<{actual}>"
        )))
    }
}

fn assert_true(message: &str, ok: bool) -> Result<(), Thrown> {
    if ok {
        Ok(())
    } else {
        Err(Thrown::Assertion(message.to_owned()))
    }
}

/// `OID4VCTest.getKeyFromSession`: the realm's first key (`getKeysStream().findFirst()`).
fn first_key(realm: &Realm) -> Result<&crate::realm::Key, Stop> {
    realm
        .keys
        .first()
        .ok_or_else(|| Stop::Server("java.lang.RuntimeException: No key was configured".into()))
}

/// `OID4VCTest.getTestCredential(claims)`: `TEST_EXPIRATION_DATE` is a year from now, truncated to seconds.
fn test_credential(claims: Claims) -> VerifiableCredential {
    let mut subject = Vec::new();
    if claims != Claims::None {
        subject.push((
            "id".to_owned(),
            Json::String(format!("uri:uuid:{}", crate::crypto::uuid_v4())),
        ));
        subject.push(("test".to_owned(), Json::String("test".into())));
        subject.push((
            "arrayClaim".to_owned(),
            Json::Array(
                ["a", "b", "c"]
                    .iter()
                    .map(|s| Json::String((*s).into()))
                    .collect(),
            ),
        ));
    }
    if claims == Claims::Dated {
        subject.push(("issuanceDate".to_owned(), instant(10)));
    }
    VerifiableCredential {
        context: vec![CONTEXT_URL.to_owned()],
        types: vec![TEST_TYPE.to_owned()],
        issuer: Some(TEST_DID.to_owned()),
        issuance_date: (claims == Claims::Dated).then_some(10),
        id: Some(format!("uri:uuid:{}", crate::crypto::uuid_v4())),
        expiration_date: Some(crate::clock::current_time_millis() / 1000 + 365 * 86_400),
        fraction_ms: 0,
        subject,
        additional: Vec::new(),
    }
}

/// `String.split("~")`: trailing empty parts dropped.
fn split_sd(sd_jwt: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = sd_jwt.split(sdjwt::DELIMITER).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

async fn body(realm: &Realm, step: Step) -> Result<(), Stop> {
    let kid = |no_key: bool| -> Result<String, Stop> {
        Ok(if no_key {
            "no-such-key".to_owned()
        } else {
            first_key(realm)?.kid.clone()
        })
    };
    match step {
        Step::WrongBody(Format::Jwt) => {
            let wrong = CredentialBody::Ld(test_credential(Claims::None));
            signing::sign_jwt(realm, &wrong, &BuildConfig::default()).await?;
        }
        Step::WrongBody(Format::SdJwt) => {
            let mut wrong = CredentialBody::Ld(test_credential(Claims::None));
            signing::sign_sd_jwt(realm, &mut wrong, &BuildConfig::default()).await?;
        }
        Step::WrongBody(Format::Ld) => {
            let wrong = CredentialBody::Jwt {
                typ: None,
                claims: Json::Object(Vec::new()),
            };
            signing::sign_ld(realm, &wrong, &BuildConfig::default(), 1000).await?;
        }
        Step::Jwt {
            no_key,
            alg,
            claims,
        } => sign_jwt_case(realm, kid(no_key)?, alg, claims).await?,
        Step::SdJwt {
            no_key,
            override_kid,
            alg,
            claims,
            decoys,
            visible,
        } => {
            let config = sd_config(kid(no_key)?, override_kid, alg, decoys, visible);
            sign_sd_case(realm, &config, claims).await?;
        }
        Step::SdJwtX5c => x5c_case(realm, kid(false)?).await?,
        Step::Ld { no_key, proof } => {
            let config = BuildConfig {
                credential_issuer: Some(TEST_DID.into()),
                token_jws_type: Some("JWT".into()),
                signing_key_id: Some(kid(no_key)?),
                signing_algorithm: Some("EdDSA".into()),
                ldp_proof_type: Some(proof.into()),
                ..Default::default()
            };
            let body = oid4vc::build_ld(test_credential(Claims::None), &config);
            signing::sign_ld(realm, &body, &config, 1000).await?;
        }
        Step::LdSigned {
            claims,
            override_kid,
        } => sign_ld_case(realm, kid(false)?, claims, override_kid).await?,
        Step::WellKnown => {
            let algs = well_known::supported_encryption_algorithms(realm);
            check(
                "Only one asymmetric encryption key is present in the realm.",
                algs.len() == 1,
                1,
                algs.len(),
            )?;
            assert_true(
                "The algorithm of the configured asymmetric encryption key should be provided.",
                algs.iter().any(|a| a == "RSA-OAEP-256"),
            )?;
        }
        Step::RoleMapping => unreachable!("handled by role_mapping"),
    }
    Ok(())
}

/// `LDCredentialSignerTest.testSignLdCredential` with an `Ed25519Signature2018` proof: build, sign (a
/// `StaticTimeProvider(1000)`), then the credential's fields, the claims and the proof's verification method.
async fn sign_ld_case(
    realm: &Realm,
    kid: String,
    claims: Claims,
    override_kid: Option<&'static str>,
) -> Result<(), Stop> {
    let config = BuildConfig {
        credential_issuer: Some(TEST_DID.into()),
        token_jws_type: Some("JWT".into()),
        signing_key_id: Some(kid),
        signing_algorithm: Some("EdDSA".into()),
        override_key_id: override_kid.map(Into::into),
        ldp_proof_type: Some(ED25519_2018.into()),
        ..Default::default()
    };
    let test = test_credential(claims);
    let body = oid4vc::build_ld(test.clone(), &config);
    let vc = signing::sign_ld(realm, &body, &config, 1000).await?;
    let list = |v: &[String]| format!("[{}]", v.join(", "));
    check(
        "The types should be included",
        vc.types == [TEST_TYPE],
        list(&[TEST_TYPE.to_owned()]),
        list(&vc.types),
    )?;
    let issuer = vc.issuer.as_deref().unwrap_or("null");
    check(
        "The issuer should be included",
        issuer == TEST_DID,
        TEST_DID,
        issuer,
    )?;
    let instant_text =
        |s: Option<i64>| s.map_or("null".to_owned(), |s| oid4vc::instant(s).to_text());
    check(
        "The expiration date should be included",
        vc.expiration_date == test.expiration_date,
        instant_text(test.expiration_date),
        instant_text(vc.expiration_date),
    )?;
    if claims == Claims::Dated {
        check(
            "The issuance date should be included",
            vc.issuance_date == Some(10),
            instant_text(Some(10)),
            instant_text(vc.issuance_date),
        )?;
    }
    for (name, value) in test.subject.iter().filter(|(k, _)| k != "issuanceDate") {
        let got = vc.claim(name);
        check(
            &format!("All additional claims should be set - {name} is incorrect"),
            got == Some(value),
            oid4vc::java_to_string(value),
            got.map_or("null".to_owned(), oid4vc::java_to_string),
        )?;
    }
    let proof = oid4vc::member(&vc.additional, "proof");
    assert_true(
        "The credential should contain a signed proof.",
        proof.is_some(),
    )?;
    let method = proof
        .and_then(|p| p.members())
        .and_then(|m| oid4vc::member(m, "verificationMethod"))
        .map(oid4vc::java_to_string);
    let expected = override_kid.map_or_else(
        || first_key(realm).map(|k| k.kid.clone()),
        |k| Ok(k.to_owned()),
    )?;
    check(
        "The verification method should be set to the key id.",
        method.as_deref() == Some(expected.as_str()),
        &expected,
        method.as_deref().unwrap_or("null"),
    )?;
    Ok(())
}

/// The verifier context of the case's algorithm (`ES256`, `RS256`), else `fail("Algorithm not supported.")`.
fn verifier_algorithm(alg: &str) -> Result<(), Thrown> {
    match alg {
        "ES256" | "RS256" => Ok(()),
        _ => Err(Thrown::Assertion("Algorithm not supported.".into())),
    }
}

async fn sign_jwt_case(realm: &Realm, kid: String, alg: &str, claims: Claims) -> Result<(), Stop> {
    let config = BuildConfig {
        credential_issuer: Some(TEST_DID.into()),
        token_jws_type: Some("JWT".into()),
        signing_key_id: Some(kid),
        signing_algorithm: Some(alg.into()),
        ..Default::default()
    };
    let mut vc = test_credential(claims);
    let body = oid4vc::build_jwt(realm, TEST_ISSUANCE_DATE, &mut vc, &config);
    let jwt = signing::sign_jwt(realm, &body, &config).await?;
    let key = first_key(realm)?;
    verifier_algorithm(alg)?;
    let Some((_, token)) = crate::oidc::jose::verify(&jwt, key) else {
        return Err(
            Thrown::Assertion("The credential should successfully be verified.".into()).into(),
        );
    };
    let expiration = vc.expiration_date.unwrap_or_default();
    let num = |v: &J| v.as_i64().map_or("null".into(), |n| n.to_string());
    check(
        "JWT claim in JWT encoded VC or VP MUST be used to set the value of the “expirationDate” of the VC",
        token["exp"].as_i64() == Some(expiration),
        expiration,
        num(&token["exp"]),
    )?;
    let nbf = vc.issuance_date.unwrap_or(TEST_ISSUANCE_DATE);
    check(
        "VC Data Model v1.1 specifies that “issuanceDate” property MUST be represented as an nbf JWT claim, and not iat JWT claim.",
        token["nbf"].as_i64() == Some(nbf),
        nbf,
        num(&token["nbf"]),
    )?;
    check(
        "The issuer should be set in the token.",
        token["iss"] == TEST_DID,
        TEST_DID,
        &token["iss"],
    )?;
    let id = vc.id.clone().unwrap_or_default();
    check(
        "The credential ID should be set as the token ID.",
        token["jti"] == id.as_str(),
        &id,
        &token["jti"],
    )?;
    if let Some(sub) = vc.claim("id") {
        let sub = oid4vc::java_to_string(sub);
        check(
            "If the credentials subject id is set, it should be set as the token subject.",
            token["sub"] == sub.as_str(),
            &sub,
            &token["sub"],
        )?;
    }
    let credential = &token["vc"];
    assert_true(
        "The credentials should be included at the vc-claim.",
        !credential.is_null(),
    )?;
    let types = serde_json::json!([TEST_TYPE]);
    check(
        "The types should be included",
        credential["type"] == types,
        &types,
        &credential["type"],
    )?;
    check(
        "The issuer should be included",
        credential["issuer"] == TEST_DID,
        TEST_DID,
        &credential["issuer"],
    )?;
    let exp = instant(expiration).value();
    check(
        "The expiration date should be included",
        credential["expirationDate"] == exp,
        &exp,
        &credential["expirationDate"],
    )?;
    if let Some(issued) = vc.issuance_date {
        let issued = instant(issued).value();
        check(
            "The issuance date should be included",
            credential["issuanceDate"] == issued,
            &issued,
            &credential["issuanceDate"],
        )?;
    }
    for (name, value) in vc.subject.iter().filter(|(k, _)| k != "issuanceDate") {
        let expected = value.value();
        let actual = &credential["credentialSubject"][name];
        check(
            &format!("All additional claims should be set - {name} is incorrect"),
            *actual == expected,
            &expected,
            actual,
        )?;
    }
    Ok(())
}

fn sd_config(
    kid: String,
    override_kid: Option<&str>,
    alg: &str,
    decoys: i32,
    visible: &[&str],
) -> BuildConfig {
    BuildConfig {
        credential_issuer: Some(TEST_DID.into()),
        credential_type: Some(SD_TYPE.into()),
        token_jws_type: Some("example+sd-jwt".into()),
        hash_algorithm: Some(sdjwt::DEFAULT_HASH.into()),
        number_of_decoys: decoys,
        sd_jwt_visible_claims: visible.iter().map(|s| (*s).to_owned()).collect(),
        signing_key_id: Some(kid),
        signing_algorithm: Some(alg.into()),
        override_key_id: override_kid.map(str::to_owned),
        ..Default::default()
    }
}

async fn sign_sd_case(realm: &Realm, config: &BuildConfig, claims: Claims) -> Result<(), Stop> {
    let vc = test_credential(claims);
    let mut body = sdjwt::build(&vc, config);
    let sd_jwt = signing::sign_sd_jwt(realm, &mut body, config).await?;
    let key = first_key(realm)?;
    verifier_algorithm(config.signing_algorithm.as_deref().unwrap_or(""))?;
    let parts = split_sd(&sd_jwt);
    let Some((_, token)) = parts
        .first()
        .and_then(|jwt| crate::oidc::jose::verify(jwt, key))
    else {
        return Err(
            Thrown::Assertion("The credential should successfully be verified.".into()).into(),
        );
    };
    check(
        "The issuer should be set in the token.",
        token["iss"] == TEST_DID,
        TEST_DID,
        &token["iss"],
    )?;
    check(
        "The type should be included",
        token["vct"] == SD_TYPE,
        SD_TYPE,
        &token["vct"],
    )?;
    let sds: Vec<&str> = token["_sd"]
        .as_array()
        .map(|a| a.iter().filter_map(J::as_str).collect())
        .unwrap_or_default();
    if !sds.is_empty() {
        check(
            "The algorithm should be included",
            token["_sd_alg"] == sdjwt::DEFAULT_HASH,
            sdjwt::DEFAULT_HASH,
            &token["_sd_alg"],
        )?;
    }
    let disclosed = &parts[1..];
    let decoys = if config.number_of_decoys == 0 {
        sdjwt::DEFAULT_NUMBER_OF_DECOYS
    } else {
        config.number_of_decoys as usize
    };
    let expected = disclosed.len() + decoys;
    check(
        "All undisclosed claims and decoys should be provided.",
        sds.len() == expected,
        expected,
        sds.len(),
    )?;
    // `verifyDisclosures`: each disclosure, re-read and re-printed, hashes to one of the `_sd` digests.
    for d in disclosed {
        let reprinted = crate::crypto::b64url_decode(d)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| crate::json::parse(&t))
            .and_then(|j| match j {
                Json::Array(items) if items.len() == 3 => match (&items[0], &items[1]) {
                    (Json::String(salt), Json::String(name)) => {
                        Some(sdjwt::disclosure(salt, name, &items[2]))
                    }
                    _ => None,
                },
                _ => None,
            })
            .ok_or_else(|| Stop::Server(format!("disclosure {d} does not read back")))?;
        let digest = sdjwt::disclosure_digest(sdjwt::DEFAULT_HASH, &reprinted)?;
        assert_true(
            "Every disclosure claim should be provided in the undisclosures.",
            sds.contains(&digest.as_str()),
        )?;
    }
    for name in &config.sd_jwt_visible_claims {
        assert_true(
            "The visible claims should be present within the token.",
            token.get(name).is_some(),
        )?;
    }
    Ok(())
}

async fn x5c_case(realm: &Realm, kid: String) -> Result<(), Stop> {
    let config = sd_config(kid, None, "RS256", 0, &[]);
    let vc = test_credential(Claims::None);
    let mut body = sdjwt::build(&vc, &config);
    let sd_jwt = signing::sign_sd_jwt(realm, &mut body, &config).await?;
    let key = first_key(realm)?;
    let verified = split_sd(&sd_jwt)
        .first()
        .and_then(|jwt| crate::oidc::jose::verify(jwt, key));
    let Some((header, _)) = verified else {
        return Err(Thrown::Assertion(
            "The credential should successfully be verified: Invalid token signature".into(),
        )
        .into());
    };
    let x5c: Vec<&str> = header["x5c"]
        .as_array()
        .map(|a| a.iter().filter_map(J::as_str).collect())
        .unwrap_or_default();
    assert_true(
        "x5c header should be present in SD-JWT credential",
        !header["x5c"].is_null(),
    )?;
    assert_true(
        "x5c header should contain at least one certificate",
        !x5c.is_empty(),
    )?;
    if let Some(cert) = key.certificate() {
        let expected = crate::crypto::b64(&cert.der);
        check(
            "First certificate in x5c should match the signing key certificate",
            x5c.first() == Some(&expected.as_str()),
            &expected,
            x5c.first().unwrap_or(&"null"),
        )?;
    }
    Ok(())
}

/// `testRoleMapping`: the mapper configured for `newClient`, the session of the captured bearer token
/// (`BearerTokenAuthenticator.authenticate().session()`), `setClaim`, then the `roles` claim holds exactly
/// `Role({newRole}, newClient)`.
async fn role_mapping(
    request: &crate::http1::Request,
    realm: &Realm,
    token: &str,
) -> Result<(), Stop> {
    let verified = crate::authz_protection::verified_token(request, realm, token, false)
        .await
        .map_err(Stop::Server)?;
    // A token that does not authenticate: `authenticate()` is null and `.session()` dereferences it.
    let token = verified.ok_or(Thrown::NullPointer)?;
    let sub = token.text("sub").unwrap_or_default().to_owned();
    let user = crate::users::by_id(&sub)
        .await
        .map_err(Stop::Server)?
        .ok_or(Thrown::NullPointer)?;
    let mut claims = Vec::new();
    let config = [(
        role_mapper::CLIENT_CONFIG_KEY.to_owned(),
        "newClient".to_owned(),
    )];
    role_mapper::set_claim(&mut claims, &config, realm, &user.role_ids);
    let roles = oid4vc::member(&claims, role_mapper::DEFAULT_CLAIM_NAME);
    assert_true("The roles should be included as a claim.", roles.is_some())?;
    let Some(Json::Array(roles)) = roles else {
        return Err(Thrown::Assertion("Roles claim should be a role object.".into()).into());
    };
    check(
        "Only the requested client should be included in the roles set.",
        roles.len() == 1,
        1,
        roles.len(),
    )?;
    // `Role.equals`: `names` is a set, compared without order.
    let expected = role_mapper::Role {
        names: vec!["newRole".into()],
        target: "newClient".into(),
    };
    let actual = role(&roles[0]);
    let same = actual.as_ref().is_some_and(|a| {
        let mut names = a.names.clone();
        names.sort();
        names == expected.names && a.target == expected.target
    });
    check("", same, format!("{expected:?}"), format!("{actual:?}"))?;
    Ok(())
}

/// `ObjectMapper.convertValue(map, Role.class)`.
fn role(value: &Json) -> Option<role_mapper::Role> {
    let members = value.members()?;
    let names = match oid4vc::member(members, "names")? {
        Json::Array(items) => items
            .iter()
            .map(|n| match n {
                Json::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let target = match oid4vc::member(members, "target")? {
        Json::String(s) => s.clone(),
        _ => return None,
    };
    Some(role_mapper::Role { names, target })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lambdas_are_recognised() {
        let jwt = "org.keycloak.testsuite.oid4vc.issuance.signing.JwtCredentialSignerTest";
        assert_eq!(
            recognise(jwt, "lambda$testFailIfNoKey$26a8868a$1", &[]).map(|r| r.0),
            Some(Step::Jwt {
                no_key: true,
                alg: "RS256",
                claims: Claims::None
            })
        );
        assert_eq!(
            recognise(
                WELL_KNOWN,
                "lambda$assertOnlyAsymmetricIncluded$26a8868a$1",
                &[]
            )
            .map(|r| r.0),
            Some(Step::WellKnown)
        );
        let ld = "org.keycloak.testsuite.oid4vc.issuance.signing.LDCredentialSignerTest";
        assert_eq!(
            recognise(
                ld,
                "lambda$testLdpSignedCredentialWithIssuanceDate$26a8868a$1",
                &[]
            )
            .map(|r| r.0),
            Some(Step::LdSigned {
                claims: Claims::Dated,
                override_kid: None
            })
        );
        assert!(recognise(ld, "lambda$testFailIfNoKey$26a8868a$1", &[]).is_some());
        // Another class's method of the same name is not this one.
        assert!(
            recognise(
                "org.keycloak.testsuite.Other",
                "lambda$testFailIfNoKey$26a8868a$1",
                &[]
            )
            .is_none()
        );
        assert_eq!(
            recognise(
                ROLE_MAPPER,
                "lambda$testRoleMapping$d86a6bdf$1",
                &[Value::Str("t".into())]
            )
            .map(|r| r.1),
            Some(Some("t".into()))
        );
        assert!(recognise(ROLE_MAPPER, "lambda$testRoleMapping$d86a6bdf$1", &[]).is_none());
    }

    #[test]
    fn credential_signer_exception_is_a_java_stream() {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(CREDENTIAL_SIGNER)
            .expect("base64");
        let filled =
            crate::java::jser::fill(&bytes, "No key for id x and algorithm RS256 available.");
        let stream = crate::java::jser::read(&filled).expect("stream");
        assert!(stream.classes.iter().any(
            |c| c == "org.keycloak.protocol.oid4vc.issuance.signing.CredentialSignerException"
        ));
    }

    #[test]
    fn sd_jwt_split_drops_the_empty_key_binding() {
        assert_eq!(split_sd("a.b.c~d1~d2~"), vec!["a.b.c", "d1", "d2"]);
    }
}
