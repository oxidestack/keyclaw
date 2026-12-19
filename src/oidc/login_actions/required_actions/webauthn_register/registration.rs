//! WebAuthn registration verification as webauthn4j's `WebAuthnRegistrationManager.parse` and `verify` do it for
//! Keycloak's `WebAuthnRegister`: the client data (`webauthn.create`, the challenge, the origin), the attestation
//! object's authenticator data (relying party id hash, user presence and verification, the attested credential data
//! with its COSE key) and the attestation statement. The `none`, `packed`, `fido-u2f`, `tpm`, `android-key` and
//! `android-safetynet` formats are verified; any other is refused with the error webauthn4j gives a statement it
//! cannot verify.
//!
//! Every failure is an `Err` with webauthn4j's exception message, which the caller shows on the error page.

mod android_key;
mod android_safetynet;
mod asn1;
mod certificate;
mod fido_u2f;
mod packed;
mod tpm;

use base64::Engine;
use ciborium::value::Value as Cbor;
use sha2::{Digest, Sha256};

/// What the server expects (`ServerProperty`, `RegistrationParameters`, the policy).
pub struct Expected<'a> {
    /// The request's own origin plus the policy's extra origins.
    pub origins: &'a [String],
    pub rp_id: &'a str,
    /// The challenge note (base64url), absent when the session has none.
    pub challenge: Option<&'a str>,
    pub user_verification_required: bool,
    /// `NoneAttestationStatementVerifier` is configured: the policy's conveyance is `not specified` or `none`.
    pub none_allowed: bool,
    /// The truststore's certificates (DER): the trust anchors of an `x5c` attestation's path.
    pub trust_anchors: &'a [Vec<u8>],
}

/// The verified registration.
pub struct Registered {
    /// The AAGUID as a UUID.
    pub aaguid: String,
    pub credential_id: Vec<u8>,
    /// The COSE key as the authenticator data carried it.
    pub cose_key: Vec<u8>,
    pub sign_count: u32,
    pub attestation_format: String,
}

/// `DataConversionException` of webauthn4j's converters (the oracle answers it for an attestation object that is not
/// a CBOR map).
const CONVERSION: &str = "Input data does not match expected form";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

pub fn verify(
    expected: &Expected<'_>,
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<Registered, String> {
    // `parse`: the client data and the attestation object.
    let client: serde_json::Value =
        serde_json::from_slice(client_data_json).map_err(|_| CONVERSION.to_owned())?;
    let attestation: Cbor =
        ciborium::de::from_reader(attestation_object).map_err(|_| CONVERSION.to_owned())?;
    let map = attestation.as_map().ok_or(CONVERSION)?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let format = member("fmt")
        .and_then(Cbor::as_text)
        .ok_or(CONVERSION)?
        .to_owned();
    let auth_data = member("authData")
        .and_then(Cbor::as_bytes)
        .ok_or(CONVERSION)?;
    let data = AuthenticatorData::parse(auth_data)?;
    // A `tpm`, `android-key` or `android-safetynet` statement is converted into its typed form by `parse` too: its
    // failures come before any check.
    let tpm_statement = if format == "tpm" {
        Some(tpm::statement(member("attStmt"))?)
    } else {
        None
    };
    let android_key_statement = if format == "android-key" {
        Some(android_key::statement(member("attStmt"))?)
    } else {
        None
    };
    let safetynet_statement = if format == "android-safetynet" {
        Some(android_safetynet::statement(member("attStmt"))?)
    } else {
        None
    };

    // `verify`: the client data.
    if client["type"].as_str() != Some("webauthn.create") {
        return Err("ClientData.type must be 'create' on registration, but it isn't.".into());
    }
    let Some(expected_challenge) = expected.challenge else {
        return Err("The server doesn't have a challenge. The client must request the server to issue the challenge before WebAuthn operations.".into());
    };
    let decode = |c: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(c.trim_end_matches('='))
            .ok()
    };
    if client["challenge"].as_str().and_then(decode) != decode(expected_challenge) {
        return Err("The actual challenge does not match the expected challenge".into());
    }
    let origin = client["origin"].as_str().unwrap_or_default();
    if !expected.origins.iter().any(|o| o == origin) {
        return Err(format!(
            "The collectedClientData '{origin}' origin doesn't match any of the preconfigured server origin."
        ));
    }
    // The authenticator data.
    if data.rp_id_hash != Sha256::digest(expected.rp_id.as_bytes()).as_slice() {
        return Err("rpIdHash doesn't match the hash of preconfigured rpId.".into());
    }
    if data.flags & FLAG_UP == 0 {
        return Err(
            "Verifier is configured to check user present, but UP flag in authenticatorData is not set."
                .into(),
        );
    }
    if expected.user_verification_required && data.flags & FLAG_UV == 0 {
        return Err(
            "Verifier is configured to check user verified, but UV flag in authenticatorData is not set."
                .into(),
        );
    }
    let Some(attested) = data.attested else {
        return Err("attestedCredentialData must not be null on registration".into());
    };
    // The attestation statement.
    if format == "none" {
        if !expected.none_allowed {
            return Err(format!(
                "AttestationVerifier is not configured to handle the supplied AttestationStatement format '{format}'."
            ));
        }
        if !member("attStmt")
            .and_then(Cbor::as_map)
            .is_some_and(Vec::is_empty)
        {
            return Err(CONVERSION.into());
        }
    } else if format == "packed" {
        // `PackedAttestationStatementVerifier` and the certificate path against the truststore.
        packed::verify(
            member("attStmt"),
            auth_data,
            &Sha256::digest(client_data_json),
            &AttestedParts {
                aaguid: &attested.aaguid,
                cose_key: &attested.cose_key,
                credential_id: &attested.credential_id,
            },
            expected.trust_anchors,
        )?;
    } else if format == "fido-u2f" {
        fido_u2f::verify(
            member("attStmt"),
            auth_data,
            &Sha256::digest(client_data_json),
            &AttestedParts {
                aaguid: &attested.aaguid,
                cose_key: &attested.cose_key,
                credential_id: &attested.credential_id,
            },
            expected.trust_anchors,
        )?;
    } else if let Some(statement) = &tpm_statement {
        tpm::verify(
            statement,
            auth_data,
            &Sha256::digest(client_data_json),
            &AttestedParts {
                aaguid: &attested.aaguid,
                cose_key: &attested.cose_key,
                credential_id: &attested.credential_id,
            },
            expected.trust_anchors,
        )?;
    } else if let Some(statement) = &android_key_statement {
        android_key::verify(
            statement,
            auth_data,
            &Sha256::digest(client_data_json),
            &AttestedParts {
                aaguid: &attested.aaguid,
                cose_key: &attested.cose_key,
                credential_id: &attested.credential_id,
            },
            expected.trust_anchors,
        )?;
    } else if let Some(statement) = &safetynet_statement {
        android_safetynet::verify(
            statement,
            auth_data,
            &Sha256::digest(client_data_json),
            &AttestedParts {
                aaguid: &attested.aaguid,
                cose_key: &attested.cose_key,
                credential_id: &attested.credential_id,
            },
            expected.trust_anchors,
        )?;
    } else {
        // Any other format has no verifier.
        return Err(format!(
            "AttestationVerifier is not configured to handle the supplied AttestationStatement format '{format}'."
        ));
    }
    Ok(Registered {
        aaguid: uuid(&attested.aaguid),
        credential_id: attested.credential_id,
        cose_key: attested.cose_key,
        sign_count: data.sign_count,
        attestation_format: format,
    })
}

/// The attested credential data a statement verifier reads.
struct AttestedParts<'a> {
    aaguid: &'a [u8; 16],
    cose_key: &'a [u8],
    credential_id: &'a [u8],
}

struct AuthenticatorData {
    rp_id_hash: Vec<u8>,
    flags: u8,
    sign_count: u32,
    attested: Option<Attested>,
}

struct Attested {
    aaguid: [u8; 16],
    credential_id: Vec<u8>,
    cose_key: Vec<u8>,
}

impl AuthenticatorData {
    /// `AuthenticatorDataConverter.convert`.
    fn parse(bytes: &[u8]) -> Result<AuthenticatorData, String> {
        let malformed = || CONVERSION.to_owned();
        if bytes.len() < 37 {
            return Err(malformed());
        }
        let flags = bytes[32];
        let sign_count = u32::from_be_bytes(bytes[33..37].try_into().map_err(|_| malformed())?);
        let mut attested = None;
        let mut rest = &bytes[37..];
        if flags & FLAG_AT != 0 {
            if rest.len() < 18 {
                return Err(malformed());
            }
            let aaguid: [u8; 16] = rest[..16].try_into().map_err(|_| malformed())?;
            let length = u16::from_be_bytes([rest[16], rest[17]]) as usize;
            rest = &rest[18..];
            if rest.len() < length {
                return Err(malformed());
            }
            let credential_id = rest[..length].to_vec();
            rest = &rest[length..];
            let mut cursor = std::io::Cursor::new(rest);
            let key: Cbor = ciborium::de::from_reader(&mut cursor).map_err(|_| malformed())?;
            let used = cursor.position() as usize;
            check_cose_key(&key)?;
            attested = Some(Attested {
                aaguid,
                credential_id,
                cose_key: rest[..used].to_vec(),
            });
            rest = &rest[used..];
        }
        if flags & FLAG_ED != 0 {
            let mut cursor = std::io::Cursor::new(rest);
            let _: Cbor = ciborium::de::from_reader(&mut cursor).map_err(|_| malformed())?;
            rest = &rest[cursor.position() as usize..];
        }
        if !rest.is_empty() {
            return Err(malformed());
        }
        Ok(AuthenticatorData {
            rp_id_hash: bytes[..32].to_vec(),
            flags,
            sign_count,
            attested,
        })
    }
}

/// `COSEKey.validate` of the key types webauthn4j reads: a map with a public key.
fn check_cose_key(key: &Cbor) -> Result<(), String> {
    let map = key.as_map().ok_or(CONVERSION)?;
    let get = |label: i64| {
        map.iter()
            .find(|(k, _)| {
                k.as_integer()
                    .is_some_and(|i| i128::from(i) == i128::from(label))
            })
            .map(|(_, v)| v)
    };
    let has_public_key = match get(1).and_then(Cbor::as_integer).map(i128::from) {
        // OKP: x; EC2: x and y; RSA: n and e.
        Some(1) => get(-2).is_some(),
        Some(2) => get(-2).is_some() && get(-3).is_some(),
        Some(3) => get(-1).is_some() && get(-2).is_some(),
        _ => false,
    };
    if !has_public_key {
        return Err("coseKey doesn't contain public key".into());
    }
    Ok(())
}

/// `UUID.toString`.
fn uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(v: &Cbor) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    }

    fn registration(flags: u8, challenge: &str) -> (Vec<u8>, Vec<u8>) {
        let key = Cbor::Map(vec![
            (Cbor::from(1), Cbor::from(2)),
            (Cbor::from(3), Cbor::from(-7)),
            (Cbor::from(-1), Cbor::from(1)),
            (Cbor::from(-2), Cbor::Bytes(vec![1; 32])),
            (Cbor::from(-3), Cbor::Bytes(vec![2; 32])),
        ]);
        let mut auth = Sha256::digest(b"localhost").to_vec();
        auth.push(flags);
        auth.extend_from_slice(&[0, 0, 0, 7]);
        auth.extend_from_slice(&[0xab; 16]);
        auth.extend_from_slice(&[0, 2, 9, 9]);
        auth.extend_from_slice(&cbor(&key));
        let attestation = Cbor::Map(vec![
            (Cbor::from("fmt"), Cbor::from("none")),
            (Cbor::from("attStmt"), Cbor::Map(vec![])),
            (Cbor::from("authData"), Cbor::Bytes(auth)),
        ]);
        let client = format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"http://localhost:8080"}}"#
        );
        (client.into_bytes(), cbor(&attestation))
    }

    fn expected<'a>(origins: &'a [String], uv: bool) -> Expected<'a> {
        Expected {
            origins,
            rp_id: "localhost",
            challenge: Some("Y2hhbA"),
            user_verification_required: uv,
            none_allowed: true,
            trust_anchors: &[],
        }
    }

    #[test]
    fn a_none_attestation_registers() {
        let origins = vec!["http://localhost:8080".to_owned()];
        let (client, attestation) = registration(0x45, "Y2hhbA");
        let r = verify(&expected(&origins, true), &client, &attestation).unwrap();
        assert_eq!(r.aaguid, "abababab-abab-abab-abab-abababababab");
        assert_eq!(r.credential_id, vec![9, 9]);
        assert_eq!(r.sign_count, 7);
        assert_eq!(r.attestation_format, "none");
    }

    #[test]
    fn mismatches_are_refused_with_webauthn4j_messages() {
        let origins = vec!["http://localhost:8080".to_owned()];
        let (client, attestation) = registration(0x45, "b3RoZXI");
        let e = verify(&expected(&origins, false), &client, &attestation).err();
        assert_eq!(
            e.as_deref(),
            Some("The actual challenge does not match the expected challenge")
        );
        let (client, attestation) = registration(0x41, "Y2hhbA");
        let e = verify(&expected(&origins, true), &client, &attestation).err();
        assert!(e.unwrap().contains("UV flag"));
        let other = vec!["https://example.org".to_owned()];
        let e = verify(&expected(&other, false), &client, &attestation).err();
        assert!(e.unwrap().contains("'http://localhost:8080' origin"));
    }

    /// A `packed` self attestation signed with a fresh ES256 key; `tamper` flips the signature, `alg` is the statement's.
    fn packed_self(tamper: bool, alg: i64) -> (Vec<u8>, Vec<u8>) {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let key = Cbor::Map(vec![
            (Cbor::from(1), Cbor::from(2)),
            (Cbor::from(3), Cbor::from(-7)),
            (Cbor::from(-1), Cbor::from(1)),
            (Cbor::from(-2), Cbor::Bytes(point[1..33].to_vec())),
            (Cbor::from(-3), Cbor::Bytes(point[33..].to_vec())),
        ]);
        let mut auth = Sha256::digest(b"localhost").to_vec();
        auth.push(0x45);
        auth.extend_from_slice(&[0, 0, 0, 7]);
        auth.extend_from_slice(&[0xab; 16]);
        auth.extend_from_slice(&[0, 2, 9, 9]);
        auth.extend_from_slice(&cbor(&key));
        let client =
            br#"{"type":"webauthn.create","challenge":"Y2hhbA","origin":"http://localhost:8080"}"#;
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(client));
        let mut sig = pair.sign(&rng, &signed).unwrap().as_ref().to_vec();
        if tamper {
            *sig.last_mut().unwrap() ^= 1;
        }
        let attestation = Cbor::Map(vec![
            (Cbor::from("fmt"), Cbor::from("packed")),
            (
                Cbor::from("attStmt"),
                Cbor::Map(vec![
                    (Cbor::from("alg"), Cbor::from(alg)),
                    (Cbor::from("sig"), Cbor::Bytes(sig)),
                ]),
            ),
            (Cbor::from("authData"), Cbor::Bytes(auth)),
        ]);
        (client.to_vec(), cbor(&attestation))
    }

    #[test]
    fn a_packed_self_attestation_is_verified_over_auth_data_and_client_data_hash() {
        let origins = vec!["http://localhost:8080".to_owned()];
        let (client, attestation) = packed_self(false, -7);
        let r = verify(&expected(&origins, true), &client, &attestation).unwrap();
        assert_eq!(r.attestation_format, "packed");
        let (client, attestation) = packed_self(true, -7);
        let e = verify(&expected(&origins, true), &client, &attestation).err();
        assert!(
            e.unwrap()
                .starts_with("`sig` in attestation statement is not valid")
        );
        let (client, attestation) = packed_self(false, -257);
        let e = verify(&expected(&origins, true), &client, &attestation).err();
        assert!(
            e.unwrap()
                .starts_with("`alg` in attestation statement doesn't match")
        );
    }
}
