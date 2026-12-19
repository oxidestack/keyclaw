//! WebAuthn assertion verification (`WebAuthnCredentialProvider.isValid` over webauthn4j's
//! `AuthenticationDataVerifier`): the client data (type, challenge, origin), the authenticator data (relying party id
//! hash, user presence and verification flags, signature counter) and the signature over
//! `authenticatorData || SHA-256(clientDataJSON)` with the COSE key the credential stored.
//!
//! Every failure is one `Err`: the caller answers `webauthn-error-auth-verification` for all of them, as the oracle
//! does for every `WebAuthnException`.

use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use sha2::{Digest, Sha256};

/// What the server expects of the assertion (`ServerProperty` and the policy).
pub struct Expected<'a> {
    /// The request's own origin plus the policy's extra origins.
    pub origins: &'a [String],
    pub rp_id: &'a str,
    /// The decoded challenge bytes (`DefaultChallenge`).
    pub challenge: &'a [u8],
    pub user_verification_required: bool,
}

/// What the credential stored: `credentialPublicKey` (Base64URL of the CBOR COSE key) and `counter`.
pub struct Stored<'a> {
    pub credential_public_key: &'a str,
    pub counter: u64,
}

/// The posted assertion, decoded.
pub struct Assertion<'a> {
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8],
}

pub fn verify(
    expected: &Expected<'_>,
    stored: &Stored<'_>,
    assertion: &Assertion<'_>,
) -> Result<(), String> {
    check_client_data(expected, assertion.client_data_json)?;
    check_authenticator_data(expected, stored, assertion.authenticator_data)?;
    let mut signed = assertion.authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(assertion.client_data_json));
    let key = CoseKey::parse(stored.credential_public_key)?;
    key.verify(&signed, assertion.signature)
}

fn check_client_data(expected: &Expected<'_>, json: &[u8]) -> Result<(), String> {
    use base64::Engine;
    let data: serde_json::Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    if data["type"].as_str() != Some("webauthn.get") {
        return Err("ClientData.type must be 'get' on authentication, but it isn't.".into());
    }
    let challenge = data["challenge"]
        .as_str()
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c.trim_end_matches('='))
                .ok()
        })
        .ok_or("missing challenge")?;
    if challenge != expected.challenge {
        return Err("The actual challenge does not match the expected challenge".into());
    }
    let origin = data["origin"].as_str().ok_or("missing origin")?;
    if !expected.origins.iter().any(|o| o == origin) {
        return Err(format!(
            "The collectedClientData '{origin}' origin doesn't match any of the preconfigured origins."
        ));
    }
    Ok(())
}

fn check_authenticator_data(
    expected: &Expected<'_>,
    stored: &Stored<'_>,
    data: &[u8],
) -> Result<(), String> {
    // rpIdHash (32), flags (1), signCount (4).
    if data.len() < 37 {
        return Err("authenticator data too short".into());
    }
    if data[..32] != Sha256::digest(expected.rp_id.as_bytes())[..] {
        return Err("rpIdHash doesn't match the hash of preconfigured rpId.".into());
    }
    let flags = data[32];
    if flags & 0x01 == 0 {
        return Err("Verifier is configured to check user present, but UP flag in authenticatorData is not set.".into());
    }
    if expected.user_verification_required && flags & 0x04 == 0 {
        return Err("Verifier is configured to check user verified, but UV flag in authenticatorData is not set.".into());
    }
    let count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]) as u64;
    // `CounterValidator`: a counter that neither side uses is skipped, otherwise it must grow.
    if (count > 0 || stored.counter > 0) && count <= stored.counter {
        return Err(
            "Malicious counter value is detected. Cloned authenticators exist in parallel.".into(),
        );
    }
    Ok(())
}

enum CoseKey {
    Ec2 {
        curve: i128,
        x: Vec<u8>,
        y: Vec<u8>,
        alg: i128,
    },
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        alg: i128,
    },
    Okp {
        x: Vec<u8>,
    },
}

impl CoseKey {
    fn parse(encoded: &str) -> Result<Self, String> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim_end_matches('='))
            .map_err(|e| e.to_string())?;
        let value: ciborium::Value =
            ciborium::from_reader(bytes.as_slice()).map_err(|e| e.to_string())?;
        let map = value.into_map().map_err(|_| "COSE key is not a map")?;
        let get = |label: i128| {
            map.iter()
                .find(|(k, _)| k.as_integer().map(i128::from) == Some(label))
                .map(|(_, v)| v)
        };
        let int = |label: i128| get(label).and_then(|v| v.as_integer()).map(i128::from);
        let bytes = |label: i128| {
            get(label)
                .and_then(|v| v.as_bytes().cloned())
                .ok_or_else(|| format!("COSE key lacks parameter {label}"))
        };
        let alg = int(3).unwrap_or(0);
        match int(1) {
            Some(2) => Ok(Self::Ec2 {
                curve: int(-1).unwrap_or(0),
                x: bytes(-2)?,
                y: bytes(-3)?,
                alg,
            }),
            Some(3) => Ok(Self::Rsa {
                n: bytes(-1)?,
                e: bytes(-2)?,
                alg,
            }),
            Some(1) => Ok(Self::Okp { x: bytes(-2)? }),
            other => Err(format!("unsupported COSE key type {other:?}")),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), String> {
        let check = |alg: &'static dyn VerificationAlgorithm, key: &[u8]| {
            UnparsedPublicKey::new(alg, key)
                .verify(message, signature)
                .map_err(|_| "Assertion signature is not valid.".to_string())
        };
        match self {
            Self::Ec2 { curve, x, y, alg } => {
                let mut point = vec![4u8];
                point.extend_from_slice(x);
                point.extend_from_slice(y);
                match (curve, alg) {
                    (1, -7) => check(&signature::ECDSA_P256_SHA256_ASN1, &point),
                    (2, -35) => check(&signature::ECDSA_P384_SHA384_ASN1, &point),
                    _ => Err(format!("unsupported EC2 key: curve {curve}, alg {alg}")),
                }
            }
            Self::Rsa { n, e, alg } => {
                let der = rsa_public_key_der(n, e);
                match alg {
                    -257 => check(&signature::RSA_PKCS1_2048_8192_SHA256, &der),
                    -258 => check(&signature::RSA_PKCS1_2048_8192_SHA384, &der),
                    -259 => check(&signature::RSA_PKCS1_2048_8192_SHA512, &der),
                    other => Err(format!("unsupported RSA algorithm {other}")),
                }
            }
            Self::Okp { x } => check(&signature::ED25519, x),
        }
    }
}

/// DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn length(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
    }
    fn integer(out: &mut Vec<u8>, unsigned: &[u8]) {
        let trimmed = &unsigned[unsigned.iter().take_while(|b| **b == 0).count()..];
        let pad = trimmed.first().is_none_or(|b| b & 0x80 != 0);
        out.push(0x02);
        length(out, trimmed.len() + usize::from(pad));
        if pad {
            out.push(0);
        }
        out.extend_from_slice(trimmed);
    }
    let mut body = Vec::new();
    integer(&mut body, n);
    integer(&mut body, e);
    let mut out = vec![0x30];
    length(&mut out, body.len());
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    const ORIGIN: &str = "https://login.example.org";
    const RP_ID: &str = "login.example.org";
    const CHALLENGE: &[u8] = b"0123456789abcdef";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// An ES256 credential and an assertion over it, built the way an authenticator does.
    struct Fixture {
        key: String,
        authenticator_data: Vec<u8>,
        client_data: Vec<u8>,
        signature: Vec<u8>,
    }

    fn fixture(flags: u8, count: u32, origin: &str, challenge: &[u8]) -> Fixture {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let point = pair.public_key().as_ref();
        let cose = ciborium::Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), ciborium::Value::Bytes(point[1..33].to_vec())),
            ((-3).into(), ciborium::Value::Bytes(point[33..65].to_vec())),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&cose, &mut encoded).unwrap();
        let mut authenticator_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&count.to_be_bytes());
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": b64(challenge),
            "origin": origin,
        })
        .to_string()
        .into_bytes();
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = pair.sign(&rng, &signed).unwrap().as_ref().to_vec();
        Fixture {
            key: b64(&encoded),
            authenticator_data,
            client_data,
            signature,
        }
    }

    fn run(f: &Fixture, counter: u64, uv: bool) -> Result<(), String> {
        let origins = vec![ORIGIN.to_owned()];
        verify(
            &Expected {
                origins: &origins,
                rp_id: RP_ID,
                challenge: CHALLENGE,
                user_verification_required: uv,
            },
            &Stored {
                credential_public_key: &f.key,
                counter,
            },
            &Assertion {
                authenticator_data: &f.authenticator_data,
                client_data_json: &f.client_data,
                signature: &f.signature,
            },
        )
    }

    #[test]
    fn a_valid_es256_assertion_verifies() {
        let f = fixture(0x05, 7, ORIGIN, CHALLENGE);
        assert_eq!(run(&f, 6, true), Ok(()));
        // An authenticator without a counter (zero on both sides) is accepted.
        let f = fixture(0x01, 0, ORIGIN, CHALLENGE);
        assert_eq!(run(&f, 0, false), Ok(()));
    }

    #[test]
    fn each_check_refuses() {
        let f = fixture(0x05, 7, ORIGIN, CHALLENGE);
        // The counter must grow once either side counts.
        assert!(run(&f, 7, true).is_err());
        assert!(run(&f, 8, true).is_err());
        // User verification required but not flagged.
        assert!(run(&fixture(0x01, 7, ORIGIN, CHALLENGE), 6, true).is_err());
        // No user presence.
        assert!(run(&fixture(0x04, 7, ORIGIN, CHALLENGE), 6, false).is_err());
        // Another origin, another challenge.
        assert!(
            run(
                &fixture(0x05, 7, "https://evil.example", CHALLENGE),
                6,
                true
            )
            .is_err()
        );
        assert!(run(&fixture(0x05, 7, ORIGIN, b"another challenge"), 6, true).is_err());
        // A flipped signature byte; a signature over other data.
        let mut bad = fixture(0x05, 7, ORIGIN, CHALLENGE);
        let last = bad.signature.len() - 1;
        bad.signature[last] ^= 1;
        assert!(run(&bad, 6, true).is_err());
        let mut bad = fixture(0x05, 7, ORIGIN, CHALLENGE);
        bad.authenticator_data[36] ^= 1;
        assert!(run(&bad, 6, true).is_err());
        // A key of another credential.
        let mut other = fixture(0x05, 7, ORIGIN, CHALLENGE);
        other.key = f.key.clone();
        assert!(run(&other, 6, true).is_err());
    }

    #[test]
    fn rsa_public_key_der_pads_and_trims() {
        assert_eq!(
            rsa_public_key_der(&[0x00, 0x80, 0x01], &[0x01, 0x00, 0x01]),
            vec![
                0x30, 0x0a, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
    }
}
