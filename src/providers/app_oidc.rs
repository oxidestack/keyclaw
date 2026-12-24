//! The client side of OIDC that old-suite tests play through the realm resource `app`:
//! `oidc-client-endpoints` (`TestingOIDCEndpointsApplicationResource`), whose state belongs to
//! `TestApplicationResourceProviderFactory` and so is process-wide, shared by every realm.
//!
//! - `GET generate-keys?jwaAlgorithm&kid&advertiseJWKAlgorithm&keepExistingKeys` makes the client's key pair (RSA 2048
//!   for `RS*`/`PS*` and, as an encryption key, `RSA1_5`/`RSA-OAEP`/`RSA-OAEP-256`; EC P-256/384/521 for `ES*`), first
//!   in the list; `EdDSA` makes an OKP key on `crv` (`Ed25519`, the default, or `Ed448`). It answers
//!   `get-keys-as-pem` (the private key as BouncyCastle's `PemUtils.encodeKey` writes it: PKCS#1 for RSA, the inner
//!   `ECPrivateKey` for EC, PKCS#8 for EdDSA; the public key as SubjectPublicKeyInfo). `get-keys-as-base64`
//!   gives the PKCS#8 encoding instead; `get-jwks` the public keys as `JWKBuilder` writes them.
//! - `set-oidc-request`, `register-oidc-request` (a base64url JSON `AuthorizationEndpointRequestObject`) and
//!   `register-oidc-request-symmetric-sig` (HMAC with a client secret) store a request object, unsigned (`none`) or
//!   signed with the first key under its own algorithm; `get-oidc-request` hands it out (`request_uri`).
//! - `set-`/`get-sector-identifier-redirect-uris`; the CIBA authentication channel (`request-authentication-channel`,
//!   `get-authentication-channel`) and client notification (`push-ciba-client-notification`,
//!   `get-pushed-ciba-client-notification`) stores; intent client bindings (`bind-intent-with-client`,
//!   `check-intent-client-bound`).
//!
//! With `EdDSA`, `crv` goes straight to `KeyPairGenerator.getInstance`, so a `crv` naming another of the JDK's key
//! pair generators (`X25519`, `X448`, `XDH`, `RSA`, `RSASSA-PSS`, `EC`, `DSA`, `DiffieHellman`, their aliases and
//! OIDs) makes that key at the generator's default size, still typed OKP: `get-jwks` then fails casting it to
//! `EdECPublicKey`, and `set-oidc-request` signs with `Signature.getInstance(crv)`. A name only
//! BouncyCastle's provider serves makes BouncyCastle's key the same way (`app_oidc_bc.rs`); the ones
//! not ported (SPHINCS+, Dilithium, Falcon, NTRU, LMS, the composite ML-DSA keys) answer 400 (`docs/divergences.md`).
//! Every answer here was recorded from 26.5.3 (scenarios `testsuite_providers_app_oidc_client_endpoints`,
//! `..._eddsa`, `..._crv` and `..._bc`).

use std::collections::BTreeMap;
use std::sync::Mutex;

#[path = "app_oidc_bc.rs"]
mod bc;

use serde_json::Value;

use super::app_callbacks::{WithContentType, jackson_long, jackson_string, no_content, sorted};
use super::testsuite::{admits, not_acceptable};
use super::timeoffset::{json, uncaught};
use crate::crypto::{self, RsaKey, der, ec};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{BindError, Json};
use crate::oidc::jose::jackson_text;
use crate::realm::Realm;

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
const JSON_TYPE: &str = "application/json;charset=UTF-8";
const JWT: &str = "application/jwt";
const NPE: &str = "java.lang.NullPointerException";
/// `TestingOIDCEndpointsApplicationResource.ChannelRequestDummyKey`.
const DUMMY_KEY: &str = "channel_request_dummy_key";
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

enum Pair {
    Rsa(RsaKey),
    Ec(ec::EcKey),
    Okp(OkpKey),
    /// Another JDK generator's key under `jwaAlgorithm=EdDSA` (`keyType` OKP).
    Jdk(JdkKey),
    /// A BouncyCastle generator's key under `jwaAlgorithm=EdDSA` (`keyType` OKP).
    Bc(bc::BcKey),
}

/// An EdDSA key pair (`KeyUtils.generateEddsaKeyPair`): the RFC 8032 private key (seed) and the encoded public point.
struct OkpKey {
    /// `Ed25519` or `Ed448`: `EdECPublicKey.getParams().getName()`.
    curve: &'static str,
    seed: Vec<u8>,
    public: Vec<u8>,
}

/// id-Ed25519 (1.3.101.112) and id-Ed448 (1.3.101.113), RFC 8410.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];

impl OkpKey {
    /// `KeyPairGenerator.getInstance(curve)` (names are case-insensitive; `EdDSA` is Ed25519); `None` for any name
    /// that is not an EdDSA generator.
    fn generate(curve: &str) -> Option<Self> {
        let curve = ed_name(curve)?;
        if curve != "Ed448" {
            let seed = crypto::random_bytes(32);
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).ok()?;
            let public = ring::signature::KeyPair::public_key(&pair)
                .as_ref()
                .to_vec();
            Some(Self {
                curve: "Ed25519",
                seed,
                public,
            })
        } else {
            let key = ed448_signing_key(&crypto::random_bytes(57))?;
            Some(Self {
                curve: "Ed448",
                seed: key.to_bytes().to_vec(),
                public: key.verifying_key().to_bytes().to_vec(),
            })
        }
    }

    fn oid(&self) -> &'static [u8] {
        if self.curve == "Ed448" {
            OID_ED448
        } else {
            OID_ED25519
        }
    }

    /// SubjectPublicKeyInfo: the algorithm without parameters, the point as the BIT STRING.
    fn spki_der(&self) -> Vec<u8> {
        let mut bits = vec![0];
        bits.extend_from_slice(&self.public);
        der::sequence(&[
            der::sequence(&[der::oid(self.oid())]),
            der::tlv(0x03, &bits),
        ])
    }

    /// SunEC's PKCS#8 v1 (`OneAsymmetricKey` without the public key): the seed as an OCTET STRING in the OCTET STRING.
    fn pkcs8_der(&self) -> Vec<u8> {
        der::sequence(&[
            der::tlv(0x02, &[0]),
            der::sequence(&[der::oid(self.oid())]),
            der::tlv(0x04, &der::tlv(0x04, &self.seed)),
        ])
    }

    /// `Signature.getInstance("Ed25519" | "Ed448").sign`: pure EdDSA (RFC 8032), no context.
    fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.curve == "Ed448" {
            Some(
                ed448_signing_key(&self.seed)?
                    .sign_raw(data)
                    .to_bytes()
                    .to_vec(),
            )
        } else {
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&self.seed).ok()?;
            Some(pair.sign(data).as_ref().to_vec())
        }
    }
}

fn ed448_signing_key(seed: &[u8]) -> Option<ed448_goldilocks_plus::SigningKey> {
    let mut secret = ed448_goldilocks_plus::SecretKey::default();
    if seed.len() != secret.len() {
        return None;
    }
    secret.copy_from_slice(seed);
    Some(ed448_goldilocks_plus::SigningKey::from_bytes(&secret))
}

/// SunEC's EdDSA `KeyPairGenerator` and `Signature` names (case-insensitive, OIDs with or without `OID.`): `EdDSA`
/// (either curve as a signature, Ed25519 as a generator), `Ed25519` or `Ed448`.
fn ed_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let bare = lower.strip_prefix("oid.").unwrap_or(&lower);
    match (lower.as_str(), bare) {
        ("eddsa", _) => Some("EdDSA"),
        ("ed25519", _) | (_, "1.3.101.112") => Some("Ed25519"),
        ("ed448", _) | (_, "1.3.101.113") => Some("Ed448"),
        _ => None,
    }
}

/// The other JDK key pair generators (SunEC, SunRsaSign, SUN, SunJCE), which come before BouncyCastle's provider.
#[derive(Clone, Copy, Debug, PartialEq)]
enum JdkGenerator {
    X25519,
    X448,
    Rsa,
    RsaPss,
    Ec,
    Dsa,
    Dh,
}

impl JdkGenerator {
    /// `KeyPairGenerator.getInstance(name)`: the names and aliases the oracle accepts (case-insensitive; only some
    /// OID aliases also take the `OID.` prefix).
    fn named(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "xdh" | "x25519" | "1.3.101.110" | "oid.1.3.101.110" => Self::X25519,
            "x448" | "1.3.101.111" | "oid.1.3.101.111" => Self::X448,
            "rsa" | "1.2.840.113549.1.1.1" => Self::Rsa,
            "rsassa-pss" | "pss" | "1.2.840.113549.1.1.10" | "oid.1.2.840.113549.1.1.10" => {
                Self::RsaPss
            }
            "ec" | "ellipticcurve" | "1.2.840.10045.2.1" | "oid.1.2.840.10045.2.1" => Self::Ec,
            "dsa" | "1.2.840.10040.4.1" | "oid.1.2.840.10040.4.1" | "1.3.14.3.2.12" => Self::Dsa,
            "diffiehellman" | "dh" | "1.2.840.113549.1.3.1" | "oid.1.2.840.113549.1.3.1" => {
                Self::Dh
            }
            _ => return None,
        })
    }
}

/// id-X25519 (1.3.101.110), id-X448 (1.3.101.111), RFC 8410.
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_X448: &[u8] = &[0x2b, 0x65, 0x6f];
/// id-RSASSA-PSS (1.2.840.113549.1.1.10).
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// id-dsa (1.2.840.10040.4.1).
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
/// dhKeyAgreement (1.2.840.113549.1.3.1), PKCS #3.
const OID_DH: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01];

/// SUN's precomputed 2048-bit DSA parameters (`ParameterCache`, subprime 224 bits), the default size.
const DSA_P: &str = "8f7935d9b9aae9bfabed887acf4951b6f32ec59e3baf3718e8eac4961f3efd3606e74351a9c4183339b809e7c2ae1c539ba7475b85d011adb8b47987754984695cac0e8f14b3360828a22ffa27110a3d62a993453409a0fe696c4658f84bdd20819c3709a01057b195adcd00233dba5484b6291f9d648ef883448677979cec04b434a6ac2e75e9985de23db0292fc1118c9ffa9d8181e7338db792b730d7b9e349592f68099872153915ea3d6b8b4653c633458f803b32a4c2e0f27290256e4e3f8a3b0838a1c450e4e18c1a29a37ddf5ea143de4b66ff04903ed5cf1623e158d487c608e97f211cd81dca23cb6e380765f822e342be484c05763939601cd667";
const DSA_Q: &str = "baf696a68578f7dfdee7fa67c977c785ef32b233bae580c0bcd5695d";
const DSA_G: &str = "16a65c58204850704e7502a39757040d34da3a3478c154d4e4a5c02d242ee04f96e61e4bd0904abdac8f37eeb1e09f3182d23c9043cb642f88004160edf9ca09b32076a79c32a627f2473e91879ba2c4e744bd2081544cb55b802c368d1fa83ed489e94e0fa0688e32428a5c78c478c68d0527b71c9a3abb0b0be12c44689639e7d3ce74db101a65aa2b87f64c6826db3ec72f4b5599834bb4edb02f7c90e9a496d3a55d535bebfc45d4f619f63f3dedbb873925c2f224e07731296da887ec1e4748f87efb5fdeb75484316b2232dee553ddaf02112b0d1f02da30973224fe27aeda8b9d4b2922d9ba8be39ed9e103a63c52810bc688b7e2ed4316e1ef17dbde";
/// SunJCE's default 3072-bit Diffie-Hellman group: RFC 3526's MODP group 15, generator 2, a 256-bit private value.
const DH_P: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff";
const DH_PRIVATE_BITS: usize = 256;

fn big(hex_digits: &str) -> num_bigint_dig::BigUint {
    num_bigint_dig::BigUint::parse_bytes(hex_digits.as_bytes(), 16).expect("hex constant")
}

fn big_der(n: &num_bigint_dig::BigUint) -> Vec<u8> {
    der::integer_unsigned(&n.to_bytes_be())
}

/// A key from [`JdkGenerator`] as the test app holds it: `keyType` OKP, so only its encodings and, for `RSA` and
/// `DSA`, a signature through `Signature.getInstance(crv)` are reachable.
struct JdkKey {
    /// `PemUtils.encodeKey(private)`: BouncyCastle's PEM object (PKCS#1 for RSA, OpenSSL's `DSAPrivateKey` for DSA,
    /// the inner `ECPrivateKey` for EC, PKCS#8 for the others).
    pem: Vec<u8>,
    /// `getEncoded()`: PKCS#8.
    pkcs8: Vec<u8>,
    /// SubjectPublicKeyInfo.
    spki: Vec<u8>,
    /// The public key's class, which `JWKBuilder.okp` fails to cast to `EdECPublicKey`.
    class: &'static str,
    signer: JdkSigner,
}

enum JdkSigner {
    /// BouncyCastle's `Signature` `RSA` (`NONEwithRSA`): PKCS #1 v1.5 over the raw data.
    Rsa(Box<rsa::PrivateKey>),
    /// SUN's `DSA` (`SHA1withDSA`), the private value `x`.
    Dsa(num_bigint_dig::BigUint),
    None,
}

/// `X25519(k, 9)` / `X448(k, 5)` (RFC 7748) of SunEC's private key, its random bytes as they are stored.
fn xdh_public(generator: JdkGenerator, k: &[u8]) -> Vec<u8> {
    if generator == JdkGenerator::X25519 {
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(k);
        x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec()
    } else {
        let mut scalar = [0u8; 56];
        scalar.copy_from_slice(k);
        ed448_goldilocks_plus::x448::x448(scalar, ed448_goldilocks_plus::x448::X448_BASEPOINT_BYTES)
            .to_vec()
    }
}

impl JdkKey {
    fn generate(name: &str) -> Option<Self> {
        let generator = JdkGenerator::named(name)?;
        Some(match generator {
            JdkGenerator::X25519 | JdkGenerator::X448 => {
                let (oid, len) = if generator == JdkGenerator::X25519 {
                    (OID_X25519, 32)
                } else {
                    (OID_X448, 56)
                };
                let k = crypto::random_bytes(len);
                let algorithm = der::sequence(&[der::oid(oid)]);
                let pkcs8 = der::sequence(&[
                    der::tlv(0x02, &[0]),
                    algorithm.clone(),
                    der::tlv(0x04, &der::tlv(0x04, &k)),
                ]);
                Self {
                    pem: pkcs8.clone(),
                    pkcs8,
                    spki: der::sequence(&[algorithm, der::bit_string(&xdh_public(generator, &k))]),
                    class: "sun.security.ec.XDHPublicKeyImpl",
                    signer: JdkSigner::None,
                }
            }
            JdkGenerator::Rsa | JdkGenerator::RsaPss => {
                // SunRsaSign's default size, 3072 bits.
                let key = RsaKey::generate(3072).ok()?;
                let pkcs1 = crypto::b64_decode(&key.stored_private_key())?;
                let class = "sun.security.rsa.RSAPublicKeyImpl";
                if generator == JdkGenerator::Rsa {
                    use rsa::pkcs1::DecodeRsaPrivateKey;
                    Self {
                        pkcs8: rsa_pkcs8(&pkcs1),
                        signer: JdkSigner::Rsa(Box::new(
                            rsa::PrivateKey::from_pkcs1_der(&pkcs1).ok()?,
                        )),
                        pem: pkcs1,
                        spki: key.spki_der(),
                        class,
                    }
                } else {
                    // RSASSA-PSS without parameters, in both encodings.
                    let algorithm = der::sequence(&[der::oid(OID_RSASSA_PSS)]);
                    let public = der::sequence(&[
                        der::integer_unsigned(&key.modulus()),
                        der::integer_unsigned(&key.exponent()),
                    ]);
                    let pkcs8 = der::sequence(&[
                        der::tlv(0x02, &[0]),
                        algorithm.clone(),
                        der::tlv(0x04, &pkcs1),
                    ]);
                    Self {
                        pem: pkcs8.clone(),
                        pkcs8,
                        spki: der::sequence(&[algorithm, der::bit_string(&public)]),
                        class,
                        signer: JdkSigner::None,
                    }
                }
            }
            JdkGenerator::Ec => {
                // SunEC's default size, 384 bits: secp384r1.
                let key = ec::EcKey::generate(ec::Curve::named("P-384")?);
                let pkcs8 = key.pkcs8_der();
                Self {
                    pem: inner_private_key(&pkcs8),
                    pkcs8,
                    spki: key.spki_der(),
                    class: "sun.security.ec.ECPublicKeyImpl",
                    signer: JdkSigner::None,
                }
            }
            JdkGenerator::Dsa => {
                use num_bigint_dig::RandBigInt;
                let (p, q, g) = (big(DSA_P), big(DSA_Q), big(DSA_G));
                // `DSAKeyPairGenerator.generateX`: uniform in [1, q - 1].
                let one = num_bigint_dig::BigUint::from(1u8);
                let x = rand::rngs::OsRng.gen_biguint_range(&one, &q);
                let y = g.modpow(&x, &p);
                let params = der::sequence(&[big_der(&p), big_der(&q), big_der(&g)]);
                let algorithm = der::sequence(&[der::oid(OID_DSA), params]);
                Self {
                    pem: der::sequence(&[
                        der::tlv(0x02, &[0]),
                        big_der(&p),
                        big_der(&q),
                        big_der(&g),
                        big_der(&y),
                        big_der(&x),
                    ]),
                    pkcs8: der::sequence(&[
                        der::tlv(0x02, &[0]),
                        algorithm.clone(),
                        der::tlv(0x04, &big_der(&x)),
                    ]),
                    spki: der::sequence(&[algorithm, der::bit_string(&big_der(&y))]),
                    class: "sun.security.provider.DSAPublicKeyImpl",
                    signer: JdkSigner::Dsa(x),
                }
            }
            JdkGenerator::Dh => {
                let p = big(DH_P);
                let g = num_bigint_dig::BigUint::from(2u8);
                // `DHKeyPairGenerator`: a private value of exactly `l` bits.
                let mut bytes = crypto::random_bytes(DH_PRIVATE_BITS / 8);
                bytes[0] |= 0x80;
                let x = num_bigint_dig::BigUint::from_bytes_be(&bytes);
                let y = g.modpow(&x, &p);
                let l = num_bigint_dig::BigUint::from(DH_PRIVATE_BITS);
                let params = der::sequence(&[big_der(&p), big_der(&g), big_der(&l)]);
                let algorithm = der::sequence(&[der::oid(OID_DH), params]);
                let pkcs8 = der::sequence(&[
                    der::tlv(0x02, &[0]),
                    algorithm.clone(),
                    der::tlv(0x04, &big_der(&x)),
                ]);
                Self {
                    pem: pkcs8.clone(),
                    pkcs8,
                    spki: der::sequence(&[algorithm, der::bit_string(&big_der(&y))]),
                    class: "com.sun.crypto.provider.DHPublicKey",
                    signer: JdkSigner::None,
                }
            }
        })
    }

    /// `ServerEdDSASignatureSignerContext.sign`: `Signature.getInstance(curve)` initialised with this private key.
    /// `Err` is the exception Keycloak's error handler reports.
    fn sign(&self, curve: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let failed = |cause: &str| {
            format!(
                "java.lang.RuntimeException: org.keycloak.crypto.SignatureException: Signing failed: {cause}"
            )
        };
        let lower = curve.to_ascii_lowercase();
        match (lower.as_str(), &self.signer) {
            ("rsa", JdkSigner::Rsa(key)) => key
                .sign(rsa::Pkcs1v15Sign::new_unprefixed(), data)
                .map_err(|e| failed(&e.to_string())),
            ("dsa" | "1.2.840.10040.4.1", JdkSigner::Dsa(x)) => Ok(dsa_sha1_sign(
                &big(DSA_P),
                &big(DSA_Q),
                &big(DSA_G),
                x,
                data,
            )),
            ("rsa" | "dsa" | "1.2.840.10040.4.1", _) => {
                Err(failed("java.security.InvalidKeyException"))
            }
            ("rsassa-pss" | "pss" | "1.2.840.113549.1.1.10" | "oid.1.2.840.113549.1.1.10", _) => {
                Err(failed(
                    "java.security.SignatureException: Parameters required for RSASSA-PSS signatures",
                ))
            }
            _ if ed_name(curve).is_some() => Err(failed("java.security.InvalidKeyException")),
            _ => Err(failed(&format!(
                "java.security.NoSuchAlgorithmException: {curve} Signature not available"
            ))),
        }
    }
}

/// A PKCS#1 `RSAPrivateKey` as SunRsaSign's PKCS#8 (`rsaEncryption` with NULL parameters).
fn rsa_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    der::sequence(&[
        der::tlv(0x02, &[0]),
        der::sequence(&[der::oid(OID_RSA_ENCRYPTION), der::null()]),
        der::tlv(0x04, pkcs1),
    ])
}

/// `SHA1withDSA`: `(r, s)` as a DER SEQUENCE, a random `k` per signature.
fn dsa_sha1_sign(
    p: &num_bigint_dig::BigUint,
    q: &num_bigint_dig::BigUint,
    g: &num_bigint_dig::BigUint,
    x: &num_bigint_dig::BigUint,
    data: &[u8],
) -> Vec<u8> {
    use num_bigint_dig::{ModInverse, RandBigInt};
    use sha1::Digest;
    // The 160-bit digest is not longer than q, so it is used whole.
    let h = num_bigint_dig::BigUint::from_bytes_be(&sha1::Sha1::digest(data));
    let one = num_bigint_dig::BigUint::from(1u8);
    loop {
        let k = rand::rngs::OsRng.gen_biguint_range(&one, q);
        let r = g.modpow(&k, p) % q;
        let Some(k_inv) = (&k).mod_inverse(q).and_then(|v| v.to_biguint()) else {
            continue;
        };
        let s = (k_inv * ((&h + x * &r) % q)) % q;
        if r != num_bigint_dig::BigUint::from(0u8) && s != num_bigint_dig::BigUint::from(0u8) {
            return der::sequence(&[big_der(&r), big_der(&s)]);
        }
    }
}

/// `TestApplicationResourceProviderFactory.OIDCKeyData`.
struct KeyData {
    pair: Pair,
    /// `keyAlgorithm`: the JWA name, `None` when not advertised.
    algorithm: Option<String>,
    encryption: bool,
    kid: Option<String>,
    /// `curve`: the `crv` parameter as given (the EdDSA signer's `Signature` name).
    curve: Option<String>,
}

impl KeyData {
    fn spki(&self) -> Vec<u8> {
        match &self.pair {
            Pair::Rsa(k) => k.spki_der(),
            Pair::Ec(k) => k.spki_der(),
            Pair::Okp(k) => k.spki_der(),
            Pair::Jdk(k) => k.spki.clone(),
            Pair::Bc(k) => k.spki.clone(),
        }
    }

    /// `PemUtils.encodeKey(private)`: BouncyCastle's PEM object of the key, its base64 on one line.
    fn private_pem(&self) -> String {
        match &self.pair {
            Pair::Rsa(k) => k.stored_private_key(),
            Pair::Ec(k) => crypto::b64(&inner_private_key(&k.pkcs8_der())),
            // Neither RSA, DSA nor EC: BouncyCastle's `PRIVATE KEY`, the PKCS#8 encoding.
            Pair::Okp(k) => crypto::b64(&k.pkcs8_der()),
            Pair::Jdk(k) => crypto::b64(&k.pem),
            Pair::Bc(k) => crypto::b64(&k.pem()),
        }
    }

    /// `PrivateKey.getEncoded()`: PKCS#8.
    fn private_pkcs8(&self) -> Vec<u8> {
        match &self.pair {
            Pair::Rsa(k) => {
                rsa_pkcs8(&crypto::b64_decode(&k.stored_private_key()).unwrap_or_default())
            }
            Pair::Ec(k) => k.pkcs8_der(),
            Pair::Okp(k) => k.pkcs8_der(),
            Pair::Jdk(k) => k.pkcs8.clone(),
            Pair::Bc(k) => k.pkcs8(),
        }
    }

    /// `JWKBuilder.create().algorithm(alg).kid(kid).rsa(public, use)` / `.ec(public)` / `.okp(public)`; `Err` is the
    /// `ClassCastException` of `.okp` on a key that is not an `EdECPublicKey`.
    fn jwk(&self) -> Result<String, String> {
        let class = match &self.pair {
            Pair::Jdk(k) => Some(k.class),
            Pair::Bc(k) => Some(k.class),
            _ => None,
        };
        if let Some(class) = class {
            return Err(format!(
                "java.lang.ClassCastException: class {class} cannot be cast to class java.security.interfaces.EdECPublicKey"
            ));
        }
        let kid = self
            .kid
            .clone()
            .unwrap_or_else(|| crypto::key_id(&self.spki()));
        let mut fields = vec![format!(r#""kid":{}"#, json_string(&kid))];
        let (kty, key_use) = match &self.pair {
            Pair::Rsa(_) => ("RSA", if self.encryption { "enc" } else { "sig" }),
            Pair::Ec(_) => ("EC", "sig"),
            Pair::Okp(_) | Pair::Jdk(_) | Pair::Bc(_) => ("OKP", "sig"),
        };
        fields.push(format!(r#""kty":"{kty}""#));
        if let Some(alg) = &self.algorithm {
            fields.push(format!(r#""alg":{}"#, json_string(alg)));
        }
        fields.push(format!(r#""use":"{key_use}""#));
        match &self.pair {
            Pair::Rsa(k) => {
                fields.push(format!(r#""n":"{}""#, crypto::b64url(&k.modulus())));
                fields.push(format!(r#""e":"{}""#, crypto::b64url(&k.exponent())));
            }
            Pair::Ec(k) => {
                let (crv, x, y) = crate::realm::keys::ec_jwk_point(k);
                fields.push(format!(r#""crv":"{crv}""#));
                fields.push(format!(r#""x":"{x}""#));
                fields.push(format!(r#""y":"{y}""#));
            }
            Pair::Okp(k) => {
                fields.push(format!(r#""crv":"{}""#, k.curve));
                fields.push(format!(r#""x":"{}""#, crypto::b64url(&k.public)));
            }
            Pair::Jdk(_) | Pair::Bc(_) => {}
        }
        Ok(format!("{{{}}}", fields.join(",")))
    }
}

/// The `ECPrivateKey` inside SunEC's PKCS#8 (`PrivateKeyInfo.parsePrivateKey()`).
fn inner_private_key(pkcs8: &[u8]) -> Vec<u8> {
    let inner = || {
        let body = der::Reader::new(pkcs8).sequence()?;
        let mut fields = der::Reader::new(body);
        fields.read()?;
        fields.read()?;
        let (tag, _, octets) = fields.read()?;
        (tag == 0x04).then(|| octets.to_vec())
    };
    inner().unwrap_or_default()
}

/// The factory's `OIDCClientData` and its three maps.
struct State {
    keys: Vec<KeyData>,
    oidc_request: Option<String>,
    sector_identifier_redirect_uris: Option<Vec<String>>,
    /// Binding message to `TestAuthenticationChannelRequest` JSON.
    channels: BTreeMap<String, String>,
    /// Client notification token to `ClientNotificationEndpointRequest` JSON.
    notifications: BTreeMap<String, String>,
    /// Intent id to client id.
    intents: BTreeMap<String, String>,
}

static STATE: Mutex<State> = Mutex::new(State {
    keys: Vec::new(),
    oidc_request: None,
    sector_identifier_redirect_uris: None,
    channels: BTreeMap::new(),
    notifications: BTreeMap::new(),
    intents: BTreeMap::new(),
});

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

const GETS: &[&str] = &[
    "generate-keys",
    "get-keys-as-pem",
    "get-keys-as-base64",
    "get-jwks",
    "set-oidc-request",
    "register-oidc-request",
    "register-oidc-request-symmetric-sig",
    "get-oidc-request",
    "set-sector-identifier-redirect-uris",
    "get-sector-identifier-redirect-uris",
    "get-authentication-channel",
    "get-pushed-ciba-client-notification",
    "bind-intent-with-client",
];
const POSTS: &[&str] = &[
    "request-authentication-channel",
    "push-ciba-client-notification",
    "check-intent-client-bound",
];

/// `app/oidc-client-endpoints[/{rest}]`.
pub fn handle(request: &Request, realm: &Realm, rest: &str) -> Response {
    if request.method == "OPTIONS" {
        return crate::admin::automatic_options(request, Some(realm), "HEAD, POST, GET, OPTIONS");
    }
    let name = crate::realm::http::percent_decode(rest);
    let method = request.method.as_str();
    let known = match method {
        "GET" | "HEAD" => GETS.contains(&name.as_str()),
        "POST" => POSTS.contains(&name.as_str()),
        _ => false,
    };
    if !known || name.contains('/') {
        return match method {
            _ if name.is_empty() || name.contains('/') => json(Some(realm), 404, NOT_FOUND),
            "GET" | "POST" | "HEAD" => json(Some(realm), 404, NOT_FOUND),
            _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
        };
    }
    let produces = match name.as_str() {
        "set-oidc-request"
        | "register-oidc-request"
        | "register-oidc-request-symmetric-sig"
        | "get-oidc-request" => JWT,
        _ => "application/json",
    };
    if !admits(request, produces) {
        return not_acceptable(request, realm);
    }
    if method == "POST" && !consumes_json(request) {
        return json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type");
    }
    let q = |n: &str| crate::admin::realms::query_param(request, n);
    match name.as_str() {
        "generate-keys" => generate_keys(request, realm),
        "get-keys-as-pem" => keys_answer(request, realm, false, false),
        "get-keys-as-base64" => keys_answer(request, realm, true, false),
        "get-jwks" => {
            let keys: Result<Vec<String>, String> = state().keys.iter().map(KeyData::jwk).collect();
            let keys = match keys {
                Ok(keys) => keys,
                Err(exception) => return uncaught(realm, &exception),
            };
            ok(
                request,
                realm,
                &format!(r#"{{"keys":[{}]}}"#, keys.join(",")),
                true,
            )
        }
        "set-oidc-request" => {
            // The map is built before the algorithm is looked at: `Integer.parseInt(maxAge)` fails first.
            let max_age = match q("maxAge") {
                Some(m) => match java_parse_int(&m) {
                    Some(n) => Some(n),
                    None => {
                        return uncaught(
                            realm,
                            &format!("java.lang.NumberFormatException: For input string: \"{m}\""),
                        );
                    }
                },
                None => None,
            };
            // A `HashMap`'s iteration order of these five names.
            let mut members: Vec<(String, String)> = Vec::new();
            if let Some(m) = max_age {
                members.push(("max_age".into(), m.to_string()));
            }
            members.push(("response_type".into(), json_string("code")));
            members.push(("redirect_uri".into(), json_opt(q("redirectUri"))));
            if let Some(s) = q("state") {
                members.push(("state".into(), json_string(&s)));
            }
            members.push(("client_id".into(), json_opt(q("clientId"))));
            store_request(request, realm, &object(&members), q("jwaAlgorithm"))
        }
        "register-oidc-request" => match request_object(realm, q("requestObject")) {
            Ok(content) => store_request(request, realm, &content, q("jwaAlgorithm")),
            Err(r) => r,
        },
        "register-oidc-request-symmetric-sig" => match request_object(realm, q("requestObject")) {
            Ok(content) => store_symmetric(
                request,
                realm,
                &content,
                q("jwaAlgorithm"),
                q("clientSecret"),
            ),
            Err(r) => r,
        },
        "get-oidc-request" => match state().oidc_request.clone() {
            Some(jws) => {
                let r = Response::new(200)
                    .header("content-length", jws.len().to_string())
                    .header("Cache-Control", "no-cache")
                    .header("Content-Type", JWT);
                sorted(
                    crate::admin::security_headers_by_media_type(r, request, Some(realm)).body(jws),
                )
            }
            None => no_cache(no_content(request, realm)),
        },
        "set-sector-identifier-redirect-uris" => {
            state().sector_identifier_redirect_uris = Some(query_values(request, "redirectUris"));
            no_content(request, realm)
        }
        "get-sector-identifier-redirect-uris" => {
            match state().sector_identifier_redirect_uris.clone() {
                Some(uris) => {
                    let items: Vec<String> = uris.iter().map(|u| json_string(u)).collect();
                    ok(request, realm, &format!("[{}]", items.join(",")), false)
                }
                None => no_content(request, realm),
            }
        }
        "get-authentication-channel" => {
            let key = q("bindingMessage").unwrap_or_else(|| DUMMY_KEY.to_owned());
            match state().channels.get(&key).cloned() {
                Some(body) => ok(request, realm, &body, true),
                None => no_cache(no_content(request, realm)),
            }
        }
        "get-pushed-ciba-client-notification" => {
            let Some(token) = q("clientNotificationToken") else {
                return uncaught(realm, NPE);
            };
            let body = state()
                .notifications
                .remove(&token)
                .unwrap_or_else(|| "{}".to_owned());
            ok(request, realm, &body, true)
        }
        "bind-intent-with-client" => {
            let (Some(intent), Some(client)) = (q("intentId"), q("clientId")) else {
                return uncaught(realm, NPE);
            };
            state().intents.insert(intent, client);
            no_cache(no_content(request, realm))
        }
        "request-authentication-channel" => authentication_channel(request, realm),
        "push-ciba-client-notification" => client_notification(request, realm),
        _ => check_intent(request, realm),
    }
}

/// `@Consumes(APPLICATION_JSON)`: no content type, or `application/json` with any parameters.
fn consumes_json(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    })
}

/// Every value of a repeated query parameter (`@QueryParam List<String>`), decoded.
fn query_values(request: &Request, name: &str) -> Vec<String> {
    let Some((_, query)) = request.target.split_once('?') else {
        return Vec::new();
    };
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::realm::http::percent_decode(k) == name)
                .then(|| crate::realm::http::percent_decode(&v.replace('+', " ")))
        })
        .collect()
}

/// `Integer.parseInt`.
fn java_parse_int(s: &str) -> Option<i32> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn json_opt(v: Option<String>) -> String {
    v.map_or_else(|| "null".to_owned(), |s| json_string(&s))
}

/// Members already written as JSON values, `null` ones left out (`JsonInclude.NON_NULL`).
fn object(members: &[(String, String)]) -> String {
    let body: Vec<String> = members
        .iter()
        .filter(|(_, v)| v != "null")
        .map(|(k, v)| format!("{}:{v}", json_string(k)))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// Quarkus REST's `output-buffer-size`: a larger entity is streamed chunked.
const OUTPUT_BUFFER_SIZE: usize = 8191;

/// A 200 JSON entity, `Cache-Control: no-cache` for `@NoCache` methods; chunked past the output buffer (the
/// ML-DSA-87 keys).
fn ok(request: &Request, realm: &Realm, body: &str, no_cache: bool) -> Response {
    let chunked = body.len() > OUTPUT_BUFFER_SIZE;
    let mut r = Response::new(200);
    if !chunked {
        r = r.header("content-length", body.len().to_string());
    }
    if no_cache {
        r = r.header("Cache-Control", "no-cache");
    }
    let r = r.header("Content-Type", JSON_TYPE);
    let entity = if chunked {
        chunk(body.as_bytes())
    } else {
        body.as_bytes().to_vec()
    };
    let mut r =
        sorted(crate::admin::security_headers_by_media_type(r, request, Some(realm)).body(entity))
            .with_content_type(JSON_TYPE);
    if chunked {
        r.headers
            .insert(0, ("transfer-encoding", "chunked".to_owned()));
    }
    r
}

/// The chunked transfer coding of `body`, one chunk per output buffer.
fn chunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    for c in body.chunks(OUTPUT_BUFFER_SIZE) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn no_cache(r: Response) -> Response {
    sorted(r.header("Cache-Control", "no-cache"))
}

/// `BadRequestException(message)`.
fn bad_request(realm: &Realm, message: &str) -> Response {
    json(
        Some(realm),
        400,
        &format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

fn generate_keys(request: &Request, realm: &Realm) -> Response {
    let q = |n: &str| crate::admin::realms::query_param(request, n);
    // JAX-RS `Boolean.valueOf`.
    let flag = |n: &str| q(n).map(|v| v.eq_ignore_ascii_case("true"));
    let algorithm = q("jwaAlgorithm").unwrap_or_else(|| "RS256".to_owned());
    // `crv`, defaulted to `Ed25519` for EdDSA only and kept with the key (`OIDCKeyData.curve`).
    let mut curve = q("crv");
    let (pair, encryption) = match algorithm.as_str() {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            (RsaKey::generate(2048).ok().map(Pair::Rsa), false)
        }
        "RSA1_5" | "RSA-OAEP" | "RSA-OAEP-256" => {
            (RsaKey::generate(2048).ok().map(Pair::Rsa), true)
        }
        "ES256" | "ES384" | "ES512" => {
            let crv = match algorithm.as_str() {
                "ES256" => "P-256",
                "ES384" => "P-384",
                _ => "P-521",
            };
            (
                ec::Curve::named(crv).map(|c| Pair::Ec(ec::EcKey::generate(c))),
                false,
            )
        }
        "EdDSA" => {
            let crv = curve.get_or_insert_with(|| "Ed25519".to_owned());
            // `KeyPairGenerator.getInstance(crv)`: SunEC's EdDSA generators, else another JDK generator's key.
            let pair = OkpKey::generate(crv)
                .map(Pair::Okp)
                .or_else(|| JdkKey::generate(crv).map(Pair::Jdk))
                .or_else(|| bc::BcKey::generate(crv).map(Pair::Bc));
            (pair, false)
        }
        // "Unsupported signature algorithm".
        _ => (None, false),
    };
    let Some(pair) = pair else {
        return bad_request(realm, "Error generating signing keypair");
    };
    let advertise = flag("advertiseJWKAlgorithm").unwrap_or(true);
    let key = KeyData {
        pair,
        algorithm: advertise.then_some(algorithm),
        encryption,
        kid: q("kid"),
        curve,
    };
    {
        let mut s = state();
        if flag("keepExistingKeys") != Some(true) {
            s.keys.clear();
        }
        s.keys.insert(0, key);
    }
    keys_answer(request, realm, false, true)
}

/// `getKeysAsPem` / `getKeysAsBase64` of the first key (a `HashMap`: `privateKey` first).
fn keys_answer(request: &Request, realm: &Realm, base64: bool, no_cache: bool) -> Response {
    let s = state();
    let Some(key) = s.keys.first() else {
        drop(s);
        return uncaught(realm, NPE);
    };
    let (private, public) = if base64 {
        (crypto::b64(&key.private_pkcs8()), crypto::b64(&key.spki()))
    } else {
        (key.private_pem(), crypto::b64(&key.spki()))
    };
    drop(s);
    let body = format!(
        r#"{{"privateKey":{},"publicKey":{}}}"#,
        json_string(&private),
        json_string(&public)
    );
    ok(request, realm, &body, no_cache)
}

/// `isSupportedAlgorithm`.
fn supported(alg: &str) -> bool {
    matches!(
        alg,
        "none"
            | "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "ES512"
            | "EdDSA"
            | "HS256"
            | "HS384"
            | "HS512"
            | "RSA1_5"
            | "RSA-OAEP"
            | "RSA-OAEP-256"
    )
}

/// `new JWSBuilder().jsonContent(content).none()`.
fn unsigned(content: &str) -> String {
    format!(
        "{}.{}.",
        crypto::b64url(br#"{"alg":"none"}"#),
        crypto::b64url(jackson_text(content).as_bytes())
    )
}

/// `new JWSBuilder().kid(kid).jsonContent(content).sign(signer)`.
fn signing_input(alg: &str, kid: &str, content: &str) -> String {
    format!(
        "{}.{}",
        crypto::b64url(
            format!(
                r#"{{"alg":{},"kid" : {}}}"#,
                json_string(alg),
                json_string(kid)
            )
            .as_bytes()
        ),
        crypto::b64url(jackson_text(content).as_bytes())
    )
}

/// `setOidcRequest(oidcRequest, jwaAlgorithm)`: unsigned, or signed with the first key as that key's algorithm.
fn store_request(request: &Request, realm: &Realm, content: &str, alg: Option<String>) -> Response {
    let alg = alg.unwrap_or_default();
    if alg.is_empty() || !supported(&alg) {
        let shown = if alg.is_empty() { "null" } else { &alg };
        return bad_request(realm, &format!("Unknown argument: {shown}"));
    }
    let jws = if alg == "none" {
        unsigned(content)
    } else {
        let s = state();
        let Some(key) = s.keys.first() else {
            drop(s);
            return bad_request(realm, "signing key not set");
        };
        let Some(key_alg) = key.algorithm.clone() else {
            drop(s);
            return uncaught(realm, NPE);
        };
        let kid = key
            .kid
            .clone()
            .unwrap_or_else(|| crypto::key_id(&key.spki()));
        let input = signing_input(&key_alg, &kid, content);
        let mut failure = None;
        let signature = match &key.pair {
            Pair::Rsa(k) => k.sign_jws(&key_alg, input.as_bytes()),
            Pair::Ec(k) if matches!(key_alg.as_str(), "ES256" | "ES384" | "ES512") => {
                crypto::jws_digest(&key_alg, input.as_bytes()).map(|d| k.sign_jws(&d))
            }
            Pair::Ec(_) => None,
            // `ServerEdDSASignatureSignerContext`: `Signature.getInstance(curve)`, which must name an EdDSA
            // signature for the key's own curve (`EdDSA` takes either).
            Pair::Okp(k) if key_alg == "EdDSA" => {
                let curve = key.curve.as_deref().unwrap_or("Ed25519");
                let name = ed_name(curve);
                (name == Some(k.curve) || name == Some("EdDSA"))
                    .then(|| k.sign(input.as_bytes()))
                    .flatten()
            }
            Pair::Okp(_) => None,
            Pair::Jdk(k) if key_alg == "EdDSA" => {
                let curve = key.curve.as_deref().unwrap_or_default();
                k.sign(curve, input.as_bytes())
                    .map_err(|exception| failure = Some(exception))
                    .ok()
            }
            Pair::Jdk(_) => None,
            Pair::Bc(k) if key_alg == "EdDSA" => {
                let curve = key.curve.as_deref().unwrap_or_default();
                k.sign(curve, input.as_bytes())
                    .map_err(|exception| failure = Some(exception))
                    .ok()
            }
            Pair::Bc(_) => None,
        };
        drop(s);
        if let Some(exception) = failure {
            return uncaught(realm, &exception);
        }
        let Some(signature) = signature else {
            return uncaught(
                realm,
                &format!("java.lang.IllegalArgumentException: Unknown algorithm {key_alg}"),
            );
        };
        format!("{input}.{}", crypto::b64url(&signature))
    };
    state().oidc_request = Some(jws);
    no_cache(no_content(request, realm))
}

/// `setOidcRequest(oidcRequest, jwaAlgorithm, clientSecret)`: `none` or `HS*` with the secret's bytes.
fn store_symmetric(
    request: &Request,
    realm: &Realm,
    content: &str,
    alg: Option<String>,
    secret: Option<String>,
) -> Response {
    let alg = alg.unwrap_or_default();
    if alg.is_empty() || !supported(&alg) {
        let shown = if alg.is_empty() { "null" } else { &alg };
        return bad_request(realm, &format!("Unknown argument: {shown}"));
    }
    let jws = if alg == "none" {
        unsigned(content)
    } else {
        if !matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
            return bad_request(realm, &format!("Unknown jwaAlgorithm: {alg}"));
        }
        let Some(secret) = secret else {
            return uncaught(realm, NPE);
        };
        // `KeyUtils.createKeyId(secretKey)`: SHA-256 of the key's bytes.
        let kid = crypto::b64url(&crypto::sha256(secret.as_bytes()));
        let input = signing_input(&alg, &kid, content);
        let signature = match alg.as_str() {
            "HS256" => crate::oidc::jose::hmac_sha256(secret.as_bytes(), input.as_bytes()),
            "HS384" => crate::oidc::jose::hmac_sha384(secret.as_bytes(), input.as_bytes()),
            _ => crate::oidc::jose::hmac_sha512(secret.as_bytes(), input.as_bytes()),
        };
        format!("{input}.{}", crypto::b64url(&signature))
    };
    state().oidc_request = Some(jws);
    no_cache(no_content(request, realm))
}

/// `JsonWebToken`'s and `AuthorizationEndpointRequestObject`'s properties in the order Jackson writes them: the
/// fields its annotations do not rename keep their declaration order, the renamed ones follow, then the other claims.
const REQUEST_OBJECT_FIELDS: &[(&str, Kind)] = &[
    ("exp", Kind::Long),
    ("nbf", Kind::Long),
    ("iat", Kind::Long),
    ("max_age", Kind::Int),
    ("requested_expiry", Kind::Int),
    ("jti", Kind::Str),
    ("iss", Kind::Str),
    ("aud", Kind::Aud),
    ("sub", Kind::Str),
    ("typ", Kind::Str),
    ("azp", Kind::Str),
    ("client_id", Kind::Str),
    ("response_type", Kind::Str),
    ("response_mode", Kind::Str),
    ("redirect_uri", Kind::Str),
    ("state", Kind::Str),
    ("scope", Kind::Str),
    ("login_hint", Kind::Str),
    ("prompt", Kind::Str),
    ("nonce", Kind::Str),
    ("ui_locales", Kind::Str),
    ("acr_values", Kind::Str),
    ("display", Kind::Str),
    ("code_challenge", Kind::Str),
    ("code_challenge_method", Kind::Str),
    ("dpop_jkt", Kind::Str),
    ("kc_idp_hint", Kind::Str),
    ("kc_action", Kind::Str),
    ("client_notification_token", Kind::Str),
    ("login_hint_token", Kind::Str),
    ("id_token_hint", Kind::Str),
    ("user_code", Kind::Str),
    ("binding_message", Kind::Str),
];

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Long,
    Int,
    /// `StringOrArrayDeserializer` / `StringOrArraySerializer`.
    Aud,
}

/// `deserializeOidcRequest`: the base64url JSON read as an `AuthorizationEndpointRequestObject` and written back.
fn request_object(realm: &Realm, encoded: Option<String>) -> Result<String, Response> {
    let Some(encoded) = encoded else {
        return Err(uncaught(realm, NPE));
    };
    let Some(bytes) = crypto::b64url_decode(encoded.trim_end_matches('=')) else {
        return Err(uncaught(
            realm,
            "java.lang.IllegalArgumentException: Illegal base64 character",
        ));
    };
    let failed = |cause: &str| {
        bad_request(
            realm,
            &format!("deserialize request object failed : {cause}"),
        )
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(Json::Object(members)) = crate::json::parse(&text) else {
        return Err(failed("Cannot deserialize the request object"));
    };
    let mut known: Vec<(String, String)> = Vec::new();
    let mut other: Vec<(String, String)> = Vec::new();
    for (name, value) in &members {
        let Some((_, kind)) = REQUEST_OBJECT_FIELDS.iter().find(|(n, _)| n == name) else {
            other.retain(|(n, _)| n != name);
            other.push((name.clone(), value.to_text()));
            continue;
        };
        let v = value.value();
        let written = match kind {
            Kind::Str => {
                jackson_string(name, &v).map(|s| s.map_or("null".to_owned(), |s| json_string(&s)))
            }
            Kind::Long => {
                jackson_long(name, &v).map(|n| n.map_or("null".to_owned(), |n| n.to_string()))
            }
            Kind::Int => jackson_long(name, &v).and_then(|n| match n {
                Some(n) if i32::try_from(n).is_err() => {
                    Err(format!("`{name}` out of range of int"))
                }
                n => Ok(n.map_or("null".to_owned(), |n| n.to_string())),
            }),
            Kind::Aud => match &v {
                Value::Null => Ok("null".to_owned()),
                Value::Array(items) => items
                    .iter()
                    .map(|i| {
                        jackson_string(name, i)
                            .map(|s| s.map_or("null".to_owned(), |s| json_string(&s)))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(|items| {
                        if items.len() == 1 {
                            items[0].clone()
                        } else {
                            format!("[{}]", items.join(","))
                        }
                    }),
                other => jackson_string(name, other)
                    .map(|s| s.map_or("null".to_owned(), |s| json_string(&s))),
            },
        };
        let written = written.map_err(|cause| failed(&cause))?;
        known.retain(|(n, _)| n != name);
        known.push((name.clone(), written));
    }
    let mut out: Vec<(String, String)> = REQUEST_OBJECT_FIELDS
        .iter()
        .filter_map(|(n, _)| known.iter().find(|(k, _)| k == n).cloned())
        .collect();
    out.extend(other);
    Ok(object(&out))
}

/// The bearer token of `Authorization` (`AppAuthManager.extractAuthorizationHeaderToken`).
fn bearer(request: &Request) -> Option<String> {
    let header = request.header("Authorization")?;
    let mut words = header.split_whitespace();
    let (scheme, token) = (words.next()?, words.next()?);
    (words.next().is_none() && (scheme.eq_ignore_ascii_case("bearer") || scheme == "DPoP"))
        .then(|| token.to_owned())
}

/// A JSON body bound by `check`; the binding failure's answer otherwise (`None` for no content or `null`).
fn bind(
    request: &Request,
    realm: &Realm,
    class: &str,
    check: impl Fn(&str, &Json) -> Option<bool>,
) -> Result<Option<Vec<(String, Json)>>, Response> {
    match crate::json::bind_object(&request.body, check) {
        Ok(members) => Ok(Some(members)),
        Err(BindError::Null) => Ok(None),
        Err(BindError::Unrecognized {
            field,
            line,
            column,
        }) => Err(bad_request(
            realm,
            &format!(
                "Invalid json representation for {class}. Unrecognized field \"{field}\" at line {line} column {column}."
            ),
        )),
        Err(BindError::Mapping | BindError::Overflow) => Err(json(
            Some(realm),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        )),
        Err(BindError::Syntax) => Err(json(
            Some(realm),
            400,
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#,
        )),
    }
}

fn scalar_string(v: &Json) -> bool {
    matches!(
        v,
        Json::Null | Json::String(_) | Json::Number(_) | Json::Bool(_)
    )
}

/// Jackson's `String` of a bound scalar.
fn text(v: &Json) -> Option<String> {
    match v {
        Json::String(s) | Json::Number(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// `POST request-authentication-channel`: Keycloak's `HttpAuthenticationChannelProvider` asking the test to
/// authenticate the user.
fn authentication_channel(request: &Request, realm: &Realm) -> Response {
    const NAMED: &[&str] = &[
        "binding_message",
        "login_hint",
        "is_consent_required",
        "acr_values",
        "scope",
    ];
    let body = match bind(request, realm, "AuthenticationChannelRequest", |name, v| {
        Some(match name {
            // `Boolean`: true/false, their strings, numbers.
            "is_consent_required" => match v {
                Json::String(s) => matches!(s.as_str(), "true" | "false" | ""),
                other => matches!(other, Json::Null | Json::Bool(_) | Json::Number(_)),
            },
            // The named strings and `@JsonAnySetter setAdditionalParameter(String, String)`.
            _ => scalar_string(v),
        })
    }) {
        Ok(body) => body,
        Err(r) => return r,
    };
    let Some(raw) = bearer(request) else {
        return uncaught(
            realm,
            "java.lang.RuntimeException: Failed to parse bearer token",
        );
    };
    let jti = match crate::oidc::client_jws::Jws::parse(&raw)
        .ok()
        .and_then(|jws| serde_json::from_slice::<Value>(&jws.content).ok())
    {
        Some(Value::Object(claims)) => claims
            .get("jti")
            .and_then(|v| jackson_string("jti", v).ok().flatten()),
        _ => {
            return uncaught(
                realm,
                "java.lang.RuntimeException: Failed to parse bearer token",
            );
        }
    };
    if jti.is_none() {
        return bad_request(realm, "missing parameter : authentication_channel_id");
    }
    let Some(members) = body else {
        return uncaught(realm, NPE);
    };
    let get = |n: &str| members.iter().rev().find(|(k, _)| k == n).map(|(_, v)| v);
    let get_text = |n: &str| get(n).and_then(text);
    if get_text("login_hint").is_none() {
        return bad_request(realm, "missing parameter : login_hint");
    }
    let consent = match get("is_consent_required") {
        Some(Json::Bool(b)) => Some(*b),
        Some(Json::String(s)) if s == "true" => Some(true),
        Some(Json::String(s)) if s == "false" => Some(false),
        Some(Json::Number(n)) => Some(n != "0"),
        _ => None,
    };
    let Some(consent) = consent else {
        return bad_request(realm, "missing parameter : is_consent_required");
    };
    if get_text("scope").is_none() {
        return bad_request(realm, "missing parameter : scope");
    }
    let binding = get_text("binding_message");
    if binding.as_deref() == Some("GODOWN") {
        return bad_request(realm, "intentional error : GODOWN");
    }
    // `AuthenticationChannelRequest` as Jackson writes it: `scope` (not renamed), the renamed fields, then the
    // additional parameters.
    let mut out: Vec<(String, String)> = vec![
        ("scope".into(), json_opt(get_text("scope"))),
        ("binding_message".into(), json_opt(binding.clone())),
        ("login_hint".into(), json_opt(get_text("login_hint"))),
        ("is_consent_required".into(), consent.to_string()),
        ("acr_values".into(), json_opt(get_text("acr_values"))),
    ];
    let mut additional: Vec<(String, String)> = Vec::new();
    for (k, v) in &members {
        if NAMED.contains(&k.as_str()) {
            continue;
        }
        additional.retain(|(n, _)| n != k);
        additional.push((k.clone(), json_opt(text(v))));
    }
    out.extend(additional);
    let stored = format!(
        r#"{{"bearerToken":{},"request":{}}}"#,
        json_string(&raw),
        object(&out)
    );
    state()
        .channels
        .insert(binding.unwrap_or_else(|| DUMMY_KEY.to_owned()), stored);
    let r = crate::admin::security_headers_by_media_type(
        Response::new(201).header("Cache-Control", "no-cache"),
        request,
        Some(realm),
    );
    let mut r = r;
    r.headers.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    r.header("content-length", "0")
}

/// `POST push-ciba-client-notification`: Keycloak's CIBA ping to the client's notification endpoint.
fn client_notification(request: &Request, realm: &Realm) -> Response {
    let body = match bind(
        request,
        realm,
        "ClientNotificationEndpointRequest",
        |name, v| (name == "auth_req_id").then(|| scalar_string(v)),
    ) {
        Ok(body) => body,
        Err(r) => return r,
    };
    let token = bearer(request);
    let (Some(token), Some(members)) = (token, body) else {
        return uncaught(realm, NPE);
    };
    let auth_req_id = members.iter().rev().find_map(|(_, v)| text(v));
    let stored = object(&[("auth_req_id".into(), json_opt(auth_req_id))]);
    let mut s = state();
    if s.notifications.contains_key(&token) {
        drop(s);
        let description = format!(
            "There is already entry for clientNotification {token}. Make sure to cleanup after previous tests."
        );
        return json(
            Some(realm),
            400,
            &format!(
                r#"{{"error":"invalid_request","error_description":{}}}"#,
                json_string(&description)
            ),
        );
    }
    s.notifications.insert(token, stored);
    drop(s);
    no_cache(no_content(request, realm))
}

/// `POST check-intent-client-bound`: the `intent-client-bind-checker` executor's question.
fn check_intent(request: &Request, realm: &Realm) -> Response {
    let body = match bind(request, realm, "IntentBindCheckRequest", |name, v| {
        matches!(name, "intent_id" | "client_id").then(|| scalar_string(v))
    }) {
        Ok(body) => body,
        Err(r) => return r,
    };
    let Some(members) = body else {
        return uncaught(realm, NPE);
    };
    let get = |n: &str| {
        members
            .iter()
            .rev()
            .find(|(k, _)| k == n)
            .and_then(|(_, v)| text(v))
    };
    let Some(intent) = get("intent_id") else {
        return uncaught(realm, NPE);
    };
    let bound = state()
        .intents
        .get(&intent)
        .is_some_and(|c| Some(c) == get("client_id").as_ref());
    ok(request, realm, &format!(r#"{{"is_bound":{bound}}}"#), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_pkcs8_wraps_the_pkcs1_key_and_the_pem_public_key_is_the_jwk() {
        let key = KeyData {
            pair: Pair::Rsa(RsaKey::generate(1024).unwrap()),
            algorithm: Some("RS256".into()),
            encryption: false,
            kid: None,
            curve: None,
        };
        let pkcs8 = key.private_pkcs8();
        assert!(RsaKey::from_pkcs8_der(&pkcs8).is_some());
        let jwk: Value = serde_json::from_str(&key.jwk().unwrap()).unwrap();
        assert_eq!(jwk["kid"], crypto::key_id(&key.spki()));
        assert_eq!(jwk["use"], "sig");
    }

    #[test]
    fn ec_pem_is_the_inner_private_key() {
        let k = ec::EcKey::generate(ec::Curve::named("P-256").unwrap());
        let key = KeyData {
            pair: Pair::Ec(k),
            algorithm: None,
            encryption: false,
            kid: Some("k".into()),
            curve: None,
        };
        let pem = crypto::b64_decode(&key.private_pem()).unwrap();
        assert_eq!(&pem[..7], &[0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20]);
        assert!(!key.jwk().unwrap().contains("\"alg\""));
    }

    #[test]
    fn okp_encodings_are_rfc_8410_and_signatures_verify() {
        for (crv, pkcs8, spki, len) in [
            ("Ed25519", "MC4CAQAwBQYDK2Vw", "MCowBQYDK2VwAyEA", 32),
            ("ed448", "MEcCAQAwBQYDK2Vx", "MEMwBQYDK2VxAzoA", 57),
        ] {
            let k = OkpKey::generate(crv).unwrap();
            assert_eq!(k.public.len(), len);
            assert!(crypto::b64(&k.pkcs8_der()).starts_with(pkcs8));
            assert!(crypto::b64(&k.spki_der()).starts_with(spki));
            let key = KeyData {
                pair: Pair::Okp(k),
                algorithm: Some("EdDSA".into()),
                encryption: false,
                kid: None,
                curve: Some(crv.into()),
            };
            assert_eq!(key.private_pem(), crypto::b64(&key.private_pkcs8()));
            let jwk: Value = serde_json::from_str(&key.jwk().unwrap()).unwrap();
            assert_eq!(jwk["kty"], "OKP");
            assert_eq!(jwk["kid"], crypto::key_id(&key.spki()));
            let Pair::Okp(k) = &key.pair else {
                unreachable!()
            };
            let x = crypto::b64url_decode(jwk["x"].as_str().unwrap()).unwrap();
            let sig = k.sign(b"data").unwrap();
            let curve = jwk["crv"].as_str().unwrap();
            assert_eq!(curve, k.curve);
            let ok = match curve {
                "Ed25519" => ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &x)
                    .verify(b"data", &sig)
                    .is_ok(),
                _ => {
                    let vk = ed448_goldilocks_plus::VerifyingKey::from_bytes(
                        <&[u8; 57]>::try_from(x.as_slice()).unwrap(),
                    )
                    .unwrap();
                    let sig = ed448_goldilocks_plus::Signature::from_slice(&sig).unwrap();
                    vk.verify_raw(&sig, b"data").is_ok()
                }
            };
            assert!(ok, "{curve}");
        }
        assert!(OkpKey::generate("X25519").is_none());
        assert_eq!(OkpKey::generate("oid.1.3.101.113").unwrap().curve, "Ed448");
        assert_eq!(OkpKey::generate("1.3.101.112").unwrap().curve, "Ed25519");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn xdh_public_keys_follow_rfc_7748() {
        // RFC 7748 section 6: Alice's keys.
        let k = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        assert_eq!(
            xdh_public(JdkGenerator::X25519, &k),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let k = hex(
            "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        );
        assert_eq!(
            xdh_public(JdkGenerator::X448, &k),
            hex(
                "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
            )
        );
    }

    #[test]
    fn jdk_generators_encode_as_the_oracle() {
        // (crv, PEM prefix, PKCS#8 prefix, SubjectPublicKeyInfo prefix), each recorded from 26.5.3.
        for (crv, pem, pkcs8, spki) in [
            (
                "X25519",
                "MC4CAQAwBQYDK2VuBCIEI",
                "MC4CAQAwBQYDK2VuBCIEI",
                "MCowBQYDK2VuAyEA",
            ),
            (
                "xdh",
                "MC4CAQAwBQYDK2VuBCIEI",
                "MC4CAQAwBQYDK2VuBCIEI",
                "MCowBQYDK2VuAyEA",
            ),
            (
                "OID.1.3.101.111",
                "MEYCAQAwBQYDK2VvBDoEO",
                "MEYCAQAwBQYDK2VvBDoEO",
                "MEIwBQYDK2VvAzkA",
            ),
            (
                "EllipticCurve",
                "MDUCAQEEM",
                "ME4CAQAwEAYHKoZIzj0CAQYFK4EEACIENzA1AgEB",
                "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE",
            ),
            (
                "DSA",
                "MIIDTQIBAAKCAQEAj3k12bmq6b+r7Yh6z0lRtvMu",
                "MIICXAIBADCCAjUGByqGSM44BAEwggIoAoIBAQCP",
                "MIIDQjCCAjUGByqGSM44BAEwggIoAoIBAQCPeTXZ",
            ),
            (
                "dh",
                "MIIBxwIBADCCAZsGCSqGSIb3DQEDATCCAYwCggGB",
                "MIIBxwIBADCCAZsGCSqGSIb3DQEDATCCAYwCggGB",
                "MIIDKDCCAZsGCSqGSIb3DQEDATCCAYwCggGBAP//",
            ),
        ] {
            let k = JdkKey::generate(crv).unwrap();
            // The outer length (characters 4 to 7) varies with the random integers' lengths.
            for (actual, expected) in [(&k.pem, pem), (&k.pkcs8, pkcs8), (&k.spki, spki)] {
                let actual = crypto::b64(actual);
                assert_eq!(&actual[..4], &expected[..4], "{crv} {actual:.40}");
                assert!(
                    actual[8..].starts_with(&expected[8..]),
                    "{crv} {actual:.40}"
                );
            }
        }
        assert!(JdkKey::generate("OID.1.2.840.113549.1.1.1").is_none());
        assert!(JdkKey::generate("DSS").is_none());
        assert!(JdkKey::generate("ECDSA").is_none());
    }

    #[test]
    fn jdk_rsa_and_dsa_sign_as_signature_get_instance_crv() {
        use num_bigint_dig::BigUint;
        let dsa = JdkKey::generate("dsa").unwrap();
        let sig = dsa.sign("1.2.840.10040.4.1", b"data").unwrap();
        let mut seq = der::Reader::new(&sig);
        let mut fields = der::Reader::new(seq.sequence().unwrap());
        let r = BigUint::from_bytes_be(fields.read().unwrap().2);
        let s = BigUint::from_bytes_be(fields.read().unwrap().2);
        let JdkSigner::Dsa(x) = &dsa.signer else {
            unreachable!()
        };
        let (p, q, g) = (big(DSA_P), big(DSA_Q), big(DSA_G));
        let y = g.modpow(x, &p);
        use num_bigint_dig::ModInverse;
        use sha1::Digest;
        let w = (&s).mod_inverse(&q).unwrap().to_biguint().unwrap();
        let h = BigUint::from_bytes_be(&sha1::Sha1::digest(b"data"));
        let v = (g.modpow(&(&h * &w % &q), &p) * y.modpow(&(&r * &w % &q), &p)) % &p % &q;
        assert_eq!(v, r);
        assert!(dsa.sign("RSA", b"data").is_err());
        assert!(
            dsa.sign("OID.1.2.840.10040.4.1", b"data")
                .unwrap_err()
                .contains("Signature not available")
        );

        let rsa = JdkKey::generate("RSA").unwrap();
        let sig = rsa.sign("rsa", b"data").unwrap();
        assert_eq!(sig.len(), 384);
        let JdkSigner::Rsa(key) = &rsa.signer else {
            unreachable!()
        };
        assert!(
            rsa::PublicKey::from(key.as_ref())
                .verify(rsa::Pkcs1v15Sign::new_unprefixed(), b"data", &sig)
                .is_ok()
        );
        assert!(crypto::b64(&rsa.pem).starts_with("MIIG"));
        assert!(crypto::b64(&rsa.pkcs8).starts_with("MIIG"));
        assert!(crypto::b64(&rsa.spki).starts_with("MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA"));
        let pss = JdkKey::generate("PSS").unwrap();
        assert!(crypto::b64(&pss.spki).starts_with("MIIBoDALBgkqhkiG9w0BAQoDggGPADCCAYoCggGB"));
        assert!(crypto::b64(&pss.pkcs8).starts_with("MIIG"));
        assert_eq!(pss.pem, pss.pkcs8);
        assert!(
            pss.sign("RSASSA-PSS", b"")
                .unwrap_err()
                .contains("Parameters required")
        );
        let key = KeyData {
            pair: Pair::Jdk(pss),
            algorithm: Some("EdDSA".into()),
            encryption: false,
            kid: None,
            curve: Some("PSS".into()),
        };
        assert!(
            key.jwk()
                .unwrap_err()
                .contains("RSAPublicKeyImpl cannot be cast")
        );
    }
}
