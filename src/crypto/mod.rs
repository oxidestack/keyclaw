//! The key material Keycloak generates and the encodings it stores and serves it in: generated RSA keys (PKCS#1 private
//! key, self-signed X.509 v1 certificate as BouncyCastle writes it, SPKI-derived kid), HMAC and AES secrets, random
//! UUIDs, and the argon2 password hash of the bootstrap admin.

pub mod der;
pub mod ec;
pub mod eddsa;
pub mod jwk;
pub mod keystore;
pub mod prime;
pub mod zlib;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngCore;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// A `num-bigint-dig` integer as the `rsa` crate's `BoxedUint` (limb-aligned precision, at least 64 bits).
pub fn boxed_uint(n: &num_bigint_dig::BigUint) -> rsa::BoxedUint {
    let bytes = n.to_bytes_be();
    let bits = (bytes.len() * 8).div_ceil(64).max(1) * 64;
    rsa::BoxedUint::from_be_slice(&bytes, bits as u32).expect("precision covers the bytes")
}

/// A `BoxedUint` as a `num-bigint-dig` integer.
pub fn big_uint(n: &rsa::BoxedUint) -> num_bigint_dig::BigUint {
    num_bigint_dig::BigUint::from_bytes_be(&n.to_be_bytes_trimmed_vartime())
}

/// An RSA public key from its big-endian modulus and exponent. SunRsaSign takes moduli from 512 bits
/// (`RSAKeyFactory.checkKeyLengths(bits, e, 512, 64 * 1024)`), where the `rsa` crate's own constructors start at 1024.
pub fn rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Option<RsaPublicKey> {
    let n = boxed_uint(&num_bigint_dig::BigUint::from_bytes_be(modulus));
    let e = boxed_uint(&num_bigint_dig::BigUint::from_bytes_be(exponent));
    RsaPublicKey::new_with_size_limits(n, e, 512..=RsaPublicKey::MAX_SIZE).ok()
}

/// [`rsa_public_key`] of a PKCS#1 `RSAPublicKey`.
pub fn rsa_public_from_pkcs1(der: &[u8]) -> Option<RsaPublicKey> {
    use rsa::pkcs1::der::Decode;
    let key = rsa::pkcs1::RsaPublicKey::<rsa::pkcs1::UintRef>::from_der(der).ok()?;
    rsa_public_key(key.modulus.as_bytes(), key.public_exponent.as_bytes())
}

/// [`rsa_public_key`] of an `rsaEncryption` `SubjectPublicKeyInfo`.
pub fn rsa_public_from_spki(der: &[u8]) -> Option<RsaPublicKey> {
    use rsa::pkcs8::spki::SubjectPublicKeyInfoRef;
    let info = SubjectPublicKeyInfoRef::try_from(der).ok()?;
    if info.algorithm.oid.to_string() != "1.2.840.113549.1.1.1" {
        return None;
    }
    rsa_public_from_pkcs1(info.subject_public_key.as_bytes()?)
}

/// The SHA-2 digest a JWS algorithm hashes with (`JavaAlgorithm.getJavaAlgorithmForHash`): by its 256/384/512
/// suffix; `None` for other algorithms.
pub fn jws_digest(alg: &str, data: &[u8]) -> Option<Vec<u8>> {
    if alg.ends_with("256") {
        Some(Sha256::digest(data).to_vec())
    } else if alg.ends_with("384") {
        Some(sha2::Sha384::digest(data).to_vec())
    } else if alg.ends_with("512") {
        Some(sha2::Sha512::digest(data).to_vec())
    } else {
        None
    }
}

/// Standard base64 with padding (`java.util.Base64`, `PemUtils`).
pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text.trim()).ok()
}

/// Keycloak's `Base64Url.encode`: URL-safe alphabet, no padding.
pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// `UUID.randomUUID().toString()`: `KeycloakModelUtils.generateId`.
pub fn uuid_v4() -> String {
    let mut b = random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// `SecretGenerator.generateSecureUUID`: `new UUID(msb, lsb)` from 16 random bytes, so version and variant nibbles are
/// random too.
pub fn secure_uuid() -> String {
    let hex: String = random_bytes(16)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// `SecretGenerator.generateBase64SecureId(bytes)`: random bytes, URL-safe base64 without padding.
pub fn secure_id_b64(bytes: usize) -> String {
    b64url(&random_bytes(bytes))
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

pub fn sha1(bytes: &[u8]) -> Vec<u8> {
    Sha1::digest(bytes).to_vec()
}

/// `KeyUtils.createKeyId`: base64url of SHA-256 over the key's `getEncoded()` (SubjectPublicKeyInfo for a public key).
pub fn key_id(spki_der: &[u8]) -> String {
    b64url(&sha256(spki_der))
}

/// An RSA key pair as Keycloak's generated providers hold it.
#[derive(Clone)]
pub struct RsaKey {
    private: RsaPrivateKey,
    /// The same key loaded into ring, built on the first signature; `None` inside when ring cannot
    /// load it (it accepts 2048 to 8192 bits only), and the `rsa` crate signs instead. Clones share it.
    ring: std::sync::Arc<std::sync::OnceLock<Option<ring::signature::RsaKeyPair>>>,
}

impl RsaKey {
    fn new(private: RsaPrivateKey) -> RsaKey {
        RsaKey {
            private,
            ring: Default::default(),
        }
    }

    fn ring_pair(&self) -> Option<&ring::signature::RsaKeyPair> {
        self.ring
            .get_or_init(|| {
                let der = self.private.to_pkcs1_der().ok()?;
                ring::signature::RsaKeyPair::from_der(der.as_bytes()).ok()
            })
            .as_ref()
    }

    /// RSASSA-PKCS1-v1_5 over `data` on ring (it hashes `data` itself); `None` when ring cannot load the key or sign.
    fn ring_sign(
        &self,
        padding: &'static dyn ring::signature::RsaEncoding,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let pair = self.ring_pair()?;
        let mut signature = vec![0u8; pair.public().modulus_len()];
        pair.sign(
            padding,
            &ring::rand::SystemRandom::new(),
            data,
            &mut signature,
        )
        .ok()?;
        Some(signature)
    }

    /// `KeyUtils.generateRsaKeyPair(size)`: SunRsaSign's generator ([`prime::generate_rsa`]).
    pub fn generate(bits: usize) -> Result<RsaKey, String> {
        prime::generate_rsa(bits)
            .map(RsaKey::new)
            .map_err(|e| e.to_string())
    }

    /// `PemUtils.decodePrivateKey`: the stored single-line base64, PKCS#1 as Keycloak writes it or PKCS#8.
    pub fn from_stored(text: &str) -> Option<RsaKey> {
        let der = b64_decode(&strip_pem(text))?;
        RsaPrivateKey::from_pkcs1_der(&der)
            .or_else(|_| RsaPrivateKey::from_pkcs8_der(&der))
            .ok()
            .map(RsaKey::new)
    }

    /// A PKCS#8 `PrivateKeyInfo` (DER), as key stores hold keys.
    pub fn from_pkcs8_der(der: &[u8]) -> Option<RsaKey> {
        RsaPrivateKey::from_pkcs8_der(der).ok().map(RsaKey::new)
    }

    /// `PemUtils.encodeKey(privateKey)`: PEM body of BouncyCastle's PKCS#1 `RSAPrivateKey`, newlines removed.
    pub fn stored_private_key(&self) -> String {
        b64(self.private.to_pkcs1_der().expect("PKCS#1").as_bytes())
    }

    pub fn public(&self) -> RsaPublicKey {
        self.private.to_public_key()
    }

    pub fn bits(&self) -> usize {
        self.private.n().bit_width() as usize
    }

    pub fn spki_der(&self) -> Vec<u8> {
        self.public()
            .to_public_key_der()
            .expect("SPKI")
            .as_bytes()
            .to_vec()
    }

    pub fn modulus(&self) -> Vec<u8> {
        self.private.n_bytes().to_vec()
    }

    pub fn exponent(&self) -> Vec<u8> {
        self.private.e_bytes().to_vec()
    }

    pub fn verify_sha256(&self, data: &[u8], signature: &[u8]) -> bool {
        self.public()
            .verify(
                Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                &sha256(data),
                signature,
            )
            .is_ok()
    }

    /// A JWS signature of `data` for `RS256`/`RS384`/`RS512` (RSASSA-PKCS1-v1_5) or `PS256`/`PS384`/`PS512`
    /// (RSASSA-PSS, MGF1 with the same hash, salt as long as the hash); `None` for other algorithms.
    pub fn sign_jws(&self, alg: &str, data: &[u8]) -> Option<Vec<u8>> {
        let padding: Option<&'static dyn ring::signature::RsaEncoding> = match alg {
            "RS256" => Some(&ring::signature::RSA_PKCS1_SHA256),
            "RS384" => Some(&ring::signature::RSA_PKCS1_SHA384),
            "RS512" => Some(&ring::signature::RSA_PKCS1_SHA512),
            _ => None,
        };
        if let Some(signature) = padding.and_then(|padding| self.ring_sign(padding, data)) {
            return Some(signature);
        }
        self.sign_jws_rsa_crate(alg, data)
    }

    /// [`RsaKey::sign_jws`] on the `rsa` crate: the path for PSS and for keys ring cannot load.
    fn sign_jws_rsa_crate(&self, alg: &str, data: &[u8]) -> Option<Vec<u8>> {
        let digest = jws_digest(alg, data)?;
        let mut rng = rand_0_10::rngs::SysRng;
        let signed = match alg {
            "RS256" => self
                .private
                .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &digest),
            "RS384" => self
                .private
                .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha384>(), &digest),
            "RS512" => self
                .private
                .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha512>(), &digest),
            "PS256" => {
                self.private
                    .sign_with_rng(&mut rng, rsa::Pss::<rsa::sha2::Sha256>::new(), &digest)
            }
            "PS384" => {
                self.private
                    .sign_with_rng(&mut rng, rsa::Pss::<rsa::sha2::Sha384>::new(), &digest)
            }
            "PS512" => {
                self.private
                    .sign_with_rng(&mut rng, rsa::Pss::<rsa::sha2::Sha512>::new(), &digest)
            }
            _ => return None,
        };
        signed.ok()
    }

    /// Verifies a JWS signature made by [`RsaKey::sign_jws`].
    pub fn verify_jws(&self, alg: &str, data: &[u8], signature: &[u8]) -> bool {
        let Some(digest) = jws_digest(alg, data) else {
            return false;
        };
        let public = self.public();
        match alg {
            "RS256" => public.verify(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &digest, signature),
            "RS384" => public.verify(Pkcs1v15Sign::new::<rsa::sha2::Sha384>(), &digest, signature),
            "RS512" => public.verify(Pkcs1v15Sign::new::<rsa::sha2::Sha512>(), &digest, signature),
            "PS256" => public.verify(rsa::Pss::<rsa::sha2::Sha256>::new(), &digest, signature),
            "PS384" => public.verify(rsa::Pss::<rsa::sha2::Sha384>::new(), &digest, signature),
            "PS512" => public.verify(rsa::Pss::<rsa::sha2::Sha512>::new(), &digest, signature),
            _ => return false,
        }
        .is_ok()
    }

    /// `SHA1withRSA` (RSASSA-PKCS1-v1_5 over SHA-1), as XML signatures with `rsa-sha1` sign.
    pub fn sign_sha1(&self, data: &[u8]) -> Option<Vec<u8>> {
        // The DER `DigestInfo` prefix of a SHA-1 digest (RFC 8017 9.2, note 1).
        const PREFIX: [u8; 15] = [
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        let scheme = Pkcs1v15Sign {
            hash_len: Some(20),
            prefix: Box::new(PREFIX),
        };
        self.private.sign(scheme, &sha1(data)).ok()
    }

    pub fn sign_sha256(&self, data: &[u8]) -> Vec<u8> {
        if let Some(signature) = self.ring_sign(&ring::signature::RSA_PKCS1_SHA256, data) {
            return signature;
        }
        self.private
            .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &sha256(data))
            .expect("RSA signature")
    }

    /// `CertificateUtils.generateV1SelfSignedCertificate(keyPair, subject)` at `now_millis`: serial = the time in
    /// milliseconds, subject = issuer = `CN=<subject>`, valid from 100 seconds ago to the same time ten calendar years
    /// on (UTC), signed SHA256withRSA; DER.
    pub fn self_signed_v1(&self, subject: &str, now_millis: i64) -> Vec<u8> {
        let algorithm = der::sequence(&[der::oid(der::OID_SHA256_WITH_RSA), der::null()]);
        self_signed_v1(
            &self.spki_der(),
            algorithm,
            &|tbs| self.sign_sha256(tbs),
            subject,
            now_millis,
        )
    }
}

/// The EC flavour of [`RsaKey::self_signed_v1`]: `SHA256WithECDSA` (no algorithm parameters), whatever the curve.
pub fn ec_self_signed_v1(key: &ec::EcKey, subject: &str, now_millis: i64) -> Vec<u8> {
    let algorithm = der::sequence(&[der::oid(ec::OID_ECDSA_WITH_SHA256)]);
    self_signed_v1(
        &key.spki_der(),
        algorithm,
        &|tbs| key.sign_sha256_der(tbs),
        subject,
        now_millis,
    )
}

/// BouncyCastle's `X509v1CertificateBuilder` as `CertificateUtils.generateV1SelfSignedCertificate` drives it.
fn self_signed_v1(
    spki: &[u8],
    algorithm: Vec<u8>,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
    subject: &str,
    now_millis: i64,
) -> Vec<u8> {
    use der::*;
    let name = sequence(&[set(&[sequence(&[
        oid(OID_COMMON_NAME),
        utf8_string(subject),
    ])])]);
    let not_before = time(&civil((now_millis - 100_000).div_euclid(1000)));
    let mut end = civil(now_millis.div_euclid(1000));
    end.year += 10;
    if end.month == 2 && end.day == 29 && !is_leap(end.year) {
        end.day = 28;
    }
    let tbs = sequence(&[
        integer_unsigned(&now_millis.to_be_bytes()),
        algorithm.clone(),
        name.clone(),
        sequence(&[not_before, time(&end)]),
        name,
        spki.to_vec(),
    ]);
    let signature = sign(&tbs);
    sequence(&[tbs, algorithm, bit_string(&signature)])
}

/// The value without PEM armour and whitespace.
fn strip_pem(text: &str) -> String {
    text.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// What Keycloak needs from a stored X.509 certificate: its DER and the SubjectPublicKeyInfo inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
}

impl Certificate {
    pub fn from_stored(text: &str) -> Option<Certificate> {
        let der = b64_decode(&strip_pem(text))?;
        der::Reader::new(&der).sequence()?;
        Some(Certificate { der })
    }

    pub fn stored(&self) -> String {
        b64(&self.der)
    }

    /// The certificate's SubjectPublicKeyInfo.
    pub fn spki(&self) -> Option<Vec<u8>> {
        der::certificate_spki(&self.der)
    }

    /// `getNotBefore()` and `getNotAfter()` in epoch milliseconds.
    pub fn validity(&self) -> Option<(i64, i64)> {
        let ((t1, from), (t2, to)) = der::certificate_validity(&self.der)?;
        Some((parse_time(t1, &from)?, parse_time(t2, &to)?))
    }

    /// `X509Certificate.checkValidity()` at `now_millis`.
    pub fn valid_at(&self, now_millis: i64) -> bool {
        self.validity()
            .is_some_and(|(from, to)| now_millis >= from && now_millis <= to)
    }

    /// `x5t`: base64url of the SHA-1 thumbprint.
    pub fn x5t(&self) -> String {
        b64url(&sha1(&self.der))
    }

    /// `x5t#S256`.
    pub fn x5t_s256(&self) -> String {
        b64url(&sha256(&self.der))
    }
}

/// A UTC calendar time with second precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Seconds since the epoch to a UTC calendar time (Howard Hinnant's `civil_from_days`).
pub fn civil(secs: i64) -> Civil {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    Civil {
        year,
        month,
        day,
        hour: (rem / 3600) as u32,
        minute: (rem % 3600 / 60) as u32,
        second: (rem % 60) as u32,
    }
}

/// Days since the epoch of a proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A DER UTCTime (`0x17`, two-digit years 1950-2049) or GeneralizedTime (`0x18`) in `Z` form, as epoch milliseconds.
fn parse_time(tag: u8, content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?;
    let text = text.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 => {
            let yy: i64 = text.get(..2)?.parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, text.get(2..)?)
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let num = |r: std::ops::Range<usize>| -> Option<u32> { rest.get(r)?.parse().ok() };
    let (month, day, hour, minute) = (num(0..2)?, num(2..4)?, num(4..6)?, num(6..8)?);
    let second = num(8..10).unwrap_or(0);
    let days = days_from_civil(year, month, day);
    Some(
        ((days * 86_400) + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
            * 1000,
    )
}

/// BouncyCastle's `Time`: UTCTime for 1950-2049, GeneralizedTime otherwise.
fn time(t: &Civil) -> Vec<u8> {
    let rest = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        t.month, t.day, t.hour, t.minute, t.second
    );
    if (1950..2050).contains(&t.year) {
        der::tlv(0x17, format!("{:02}{rest}", t.year % 100).as_bytes())
    } else {
        der::tlv(0x18, format!("{:04}{rest}", t.year).as_bytes())
    }
}

/// `Argon2PasswordHashProviderFactory` defaults: argon2id, version 1.3, 32-byte hash, 7168 KiB, 5 iterations,
/// parallelism 1, 16-byte salt. Returns `(secret_data, credential_data)` as `PasswordCredentialModel` serialises them.
pub fn argon2_password(password: &str) -> (String, String) {
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = random_bytes(16);
    let params = Params::new(7168, 5, 1, Some(32)).expect("argon2 parameters");
    let mut hash = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut hash)
        .expect("argon2");
    (
        format!(
            r#"{{"value":"{}","salt":"{}","additionalParameters":{{}}}}"#,
            b64(&hash),
            b64(&salt)
        ),
        r#"{"hashIterations":5,"algorithm":"argon2","additionalParameters":{"hashLength":["32"],"memory":["7168"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#.to_owned(),
    )
}

/// Verifies a password against an argon2id `secret_data` written with the defaults above.
pub fn argon2_verify(password: &str, hash: &[u8], salt: &[u8]) -> bool {
    use argon2::{Algorithm, Argon2, Params, Version};
    let Ok(params) = Params::new(7168, 5, 1, Some(hash.len())) else {
        return false;
    };
    let mut out = vec![0u8; hash.len()];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .is_ok()
        && out == hash
}

/// Texts for the readers of what a message carries: each must be read or refused, whatever it holds.
#[cfg(test)]
pub(crate) mod damaged {
    /// `valid` cut at either end, and with each character replaced, doubled or followed by others: of several bytes, of
    /// another kind, and a number of any length.
    pub(crate) fn variants(valid: &str) -> Vec<String> {
        const PARTS: [&str; 16] = [
            "",
            "\u{e9}",
            "\u{20ac}",
            "\u{1f511}",
            "\u{660}",
            "\u{a0}",
            "a\u{e9}b",
            "+",
            "-",
            ":",
            ".",
            "=",
            "%",
            "%\u{e9}",
            "/",
            "99999999999999999999",
        ];
        let ends: Vec<usize> = valid
            .char_indices()
            .map(|(i, _)| i)
            .chain([valid.len()])
            .collect();
        let mut out = vec![valid.to_owned()];
        for (n, &at) in ends.iter().enumerate() {
            let (before, after) = (&valid[..at], &valid[at..]);
            out.extend([before.to_owned(), after.to_owned()]);
            for part in PARTS {
                out.push(format!("{before}{part}{after}"));
                out.push(format!("{before}{part}"));
                // in the place of one character, and of as many bytes as it has
                for width in [1, part.len()] {
                    if let Some(&end) = ends.get(n + width) {
                        out.push(format!("{before}{part}{}", &valid[end..]));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ring_signatures_equal_the_rsa_crate_ones() {
        let key = RsaKey::generate(2048).unwrap();
        for alg in ["RS256", "RS384", "RS512"] {
            for data in [&b""[..], b"eyJhbGciOiJSUzI1NiJ9.e30", &[7u8; 5000]] {
                assert!(key.ring_pair().is_some());
                let via_ring = key.sign_jws(alg, data).unwrap();
                assert_eq!(
                    via_ring,
                    key.sign_jws_rsa_crate(alg, data).unwrap(),
                    "{alg}"
                );
            }
        }
        let tbs = b"tbs";
        let digest = sha256(tbs);
        let expected = key
            .private
            .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &digest)
            .unwrap();
        assert_eq!(key.sign_sha256(tbs), expected);
    }

    #[test]
    fn a_key_ring_cannot_load_signs_on_the_rsa_crate() {
        let key = RsaKey::generate(1024).unwrap();
        assert!(key.ring_pair().is_none());
        let signature = key.sign_jws("RS256", b"data").unwrap();
        assert!(key.verify_jws("RS256", b"data", &signature));
    }

    use super::*;

    /// Recorded from the oracle's `rsa-enc-generated` key on a fresh master realm (JWKS `x5c[0]`, `kid`, `x5t`,
    /// `x5t#S256`).
    const ORACLE_CERT: &str = "MIICmzCCAYMCBgGg/HT27zANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMDAyMTE1MDE4WhcNMzYxMDAyMTE1MTU4WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDRr1O8+0v3t5TM1jK37sTrZNTcz2VAzcggT8uOA8CBSaRSH++M5Wp9+18Nf/aPhlUP+2DliEvl83MYqsZrIzhnHmHxBxEaD/I6lN4U/ipO9/ihBdQesV79L2GczcsC/yHBsHzpnfE7ys09vco/9aGvlud5hP/n56vf0H0d5vVj15n2eXfT4AKtoJ1alugegbmzD+Zu49LvkVrESakhW9+3vmk4duaRoxUbrTGbeH3AxO/fQM2k/B8/8mXUGVnK7ugcVLVfSnqTZ8HB6C7viiQwBGBA3uH6r6p/AOu7KiEMUoI9tfcuNivxMruDHscZ/4aufG4pGPE57CEXgGzGaT0TAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAIy5jEpwJrA+PnGysZGhy+ve2WnEcx0NSDzgWso5kc9r8JyjOvXNSPp+3sIvNZGuONUIk0PmnBXI+6spgZH7mD8kTAnfeQKQnejd/9G8q1p/+PB2QRalZMtyKA3hrFdmtYGaG5aDZbwfZcBUfuxHfQefC7seEgTN66KFdk55qRYChlp38uo81cD0ppmaIdIrtIcMXp5Cr97FUH+JFYsc9Bw3QBHYkW6GwPsgxW0J4Vg0GuNGNDpD//7SZ28DZo5ezT1IovxDQWT8+sa1+MGNuU9zUDfogNP3BVhgjahaF3ExHLxX7ocdS7WaQnk0aS37/DNo6lMkmSCxXUOOgjyHpCw=";

    #[test]
    fn the_oracles_certificate_yields_its_kid_and_thumbprints() {
        let cert = Certificate::from_stored(ORACLE_CERT).unwrap();
        let spki = der::certificate_spki(&cert.der).unwrap();
        assert_eq!(key_id(&spki), "SUeRPDDr0VI5yWVPiMMGgcE1Cgk6Cxef2suxt-fyUO0");
        assert_eq!(cert.x5t(), "KIaD3PEuv47kx5lQxeCE4ch4Btk");
        assert_eq!(
            cert.x5t_s256(),
            "IoPdmF0uZpVkzemL_67Z099sbRoGc8gG3fw2ErNkgr4"
        );
    }

    #[test]
    fn a_generated_certificate_has_the_oracles_layout() {
        let key = RsaKey::generate(2048).unwrap();
        // 2026-10-02T11:51:58.959Z, the oracle certificate's serial.
        let der = key.self_signed_v1("master", 1_790_941_918_959);
        let oracle = b64_decode(ORACLE_CERT).unwrap();
        assert_eq!(der.len(), oracle.len());
        // Everything up to the public key is the same bytes: v1 layout, serial, algorithm, names, validity.
        assert_eq!(der[..120], oracle[..120]);
        assert_eq!(b64(&der)[..20], ORACLE_CERT[..20]);
        assert_eq!(der::certificate_spki(&der).unwrap(), key.spki_der());
        let stored = key.stored_private_key();
        assert!(stored.starts_with("MIIE"), "{stored}");
        let back = RsaKey::from_stored(&stored).unwrap();
        assert_eq!(back.modulus(), key.modulus());
        assert_eq!(key.bits(), 2048);
    }

    /// The oracle's `ecdsa-generated` certificate (`ecGenerateCertificate`, realm `t32`) and the SPKI prefixes of its
    /// P-256 and P-384 public keys (admin `keys`).
    const ORACLE_EC_CERT: &str = "MIIBCTCBrwIGAaEEd0kgMAoGCCqGSM49BAMCMA4xDDAKBgNVBAMMA3QzMjAeFw0yNjEwMDQwMTA5NDhaFw0zNjEwMDQwMTExMjhaMA4xDDAKBgNVBAMMA3QzMjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABF0VfCD+8ru6oKFVGPNlAG3rraV3ujXJzeeO2CR7usWnGDhV5Vbyl1JuT59bZFG/LXTM5NbS4zZlOJVeLqU1aRQwCgYIKoZIzj0EAwIDSQAwRgIhALSda8Pt/KH3QJdJ+/kpxm/2i92YbCbt335wzKpsrJGXAiEAygfJW/N6DII0TZi8vxgsnOluEvQx5uA48imieg2sCFE=";

    #[test]
    fn generated_ec_keys_and_certificates_have_the_oracles_layout() {
        let oracle = b64_decode(ORACLE_EC_CERT).unwrap();
        let cert = Certificate {
            der: oracle.clone(),
        };
        let (from, to) = cert.validity().unwrap();
        // Serial 0x01a104774920 is the creation time; notBefore is 100 seconds earlier (second precision).
        let serial = 0x01a1_0477_4920i64;
        assert_eq!(from, (serial - 100_000).div_euclid(1000) * 1000);
        // 2026-10-04T01:09:48Z to 2036-10-04T01:11:28Z: ten years with three leap days, plus 100 seconds.
        assert_eq!(to - from, (3653 * 86_400 + 100) * 1000);
        assert!(cert.valid_at(serial));
        assert!(!cert.valid_at(to + 1));
        let spki = cert.spki().unwrap();
        let (curve, x, y) = ec::from_spki(&spki).unwrap();
        assert_eq!(curve.name, "P-256");
        assert_eq!(ec::spki(curve, &x, &y), spki);

        let key = ec::EcKey::generate(curve);
        let der = ec_self_signed_v1(&key, "t32", serial);
        let head = 2 + 2 + 3 + 8 + 12 + 16 + 32 + 16 + 4 + 21 + 4;
        assert_eq!(
            der[4..head - 2],
            oracle[4..head - 2],
            "v1 layout up to the public point"
        );
        assert_eq!(der::certificate_spki(&der).unwrap(), key.spki_der());
        assert!(b64(&key.spki_der()).starts_with("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"));
        let back = ec::EcKey::from_pkcs8(&key.pkcs8_der()).unwrap();
        assert_eq!(
            (back.x.clone(), back.y.clone()),
            (key.x.clone(), key.y.clone())
        );
        let p384 = ec::EcKey::generate(ec::Curve::named("P-384").unwrap());
        assert!(b64(&p384.spki_der()).starts_with("MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE"));
        let p521 = ec::EcKey::generate(ec::Curve::named("P-521").unwrap());
        let (c, _, _) = ec::from_spki(&p521.spki_der()).unwrap();
        assert_eq!(c.field_bits(), 521);
        assert!(ec::EcKey::from_pkcs8(&p521.pkcs8_der()).is_some());
    }

    #[test]
    fn calendar_arithmetic() {
        assert_eq!(
            civil(1_790_941_918),
            Civil {
                year: 2026,
                month: 10,
                day: 2,
                hour: 11,
                minute: 51,
                second: 58
            }
        );
        assert_eq!(civil(951_782_400).day, 29); // 2000-02-29
    }

    #[test]
    fn uuids_and_password_hashes_have_keycloaks_shape() {
        let id = uuid_v4();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        let (secret, data) = argon2_password("admin");
        let v: serde_json::Value = serde_json::from_str(&secret).unwrap();
        let hash = b64_decode(v["value"].as_str().unwrap()).unwrap();
        let salt = b64_decode(v["salt"].as_str().unwrap()).unwrap();
        assert!(argon2_verify("admin", &hash, &salt));
        assert!(!argon2_verify("other", &hash, &salt));
        assert!(data.contains(r#""algorithm":"argon2""#));
    }

    /// The oracle's recorded bootstrap admin `admin`/`admin` (master realm golden of an earlier run).
    #[test]
    fn verifies_an_oracle_argon2_hash() {
        let hash = b64_decode("/Eg2ht/ZmBRnea1JBJqOED2G1hkh/XQlq4Qf+FjSIhk=").unwrap();
        let salt = b64_decode("1IwShZcL0Lcj1N9rsXDqYA==").unwrap();
        assert!(argon2_verify("admin", &hash, &salt));
    }
}
