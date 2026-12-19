//! Java key stores as `java.security.KeyStore` reads them on Keycloak's server: JKS (SUN), PKCS12 (SUN; both
//! dual-format as with `keystore.type.compat=true`) and BCFKS (BouncyCastle). One reader for every consumer: the
//! `java-keystore` key provider and the HTTPS key and trust stores.
//!
//! The API follows `KeyStore`: [`load`] is `KeyStore.getInstance(type)` plus `load(stream, password)`, and
//! [`KeyStore::entry`] is `getEntry(alias, new PasswordProtection(password))`. Failures carry the Java exception
//! class and message the JDK or BouncyCastle would throw, since Keycloak shows those messages to admins.
//!
//! The fixtures under `testdata/` were written by upstream's own test helper (`Gen.java` there), in the Maven image the
//! upstream suites run in:
//!
//! ```text
//! docker run --rm -v keycloak-rs-upstream-m2:/m2 -v $PWD/testdata:/gen -v $PWD/out:/out -w /gen \
//!   maven:3.9-eclipse-temurin-21 bash -c 'javac -cp "$CP" -d /tmp/c Gen.java && java -cp "/tmp/c:$CP" Gen'
//! ```
//!
//! with `CP` the keycloak-common, -core, -crypto-default, -services, -server-spi(-private), test-framework-core,
//! tests-utils 26.5.3, bcprov/bcpkix/bcutil 1.82, jboss-logging and junit-jupiter-api jars of that volume.
//!
//! Two are not Gen.java's: `bcfks-client-download.bcfks` is the oracle's own `generate-and-download`
//! answer (BCFKS, key alias gen, key password k, store password s, realm master), and `pkcs12-sun-rsa-keypw.p12` is
//! `pkcs12-rsa.p12`'s key re-stored by SUN's PKCS12 (`KeyStore.getInstance("PKCS12", "SUN")`, store password
//! storepass, key password keypass), a store whose key password differs from its store password.

mod bc_asn1;
mod bcfks;
pub mod ber;
mod jks;
mod pkcs12;

pub use bcfks::{NewEntry as BcfksEntry, write as write_bcfks};

/// `KeystoreUtil.KeystoreFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jks,
    Pkcs12,
    Bcfks,
}

impl Format {
    /// `KeyStore.getInstance(type)`: the type name, case-insensitively.
    pub fn named(name: &str) -> Option<Format> {
        match name.to_ascii_uppercase().as_str() {
            "JKS" => Some(Format::Jks),
            "PKCS12" => Some(Format::Pkcs12),
            "BCFKS" => Some(Format::Bcfks),
            _ => None,
        }
    }

    /// `KeystoreUtil.getKeystoreFormat(path)`: by the file extension after the last dot.
    pub fn from_path(path: &str) -> Option<Format> {
        let (_, ext) = path.rsplit_once('.')?;
        match ext.to_lowercase().as_str() {
            "jks" => Some(Format::Jks),
            "p12" | "pfx" | "pkcs12" => Some(Format::Pkcs12),
            "bcfks" => Some(Format::Bcfks),
            _ => None,
        }
    }

    /// `KeystoreUtil.getKeystoreType(preferredType, path, defaultType)` as a type name.
    pub fn type_name(preferred: Option<&str>, path: &str, default: &str) -> String {
        if let Some(p) = preferred {
            return p.to_owned();
        }
        match Format::from_path(path) {
            Some(Format::Jks) => "JKS".into(),
            Some(Format::Pkcs12) => "PKCS12".into(),
            Some(Format::Bcfks) => "BCFKS".into(),
            None => default.to_owned(),
        }
    }
}

/// A Java exception: the class Keycloak's catch blocks tell apart, and its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `java.security.KeyStoreException`.
    KeyStore(String),
    /// `java.io.IOException`; `Io("EOF")` is an `java.io.EOFException` without a message.
    Io(String),
    /// `java.security.NoSuchAlgorithmException`.
    NoSuchAlgorithm(String),
    /// `java.security.cert.CertificateException`.
    Certificate(String),
    /// `java.security.UnrecoverableKeyException`.
    UnrecoverableKey(String),
    /// An unchecked exception a loader lets through (`java.lang.ArrayIndexOutOfBoundsException`, ...): its class and
    /// message.
    Runtime {
        class: &'static str,
        message: String,
    },
}

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::KeyStore(m)
            | Error::Io(m)
            | Error::NoSuchAlgorithm(m)
            | Error::Certificate(m)
            | Error::UnrecoverableKey(m)
            | Error::Runtime { message: m, .. } => m,
        }
    }
}

/// The kind of a private key, as the provider's `instanceof` checks see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// `RSAPrivateCrtKey`.
    Rsa,
    /// `ECPrivateKey`.
    Ec,
    /// `EdECPrivateKey`, with its curve (`Ed25519`, `Ed448`).
    EdEc(&'static str),
    /// Anything else (DSA, X25519, ...).
    Other,
}

/// A private key out of a store.
#[derive(Debug, Clone)]
pub struct PrivateKey {
    /// `Key.getAlgorithm()` as the provider that decoded it names it.
    pub algorithm: String,
    pub kind: KeyKind,
    /// The PKCS#8 `PrivateKeyInfo`.
    pub pkcs8: Vec<u8>,
}

/// `KeyStore.Entry`.
#[derive(Debug, Clone)]
pub enum Entry {
    /// `PrivateKeyEntry`: the key and its certificate chain (DER, end entity first).
    PrivateKey {
        key: PrivateKey,
        chain: Vec<Vec<u8>>,
    },
    /// `SecretKeyEntry`: `getAlgorithm()` and `getEncoded()`.
    SecretKey { algorithm: String, key: Vec<u8> },
    /// `TrustedCertificateEntry`.
    TrustedCertificate(Vec<u8>),
}

impl Entry {
    /// The entry class's simple name.
    pub fn class_name(&self) -> &'static str {
        match self {
            Entry::PrivateKey { .. } => "PrivateKeyEntry",
            Entry::SecretKey { .. } => "SecretKeyEntry",
            Entry::TrustedCertificate(_) => "TrustedCertificateEntry",
        }
    }
}

/// A loaded key store.
pub struct KeyStore {
    inner: Inner,
}

enum Inner {
    Jks(jks::Store),
    Pkcs12(pkcs12::Store),
    Bcfks(bcfks::Store),
}

/// `KeyStore.getInstance(type_name)` then `load(bytes, password)`.
pub fn load(type_name: &str, bytes: &[u8], password: &str) -> Result<KeyStore, Error> {
    let format = Format::named(type_name)
        .ok_or_else(|| Error::KeyStore(format!("{type_name} not found")))?;
    let jks = || jks::load(bytes, password).map(Inner::Jks);
    let pkcs12 = || pkcs12::load(bytes, password).map(Inner::Pkcs12);
    let inner = match format {
        // SUN's JKS and PKCS12 key stores are dual-format: either reads both files.
        Format::Jks => delegate(jks, pkcs12)?,
        Format::Pkcs12 => delegate(pkcs12, jks)?,
        Format::Bcfks => Inner::Bcfks(bcfks::load(bytes, password)?),
    };
    Ok(KeyStore { inner })
}

/// `KeyStore.getInstance(type_name)` then `load(bytes, null)`, as `TruststoreBuilder.loadStore` loads every truststore
/// file and a `javax.net.ssl.trustStore` without a password: neither the PKCS12 MAC nor the JKS digest is checked,
/// and PKCS12 `encryptedData` safes are skipped. BCFKS is not dual-format and takes the empty password
/// here (not asked of the oracle).
pub fn load_unprotected(type_name: &str, bytes: &[u8]) -> Result<KeyStore, Error> {
    let format = Format::named(type_name)
        .ok_or_else(|| Error::KeyStore(format!("{type_name} not found")))?;
    let jks = || jks::load_unprotected(bytes).map(Inner::Jks);
    let pkcs12 = || pkcs12::load_unprotected(bytes).map(Inner::Pkcs12);
    let inner = match format {
        Format::Jks => delegate(jks, pkcs12)?,
        Format::Pkcs12 => delegate(pkcs12, jks)?,
        Format::Bcfks => Inner::Bcfks(bcfks::load(bytes, "")?),
    };
    Ok(KeyStore { inner })
}

/// `KeyStore.getInstance(type_name, "BC")` then `load(bytes, password)`, as `DefaultCryptoProvider.getKeyStore` asks for
/// every format but JKS. BouncyCastle's `PKCS12` is its `AdaptingKeyStoreSpi`: `JKSKeyStoreSpi.engineProbe` reads two
/// `int`s (an `EOFException` under eight bytes) and picks its read-only JKS store for a JKS header, its PKCS12 store
/// otherwise.
pub fn load_bouncy(type_name: &str, bytes: &[u8], password: &str) -> Result<KeyStore, Error> {
    let inner = match Format::named(type_name) {
        Some(Format::Pkcs12) => {
            let Some(header) = bytes.get(..8) else {
                return Err(Error::Io("EOF".into()));
            };
            let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            if header[..4] == jks::MAGIC && (version == 1 || version == 2) {
                Inner::Jks(jks::load_bouncy(bytes, password)?)
            } else {
                Inner::Pkcs12(pkcs12::load_bouncy(bytes, password)?)
            }
        }
        Some(Format::Bcfks) => Inner::Bcfks(bcfks::load(bytes, password)?),
        _ => return Err(Error::KeyStore(format!("{type_name} not found"))),
    };
    Ok(KeyStore { inner })
}

/// `sun.security.util.KeyStoreDelegator.engineLoad`: the primary format, then the secondary one. A wrong-password
/// failure (an `IOException` caused by an `UnrecoverableKeyException`) of either is thrown as it is; any other failure
/// of both throws the primary's.
fn delegate(
    primary: impl FnOnce() -> Result<Inner, Error>,
    secondary: impl FnOnce() -> Result<Inner, Error>,
) -> Result<Inner, Error> {
    let outer = match primary() {
        Ok(inner) => return Ok(inner),
        Err(e) if wrong_password(&e) => return Err(e),
        Err(e) => e,
    };
    match secondary() {
        Ok(inner) => Ok(inner),
        Err(e) if wrong_password(&e) => Err(e),
        Err(_) => Err(outer),
    }
}

/// The SUN load failures whose `IOException` has an `UnrecoverableKeyException` cause.
fn wrong_password(e: &Error) -> bool {
    matches!(e, Error::Io(m) if m == "Keystore was tampered with, or password was incorrect"
        || m == "keystore password was incorrect"
        || m.starts_with("Integrity check failed: java.security.UnrecoverableKeyException"))
}

impl KeyStore {
    /// `getEntry(alias, new PasswordProtection(password))`: `None` when the alias is not in the store.
    pub fn entry(&self, alias: &str, password: &str) -> Result<Option<Entry>, Error> {
        match &self.inner {
            Inner::Jks(s) => s.entry(alias, password),
            Inner::Pkcs12(s) => s.entry(alias, password),
            Inner::Bcfks(s) => s.entry(alias, password),
        }
    }

    /// `getCertificate(alias)`, which needs no key password: a certificate entry's certificate, or a key entry's first
    /// certificate.
    pub fn certificate(&self, alias: &str) -> Option<Vec<u8>> {
        match &self.inner {
            Inner::Jks(s) => s.certificate(alias),
            Inner::Pkcs12(s) => s.certificate(alias),
            Inner::Bcfks(s) => s.certificate(alias),
        }
    }

    /// `aliases()`.
    pub fn aliases(&self) -> Vec<String> {
        match &self.inner {
            Inner::Jks(s) => s.aliases(),
            Inner::Pkcs12(s) => s.aliases(),
            Inner::Bcfks(s) => s.aliases(),
        }
    }
}

/// A password as Java `char`s.
fn utf16(password: &str) -> Vec<u16> {
    password.encode_utf16().collect()
}

/// `PBEParametersGenerator.PKCS12PasswordToBytes`: big-endian UTF-16 plus a two-byte terminator; empty for an empty
/// password.
pub(crate) fn pkcs12_password_bytes(password: &str) -> Vec<u8> {
    let chars = utf16(password);
    if chars.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u8> = chars.iter().flat_map(|c| c.to_be_bytes()).collect();
    out.extend([0, 0]);
    out
}

// Object identifiers (contents octets).
pub(crate) const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub(crate) const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub(crate) const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
pub(crate) const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];

/// Which private key a PKCS#8 `PrivateKeyInfo` holds, and the algorithm name its decoder gives it: SUN's names when
/// `bouncy` is false (`EdDSA` for both Edwards curves), BouncyCastle's otherwise.
pub(crate) fn private_key(pkcs8: Vec<u8>, bouncy: bool) -> Option<PrivateKey> {
    let info = ber::parse(&pkcs8)?.sequence()?;
    let algorithm = info.get(1)?.sequence()?;
    let oid = algorithm.first()?.oid()?;
    let (kind, name) = match oid {
        OID_RSA => (KeyKind::Rsa, "RSA".to_owned()),
        OID_EC => (KeyKind::Ec, "EC".to_owned()),
        OID_ED25519 => (
            KeyKind::EdEc("Ed25519"),
            if bouncy { "Ed25519" } else { "EdDSA" }.to_owned(),
        ),
        OID_ED448 => (
            KeyKind::EdEc("Ed448"),
            if bouncy { "Ed448" } else { "EdDSA" }.to_owned(),
        ),
        other => (KeyKind::Other, ber::oid_string(other)),
    };
    Some(PrivateKey {
        algorithm: name,
        kind,
        pkcs8,
    })
}

/// Secret key algorithm names by OID, as SUN (`KnownOIDs`) and BouncyCastle name them on load.
pub(crate) fn secret_key_algorithm(oid: &[u8]) -> String {
    match ber::oid_string(oid).as_str() {
        "2.16.840.1.101.3.4.1" => "AES".into(),
        "1.2.840.113549.2.7" => "HmacSHA1".into(),
        "1.2.840.113549.2.8" => "HmacSHA224".into(),
        "1.2.840.113549.2.9" => "HmacSHA256".into(),
        "1.2.840.113549.2.10" => "HmacSHA384".into(),
        "1.2.840.113549.2.11" => "HmacSHA512".into(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use std::path::PathBuf;

    pub fn path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src/crypto/keystore/testdata")
            .join(name)
    }

    pub fn bytes(name: &str) -> Vec<u8> {
        std::fs::read(path(name)).unwrap()
    }

    /// The `.expected` file of a fixture: the certificate's SubjectPublicKeyInfo and the certificate, DER.
    pub fn expected(name: &str) -> (Vec<u8>, Vec<u8>) {
        let text = std::fs::read_to_string(path(&format!("{name}.expected"))).unwrap();
        let mut lines = text.lines();
        let public = crate::crypto::b64_decode(lines.next().unwrap()).unwrap();
        let cert = crate::crypto::b64_decode(lines.next().unwrap()).unwrap();
        (public, cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_entry(
        file: &str,
        type_name: &str,
        key_password: &str,
    ) -> (PrivateKey, Vec<Vec<u8>>) {
        let store = load(type_name, &fixtures::bytes(file), "password").unwrap();
        match store.entry("keyalias", key_password).unwrap().unwrap() {
            Entry::PrivateKey { key, chain } => (key, chain),
            other => panic!("{file}: {}", other.class_name()),
        }
    }

    #[test]
    fn every_format_reads_the_private_keys_upstream_writes() {
        for (format, ext, type_name) in [
            ("jks", "jks", "JKS"),
            ("pkcs12", "p12", "PKCS12"),
            ("bcfks", "bcfks", "BCFKS"),
        ] {
            for (key, kind) in [
                ("rsa", KeyKind::Rsa),
                ("ec", KeyKind::Ec),
                ("ed25519", KeyKind::EdEc("Ed25519")),
            ] {
                let name = format!("{format}-{key}");
                let (k, chain) = private_entry(&format!("{name}.{ext}"), type_name, "password");
                let (public, cert) = fixtures::expected(&name);
                assert_eq!(k.kind, kind, "{name}");
                assert_eq!(chain, vec![cert.clone()], "{name}");
                assert_eq!(
                    crate::crypto::der::certificate_spki(&cert).unwrap(),
                    public,
                    "{name}"
                );
            }
            // BouncyCastle's PKCS12 writes every key under the store password, whatever the entry password.
            let key_password = if format == "pkcs12" {
                "password"
            } else {
                "keypassword"
            };
            let name = format!("{format}-rsa-keypw.{ext}");
            let (k, _) = private_entry(&name, type_name, key_password);
            assert_eq!(k.kind, KeyKind::Rsa);
        }
    }

    #[test]
    fn secret_keys() {
        let store = load("BCFKS", &fixtures::bytes("bcfks-aes.bcfks"), "password").unwrap();
        let Some(Entry::SecretKey { algorithm, key }) =
            store.entry("keyalias", "password").unwrap()
        else {
            panic!()
        };
        assert_eq!((algorithm.as_str(), key.len()), ("AES", 32));
        let store = load("PKCS12", &fixtures::bytes("pkcs12-hmac.p12"), "password").unwrap();
        let Some(Entry::SecretKey { algorithm, key }) =
            store.entry("keyalias", "password").unwrap()
        else {
            panic!()
        };
        assert_eq!((algorithm.as_str(), key.len()), ("HmacSHA256", 32));
    }

    #[test]
    fn missing_aliases_and_dual_formats() {
        let store = load("JKS", &fixtures::bytes("pkcs12-rsa.p12"), "password").unwrap();
        assert!(store.entry("invalid", "password").unwrap().is_none());
        assert!(store.entry("KeyAlias", "password").unwrap().is_some());
        let store = load("pkcs12", &fixtures::bytes("jks-rsa.jks"), "password").unwrap();
        assert_eq!(store.aliases(), vec!["keyalias".to_owned()]);
        assert_eq!(
            load("JKS", &fixtures::bytes("bcfks-rsa.bcfks"), "password").err(),
            Some(Error::Io("Invalid keystore format".into()))
        );
        assert_eq!(
            load("XYZ", b"", "password").err(),
            Some(Error::KeyStore("XYZ not found".into()))
        );
    }

    /// Oracle: BouncyCastle's PKCS12 store as `KeyStore.getInstance("PKCS12", "BC")` loads it.
    #[test]
    fn bouncy_pkcs12_failures() {
        let io = |m: &str| Some(Error::Io(m.into()));
        let load = |bytes: &[u8], password: &str| load_bouncy("PKCS12", bytes, password).err();
        for bytes in [&b""[..], b"abc", b"garbage"] {
            assert_eq!(load(bytes, "x"), io("EOF"), "{bytes:?}");
        }
        assert_eq!(
            load(b"garbage!", "x"),
            io("stream does not represent a PKCS12 key store")
        );
        assert_eq!(
            load(&fixtures::bytes("pkcs12-rsa.p12"), "wrong"),
            io("PKCS12 key store mac invalid - wrong password or corrupted file.")
        );
        let jks = fixtures::bytes("jks-rsa.jks");
        assert_eq!(
            load(&jks, "x"),
            io("password incorrect or store tampered with")
        );
        // Oracle: a JKS header under 20 bytes.
        for (bytes, message) in [
            (
                &b"\xfe\xed\xfe\xed\x00\x00\x00\x02"[..],
                "arraycopy: source index -12 out of bounds for byte[8]",
            ),
            (
                b"\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x00",
                "arraycopy: source index -8 out of bounds for byte[12]",
            ),
        ] {
            let expected = Error::Runtime {
                class: "java.lang.ArrayIndexOutOfBoundsException",
                message: message.into(),
            };
            assert_eq!(load(bytes, "x"), Some(expected));
        }
        assert_eq!(
            load(b"0abcdefghijk", "x"),
            io("DEF length 97 object truncated by 87")
        );
        assert_eq!(
            load(&jks, "password"),
            io("BC JKS store is read-only and only supports certificate entries")
        );
        let store = load_bouncy("PKCS12", &fixtures::bytes("pkcs12-rsa.p12"), "password").unwrap();
        assert!(store.entry("keyalias", "password").unwrap().is_some());
        assert!(load_bouncy("BCFKS", &fixtures::bytes("bcfks-rsa.bcfks"), "password").is_ok());
    }

    /// Oracle: SUN's JKS reads magic and version before checking them, and a dual-format store throws the
    /// secondary format's failure only when it is a wrong password.
    #[test]
    fn sun_dual_format_failures() {
        let io = |m: &str| Some(Error::Io(m.into()));
        for (bytes, expected) in [
            (&b""[..], "EOF"),
            (b"garbage", "EOF"),
            (b"garbage!", "Invalid keystore format"),
            (b"0abcdefghijk", "Invalid keystore format"),
            (b"\xfe\xed\xfe\xed\x00\x00\x00\x02", "EOF"),
            (b"\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x00", "EOF"),
        ] {
            assert_eq!(load("JKS", bytes, "x").err(), io(expected), "{bytes:?}");
        }
        assert_eq!(
            load("JKS", &fixtures::bytes("pkcs12-rsa.p12"), "x").err(),
            io("keystore password was incorrect")
        );
        assert_eq!(
            load("PKCS12", &fixtures::bytes("jks-rsa.jks"), "x").err(),
            io("Keystore was tampered with, or password was incorrect")
        );
    }
}
