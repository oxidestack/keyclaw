//! The `java-keystore` key provider (`JavaKeystoreKeyProvider`, `JavaKeystoreKeyProviderFactory`): one key out of a
//! JKS, PKCS12 or BCFKS file, its passwords optionally `${vault.<key>}` references to the vault.

use std::collections::HashMap;
use std::sync::Mutex;

use super::vault::vault_secret_or_thrown;
use super::{Config, get};
use crate::crypto::keystore::{self, Entry, Error, KeyKind};
use crate::crypto::{self, Certificate, RsaKey, ec, eddsa};
use crate::realm::{Key, KeyStatus, Material};

/// What `loadKey` returns.
pub struct Loaded {
    pub material: Material,
    pub key_type: &'static str,
    pub algorithm: String,
    /// `SIG` or `ENC`.
    pub key_use: &'static str,
    /// The kid derived from the key (`KeyUtils.createKeyId(publicKey)`); `None` for secret keys (a random id).
    pub derived_kid: Option<String>,
    /// The certificate chain, end entity first (`KeyWrapper.getCertificateChain`).
    pub chain: Vec<Certificate>,
}

/// The public half of an Edwards-curve key.
#[derive(Debug, Clone)]
pub struct OkpPublic {
    pub spki: Vec<u8>,
    pub curve: &'static str,
    pub certificate: Option<Certificate>,
}

impl OkpPublic {
    /// The raw public key (the SubjectPublicKeyInfo's BIT STRING): JWK `x`.
    pub fn raw(&self) -> Option<Vec<u8>> {
        let spki = keystore::ber::parse(&self.spki)?.sequence()?;
        let bits = spki.get(1)?;
        (bits.tag == 0x03 && bits.body.first() == Some(&0)).then(|| bits.body[1..].to_vec())
    }
}

/// `JavaAlgorithm.getJavaAlgorithm` for the secret-key algorithms.
fn java_algorithm(algorithm: &str) -> &'static str {
    match algorithm {
        "HS256" => "HmacSHA256",
        "HS384" => "HmacSHA384",
        "HS512" => "HmacSHA512",
        _ => "AES",
    }
}

/// The exception classes `loadKey`'s catch blocks turn into a `RuntimeException` message.
fn wrap(e: Error) -> String {
    match e {
        Error::KeyStore(m) => format!("KeyStore error on server. {m}"),
        Error::Io(m) => format!("IO error on server. {m}"),
        Error::NoSuchAlgorithm(m) => format!("Algorithm not available on server. {m}"),
        Error::Certificate(m) => format!("Certificate error on server. {m}"),
        Error::UnrecoverableKey(m) => format!("Key in the keystore cannot be recovered. {m}"),
        // Not caught there: the exception itself.
        Error::Runtime { class, message } => format!("{class}: {message}"),
    }
}

/// `JavaKeystoreKeyProvider.loadKey`: the key, or the message of the `RuntimeException` it throws.
pub fn load_key(config: &Config, realm_name: &str) -> Result<Loaded, String> {
    let key_use_config = get(config, "keyUse");
    let default_algorithm = if key_use_config.is_some_and(|u| u.eq_ignore_ascii_case("ENC")) {
        "RSA-OAEP"
    } else {
        "RS256"
    };
    let algorithm = get(config, "algorithm")
        .unwrap_or(default_algorithm)
        .to_owned();
    let path = get(config, "keystore").unwrap_or_default();
    let bytes = std::fs::read(path).map_err(|e| {
        let reason = match e.kind() {
            std::io::ErrorKind::NotFound => "No such file or directory",
            std::io::ErrorKind::PermissionDenied => "Permission denied",
            std::io::ErrorKind::IsADirectory => "Is a directory",
            _ if std::path::Path::new(path).is_dir() => "Is a directory",
            _ => "No such file or directory",
        };
        format!("File not found on server. {path} ({reason})")
    })?;
    // "JKS" as the default type for backwards compatibility.
    let type_name = keystore::Format::type_name(get(config, "keystoreType"), path, "JKS");
    // `vault.getStringSecret(...)`: what the vault read throws is no exception `loadKey` catches.
    let store_password = vault_secret_or_thrown(
        get(config, "keystorePassword").unwrap_or_default(),
        realm_name,
    )?;
    let store = keystore::load(&type_name, &bytes, &store_password).map_err(wrap)?;
    let alias = get(config, "keyAlias").unwrap_or_default().to_owned();

    enum Want {
        Rsa,
        Ec,
        EdDsa,
        Oct(&'static str),
    }
    let (want, key_use) = match algorithm.as_str() {
        "PS256" | "PS384" | "PS512" | "RS256" | "RS384" | "RS512" => (Want::Rsa, "SIG"),
        "RSA-OAEP" | "RSA1_5" | "RSA-OAEP-256" => (Want::Rsa, "ENC"),
        "ES256" | "ES384" | "ES512" => (Want::Ec, "SIG"),
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => (Want::Ec, "ENC"),
        "EdDSA" => (Want::EdDsa, "SIG"),
        "AES" => (Want::Oct(java_algorithm("AES")), "ENC"),
        "HS256" | "HS384" | "HS512" => (Want::Oct(java_algorithm(&algorithm)), "SIG"),
        other => return Err(format!("Keys for algorithm {other} are not supported.")),
    };
    // `checkUsage`
    if let Some(u) = key_use_config
        && !u.eq_ignore_ascii_case(key_use)
    {
        return Err(wrap(Error::UnrecoverableKey(format!(
            "Invalid use {u} for algorithm {algorithm}."
        ))));
    }
    // `checkKeyEntry`
    let key_password =
        vault_secret_or_thrown(get(config, "keyPassword").unwrap_or_default(), realm_name)?;
    let entry = store
        .entry(&alias, &key_password)
        .map_err(wrap)?
        .ok_or_else(|| {
            wrap(Error::UnrecoverableKey(format!(
                "Alias {alias} does not exists in the keystore."
            )))
        })?;
    let wanted_class = if matches!(want, Want::Oct(_)) {
        "SecretKeyEntry"
    } else {
        "PrivateKeyEntry"
    };
    if entry.class_name() != wanted_class {
        return Err(wrap(Error::UnrecoverableKey(format!(
            "Invalid {algorithm} key for alias {alias}. Key is not {wanted_class}."
        ))));
    }
    // `checkKey`
    let algorithm_is = |name: &str| {
        wrap(Error::NoSuchAlgorithm(format!(
            "Invalid {algorithm} key for alias {alias}. Algorithm is {name}."
        )))
    };
    match entry {
        Entry::SecretKey {
            algorithm: name,
            key,
        } => {
            let Want::Oct(java) = want else {
                unreachable!()
            };
            if !java.eq_ignore_ascii_case(&name) {
                return Err(algorithm_is(&name));
            }
            Ok(Loaded {
                material: Material::Secret(key),
                key_type: "OCT",
                algorithm,
                key_use,
                derived_kid: None,
                chain: Vec::new(),
            })
        }
        Entry::PrivateKey { key, chain } => {
            let fits = matches!(
                (&want, key.kind),
                (Want::Rsa, KeyKind::Rsa)
                    | (Want::Ec, KeyKind::Ec)
                    | (Want::EdDsa, KeyKind::EdEc(_))
            );
            if !fits {
                return Err(algorithm_is(&key.algorithm));
            }
            let chain: Vec<Certificate> =
                chain.into_iter().map(|der| Certificate { der }).collect();
            let certificate = chain.first().cloned();
            // The public key is the certificate's (`x509Cert.getPublicKey()`).
            let spki = certificate
                .as_ref()
                .and_then(Certificate::spki)
                .ok_or_else(|| {
                    wrap(Error::UnrecoverableKey(
                        "Invalid null certificate in the entry.".into(),
                    ))
                })?;
            let kid = Some(crypto::key_id(&spki));
            let unreadable = || {
                wrap(Error::UnrecoverableKey(
                    "Unable to decode the private key.".into(),
                ))
            };
            let (material, key_type) = match key.kind {
                KeyKind::Rsa => (
                    Material::Rsa {
                        key: Box::new(RsaKey::from_pkcs8_der(&key.pkcs8).ok_or_else(unreadable)?),
                        certificate,
                    },
                    "RSA",
                ),
                KeyKind::Ec => (
                    Material::Ec {
                        key: Box::new(ec::EcKey::from_pkcs8(&key.pkcs8).ok_or_else(unreadable)?),
                        certificate,
                    },
                    "EC",
                ),
                KeyKind::EdEc(curve) => (
                    Material::Okp {
                        key: Box::new(
                            eddsa::EdKey::from_pkcs8(&key.pkcs8, curve).ok_or_else(unreadable)?,
                        ),
                        certificate,
                    },
                    "OKP",
                ),
                KeyKind::Other => return Err(algorithm_is(&key.algorithm)),
            };
            Ok(Loaded {
                material,
                key_type,
                algorithm,
                key_use,
                derived_kid: kid,
                chain,
            })
        }
        Entry::TrustedCertificate(_) => unreachable!("checked against the entry class"),
    }
}

/// `KeyNoteUtils`: the key loaded once per component and configuration (Keycloak keeps it on the cached component
/// model), so a secret key's random kid holds as long as the component does.
static CACHE: Mutex<Option<HashMap<String, (Config, Key)>>> = Mutex::new(None);

/// `JavaKeystoreKeyProviderFactory.create` on the read path: `None` when the key cannot be loaded.
pub fn cached(
    component_id: &str,
    config: &Config,
    realm_name: &str,
    status: KeyStatus,
    priority: i64,
) -> Option<Key> {
    let mut cache = CACHE.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some((c, key)) = cache.get(component_id)
        && c == config
    {
        return Some(key.clone());
    }
    let loaded = load_key(config, realm_name).ok()?;
    let kid = get(config, "kid")
        .map(str::to_owned)
        .or(loaded.derived_kid)
        .unwrap_or_else(crypto::uuid_v4);
    // `attachKeyNotes`: the earliest notAfter of the chain and the certificate.
    let expires = loaded
        .chain
        .iter()
        .filter_map(|c| c.validity().map(|(_, to)| to))
        .min();
    let key = Key {
        provider_id: component_id.to_owned(),
        priority,
        kid,
        key_type: loaded.key_type,
        algorithm: loaded.algorithm,
        key_use: loaded.key_use.to_owned(),
        configured_status: status,
        expires,
        material: loaded.material,
    };
    cache.insert(component_id.to_owned(), (config.clone(), key.clone()));
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        format!(
            "{}/src/crypto/keystore/testdata/{name}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    fn config(file: &str, algorithm: &str, extra: &[(&str, &str)]) -> Config {
        let mut c: Config = [
            ("keystore", fixture(file)),
            ("keystorePassword", "password".into()),
            ("keyAlias", "keyalias".into()),
            ("keyPassword", "password".into()),
            ("algorithm", algorithm.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), vec![v]))
        .collect();
        for (k, v) in extra {
            super::super::put(&mut c, k, (*v).to_owned());
        }
        c
    }

    fn error(file: &str, algorithm: &str, extra: &[(&str, &str)]) -> String {
        load_key(&config(file, algorithm, extra), "r")
            .err()
            .unwrap()
    }

    /// The oracle's answers to the same components (realm master, these fixtures mounted).
    #[test]
    fn load_errors_are_the_oracles() {
        assert_eq!(
            error("bcfks-rsa.bcfks", "RS256", &[("keyAlias", "invalid")]),
            "Key in the keystore cannot be recovered. Alias invalid does not exists in the keystore."
        );
        assert_eq!(
            error("bcfks-rsa.bcfks", "RS256", &[("keyPassword", "invalid")]),
            "Key in the keystore cannot be recovered. BCFKS KeyStore unable to recover private key (keyalias): \
             javax.crypto.AEADBadTagException: mac check in CCM failed"
        );
        assert_eq!(
            error("jks-rsa.jks", "RS256", &[("keyPassword", "invalid")]),
            "Key in the keystore cannot be recovered. Cannot recover key"
        );
        assert_eq!(
            error("pkcs12-rsa.p12", "RS256", &[("keyPassword", "invalid")]),
            "Key in the keystore cannot be recovered. Get Key failed: Given final block not properly padded. Such \
             issues can arise if a bad key is used during decryption."
        );
        assert_eq!(
            error(
                "bcfks-rsa.bcfks",
                "RS256",
                &[("keystorePassword", "invalid")]
            ),
            "IO error on server. BCFKS KeyStore corrupted: MAC calculation failed"
        );
        assert_eq!(
            error("jks-rsa.jks", "RS256", &[("keystorePassword", "invalid")]),
            "IO error on server. Keystore was tampered with, or password was incorrect"
        );
        assert_eq!(
            error(
                "pkcs12-rsa.p12",
                "RS256",
                &[("keystorePassword", "invalid")]
            ),
            "IO error on server. keystore password was incorrect"
        );
        assert_eq!(
            error(
                "pkcs12-hmac.p12",
                "HS256",
                &[("keystorePassword", "invalid")]
            ),
            "IO error on server. Integrity check failed: java.security.UnrecoverableKeyException: Failed PKCS12 \
             integrity checking"
        );
        for (file, alg, is) in [
            ("bcfks-ec.bcfks", "RS256", "EC"),
            ("jks-ec.jks", "RS256", "EC"),
            ("bcfks-rsa.bcfks", "ES256", "RSA"),
            ("jks-rsa.jks", "EdDSA", "RSA"),
            ("bcfks-ed25519.bcfks", "RS256", "Ed25519"),
            ("jks-ed25519.jks", "RS256", "EdDSA"),
            ("bcfks-aes.bcfks", "HS256", "AES"),
            ("pkcs12-hmac.p12", "AES", "HmacSHA256"),
        ] {
            assert_eq!(
                error(file, alg, &[]),
                format!(
                    "Algorithm not available on server. Invalid {alg} key for alias keyalias. Algorithm is {is}."
                )
            );
        }
        assert_eq!(
            error("bcfks-rsa.bcfks", "RS256", &[("keyUse", "enc")]),
            "Key in the keystore cannot be recovered. Invalid use enc for algorithm RS256."
        );
        assert_eq!(
            error("bcfks-rsa.bcfks", "RSA-OAEP", &[("keyUse", "sig")]),
            "Key in the keystore cannot be recovered. Invalid use sig for algorithm RSA-OAEP."
        );
        assert_eq!(
            error("jks-rsa.jks", "AES", &[]),
            "Key in the keystore cannot be recovered. Invalid AES key for alias keyalias. Key is not SecretKeyEntry."
        );
        assert_eq!(
            error("bcfks-aes.bcfks", "RS256", &[]),
            "Key in the keystore cannot be recovered. Invalid RS256 key for alias keyalias. Key is not PrivateKeyEntry."
        );
        assert_eq!(
            error("jks-rsa.jks", "foo", &[]),
            "Keys for algorithm foo are not supported."
        );
        assert_eq!(
            error("bcfks-rsa.bcfks", "RS256", &[("keystoreType", "JKS")]),
            "IO error on server. Invalid keystore format"
        );
        assert_eq!(
            error("jks-rsa.jks", "RS256", &[("keystoreType", "XYZ")]),
            "KeyStore error on server. XYZ not found"
        );
        assert_eq!(
            error("jks-rsa.expected", "RS256", &[]),
            "IO error on server. Invalid keystore format"
        );
        let dir = fixture("");
        let dir = dir.trim_end_matches('/');
        assert_eq!(
            load_key(&config("x", "RS256", &[("keystore", dir)]), "r")
                .err()
                .unwrap(),
            format!("File not found on server. {dir} (Is a directory)")
        );
        assert!(
            load_key(
                &config("pkcs12-rsa.p12", "RS256", &[("keystoreType", "JKS")]),
                "r"
            )
            .is_ok()
        );
    }

    #[test]
    fn keys_load_with_the_certificates_public_key() {
        let l = load_key(&config("jks-rsa.jks", "RS256", &[]), "r").unwrap();
        let (public, cert) = crate::crypto::keystore::fixtures::expected("jks-rsa");
        assert_eq!((l.key_type, l.key_use), ("RSA", "SIG"));
        assert_eq!(l.derived_kid, Some(crypto::key_id(&public)));
        assert_eq!(l.chain, vec![Certificate { der: cert }]);
        let l = load_key(&config("bcfks-ec.bcfks", "ECDH-ES+A256KW", &[]), "r").unwrap();
        assert_eq!((l.key_type, l.key_use), ("EC", "ENC"));
        let l = load_key(&config("pkcs12-ed25519.p12", "EdDSA", &[]), "r").unwrap();
        assert_eq!(l.key_type, "OKP");
        let Material::Okp { key, certificate } = &l.material else {
            panic!()
        };
        assert_eq!(
            (key.curve, key.public.len(), certificate.is_some()),
            ("Ed25519", 32, true)
        );
        let l = load_key(&config("bcfks-aes.bcfks", "AES", &[]), "r").unwrap();
        assert_eq!((l.key_type, l.key_use, l.derived_kid), ("OCT", "ENC", None));
    }
}
