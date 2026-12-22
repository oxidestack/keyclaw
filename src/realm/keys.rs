//! Key providers (`org.keycloak.keys`): each built-in `KeyProviderFactory`'s configuration properties and
//! `validateConfiguration` (which also generates the key material it stores), and each `KeyProvider`'s loading of a
//! stored component into the key it holds (`KeyWrapper`).
//!
//! A component's configuration is a `MultivaluedHashMap<String, String>`: here a list of `(name, values)` pairs, at
//! most one per name. Its order is not contract.

use std::collections::HashMap;
use std::sync::Mutex;

use super::{Key, KeyStatus, Material};
use crate::crypto::{self, Certificate, RsaKey, ec, eddsa};

#[path = "keystore_provider.rs"]
mod keystore;
#[path = "vault.rs"]
mod vault;
pub use vault::{
    init_vault, startup_failure as vault_startup_failure, vault_secret, vault_secret_or_thrown,
    vault_string_secret,
};

pub const KEY_PROVIDER: &str = "org.keycloak.keys.KeyProvider";

/// A component's configuration.
pub type Config = Vec<(String, Vec<String>)>;

/// `ComponentModel.get(key)`: the first value.
pub fn get<'a>(config: &'a Config, name: &str) -> Option<&'a str> {
    config
        .iter()
        .find(|(k, _)| k == name)
        .and_then(|(_, v)| v.first())
        .map(String::as_str)
}

/// `ComponentModel.contains(key)`.
pub fn contains(config: &Config, name: &str) -> bool {
    config.iter().any(|(k, _)| k == name)
}

/// `ComponentModel.put(key, value)`: `putSingle`.
pub fn put(config: &mut Config, name: &str, value: String) {
    match config.iter_mut().find(|(k, _)| k == name) {
        Some((_, v)) => *v = vec![value],
        None => config.push((name.to_owned(), vec![value])),
    }
}

/// A `ProviderConfigProperty`: what stripping and validation read of it.
#[derive(Debug, Clone, Copy)]
pub struct Property {
    pub name: &'static str,
    pub label: &'static str,
    pub secret: bool,
    pub options: &'static [&'static str],
}

const fn prop(name: &'static str, label: &'static str) -> Property {
    Property {
        name,
        label,
        secret: false,
        options: &[],
    }
}

const fn list(
    name: &'static str,
    label: &'static str,
    options: &'static [&'static str],
) -> Property {
    Property {
        name,
        label,
        secret: false,
        options,
    }
}

const fn secret(name: &'static str, label: &'static str) -> Property {
    Property {
        name,
        label,
        secret: true,
        options: &[],
    }
}

// `Attributes`.
const PRIORITY: Property = prop("priority", "Priority");
const ENABLED: Property = prop("enabled", "Enabled");
const ACTIVE: Property = prop("active", "Active");
const PRIVATE_KEY: Property = secret("privateKey", "Private RSA Key");
const CERTIFICATE: Property = prop("certificate", "X509 Certificate");
/// `CryptoIntegration.getProvider().getSupportedRsaKeySizes()` of the default (non-FIPS) provider.
const KEY_SIZE: Property = list("keySize", "Key size", &["1024", "2048", "3072", "4096"]);
const KEY_USE: Property = list("keyUse", "Key use", &["sig", "enc"]);
const EC_GENERATE_CERTIFICATE: Property = prop("ecGenerateCertificate", "Generate Certificate");
const SECRET_SIZE: Property = list(
    "secretSize",
    "Secret size",
    &["16", "24", "32", "64", "128", "256", "512"],
);
const AES_SECRET_SIZE: Property = list("secretSize", "AES Key size", &["16", "24", "32"]);
const RS_ALGORITHM: Property = list(
    "algorithm",
    "Algorithm",
    &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
);
const HS_ALGORITHM: Property = list("algorithm", "Algorithm", &["HS256", "HS384", "HS512"]);
const RS_ENC_ALGORITHM: Property = list(
    "algorithm",
    "Algorithm",
    &["RSA1_5", "RSA-OAEP", "RSA-OAEP-256"],
);
const CURVES: &[&str] = &["P-256", "P-384", "P-521"];
const ECDSA_CURVE: Property = list("ecdsaEllipticCurveKey", "Elliptic Curve", CURVES);
const ECDH_CURVE: Property = list("ecdhEllipticCurveKey", "Elliptic Curve", CURVES);
const ECDH_ALGORITHM: Property = list(
    "ecdhAlgorithm",
    "Algorithm",
    &[
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A192KW",
        "ECDH-ES+A256KW",
    ],
);
const EDDSA_CURVE: Property = list(
    "eddsaEllipticCurveKey",
    "Elliptic Curve",
    &["Ed25519", "Ed448"],
);
/// `JavaKeystoreKeyProviderFactory.mergedAlgorithmProperties`.
const KEYSTORE_ALGORITHM: Property = list(
    "algorithm",
    "Algorithm",
    &[
        "AES",
        "EdDSA",
        "ES256",
        "ES384",
        "ES512",
        "HS256",
        "HS384",
        "HS512",
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "RSA1_5",
        "RSA-OAEP",
        "RSA-OAEP-256",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A192KW",
        "ECDH-ES+A256KW",
    ],
);
/// `CryptoIntegration.getProvider().getSupportedKeyStoreTypes()` of the default provider.
const KEYSTORE_TYPE: Property = list("keystoreType", "Keystore Type", &["JKS", "PKCS12", "BCFKS"]);

const KEYSTORE: Property = prop("keystore", "Keystore");
const KEYSTORE_PASSWORD: Property = secret("keystorePassword", "Keystore Password");
const KEY_ALIAS: Property = prop("keyAlias", "Key Alias");
const KEY_PASSWORD: Property = secret("keyPassword", "Key Password");
const JAVA_KEYSTORE: &[Property] = &[
    PRIORITY,
    ENABLED,
    ACTIVE,
    KEYSTORE_ALGORITHM,
    KEYSTORE,
    KEYSTORE_PASSWORD,
    KEYSTORE_TYPE,
    KEY_ALIAS,
    KEY_PASSWORD,
    KEY_USE,
];

/// The `KeyProviderFactory` ids keyclaw knows, with `getConfigProperties()` (plus the common ones: none).
pub fn properties(provider_id: &str) -> Option<&'static [Property]> {
    Some(match provider_id {
        "rsa-generated" => &[PRIORITY, ENABLED, ACTIVE, KEY_SIZE, RS_ALGORITHM],
        "rsa-enc-generated" => &[PRIORITY, ENABLED, ACTIVE, KEY_SIZE, RS_ENC_ALGORITHM],
        "rsa" => &[
            PRIORITY,
            ENABLED,
            ACTIVE,
            PRIVATE_KEY,
            CERTIFICATE,
            RS_ALGORITHM,
        ],
        "rsa-enc" => &[
            PRIORITY,
            ENABLED,
            ACTIVE,
            PRIVATE_KEY,
            CERTIFICATE,
            RS_ENC_ALGORITHM,
        ],
        "hmac-generated" => &[PRIORITY, ENABLED, ACTIVE, SECRET_SIZE, HS_ALGORITHM],
        "aes-generated" => &[PRIORITY, ENABLED, ACTIVE, AES_SECRET_SIZE],
        "ecdsa-generated" => &[
            PRIORITY,
            ENABLED,
            ACTIVE,
            EC_GENERATE_CERTIFICATE,
            ECDSA_CURVE,
        ],
        "ecdh-generated" => &[
            PRIORITY,
            ENABLED,
            ACTIVE,
            EC_GENERATE_CERTIFICATE,
            ECDH_CURVE,
            ECDH_ALGORITHM,
        ],
        "eddsa-generated" => &[PRIORITY, ENABLED, ACTIVE, EDDSA_CURVE],
        "java-keystore" => JAVA_KEYSTORE,
        _ => return None,
    })
}

/// Why a component's configuration is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// `ComponentValidationException`: its message with the parameters formatted in (`MessageFormat`); 400.
    Message(String),
    /// Configuration keyclaw cannot load yet (named for the log); the request fails as an unexpected error.
    Unsupported(String),
}

fn invalid(message: impl Into<String>) -> Invalid {
    Invalid::Message(message.into())
}

/// `ConfigurationValidationHelper`.
struct Check<'a>(&'a Config);

impl Check<'_> {
    fn values(&self, name: &str) -> Option<&Vec<String>> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn single(&self, p: &Property, required: bool) -> Result<&Self, Invalid> {
        if self.values(p.name).is_some_and(|v| v.len() > 1) {
            return Err(invalid(format!("'{}' should be a single entry", p.label)));
        }
        if required && self.values(p.name).is_none() {
            return Err(invalid(format!("'{}' is required", p.label)));
        }
        Ok(self)
    }

    fn long(&self, p: &Property) -> Result<&Self, Invalid> {
        self.single(p, false)?;
        if let Some(v) = get(self.0, p.name)
            && parse_long(v).is_none()
        {
            return Err(invalid(format!("'{}' should be a number", p.label)));
        }
        Ok(self)
    }

    fn boolean(&self, p: &Property) -> Result<&Self, Invalid> {
        self.single(p, false)?;
        if let Some(v) = get(self.0, p.name)
            && v != "true"
            && v != "false"
        {
            return Err(invalid(format!(
                "'{}' should be 'true' or 'false'",
                p.label
            )));
        }
        Ok(self)
    }

    fn list(&self, p: &Property) -> Result<&Self, Invalid> {
        self.single(p, false)?;
        if let Some(v) = get(self.0, p.name)
            && !p.options.contains(&v)
        {
            return Err(invalid(format!(
                "'{}' should be {}",
                p.label,
                join_or(p.options)
            )));
        }
        Ok(self)
    }

    /// `checkLong(PRIORITY)`, `checkBoolean(ENABLED)`, `checkBoolean(ACTIVE)`: every factory starts with these.
    fn common(&self) -> Result<&Self, Invalid> {
        self.long(&PRIORITY)?.boolean(&ENABLED)?.boolean(&ACTIVE)
    }
}

/// `Long.parseLong`: an optional sign and decimal digits.
fn parse_long(v: &str) -> Option<i64> {
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// `StringUtil.joinValuesWithLogicalCondition("or", values)`: `a, b or c`.
fn join_or(values: &[&str]) -> String {
    match values {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [init @ .., last] => format!("{} or {last}", init.join(", ")),
    }
}

/// `Integer.parseInt` of a value already checked against a list of numbers.
fn int(config: &Config, name: &str) -> Option<usize> {
    get(config, name).and_then(|v| v.parse().ok())
}

/// `KeyProviderFactory.validateConfiguration` of `provider_id` in realm `realm_name`: checks `config` and stores the
/// key material the factory generates into it. `now_millis` dates generated certificates.
pub fn validate(
    provider_id: &str,
    realm_name: &str,
    config: &mut Config,
    now_millis: i64,
) -> Result<(), Invalid> {
    match provider_id {
        "rsa-generated" | "rsa-enc-generated" => {
            Check(config).common()?.list(&KEY_SIZE)?;
            // `AbstractGeneratedRsaKeyProviderFactory.init`: `keySize` of the provider's SPI configuration.
            let default = super::template::rsa_size(provider_id);
            let size = int(config, "keySize").unwrap_or(default);
            let current = if contains(config, "privateKey") && contains(config, "certificate") {
                let key = get(config, "privateKey")
                    .and_then(RsaKey::from_stored)
                    .ok_or_else(|| invalid("Failed to generate keys"))?;
                Some(key.bits())
            } else {
                None
            };
            if current != Some(size) {
                let key = RsaKey::generate(size).map_err(|_| invalid("Failed to generate keys"))?;
                put(config, "privateKey", key.stored_private_key());
                put(
                    config,
                    "certificate",
                    crypto::b64(&key.self_signed_v1(realm_name, now_millis)),
                );
                if current.is_none() {
                    log_generated(provider_id, realm_name);
                } else {
                    debug(provider_id, || {
                        format!("Key size changed, generating new keys for {realm_name}")
                    });
                }
            }
            Ok(())
        }
        "rsa" | "rsa-enc" => {
            Check(config)
                .common()?
                .single(&PRIVATE_KEY, true)?
                .single(&CERTIFICATE, false)?;
            let key = get(config, "privateKey")
                .and_then(RsaKey::from_stored)
                .ok_or_else(|| invalid("Failed to decode private key"))?;
            if contains(config, "certificate") {
                let certificate = get(config, "certificate")
                    .and_then(Certificate::from_stored)
                    .filter(|c| c.spki().is_some() && c.validity().is_some())
                    .ok_or_else(|| invalid("Failed to decode certificate"))?;
                if certificate.spki() != Some(key.spki_der()) {
                    return Err(invalid("Certificate does not match private key"));
                }
                if !certificate.valid_at(now_millis) {
                    return Err(invalid("Certificate is not valid"));
                }
            } else {
                put(
                    config,
                    "certificate",
                    crypto::b64(&key.self_signed_v1(realm_name, now_millis)),
                );
            }
            Ok(())
        }
        "hmac-generated" | "aes-generated" => {
            // `AbstractGeneratedSecretKeyProviderFactory` checks the HMAC list for both (`Attributes.SECRET_SIZE_PROPERTY`).
            Check(config).common()?.list(&SECRET_SIZE)?;
            let default = if provider_id == "aes-generated" {
                16
            } else {
                128
            };
            if !contains(config, "secret") {
                let size = int(config, "secretSize").unwrap_or(default);
                generate_secret(config, size);
                log_generated(provider_id, realm_name);
            } else {
                let current = get(config, "secret")
                    .and_then(crypto::b64url_decode)
                    .map_or(0, |s| s.len());
                let size = int(config, "secretSize").unwrap_or(current);
                if current != size {
                    generate_secret(config, size);
                    debug(provider_id, || {
                        format!("Secret size changed, generating new secret for {realm_name}")
                    });
                } else if get(config, "secretSize").is_none() && current != default {
                    put(config, "secretSize", current.to_string());
                }
            }
            Ok(())
        }
        "ecdsa-generated" | "ecdh-generated" => {
            let (curve_property, private, public) = ec_names(provider_id);
            Check(config)
                .common()?
                .boolean(&EC_GENERATE_CERTIFICATE)?
                .list(curve_property)?;
            let wanted = get(config, curve_property.name)
                .unwrap_or("P-256")
                .to_owned();
            let current = if contains(config, private) && contains(config, public) {
                let spki = get(config, public)
                    .and_then(crypto::b64_decode)
                    .and_then(|der| ec::from_spki(&der))
                    .ok_or_else(|| invalid("Failed to get EC from its public key"))?;
                Some(format!("P-{}", spki.0.field_bits()))
            } else {
                None
            };
            if current.as_deref() != Some(wanted.as_str()) {
                let curve = ec::Curve::named(&wanted)
                    .ok_or_else(|| invalid("Failed to generate EC keys"))?;
                let key = ec::EcKey::generate(curve);
                put(config, private, crypto::b64(&key.pkcs8_der()));
                put(config, public, crypto::b64(&key.spki_der()));
                put(config, curve_property.name, wanted);
                if current.is_none() {
                    log_generated(provider_id, realm_name);
                } else {
                    debug(provider_id, || {
                        format!("Elliptic Curve changed, generating new keys for {realm_name}")
                    });
                }
            }
            Ok(())
        }
        "eddsa-generated" => {
            Check(config).common()?.list(&EDDSA_CURVE)?;
            let wanted = get(config, EDDSA_CURVE.name)
                .unwrap_or("Ed25519")
                .to_owned();
            let current =
                if contains(config, "eddsaPrivateKey") && contains(config, "eddsaPublicKey") {
                    let (curve, _) = get(config, "eddsaPublicKey")
                        .and_then(crypto::b64_decode)
                        .and_then(|der| eddsa::from_spki(&der))
                        .ok_or_else(|| {
                            invalid("Failed to get Twisted Edwards Curve from its public key")
                        })?;
                    Some(curve)
                } else {
                    None
                };
            if current != Some(wanted.as_str()) {
                let key = eddsa::EdKey::generate(&wanted)
                    .ok_or_else(|| invalid("Failed to generate EdDSA keys"))?;
                put(config, "eddsaPrivateKey", crypto::b64(&key.pkcs8_der()));
                put(config, "eddsaPublicKey", crypto::b64(&key.spki_der()));
                put(config, EDDSA_CURVE.name, wanted);
                if current.is_none() {
                    log_generated(provider_id, realm_name);
                } else {
                    debug(provider_id, || {
                        format!(
                            "Twisted Edwards Curve changed, generating new keys for {realm_name}"
                        )
                    });
                }
            }
            Ok(())
        }
        "java-keystore" => {
            Check(config)
                .common()?
                .single(&KEYSTORE, true)?
                .single(&KEYSTORE_PASSWORD, true)?
                .single(&KEYSTORE_TYPE, false)?
                .single(&KEY_ALIAS, true)?
                .single(&KEY_PASSWORD, true)?;
            let loaded = keystore::load_key(config, realm_name)
                .map_err(|e| invalid(format!("Failed to load keys. {e}")))?;
            // `validateCertificateChain`: PKIX with the last certificate as the trust anchor, at the system time.
            if !loaded.chain.is_empty()
                && loaded
                    .chain
                    .iter()
                    .any(|c| !c.valid_at(crate::clock::system_millis()))
            {
                return Err(invalid(
                    "Certificate error on server. validity check failed",
                ));
            }
            Ok(())
        }
        _ => Err(Invalid::Unsupported(format!(
            "keyclaw does not know the key provider {provider_id}"
        ))),
    }
}

/// The logger of a generated provider's factory (`getLogger()` / `logger()`, the factory's class), where its
/// `validateConfiguration` records go.
fn factory_category(provider_id: &str) -> Option<&'static str> {
    Some(match provider_id {
        "rsa-generated" => "org.keycloak.keys.GeneratedRsaKeyProviderFactory",
        "rsa-enc-generated" => "org.keycloak.keys.GeneratedRsaEncKeyProviderFactory",
        "ecdsa-generated" => "org.keycloak.keys.GeneratedEcdsaKeyProviderFactory",
        "ecdh-generated" => "org.keycloak.keys.GeneratedEcdhKeyProviderFactory",
        "eddsa-generated" => "org.keycloak.keys.GeneratedEddsaKeyProviderFactory",
        "hmac-generated" => "org.keycloak.keys.GeneratedHmacKeyProviderFactory",
        "aes-generated" => "org.keycloak.keys.GeneratedAesKeyProviderFactory",
        _ => return None,
    })
}

/// A DEBUG record of `provider_id`'s factory.
fn debug(provider_id: &str, message: impl FnOnce() -> String) {
    if let Some(category) = factory_category(provider_id) {
        crate::logging::log_lazy(crate::logging::Level::Debug, category, "main", 1, message);
    }
}

/// What a generated provider's `validateConfiguration` logs once it generated the key material a new component
/// lacked: `Generated keys for {0}` (RSA, EC, EdDSA: `AbstractGeneratedRsaKeyProviderFactory.java:104`,
/// `AbstractGeneratedEcKeyProviderFactory.java:93`, `GeneratedEddsaKeyProviderFactory.java:111`) or
/// `Generated secret for {0}` (HMAC, AES: `AbstractGeneratedSecretKeyProviderFactory.java:44`).
pub(crate) fn log_generated(provider_id: &str, realm_name: &str) {
    let what = if matches!(provider_id, "hmac-generated" | "aes-generated") {
        "secret"
    } else {
        "keys"
    };
    debug(provider_id, || format!("Generated {what} for {realm_name}"));
}

/// `AbstractGeneratedSecretKeyProviderFactory.generateSecret`: a new secret and a new random kid.
fn generate_secret(config: &mut Config, size: usize) {
    put(
        config,
        "secret",
        crypto::b64url(&crypto::random_bytes(size)),
    );
    put(config, "kid", crypto::uuid_v4());
}

fn ec_names(provider_id: &str) -> (&'static Property, &'static str, &'static str) {
    if provider_id == "ecdh-generated" {
        (&ECDH_CURVE, "ecdhPrivateKey", "ecdhPublicKey")
    } else {
        (&ECDSA_CURVE, "ecdsaPrivateKey", "ecdsaPublicKey")
    }
}

/// Certificates the EC providers build on load (`ecGenerateCertificate`): Keycloak keeps them on the cached component
/// model, so one per component and key for as long as the server runs.
static EC_CERTIFICATES: Mutex<Option<HashMap<(String, String), Certificate>>> = Mutex::new(None);

fn ec_certificate(component_id: &str, key: &ec::EcKey, realm_name: &str) -> Certificate {
    let mut cache = EC_CERTIFICATES.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    cache
        .entry((component_id.to_owned(), crypto::b64(&key.spki_der())))
        .or_insert_with(|| Certificate {
            der: crypto::ec_self_signed_v1(key, realm_name, super::seed::now_millis()),
        })
        .clone()
}

/// `ComponentModel.get(key, true)` of a boolean: `Boolean.valueOf`.
fn flag(config: &Config, name: &str) -> bool {
    get(config, name).is_none_or(|v| v.eq_ignore_ascii_case("true"))
}

/// The key the provider `provider_id` of component `component_id` holds, as its `KeyProviderFactory.create` loads it;
/// `None` when it loads none (or keyclaw does not load that provider yet).
pub fn load(
    component_id: &str,
    provider_id: &str,
    config: &Config,
    realm_name: &str,
) -> Option<Key> {
    let status = KeyStatus::from(flag(config, "active"), flag(config, "enabled"));
    let priority = get(config, "priority").and_then(parse_long).unwrap_or(0);
    let base = |kid: String,
                key_type: &'static str,
                algorithm: String,
                key_use: &str,
                material: Material| Key {
        provider_id: component_id.to_owned(),
        priority,
        kid,
        key_type,
        algorithm,
        key_use: key_use.to_owned(),
        configured_status: status,
        expires: None,
        material,
    };
    match provider_id {
        "rsa-generated" | "rsa-enc-generated" | "rsa" | "rsa-enc" => {
            let key = RsaKey::from_stored(get(config, "privateKey")?)?;
            let certificate = get(config, "certificate").and_then(Certificate::from_stored);
            // `create`: the -enc providers force `ENC`; the others default to `SIG`.
            let key_use = if provider_id.ends_with("-enc") || provider_id == "rsa-enc-generated" {
                "ENC".to_owned()
            } else {
                get(config, "keyUse")
                    .map(str::to_ascii_uppercase)
                    .unwrap_or_else(|| "SIG".into())
            };
            let default_alg = if key_use == "ENC" {
                "RSA-OAEP"
            } else {
                "RS256"
            };
            let kid = get(config, "kid")
                .map(str::to_owned)
                .unwrap_or_else(|| crypto::key_id(&key.spki_der()));
            // `ImportedRsaKeyProvider` (also behind `rsa-enc-generated`): `KeyNoteUtils` passivates the key once its
            // certificate has expired.
            let expires = if provider_id == "rsa-generated" {
                None
            } else {
                certificate
                    .as_ref()
                    .and_then(Certificate::validity)
                    .map(|(_, to)| to)
            };
            let mut k = base(
                kid,
                "RSA",
                get(config, "algorithm").unwrap_or(default_alg).to_owned(),
                &key_use,
                Material::Rsa {
                    key: Box::new(key),
                    certificate,
                },
            );
            k.expires = expires;
            Some(k)
        }
        "hmac-generated" | "aes-generated" => {
            let secret = crypto::b64url_decode(get(config, "secret")?)?;
            let (key_use, algorithm) = if provider_id == "aes-generated" {
                ("ENC", "AES".to_owned())
            } else {
                (
                    "SIG",
                    get(config, "algorithm").unwrap_or("HS256").to_owned(),
                )
            };
            Some(base(
                get(config, "kid")?.to_owned(),
                "OCT",
                algorithm,
                key_use,
                Material::Secret(secret),
            ))
        }
        "ecdsa-generated" | "ecdh-generated" => {
            let (curve_property, private, public) = ec_names(provider_id);
            let key = ec::EcKey::from_pkcs8(&crypto::b64_decode(get(config, private)?)?)?;
            let (_, x, y) = ec::from_spki(&crypto::b64_decode(get(config, public)?)?)?;
            if (&x, &y) != (&key.x, &key.y) {
                return None;
            }
            let certificate = match get(config, "certificate").and_then(Certificate::from_stored) {
                Some(c) => Some(c),
                None if get(config, "ecGenerateCertificate")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")) =>
                {
                    Some(ec_certificate(component_id, &key, realm_name))
                }
                None => None,
            };
            let (algorithm, key_use) = if provider_id == "ecdh-generated" {
                // `getAlgorithmOrDefault` of an EC key without algorithm and curve falls through to RS256.
                (
                    get(config, "ecdhAlgorithm").unwrap_or("RS256").to_owned(),
                    "ENC",
                )
            } else {
                let curve = get(config, curve_property.name).unwrap_or_default();
                (es_algorithm(curve)?.to_owned(), "SIG")
            };
            Some(base(
                crypto::key_id(&key.spki_der()),
                "EC",
                algorithm,
                key_use,
                Material::Ec {
                    key: Box::new(key),
                    certificate,
                },
            ))
        }
        "eddsa-generated" => {
            // `GeneratedEddsaKeyProvider.loadKey`: a stored key that does not decode loads nothing.
            let pkcs8 = crypto::b64_decode(get(config, "eddsaPrivateKey")?)?;
            let spki = crypto::b64_decode(get(config, "eddsaPublicKey")?)?;
            let (curve, x) = eddsa::from_spki(&spki)?;
            if !eddsa::private_matches(&pkcs8, curve, &x) {
                return None;
            }
            let kid = crypto::key_id(&spki);
            let key = eddsa::EdKey::from_pkcs8(&pkcs8, curve)?;
            Some(base(
                kid,
                "OKP",
                "EdDSA".to_owned(),
                "SIG",
                Material::Okp {
                    key: Box::new(key),
                    certificate: None,
                },
            ))
        }
        "java-keystore" => keystore::cached(component_id, config, realm_name, status, priority),
        _ => None,
    }
}

/// The public half of an Edwards-curve key (`OKP` keys).
pub fn okp_public(key: &Key) -> Option<keystore::OkpPublic> {
    let Material::Okp {
        key: ed,
        certificate,
    } = &key.material
    else {
        return None;
    };
    Some(keystore::OkpPublic {
        spki: ed.spki_der(),
        curve: ed.curve,
        certificate: certificate.clone(),
    })
}

/// `KeyProviderFactory.createFallbackKeys`: the generated provider and configuration of the `fallback-<alg>`
/// component Keycloak adds when the realm has no active key for `key_use` and `algorithm`; `None` when no factory
/// creates one .
pub fn fallback(key_use: &str, algorithm: &str) -> Option<(&'static str, Config)> {
    let priority = ("priority".to_owned(), vec!["-100".to_owned()]);
    let with =
        |name: &str, value: &str| vec![priority.clone(), (name.to_owned(), vec![value.to_owned()])];
    Some(match (key_use, algorithm) {
        ("SIG", "RS256" | "PS256" | "RS384" | "PS384" | "RS512" | "PS512") => {
            ("rsa-generated", with("algorithm", algorithm))
        }
        ("ENC", "RSA1_5" | "RSA-OAEP" | "RSA-OAEP-256") => {
            ("rsa-enc-generated", with("algorithm", algorithm))
        }
        ("SIG", "HS256" | "HS384" | "HS512") => ("hmac-generated", with("algorithm", algorithm)),
        ("SIG", "EdDSA") => ("eddsa-generated", with("eddsaEllipticCurveKey", "Ed25519")),
        ("ENC", "AES") => ("aes-generated", vec![priority]),
        ("SIG", "ES256" | "ES384" | "ES512") => {
            let curve = match algorithm {
                "ES256" => "P-256",
                "ES384" => "P-384",
                _ => "P-521",
            };
            ("ecdsa-generated", with("ecdsaEllipticCurveKey", curve))
        }
        // `GeneratedEcdhKeyProviderFactory.getEcEllipticCurveKey(algorithm)`.
        ("ENC", "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW") => {
            let curve = match algorithm {
                "ECDH-ES" | "ECDH-ES+A128KW" => "P-256",
                "ECDH-ES+A192KW" => "P-384",
                _ => "P-521",
            };
            ("ecdh-generated", with("ecdhEllipticCurveKey", curve))
        }
        _ => return None,
    })
}

/// `DefaultKeyManager.getActiveKey(realm, use, algorithm)`: the realm's active key, else the key of a new
/// `fallback-<alg>` component (`createFallbackKeys`, then `RealmAdapter.addComponentModel`: validated, stored, the
/// realm cache rebuilt). The realm is read afresh first, so a fallback an earlier step of the same request created is
/// reused. An error when no key can be found or made (Keycloak's `RuntimeException`).
pub async fn active_or_fallback(
    realm: &super::Realm,
    key_use: &str,
    algorithm: &str,
) -> Result<Key, String> {
    let current = super::realm_by_id(&realm.id);
    let current = current.as_deref().unwrap_or(realm);
    if let Some(k) = current.active_key(key_use, algorithm) {
        return Ok(k.clone());
    }
    let failed = || {
        format!(
            "Failed to find key: realm={} algorithm={algorithm} use={key_use}",
            realm.name
        )
    };
    let Some((provider_id, mut config)) = fallback(key_use, algorithm) else {
        return Err(failed());
    };
    validate(
        provider_id,
        &realm.name,
        &mut config,
        super::seed::now_millis(),
    )
    .map_err(|_| failed())?;
    let id = crypto::uuid_v4();
    let mut writes = vec![crate::store::Write::Insert {
        table: "component",
        values: vec![
            ("id", serde_json::json!(id)),
            ("name", serde_json::json!(format!("fallback-{algorithm}"))),
            ("parent_id", serde_json::json!(realm.id)),
            ("provider_id", serde_json::json!(provider_id)),
            ("provider_type", serde_json::json!(KEY_PROVIDER)),
            ("realm_id", serde_json::json!(realm.id)),
            ("sub_type", serde_json::Value::Null),
        ],
    }];
    for (name, values) in &config {
        for value in values {
            writes.push(crate::store::Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", serde_json::json!(crypto::uuid_v4())),
                    ("component_id", serde_json::json!(id)),
                    ("name", serde_json::json!(name)),
                    ("value", serde_json::json!(value)),
                ],
            });
        }
    }
    crate::store::backend().execute(&writes).await?;
    super::reload().await?;
    let key = super::realm_by_id(&realm.id)
        .and_then(|r| r.active_key(key_use, algorithm).cloned())
        .ok_or_else(failed)?;
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Info,
        category: "org.keycloak.keys.DefaultKeyManager",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!(
            "No keys found for realm={} and algorithm={algorithm} for use={key_use}. Generating keys.",
            realm.name
        ),
    });
    Ok(key)
}

/// [`active_or_fallback`] from synchronous code: blocks the worker (`block_in_place`) on the multi-thread runtime; an
/// error elsewhere.
pub fn active_or_fallback_blocking(
    realm: &super::Realm,
    key_use: &str,
    algorithm: &str,
) -> Result<Key, String> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    if let Some(k) = realm.active_key(key_use, algorithm) {
        return Ok(k.clone());
    }
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| {
                h.block_on(active_or_fallback(realm, key_use, algorithm))
            })
        }
        _ => Err(format!("no active {algorithm} key")),
    }
}

/// `GeneratedEcdsaKeyProviderFactory.convertECDomainParmNistRepToJWSAlgorithm`.
fn es_algorithm(curve: &str) -> Option<&'static str> {
    match curve {
        "P-256" => Some("ES256"),
        "P-384" => Some("ES384"),
        "P-521" => Some("ES512"),
        _ => None,
    }
}

/// The public point of an EC key as a JWK's `crv`, `x`, `y`.
pub fn ec_jwk_point(key: &ec::EcKey) -> (String, String, String) {
    let size = key.curve.size;
    (
        format!("P-{}", key.curve.field_bits()),
        crypto::b64url(&ec::fixed(&key.x, size)),
        crypto::b64url(&ec::fixed(&key.y, size)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Config {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect()
    }

    #[test]
    fn validation_messages_are_the_factories() {
        let mut c = cfg(&[("secretSize", "1234")]);
        assert_eq!(
            validate("hmac-generated", "r", &mut c, 0),
            Err(invalid(
                "'Secret size' should be 16, 24, 32, 64, 128, 256 or 512"
            ))
        );
        let mut c = cfg(&[("keySize", "1234")]);
        assert_eq!(
            validate("rsa-generated", "r", &mut c, 0),
            Err(invalid("'Key size' should be 1024, 2048, 3072 or 4096"))
        );
        let mut c = cfg(&[("ecdsaEllipticCurveKey", "K-163")]);
        assert_eq!(
            validate("ecdsa-generated", "r", &mut c, 0),
            Err(invalid("'Elliptic Curve' should be P-256, P-384 or P-521"))
        );
        let mut c: Config = vec![("priority".into(), vec!["a".into(), "b".into()])];
        assert_eq!(
            validate("rsa", "r", &mut c, 0),
            Err(invalid("'Priority' should be a single entry"))
        );
        let mut c = cfg(&[("enabled", "invalid")]);
        assert_eq!(
            validate("rsa", "r", &mut c, 0),
            Err(invalid("'Enabled' should be 'true' or 'false'"))
        );
        let mut c = cfg(&[]);
        assert_eq!(
            validate("rsa", "r", &mut c, 0),
            Err(invalid("'Private RSA Key' is required"))
        );
        let mut c = cfg(&[("privateKey", "nonsense")]);
        assert_eq!(
            validate("rsa-enc", "r", &mut c, 0),
            Err(invalid("Failed to decode private key"))
        );
        let mut c = cfg(&[
            ("keystore", "/nosuchfile"),
            ("keystorePassword", "p"),
            ("keyAlias", "a"),
            ("keyPassword", "p"),
        ]);
        assert_eq!(
            validate("java-keystore", "r", &mut c, 0),
            Err(invalid(
                "Failed to load keys. File not found on server. /nosuchfile (No such file or directory)"
            ))
        );
        let ks = |file: &str| {
            let path = format!(
                "{}/src/crypto/keystore/testdata/{file}",
                env!("CARGO_MANIFEST_DIR")
            );
            cfg(&[
                ("keystore", &path),
                ("keystorePassword", "password"),
                ("keyAlias", "keyalias"),
                ("keyPassword", "password"),
            ])
        };
        // `validateCertificateChain` (PKIX) refuses an expired certificate; no `Failed to load keys.` prefix.
        assert_eq!(
            validate("java-keystore", "r", &mut ks("bcfks-rsa-expired.bcfks"), 0),
            Err(invalid(
                "Certificate error on server. validity check failed"
            ))
        );
        let mut c = ks("bcfks-rsa.bcfks");
        validate("java-keystore", "r", &mut c, 0).unwrap();
        assert_eq!(c.len(), 4, "validation adds nothing to the configuration");
        let k = load("cid", "java-keystore", &c, "r").unwrap();
        assert_eq!(
            (k.key_type, k.algorithm.as_str(), k.key_use.as_str()),
            ("RSA", "RS256", "SIG")
        );
        assert!(k.expires.is_some());
    }

    #[test]
    fn generated_providers_store_and_load_their_keys() {
        let mut c = cfg(&[("priority", "5")]);
        validate("hmac-generated", "r", &mut c, 0).unwrap();
        assert_eq!(
            crypto::b64url_decode(get(&c, "secret").unwrap())
                .unwrap()
                .len(),
            128
        );
        let k = load("id", "hmac-generated", &c, "r").unwrap();
        assert_eq!(
            (k.key_type, k.algorithm.as_str(), k.priority),
            ("OCT", "HS256", 5)
        );

        let mut c = cfg(&[
            ("ecdhEllipticCurveKey", "P-384"),
            ("ecdhAlgorithm", "ECDH-ES+A192KW"),
        ]);
        validate("ecdh-generated", "r", &mut c, 0).unwrap();
        let k = load("id", "ecdh-generated", &c, "r").unwrap();
        assert_eq!(
            (k.key_type, k.algorithm.as_str(), k.key_use.as_str()),
            ("EC", "ECDH-ES+A192KW", "ENC")
        );

        let mut c = cfg(&[("ecGenerateCertificate", "true")]);
        validate("ecdsa-generated", "r", &mut c, 0).unwrap();
        assert_eq!(get(&c, "ecdsaEllipticCurveKey"), Some("P-256"));
        let k = load("id", "ecdsa-generated", &c, "r").unwrap();
        assert_eq!(k.algorithm, "ES256");
        let Material::Ec { certificate, .. } = &k.material else {
            panic!()
        };
        assert!(certificate.is_some());
        let kid = k.kid.clone();
        // A curve change regenerates the keys.
        put(&mut c, "ecdsaEllipticCurveKey", "P-521".into());
        validate("ecdsa-generated", "r", &mut c, 0).unwrap();
        let k = load("id", "ecdsa-generated", &c, "r").unwrap();
        assert_eq!(k.algorithm, "ES512");
        assert_ne!(k.kid, kid);
    }

    #[test]
    fn imported_rsa_keys_are_checked_against_their_certificate() {
        let key = RsaKey::generate(1024).unwrap();
        let other = RsaKey::generate(1024).unwrap();
        let now = 1_790_941_918_959;
        let mut c = cfg(&[("privateKey", &key.stored_private_key())]);
        validate("rsa", "r", &mut c, now).unwrap();
        assert!(contains(&c, "certificate"));
        let mut c = cfg(&[
            ("privateKey", &key.stored_private_key()),
            ("certificate", &crypto::b64(&other.self_signed_v1("t", now))),
        ]);
        assert_eq!(
            validate("rsa", "r", &mut c, now),
            Err(invalid("Certificate does not match private key"))
        );
        let mut c = cfg(&[
            ("privateKey", &key.stored_private_key()),
            ("certificate", "nonsense"),
        ]);
        assert_eq!(
            validate("rsa", "r", &mut c, now),
            Err(invalid("Failed to decode certificate"))
        );
        let mut c = cfg(&[
            ("privateKey", &key.stored_private_key()),
            ("certificate", &crypto::b64(&key.self_signed_v1("t", now))),
        ]);
        let late = now + 11 * 366 * 86_400_000;
        assert_eq!(
            validate("rsa", "r", &mut c, late),
            Err(invalid("Certificate is not valid"))
        );
        let k = load("id", "rsa", &c, "r").unwrap();
        assert_eq!(k.status_at(now), KeyStatus::Active);
        assert_eq!(k.status_at(late), KeyStatus::Passive);
    }
}
