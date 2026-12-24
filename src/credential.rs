//! Password credentials as Keycloak stores and checks them (`PasswordCredentialProvider`, the `password-hashing`
//! providers): verification by the stored algorithm, the realm policy's `policyCheck`, and the rehash Keycloak writes
//! when the check fails, in its `secret_data`/`credential_data` JSON.

pub mod password_blacklist;

use serde_json::Value;

use crate::crypto::{b64, b64_decode, random_bytes};

/// `PasswordPolicy`: the terms of the realm's `password_policy` column, `name(value) and name(value) ...`.
#[derive(Debug, Clone, Default)]
pub struct PasswordPolicy {
    pub terms: Vec<(String, Option<String>)>,
}

impl PasswordPolicy {
    pub fn parse(text: Option<&str>) -> PasswordPolicy {
        let mut terms = Vec::new();
        for part in text.unwrap_or_default().split(" and ") {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('(') {
                Some((name, rest)) => terms.push((
                    name.trim().to_owned(),
                    Some(rest.trim_end_matches(')').trim().to_owned()),
                )),
                None => terms.push((part.to_owned(), None)),
            }
        }
        PasswordPolicy { terms }
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.terms
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    /// `getHashAlgorithm`: null when the policy has no `hashAlgorithm` term.
    pub fn hash_algorithm(&self) -> Option<&str> {
        self.value("hashAlgorithm")
    }

    /// `getHashIterations`: -1 when the policy has no `hashIterations` term.
    pub fn hash_iterations(&self) -> i64 {
        self.value("hashIterations")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1)
    }
}

/// The stored password: `PasswordCredentialData` and `PasswordSecretData`.
#[derive(Debug, Clone)]
pub struct StoredPassword {
    pub algorithm: String,
    pub iterations: i64,
    /// `additionalParameters` of the credential data, first values.
    pub parameters: Vec<(String, String)>,
    pub value: String,
    pub salt: Vec<u8>,
}

impl StoredPassword {
    pub fn parse(secret_data: &str, credential_data: &str) -> Option<StoredPassword> {
        let secret: Value = serde_json::from_str(secret_data).ok()?;
        let data: Value = serde_json::from_str(credential_data).ok()?;
        let params = data
            .get("additionalParameters")
            .or_else(|| data.get("algorithmData"))
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| {
                        let first = v.as_array().and_then(|a| a.first()).or(Some(v))?;
                        Some((k.clone(), first.as_str()?.to_owned()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let salt = match secret.get("salt").and_then(Value::as_str) {
            None | Some("__SALT__") => Vec::new(),
            Some(s) => mime_decode(s)?,
        };
        Some(StoredPassword {
            algorithm: data.get("algorithm")?.as_str()?.to_owned(),
            iterations: data
                .get("hashIterations")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            parameters: params,
            value: secret.get("value")?.as_str()?.to_owned(),
            salt,
        })
    }

    fn parameter(&self, key: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// `Base64.getMimeDecoder()`: characters outside the alphabet are skipped.
fn mime_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let padded = format!("{clean}{}", "=".repeat((4 - clean.len() % 4) % 4));
    b64_decode(&padded)
}

/// A PBKDF2 provider: id, HMAC, default iterations, derived key size in bits.
#[derive(Debug, Clone, Copy)]
struct Pbkdf2 {
    id: &'static str,
    prf: Prf,
    iterations: i64,
    key_bits: usize,
}

#[derive(Debug, Clone, Copy)]
enum Prf {
    Sha1,
    Sha256,
    Sha512,
}

const PBKDF2: [Pbkdf2; 3] = [
    Pbkdf2 {
        id: "pbkdf2-sha512",
        prf: Prf::Sha512,
        iterations: 210_000,
        key_bits: 512,
    },
    Pbkdf2 {
        id: "pbkdf2-sha256",
        prf: Prf::Sha256,
        iterations: 600_000,
        key_bits: 256,
    },
    Pbkdf2 {
        id: "pbkdf2",
        prf: Prf::Sha1,
        iterations: 1_300_000,
        key_bits: 512,
    },
];

/// Whether `session.getProvider(PasswordHashProvider.class, id)` finds a provider.
pub fn hash_provider_exists(id: &str) -> bool {
    id == "argon2" || pbkdf2_provider(id).is_some()
}

fn pbkdf2_provider(id: &str) -> Option<Pbkdf2> {
    PBKDF2.iter().copied().find(|p| p.id == id)
}

/// `AbstractPbkdf2PasswordHashProviderFactory.maxPaddingLength` of each provider in [`PBKDF2`] order: the factory's
/// `max-padding-length` property (default 0, none) which the old suite's `configurePaddingForKeycloak` replaces at run
/// time.
static MAX_PADDING: [std::sync::atomic::AtomicI32; 3] = [
    std::sync::atomic::AtomicI32::new(0),
    std::sync::atomic::AtomicI32::new(0),
    std::sync::atomic::AtomicI32::new(0),
];

fn padding_slot(id: &str) -> Option<&'static std::sync::atomic::AtomicI32> {
    PBKDF2
        .iter()
        .position(|p| p.id == id)
        .map(|i| &MAX_PADDING[i])
}

/// `factory.setMaxPaddingLength(length)` of the PBKDF2 provider `id`: the previous length, or `None` for an unknown
/// provider.
pub fn set_max_padding_length(id: &str, length: i32) -> Option<i32> {
    padding_slot(id).map(|s| s.swap(length, std::sync::atomic::Ordering::Relaxed))
}

/// `PaddingUtils.padding(rawPassword, maxPaddingLength)`: shorter passwords get `\0` characters up to the length (in
/// UTF-16 units, as Java counts).
fn padded(password: &str, max: i32) -> std::borrow::Cow<'_, str> {
    let units = password.encode_utf16().count();
    if max > 0 && units < max as usize {
        let mut out = String::from(password);
        out.extend(std::iter::repeat_n('\0', max as usize - units));
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(password)
    }
}

fn pbkdf2_derive(
    id: &str,
    prf: Prf,
    password: &str,
    salt: &[u8],
    iterations: u32,
    bytes: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; bytes];
    let max = padding_slot(id).map_or(0, |s| s.load(std::sync::atomic::Ordering::Relaxed));
    let password = padded(password, max);
    let p = password.as_bytes();
    let _ = match prf {
        Prf::Sha1 => pbkdf2::pbkdf2::<hmac::Hmac<sha1::Sha1>>(p, salt, iterations, &mut out),
        Prf::Sha256 => pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(p, salt, iterations, &mut out),
        Prf::Sha512 => pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(p, salt, iterations, &mut out),
    };
    out
}

/// `Argon2Parameters` defaults.
const ARGON2_TYPE: &str = "id";
const ARGON2_VERSION: &str = "1.3";
const ARGON2_HASH_LENGTH: i32 = 32;
const ARGON2_MEMORY: i32 = 7168;
const ARGON2_ITERATIONS: i32 = 5;
const ARGON2_PARALLELISM: i32 = 1;

/// The `argon2` provider's settings as `Argon2PasswordHashProviderFactory.init` reads them from its SPI configuration
/// (`spi-password-hashing--argon2--<property>`, legacy single-dash form too).
#[derive(Debug)]
struct Argon2Settings {
    kind: String,
    version: String,
    hash_length: i32,
    memory: i32,
    iterations: i32,
    parallelism: i32,
    /// `cpuCoreSemaphore`: at most this many hashes at once (`cpuCores`, else the available processors).
    cpu_cores: Semaphore,
}

impl Argon2Settings {
    /// `init(Config.Scope)`: `get` for the strings, `getInt` for the integers. SmallRye's integer converter trims the
    /// value, an empty one is the default, and anything else that is no `int` fails the start.
    fn read(property: &dyn Fn(&str) -> Option<String>) -> Result<Argon2Settings, String> {
        let int = |name: &str, default: i32| -> Result<i32, String> {
            match property(name).as_deref().map(str::trim) {
                None | Some("") => Ok(default),
                Some(v) => v
                    .parse()
                    .map_err(|_| format!("SRCFG00029: Expected an integer value, got \"{v}\"")),
            }
        };
        let string = |name: &str, default: &str| {
            property(name)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_owned())
        };
        let version = string("version", ARGON2_VERSION);
        let kind = string("type", ARGON2_TYPE);
        let hash_length = int("hash-length", ARGON2_HASH_LENGTH)?;
        let memory = int("memory", ARGON2_MEMORY)?;
        let iterations = int("iterations", ARGON2_ITERATIONS)?;
        let parallelism = int("parallelism", ARGON2_PARALLELISM)?;
        let processors = std::thread::available_parallelism().map_or(1, |n| n.get()) as i32;
        let cpu_cores = int("cpu-cores", processors)?;
        Ok(Argon2Settings {
            kind,
            version,
            hash_length,
            memory,
            iterations,
            parallelism,
            cpu_cores: Semaphore::new(cpu_cores),
        })
    }

    fn from_server_options() -> Result<Argon2Settings, String> {
        let config = crate::providers::server_options::get();
        Argon2Settings::read(&|p| {
            crate::providers::server_options::scope_get(config, "password-hashing", "argon2", p)
        })
    }
}

static ARGON2: std::sync::OnceLock<Argon2Settings> = std::sync::OnceLock::new();

/// `Argon2PasswordHashProviderFactory.init` at server start, once the server options are installed. An integer option
/// that is no `int` is the start's failure.
pub fn init() -> Result<(), String> {
    let settings = Argon2Settings::from_server_options()?;
    let _ = ARGON2.set(settings);
    Ok(())
}

/// The `argon2` provider's settings: what [`init`] read at start (read here when nothing called it, as in unit tests
/// and the commands that do not start the server, with the defaults for options the start would have refused).
fn argon2_settings() -> &'static Argon2Settings {
    ARGON2.get_or_init(|| {
        Argon2Settings::from_server_options()
            .unwrap_or_else(|_| Argon2Settings::read(&|_| None).expect("defaults"))
    })
}

/// `java.util.concurrent.Semaphore` as `Argon2PasswordHashProvider.encode` uses it: `acquire` blocks while no permit
/// is left, the guard's drop is `release`.
#[derive(Debug)]
struct Semaphore {
    permits: std::sync::Mutex<i32>,
    freed: std::sync::Condvar,
}

impl Semaphore {
    fn new(permits: i32) -> Semaphore {
        Semaphore {
            permits: std::sync::Mutex::new(permits),
            freed: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self) -> SemaphoreGuard<'_> {
        let mut permits = self.permits.lock().unwrap_or_else(|e| e.into_inner());
        while *permits <= 0 {
            permits = self.freed.wait(permits).unwrap_or_else(|e| e.into_inner());
        }
        *permits -= 1;
        SemaphoreGuard(self)
    }
}

struct SemaphoreGuard<'a>(&'a Semaphore);

impl Drop for SemaphoreGuard<'_> {
    fn drop(&mut self) {
        *self.0.permits.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.0.freed.notify_one();
    }
}

fn argon2_derive(
    password: &str,
    salt: &[u8],
    kind: &str,
    version: &str,
    memory: u32,
    iterations: u32,
    parallelism: u32,
    length: usize,
) -> Option<Vec<u8>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let algorithm = match kind {
        "id" => Algorithm::Argon2id,
        "i" => Algorithm::Argon2i,
        "d" => Algorithm::Argon2d,
        _ => return None,
    };
    let version = match version {
        "1.3" => Version::V0x13,
        "1.0" => Version::V0x10,
        _ => return None,
    };
    let params = Params::new(memory, iterations, parallelism, Some(length)).ok()?;
    let mut out = vec![0u8; length];
    // `Argon2PasswordHashProvider.encode` traces every derivation, `verify`'s included.
    crate::tracing_provider::trace_span(
        "Argon2PasswordHashProvider",
        "encode",
        || {
            let _permit = argon2_settings().cpu_cores.acquire();
            Argon2::new(algorithm, version, params)
                .hash_password_into(password.as_bytes(), salt, &mut out)
                .ok()
        },
        |_| false,
    )?;
    Some(out)
}

/// `PasswordHashProvider.verify` of the provider named by the stored algorithm; false for unknown algorithms.
pub fn verify(password: &str, stored: &StoredPassword) -> bool {
    if stored.algorithm == "argon2" {
        let num = |k: &str| stored.parameter(k).and_then(|v| v.parse::<u32>().ok());
        let (Some(length), Some(memory), Some(parallelism)) =
            (num("hashLength"), num("memory"), num("parallelism"))
        else {
            return false;
        };
        let derived = argon2_derive(
            password,
            &stored.salt,
            stored.parameter("type").unwrap_or_default(),
            stored.parameter("version").unwrap_or_default(),
            memory,
            stored.iterations as u32,
            parallelism,
            length as usize,
        );
        return derived.is_some_and(|d| b64(&d) == stored.value);
    }
    let Some(provider) = pbkdf2_provider(&stored.algorithm) else {
        return false;
    };
    // The key size comes from the stored hash (`keySize(credential)`).
    let Some(bytes) = mime_decode(&stored.value).map(|v| v.len()) else {
        return false;
    };
    if bytes == 0 || stored.iterations <= 0 {
        return false;
    }
    b64(&pbkdf2_derive(
        provider.id,
        provider.prf,
        password,
        &stored.salt,
        stored.iterations as u32,
        bytes,
    )) == stored.value
}

/// The provider new hashes use: the policy's `hashAlgorithm`, else the default (`argon2`, highest `order()`).
fn policy_provider(policy: &PasswordPolicy) -> &str {
    match policy.hash_algorithm() {
        Some(a) if a == "argon2" || pbkdf2_provider(a).is_some() => a,
        _ => "argon2",
    }
}

/// `policyCheck` of the policy's provider: false means the password is rehashed after a successful login.
pub fn policy_check(policy: &PasswordPolicy, stored: &StoredPassword) -> bool {
    policy_check_with(argon2_settings(), policy, stored)
}

fn policy_check_with(a: &Argon2Settings, policy: &PasswordPolicy, stored: &StoredPassword) -> bool {
    let provider = policy_provider(policy);
    if provider == "argon2" {
        // `checkCredData`: the integers compare as parsed numbers, the strings as given.
        let int =
            |k: &str, v: i32| stored.parameter(k).and_then(|s| s.parse::<i32>().ok()) == Some(v);
        return stored.iterations == i64::from(a.iterations)
            && stored.parameter("type") == Some(a.kind.as_str())
            && stored.parameter("version") == Some(a.version.as_str())
            && int("hashLength", a.hash_length)
            && int("memory", a.memory)
            && int("parallelism", a.parallelism);
    }
    let p = pbkdf2_provider(provider).expect("known provider");
    let mut iterations = policy.hash_iterations();
    if iterations == -1 {
        iterations = p.iterations;
    }
    let key_bits = mime_decode(&stored.value).map_or(0, |v| v.len() * 8);
    stored.iterations == iterations && stored.algorithm == p.id && key_bits == p.key_bits
}

/// `encodedCredential(rawPassword, policy iterations)` of the policy's provider: `(secret_data, credential_data)`.
pub fn encode(policy: &PasswordPolicy, password: &str) -> (String, String) {
    encode_with(argon2_settings(), policy, password)
}

fn encode_with(a: &Argon2Settings, policy: &PasswordPolicy, password: &str) -> (String, String) {
    let provider = policy_provider(policy);
    let salt = random_bytes(16);
    if provider == "argon2" {
        let mut iterations = policy.hash_iterations();
        if iterations == -1 {
            iterations = i64::from(a.iterations);
        } else if iterations > 100 {
            crate::logging::request_record(
                crate::logging::Level::Warn,
                "org.keycloak.crypto.hash.Argon2PasswordHashProvider",
                "Iterations for Argon should be less than 100, using default",
            );
            iterations = i64::from(a.iterations);
        }
        let hash = argon2_derive(
            password,
            &salt,
            &a.kind,
            &a.version,
            a.memory as u32,
            iterations as u32,
            a.parallelism as u32,
            a.hash_length as usize,
        )
        .expect("argon2");
        // `additionalParameters` (a `MultivaluedHashMap` upstream). Its order is not contract; the five fixed
        // names are written in the order the oracle's rows show, a constant, since the JSON is also the string value of
        // `credentialData` in admin answers, which comparisons do not parse.
        let params: Vec<String> = [
            ("hashLength", a.hash_length.to_string()),
            ("memory", a.memory.to_string()),
            ("type", a.kind.clone()),
            ("version", a.version.clone()),
            ("parallelism", a.parallelism.to_string()),
        ]
        .iter()
        .map(|(k, v)| format!(r#""{k}":[{}]"#, serde_json::Value::from(v.as_str())))
        .collect();
        return (
            secret_json(&b64(&hash), &salt),
            format!(
                r#"{{"hashIterations":{iterations},"algorithm":"argon2","additionalParameters":{{{}}}}}"#,
                params.join(",")
            ),
        );
    }
    let p = pbkdf2_provider(provider).expect("known provider");
    let mut iterations = policy.hash_iterations();
    if iterations == -1 {
        iterations = p.iterations;
    }
    let hash = pbkdf2_derive(
        p.id,
        p.prf,
        password,
        &salt,
        iterations as u32,
        p.key_bits / 8,
    );
    (
        secret_json(&b64(&hash), &salt),
        format!(
            r#"{{"hashIterations":{iterations},"algorithm":"{}","additionalParameters":{{}}}}"#,
            p.id
        ),
    )
}

fn secret_json(value: &str, salt: &[u8]) -> String {
    format!(
        r#"{{"value":"{value}","salt":"{}","additionalParameters":{{}}}}"#,
        b64(salt)
    )
}

/// `WebAuthnMetadataService`: AAGUID to authenticator provider name, from upstream's `keycloak-webauthn-metadata.json`
/// (copied verbatim; the classpath copy always wins over the conf folder's).
fn authenticator_provider(aaguid: &str) -> Option<String> {
    static NAMES: std::sync::OnceLock<std::collections::HashMap<String, String>> =
        std::sync::OnceLock::new();
    NAMES
        .get_or_init(|| {
            let raw: serde_json::Value =
                serde_json::from_str(include_str!("keycloak-webauthn-metadata.json"))
                    .expect("keycloak-webauthn-metadata.json is JSON");
            raw.as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.get("name")?.as_str()?.to_owned())))
                        .collect()
                })
                .unwrap_or_default()
        })
        .get(aaguid)
        .cloned()
}

/// A WebAuthn credential as the admin and account APIs present it
/// (`WebAuthnCredentialProvider.getCredentialForPresentationFromModel`): the stored `credentialData` rewritten
/// as `WebAuthnCredentialPresentationData` with `authenticatorProvider` when the AAGUID is a known one, and that
/// name. Other credentials, and a known-less AAGUID, keep the stored text.
pub fn webauthn_presentation(kind: &str, credential_data: &str) -> (String, Option<String>) {
    if kind != "webauthn" && kind != "webauthn-passwordless" {
        return (credential_data.to_owned(), None);
    }
    let Ok(serde_json::Value::Object(data)) =
        serde_json::from_str::<serde_json::Value>(credential_data)
    else {
        return (credential_data.to_owned(), None);
    };
    let Some(provider) = data
        .get("aaguid")
        .and_then(|a| a.as_str())
        .and_then(authenticator_provider)
    else {
        return (credential_data.to_owned(), None);
    };
    // Jackson writes the creator properties in order and leaves null ones out.
    let mut parts: Vec<String> = Vec::new();
    for key in [
        "aaguid",
        "credentialId",
        "counter",
        "attestationStatement",
        "credentialPublicKey",
        "attestationStatementFormat",
        "transports",
    ] {
        let value = match data.get(key) {
            Some(serde_json::Value::Null) => continue,
            Some(v) => v.to_string(),
            None if key == "counter" => "0".to_owned(),
            None => continue,
        };
        parts.push(format!("{}:{value}", serde_json::Value::from(key)));
    }
    parts.push(format!(
        "\"authenticatorProvider\":{}",
        serde_json::Value::from(provider.clone())
    ));
    let text = format!("{{{}}}", parts.join(","));
    (text, Some(provider))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORACLE_SECRET: &str = r#"{"value":"/Eg2ht/ZmBRnea1JBJqOED2G1hkh/XQlq4Qf+FjSIhk=","salt":"1IwShZcL0Lcj1N9rsXDqYA==","additionalParameters":{}}"#;
    const ORACLE_DATA: &str = r#"{"hashIterations":5,"algorithm":"argon2","additionalParameters":{"hashLength":["32"],"memory":["7168"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#;

    #[test]
    fn verifies_the_oracles_argon2_row_and_keeps_it() {
        let stored = StoredPassword::parse(ORACLE_SECRET, ORACLE_DATA).unwrap();
        assert!(verify("admin", &stored));
        assert!(!verify("Admin", &stored));
        assert!(policy_check(&PasswordPolicy::default(), &stored));
        let pbkdf2 = PasswordPolicy::parse(Some("hashAlgorithm(pbkdf2-sha512) and length(8)"));
        assert_eq!(pbkdf2.hash_algorithm(), Some("pbkdf2-sha512"));
        assert!(!policy_check(&pbkdf2, &stored));
    }

    #[test]
    fn encodes_in_keycloaks_json_and_verifies_back() {
        let (secret, data) = encode(&PasswordPolicy::default(), "pw");
        assert!(data.ends_with(r#""additionalParameters":{"hashLength":["32"],"memory":["7168"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#), "{data}");
        let stored = StoredPassword::parse(&secret, &data).unwrap();
        assert!(verify("pw", &stored));
        assert!(policy_check(&PasswordPolicy::default(), &stored));

        let policy = PasswordPolicy::parse(Some(
            "hashAlgorithm(pbkdf2-sha256) and hashIterations(1000)",
        ));
        let (secret, data) = encode(&policy, "pw");
        assert_eq!(
            data,
            r#"{"hashIterations":1000,"algorithm":"pbkdf2-sha256","additionalParameters":{}}"#
        );
        let stored = StoredPassword::parse(&secret, &data).unwrap();
        assert_eq!(mime_decode(&stored.value).unwrap().len(), 32);
        assert!(verify("pw", &stored));
        assert!(policy_check(&policy, &stored));
        assert!(!policy_check(&PasswordPolicy::default(), &stored));
    }

    /// `Argon2PasswordHashProviderFactory.init` under `iterations=1`, `memory=1024` (the oracle's row in
    /// `tests/scenarios/password_hashing_argon2_options.golden.json`): new hashes carry them, a default-parameter hash
    /// fails `policyCheck`, and verification follows the stored parameters whatever the settings.
    #[test]
    fn argon2_settings_shape_new_hashes_and_the_rehash_decision() {
        let opts = |o: &'static [(&'static str, &'static str)]| {
            move |p: &str| o.iter().find(|(k, _)| *k == p).map(|(_, v)| v.to_string())
        };
        let a = Argon2Settings::read(&opts(&[("iterations", "1"), ("memory", " 1024 ")])).unwrap();
        let (secret, data) = encode_with(&a, &PasswordPolicy::default(), "pw");
        assert_eq!(
            data,
            r#"{"hashIterations":1,"algorithm":"argon2","additionalParameters":{"hashLength":["32"],"memory":["1024"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#
        );
        let fresh = StoredPassword::parse(&secret, &data).unwrap();
        assert!(verify("pw", &fresh));
        assert!(policy_check_with(&a, &PasswordPolicy::default(), &fresh));
        let old = StoredPassword::parse(ORACLE_SECRET, ORACLE_DATA).unwrap();
        assert!(verify("admin", &old));
        assert!(!policy_check_with(&a, &PasswordPolicy::default(), &old));

        let b = Argon2Settings::read(&opts(&[
            ("iterations", ""),
            ("hash-length", "16"),
            ("type", "d"),
        ]))
        .unwrap();
        let (_, data) = encode_with(&b, &PasswordPolicy::default(), "pw");
        assert_eq!(
            data,
            r#"{"hashIterations":5,"algorithm":"argon2","additionalParameters":{"hashLength":["16"],"memory":["7168"],"type":["d"],"version":["1.3"],"parallelism":["1"]}}"#
        );
        for (name, value, got) in [
            ("iterations", "abc", "abc"),
            ("memory", "1.5", "1.5"),
            ("hash-length", "99999999999", "99999999999"),
            ("cpu-cores", " x ", "x"),
        ] {
            let o = [(name, value)];
            let err = Argon2Settings::read(&|p: &str| {
                o.iter().find(|(k, _)| *k == p).map(|(_, v)| v.to_string())
            })
            .unwrap_err();
            assert_eq!(
                err,
                format!("SRCFG00029: Expected an integer value, got \"{got}\"")
            );
        }
    }

    /// PBKDF2-HMAC-SHA1 test vector (RFC 6070, 2 iterations, 20 bytes): Java's `PBEKeySpec` is the same function.
    #[test]
    fn pbkdf2_matches_the_rfc_vectors() {
        let out = pbkdf2_derive("pbkdf2", Prf::Sha1, "password", b"salt", 2, 20);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
        let stored = StoredPassword {
            algorithm: "pbkdf2".into(),
            iterations: 2,
            parameters: Vec::new(),
            value: b64(&out),
            salt: b"salt".to_vec(),
        };
        assert!(verify("password", &stored));
        assert!(!verify(
            "unknown",
            &StoredPassword {
                algorithm: "md5".into(),
                ..stored
            }
        ));
    }
}
