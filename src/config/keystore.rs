//! The `config-keystore` configuration source: SmallRye's `KeyStoreConfigSourceFactory` (smallrye-config-source-keystore
//! 3.13.4, the oracle's jar) under the name `kc-default`, which `ConfigKeystorePropertyMappers` points at with
//! `config-keystore`, `config-keystore-password` and `config-keystore-type`. Every key entry of the store becomes a
//! property named by its alias whose value is the key's encoded bytes as UTF-8 (`keytool -importpass` entries hold
//! the password itself), read with the store password. Its ordinal is 100: above option defaults only.

use std::collections::BTreeMap;

use super::Config;
use crate::crypto::keystore::{self, Entry};

/// SmallRye's `KeyStoreConfig.KeyStore.ordinal` default.
pub const ORDINAL: u32 = 100;

/// The properties the configured key store holds; empty when `config-keystore` is unset (a password alone configures
/// nothing: SmallRye only builds the `kc-default` source from a path, so `ConfigKeystorePropertyMappers.validatePassword`
/// never runs, as the oracle starts with `--config-keystore-password` alone).
///
/// A store that cannot be used fails the process as the oracle's uncaught exception does, before any command output
/// (`Picocli.initConfig` builds the configuration): the error is the stderr lines of that exception without its stack
/// frames, exit 1. `ConfigKeystorePropertyMappers.validatePath` runs inside SmallRye's mapping validation, so its
/// `IllegalArgumentException` arrives wrapped in a `ConfigValidationException`; a store that does not load is
/// `AbstractLocationConfigSourceLoader`'s `SRCFG00035` with the `KeyStore.load` failure as its cause.
pub fn load(config: &Config) -> Result<BTreeMap<String, String>, Vec<String>> {
    let Some(path) = config.value("config-keystore") else {
        return Ok(BTreeMap::new());
    };
    let Some(password) = config.value("config-keystore-password") else {
        return Err(validation_failed(
            "config-keystore-password must be specified",
        ));
    };
    // `Path.of(option).toAbsolutePath().normalize()`.
    let real = normalize(&std::path::absolute(&path).unwrap_or_else(|_| path.clone().into()));
    if !real.exists() {
        return Err(validation_failed(&format!(
            "config-keystore path does not exist: {}",
            real.display()
        )));
    }
    let type_name = config
        .value("config-keystore-type")
        .unwrap_or_else(|| "PKCS12".into());
    let failed = |cause: Vec<String>| {
        let mut lines = vec![format!(
            "Exception in thread \"main\" java.lang.IllegalArgumentException: SRCFG00035: Failed to load resource file:{}",
            real.display()
        )];
        lines.extend(cause.into_iter().map(|c| format!("Caused by: {c}")));
        lines
    };
    let bytes =
        std::fs::read(&real).map_err(|e| failed(vec![format!("java.io.IOException: {e}")]))?;
    let store = keystore::load(&type_name, &bytes, &password).map_err(|e| failed(causes(&e)))?;
    entries(&store, &password).map_err(|e| failed(causes(&e)))
}

/// SmallRye's `ConfigValidationException` around one `IllegalArgumentException`, as the JVM prints it uncaught.
fn validation_failed(message: &str) -> Vec<String> {
    vec![
        "Exception in thread \"main\" io.smallrye.config.ConfigValidationException: Configuration validation failed:"
            .into(),
        format!("\tjava.lang.IllegalArgumentException: {message}"),
    ]
}

/// The `Caused by:` chain of a key store failure: the exception, then the cause its message names
/// (`PKCS12KeyStore.engineLoad` throws `new IOException("Integrity check failed: " + cause, cause)`).
fn causes(e: &keystore::Error) -> Vec<String> {
    let class = match e {
        keystore::Error::KeyStore(_) => "java.security.KeyStoreException",
        keystore::Error::Io(_) => "java.io.IOException",
        keystore::Error::NoSuchAlgorithm(_) => "java.security.NoSuchAlgorithmException",
        keystore::Error::Certificate(_) => "java.security.cert.CertificateException",
        keystore::Error::UnrecoverableKey(_) => "java.security.UnrecoverableKeyException",
        keystore::Error::Runtime { class, .. } => class,
    };
    let mut out = vec![format!("{class}: {}", e.message())];
    if let Some(cause) = e.message().strip_prefix("Integrity check failed: ") {
        out.push(cause.to_owned());
    }
    out
}

/// `Path.normalize()`: `.` dropped, `..` removes the name before it (none above the root).
fn normalize(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `UrlKeyStoreConfigSource.loadKeyStore`: `alias -> new String(getKey(alias, password).getEncoded(), UTF_8)` for each
/// key entry; certificate entries are skipped.
pub fn read(
    type_name: &str,
    bytes: &[u8],
    password: &str,
) -> Result<BTreeMap<String, String>, String> {
    let store = keystore::load(type_name, bytes, password).map_err(|e| e.message().to_owned())?;
    entries(&store, password).map_err(|e| e.message().to_owned())
}

fn entries(
    store: &keystore::KeyStore,
    password: &str,
) -> Result<BTreeMap<String, String>, keystore::Error> {
    let mut out = BTreeMap::new();
    for alias in store.aliases() {
        let encoded = match store.entry(&alias, password)? {
            Some(Entry::SecretKey { key, .. }) => key,
            Some(Entry::PrivateKey { key, .. }) => key.pkcs8,
            Some(Entry::TrustedCertificate(_)) | None => continue,
        };
        out.insert(alias, String::from_utf8_lossy(&encoded).into_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    /// Upstream's `quarkus/tests/integration/src/test/resources/keystore`, carried verbatim by the process scenario:
    /// `keytool -importpass -alias kc.log-level ... -storepass secret` with `org.keycloak.timer:debug`.
    #[test]
    fn reads_upstreams_config_keystore() {
        let scenario: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/process/dist_quarkus_properties_conf.json"
        ))
        .unwrap();
        let b64 = scenario["files"]["conf/keystore"]["base64"]
            .as_str()
            .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let props = super::read("PKCS12", &bytes, "secret").unwrap();
        assert_eq!(
            props.get("kc.log-level").map(String::as_str),
            Some("org.keycloak.timer:debug")
        );
        assert_eq!(props.len(), 1);
    }

    /// The oracle's stderr for `--config-keystore-password=wrong` (frames dropped), item 381's probe.
    #[test]
    fn a_wrong_store_password_reads_as_the_oracles_integrity_failure() {
        let scenario: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/process/dist_quarkus_properties_conf.json"
        ))
        .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(
                scenario["files"]["conf/keystore"]["base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let e = crate::crypto::keystore::load("PKCS12", &bytes, "wrong")
            .err()
            .unwrap();
        assert_eq!(
            super::causes(&e),
            [
                "java.io.IOException: Integrity check failed: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
                "java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
            ]
        );
    }

    #[test]
    fn normalizes_as_java_path_does() {
        assert_eq!(
            super::normalize(std::path::Path::new("/opt/keycloak/bin/../conf/./keystore")),
            std::path::Path::new("/opt/keycloak/conf/keystore")
        );
    }
}
