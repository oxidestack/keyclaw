//! The vault SPI (`org.keycloak.vault`): `${vault.<key>}` expressions in realm configuration resolved by the
//! provider `--vault` selects, `file` (`FilesPlainTextVaultProvider`, one file per secret under `--vault-dir`) or
//! `keystore` (`FilesKeystoreVaultProvider`, one `SecretKeyEntry` per secret in the `--vault-file` key store). A key is turned into entry names by the factory's key resolvers (`AbstractVaultProviderFactory`, option
//! `spi-vault--<file|keystore>--key-resolvers`), tried in order; without the option the only resolver is
//! `REALM_UNDERSCORE_KEY`: `<realm>_<key>`, each part's `_` doubled.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::crypto::keystore::{self, Entry, Error};

/// The configured vault provider (`VaultProviderFactory.create`).
#[derive(Debug, Clone)]
enum Vault {
    /// `--vault=file`: the directory.
    File(PathBuf),
    /// `--vault=keystore` with a `--vault-file`: the path as configured (relative ones against the working
    /// directory), the password and the type. `FilesKeystoreVaultProviderFactory.init` returns before it reads the
    /// type when there is no password, so both stay null then.
    Keystore {
        path: String,
        pass: Option<String>,
        type_name: Option<String>,
    },
}

/// `AbstractVaultProviderFactory.AvailableResolvers`, less `FACTORY_PROVIDED`: neither the file nor the keystore
/// factory overrides `getFactoryResolver`, whose `UnsupportedOperationException` skips the name like an unknown one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolver {
    /// `KEY_ONLY`: the key with every `_` doubled, the realm ignored.
    KeyOnly,
    /// `REALM_UNDERSCORE_KEY`: `<realm>_<key>`, each part's `_` doubled.
    RealmUnderscoreKey,
    /// `REALM_FILESEPARATOR_KEY`: `<realm>/<key>` (`File.separator` on Unix), nothing escaped.
    RealmFileSeparatorKey,
}

impl Resolver {
    /// `AvailableResolvers.valueOf(name.trim().toUpperCase())`.
    fn named(name: &str) -> Option<Self> {
        match name.trim().to_uppercase().as_str() {
            "KEY_ONLY" => Some(Self::KeyOnly),
            "REALM_UNDERSCORE_KEY" => Some(Self::RealmUnderscoreKey),
            "REALM_FILESEPARATOR_KEY" => Some(Self::RealmFileSeparatorKey),
            _ => None,
        }
    }

    /// `VaultKeyResolver.apply(realm, key)`.
    fn apply(self, realm: &str, key: &str) -> String {
        match self {
            Self::KeyOnly => key.replace('_', "__"),
            Self::RealmUnderscoreKey => {
                format!("{}_{}", realm.replace('_', "__"), key.replace('_', "__"))
            }
            Self::RealmFileSeparatorKey => format!("{realm}/{key}"),
        }
    }
}

/// The provider with its factory's resolvers.
#[derive(Debug, Clone)]
struct Configured {
    vault: Vault,
    resolvers: Vec<Resolver>,
}

static VAULT: Mutex<Option<Configured>> = Mutex::new(None);

/// What a vault read throws: the exception's `getMessage()`, as the callers that catch it print it.
pub type Thrown = String;

/// The id (`file`, `keystore`) of the factory `--vault` selects; the others are unsupported, so never initialised.
fn factory(config: &crate::config::Config) -> Option<&'static str> {
    match config.value("vault").as_deref() {
        Some("file") => Some("file"),
        Some("keystore") => Some("keystore"),
        _ => None,
    }
}

/// `AbstractVaultProviderFactory.init`: the comma-separated `keyResolvers` of the factory's scope
/// (`spi-vault--<id>--key-resolvers`, or its legacy single-dash form; an empty value is none). Unknown names are
/// skipped (a DEBUG record upstream); when none is left the factory fails. Without the option, `REALM_UNDERSCORE_KEY`.
fn key_resolvers(config: &crate::config::Config, id: &str) -> Result<Vec<Resolver>, String> {
    let Some(names) = config
        .value(&format!("spi-vault--{id}--key-resolvers"))
        .or_else(|| config.value(&format!("spi-vault-{id}-key-resolvers")))
        .filter(|v| !v.is_empty())
    else {
        return Ok(vec![Resolver::RealmUnderscoreKey]);
    };
    let resolvers: Vec<Resolver> = names.split(',').filter_map(Resolver::named).collect();
    if resolvers.is_empty() {
        return Err("Unable to initialize factory - all provided key resolvers are invalid".into());
    }
    Ok(resolvers)
}

/// Sets up the vault from the server configuration (the provider factory's `init`). Without the option the provider
/// needs (`--vault-dir`, `--vault-file`) the factory creates no provider and expressions stay themselves.
pub fn init_vault(config: &crate::config::Config) {
    let id = factory(config);
    let vault = match id {
        Some("file") => config
            .value("vault-dir")
            .map(PathBuf::from)
            .map(Vault::File),
        Some("keystore") => config.value("vault-file").map(|path| {
            let pass = config.value("vault-pass");
            let type_name = pass.is_some().then(|| {
                config
                    .value("vault-type")
                    .unwrap_or_else(|| "PKCS12".into())
            });
            Vault::Keystore {
                path,
                pass,
                type_name,
            }
        }),
        _ => None,
    };
    // An unusable resolver list has failed the start before ([`startup_failure`]).
    *VAULT.lock().unwrap() = vault.map(|vault| Configured {
        resolvers: id
            .and_then(|id| key_resolvers(config, id).ok())
            .unwrap_or_else(|| vec![Resolver::RealmUnderscoreKey]),
        vault,
    });
}

/// The vault factories' start failures from `init`. First `AbstractVaultProviderFactory.init`'s
/// `VaultConfigurationException` when no configured key resolver is usable ([`key_resolvers`]), with or
/// without the provider's path. Then `VaultNotFoundException`, for a path that names nothing (`Files.exists` false;
/// an existing file of any kind passes):
/// - `FilesPlainTextVaultProviderFactory`: `--vault=file` with a `--vault-dir`, `The <path> directory doesn't exist`
/// - `FilesKeystoreVaultProviderFactory`: `--vault=keystore` with a `--vault-file`, `The vault does not exist on the
///   path <path>`.
///
/// The path is shown as `Paths.get(option).toAbsolutePath()` prints it ([`java_absolute`]).
pub fn startup_failure(config: &crate::config::Config) -> Result<(), String> {
    let id = factory(config);
    if let Some(id) = id {
        key_resolvers(config, id)?;
    }
    let (option, message): (&str, fn(&str) -> String) = match id {
        Some("file") => ("vault-dir", |path| {
            format!("The {path} directory doesn't exist")
        }),
        Some(_) => ("vault-file", |path| {
            format!("The vault does not exist on the path {path}")
        }),
        _ => return Ok(()),
    };
    let Some(path) = config.value(option) else {
        return Ok(());
    };
    if Path::new(&path).exists() {
        return Ok(());
    }
    Err(message(&java_absolute(&path)))
}

/// `Paths.get(path).toAbsolutePath().toString()` on Unix: `UnixPath` drops repeated and trailing separators, and a
/// relative path is resolved against the working directory. `.` and `..` stay (no normalisation).
fn java_absolute(path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        let cwd = std::env::current_dir().unwrap_or_default();
        format!("{}/{path}", cwd.display())
    };
    let mut out = String::with_capacity(joined.len());
    for c in joined.chars() {
        if c == '/' && out.ends_with('/') {
            continue;
        }
        out.push(c);
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// `DefaultVaultTranscriber.getStringSecret(value).get().orElse(value)`. A vault read that throws leaves the value
/// itself here, where upstream's callers see the exception (only [`vault_secret_or_thrown`]'s callers carry it).
pub fn vault_secret(value: &str, realm_name: &str) -> String {
    vault_string_secret(value, realm_name).unwrap_or_else(|| value.to_owned())
}

/// `DefaultVaultTranscriber.getStringSecret(value).get().orElse(value)`, or what the vault read threw.
pub fn vault_secret_or_thrown(value: &str, realm_name: &str) -> Result<String, Thrown> {
    Ok(lookup(value, realm_name)?.unwrap_or_else(|| value.to_owned()))
}

/// `DefaultVaultTranscriber.getStringSecret(value).get()`: a value that is no `${vault.<key>}` expression is itself;
/// an expression is the vault's secret, `None` when the vault has no such entry (
/// `KeycloakPlaintextVaultTest`) or its read threw. Without a vault configured an expression stays itself, as
/// [`vault_secret`] has it.
pub fn vault_string_secret(value: &str, realm_name: &str) -> Option<String> {
    lookup(value, realm_name).ok().flatten()
}

/// The transcriber over the configured provider: `Ok(None)` for an absent secret.
fn lookup(value: &str, realm_name: &str) -> Result<Option<String>, Thrown> {
    let Some(key) = value
        .strip_prefix("${vault.")
        .and_then(|v| v.strip_suffix('}'))
        .filter(|k| !k.is_empty())
    else {
        return Ok(Some(value.to_owned()));
    };
    let Some(Configured { vault, resolvers }) = VAULT.lock().unwrap().clone() else {
        return Ok(Some(value.to_owned()));
    };
    obtain_secret(&vault, &resolvers, realm_name, key)
}

/// `AbstractVaultProvider.obtainSecret`: every resolver's key is validated first, then read in order until one is
/// present. After a `KEY_ONLY` miss on a key with `_`, `checkForLegacyKey` reads the key with `__` made `_` and only
/// warns when that entry exists: the secret stays absent.
fn obtain_secret(
    vault: &Vault,
    resolvers: &[Resolver],
    realm: &str,
    key: &str,
) -> Result<Option<String>, Thrown> {
    for &resolver in resolvers {
        let resolved = resolver.apply(realm, key);
        if !validate(vault, resolver, realm, key, &resolved) {
            warn(
                "org.keycloak.vault.AbstractVaultProvider",
                &format!("Validation failed for secret {key} with resolved key {resolved}"),
            );
            return Ok(None);
        }
    }
    for &resolver in resolvers {
        let resolved = resolver.apply(realm, key);
        if let Some(secret) = obtain_internal(vault, &resolved)? {
            return Ok(Some(secret));
        }
        if resolver == Resolver::KeyOnly && key.contains('_') {
            let legacy = key.replace("__", "_");
            if obtain_internal(vault, &legacy)?.is_some() {
                warn(
                    "org.keycloak.vault.AbstractVaultProvider",
                    &format!(
                        "Secret was found using legacy key '{legacy}'. Please rename the key to '{resolved}' and \
                         repeat the action."
                    ),
                );
            }
        }
    }
    Ok(None)
}

/// `AbstractVaultProvider.validate`, with `FilesPlainTextVaultProvider`'s override on top: the entry's file must sit
/// directly in the vault directory (in `<dir>/<realm>` for `REALM_FILESEPARATOR_KEY`). The parents compare as paths,
/// as `Path.equals` does.
fn validate(vault: &Vault, resolver: Resolver, realm: &str, key: &str, resolved: &str) -> bool {
    if key.contains('/') {
        warn(
            "org.keycloak.vault.AbstractVaultProvider",
            &format!("Key {key} contains invalid file separator character"),
        );
        return false;
    }
    let Vault::File(dir) = vault else {
        return true;
    };
    let secret = dir.join(resolved);
    let expected = match resolver {
        Resolver::RealmFileSeparatorKey => dir.join(realm),
        _ => dir.clone(),
    };
    if secret.parent() != Some(expected.as_path()) {
        warn(
            "org.keycloak.vault.FilesPlainTextVaultProvider",
            &format!("Path traversal attempt detected in secret {key}."),
        );
        return false;
    }
    true
}

/// `obtainSecretInternal` of the configured provider.
fn obtain_internal(vault: &Vault, resolved: &str) -> Result<Option<String>, Thrown> {
    match vault {
        Vault::File(dir) => Ok(plain_text(dir, resolved)),
        Vault::Keystore {
            path,
            pass,
            type_name,
        } => keystore_secret(path, pass.as_deref(), type_name.as_deref(), resolved),
    }
}

/// `FilesPlainTextVaultProvider.obtainSecretInternal`.
fn plain_text(dir: &Path, resolved: &str) -> Option<String> {
    match std::fs::read(dir.join(resolved)) {
        Ok(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => {
            warn(
                "org.keycloak.vault.FilesPlainTextVaultProvider",
                &format!(
                    "Cannot find secret {resolved} in {}",
                    dir.join(resolved).display()
                ),
            );
            None
        }
    }
}

/// `FilesKeystoreVaultProvider.obtainSecretInternal`: the store loaded on every read with the password as store and
/// key password; `getKey(alias)`'s `getEncoded()` read as a string. Its checked exceptions are rethrown as
/// `RuntimeException(e)`, whose message is `e.toString()`.
fn keystore_secret(
    path: &str,
    pass: Option<&str>,
    type_name: Option<&str>,
    alias: &str,
) -> Result<Option<String>, Thrown> {
    // `Files.exists(keystorePath.toRealPath())`: `toRealPath` throws first.
    let bytes =
        std::fs::read(path).map_err(|_| format!("java.nio.file.NoSuchFileException: {path}"))?;
    // `KeyStore.getInstance(null)`.
    let type_name = type_name.ok_or("null type name")?;
    // `keystorePass.toCharArray()`; unreachable with a type, which is only read after the password.
    let pass = pass.ok_or("null")?;
    let store = keystore::load(type_name, &bytes, pass).map_err(to_string)?;
    let encoded = match store.entry(alias, pass).map_err(to_string)? {
        Some(Entry::SecretKey { key, .. }) => key,
        Some(Entry::PrivateKey { key, .. }) => key.pkcs8,
        Some(Entry::TrustedCertificate(_)) | None => {
            warn(
                "org.keycloak.vault.FilesKeystoreVaultProvider",
                &format!("Cannot find secret {alias} in {path}"),
            );
            return Ok(None);
        }
    };
    // `new String(key.getEncoded()).getBytes()`, then the transcriber's UTF-8 string.
    Ok(Some(String::from_utf8_lossy(&encoded).into_owned()))
}

/// `Throwable.toString()` of a key store failure.
fn to_string(e: Error) -> Thrown {
    let class = match &e {
        Error::KeyStore(_) => "java.security.KeyStoreException",
        Error::Io(_) => "java.io.IOException",
        Error::NoSuchAlgorithm(_) => "java.security.NoSuchAlgorithmException",
        Error::Certificate(_) => "java.security.cert.CertificateException",
        Error::UnrecoverableKey(_) => "java.security.UnrecoverableKeyException",
        // Not checked: thrown as it is.
        Error::Runtime { message, .. } => return message.clone(),
    };
    format!("{class}: {}", e.message())
}

fn warn(category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vault is process-wide; the tests that set it take this lock.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn fixture(name: &str) -> String {
        format!("{}/tests/fixtures/vault/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    fn set(vault: Vault, resolvers: &[Resolver]) {
        *VAULT.lock().unwrap() = Some(Configured {
            vault,
            resolvers: resolvers.to_vec(),
        });
    }

    fn keystore_vault(pass: Option<&str>, type_name: Option<&str>) {
        set(
            Vault::Keystore {
                path: fixture("keystore.p12"),
                pass: pass.map(str::to_owned),
                type_name: type_name.map(str::to_owned),
            },
            &[Resolver::RealmUnderscoreKey],
        );
    }

    #[test]
    fn resolver_names_are_trimmed_and_case_insensitive() {
        assert_eq!(Resolver::named(" key_only "), Some(Resolver::KeyOnly));
        assert_eq!(
            Resolver::named("Realm_Underscore_Key"),
            Some(Resolver::RealmUnderscoreKey)
        );
        assert_eq!(
            Resolver::named("REALM_FILESEPARATOR_KEY"),
            Some(Resolver::RealmFileSeparatorKey)
        );
        assert_eq!(Resolver::named("REALM_FILE_SEPARATOR_KEY"), None);
        assert_eq!(Resolver::named("FACTORY_PROVIDED"), None);
        assert_eq!(Resolver::KeyOnly.apply("my_realm", "a_b"), "a__b");
        assert_eq!(
            Resolver::RealmUnderscoreKey.apply("my_realm", "a_b"),
            "my__realm_a__b"
        );
        assert_eq!(
            Resolver::RealmFileSeparatorKey.apply("my_realm", "a_b"),
            "my_realm/a_b"
        );
    }

    /// The oracle scenarios `vault_key_resolvers_*`: resolvers in order, the first present entry wins; a `KEY_ONLY`
    /// key found only under its legacy name stays absent.
    #[test]
    fn file_vault_resolvers_read_in_order() {
        let _serial = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("kc-rs-vault-res-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("master")).unwrap();
        std::fs::write(dir.join("smtp__pw"), "key-only").unwrap();
        std::fs::write(dir.join("master_smtp__pw"), "realm").unwrap();
        std::fs::write(dir.join("master_realm__pw"), "fallback").unwrap();
        std::fs::write(dir.join("master/smtp_pw"), "separator").unwrap();
        std::fs::write(dir.join("legacy_pw"), "legacy").unwrap();
        let read = |key: &str| vault_string_secret(&format!("${{vault.{key}}}"), "master");
        set(
            Vault::File(dir.clone()),
            &[Resolver::KeyOnly, Resolver::RealmUnderscoreKey],
        );
        assert_eq!(read("smtp_pw").as_deref(), Some("key-only"));
        assert_eq!(read("realm_pw").as_deref(), Some("fallback"));
        assert_eq!(read("legacy_pw"), None);
        set(Vault::File(dir.clone()), &[Resolver::RealmFileSeparatorKey]);
        assert_eq!(read("smtp_pw").as_deref(), Some("separator"));
        assert_eq!(read("a/b"), None);
        *VAULT.lock().unwrap() = None;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn start_failure_paths_print_as_java_absolute_paths() {
        assert_eq!(
            java_absolute("/opt//keycloak/conf/novault/"),
            "/opt/keycloak/conf/novault"
        );
        assert_eq!(java_absolute("/opt/./x/../y"), "/opt/./x/../y");
        assert_eq!(java_absolute("/"), "/");
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(java_absolute("a//b/"), format!("{}/a/b", cwd.display()));
    }

    #[test]
    fn file_vault_references_resolve_against_the_vault_directory() {
        let _serial = SERIAL.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("kc-rs-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("my__realm_keystore__password"), "password").unwrap();
        set(Vault::File(dir.clone()), &[Resolver::RealmUnderscoreKey]);
        assert_eq!(
            vault_secret("${vault.keystore_password}", "my_realm"),
            "password"
        );
        assert_eq!(
            vault_secret("${vault.missing}", "my_realm"),
            "${vault.missing}"
        );
        assert_eq!(vault_secret("plain", "my_realm"), "plain");
        *VAULT.lock().unwrap() = None;
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The entries `keytool -importpass` wrote (see the oracle scenario `vault_keystore`).
    #[test]
    fn keystore_vault_reads_secret_key_entries() {
        let _serial = SERIAL.lock().unwrap();
        keystore_vault(Some("vaultpass"), Some("PKCS12"));
        assert_eq!(
            vault_string_secret("${vault.ks_pass}", "master").as_deref(),
            Some("password")
        );
        // PKCS12 aliases match case-insensitively.
        assert_eq!(
            vault_string_secret("${vault.KS_PASS}", "master").as_deref(),
            Some("password")
        );
        assert_eq!(
            vault_string_secret("${vault.other}", "master").as_deref(),
            Some("not-the-password")
        );
        assert_eq!(
            vault_string_secret("${vault.ks_pass}", "my_realm").as_deref(),
            Some("password")
        );
        assert_eq!(vault_string_secret("${vault.nope}", "master"), None);
        assert_eq!(vault_string_secret("${vault.a/b}", "master"), None);
        assert_eq!(vault_secret("${vault.nope}", "master"), "${vault.nope}");
        // SUN's JKS key store reads PKCS12 files.
        keystore_vault(Some("vaultpass"), Some("jks"));
        assert_eq!(
            vault_string_secret("${vault.ks_pass}", "master").as_deref(),
            Some("password")
        );
        *VAULT.lock().unwrap() = None;
    }

    /// The exceptions a read throws (oracle scenarios `vault_keystore_wrong_pass`, `_no_pass`, `_type`).
    #[test]
    fn keystore_vault_failures_are_thrown() {
        let _serial = SERIAL.lock().unwrap();
        keystore_vault(Some("wrong"), Some("PKCS12"));
        assert_eq!(
            vault_secret_or_thrown("${vault.ks_pass}", "master"),
            Err("java.io.IOException: Integrity check failed: java.security.UnrecoverableKeyException: Failed \
                 PKCS12 integrity checking"
                .into())
        );
        assert_eq!(
            vault_secret_or_thrown("plain", "master"),
            Ok("plain".into())
        );
        keystore_vault(None, None);
        assert_eq!(
            vault_secret_or_thrown("${vault.ks_pass}", "master"),
            Err("null type name".into())
        );
        keystore_vault(Some("vaultpass"), Some("BOGUS"));
        assert_eq!(
            vault_secret_or_thrown("${vault.ks_pass}", "master"),
            Err("java.security.KeyStoreException: BOGUS not found".into())
        );
        *VAULT.lock().unwrap() = None;
    }
}
