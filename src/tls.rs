//! HTTPS: the server's key material for the HTTPS listener on `https-port` and, when `http-management-scheme`
//! inherits it, the management interface; and client certificate authentication (`https-client-auth`). rustls with
//! the ring provider.
//!
//! Key material is a PEM pair (`https-certificate-file` / `https-certificate-key-file`) or a Java key store
//! (`https-key-store-file`, auto-detected as `conf/server.keystore`; JKS or PKCS12, read by `crate::crypto::keystore`)
//! as Quarkus's `TlsUtils` resolves them. Client certificates are checked against `https-trust-store-file` (or, without
//! one, the default trust store, as Vert.x falls back to the JDK's) the way JSSE's PKIX trust manager does: a
//! certificate that is itself in the trust store is trusted as is, whatever its extensions; otherwise its chain must
//! lead to a trusted certificate.
//!
//! Failures come in two kinds, as on Keycloak: the ones `TlsUtils` raises while the configuration is mapped (file
//! types, missing files, a trust store without password), and the ones Vert.x raises when the listener starts and the
//! JDK parses the stores (`Unable to start HTTP server` and the Java exception chain).

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    DigitallySignedStruct, DistinguishedName, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::crypto::keystore::{self, Entry};
use crate::trust_anchors::{TrustAnchors, authorities};
use crate::x509_v1::Version1;

/// `https-client-auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientAuth {
    None,
    Request,
    Required,
}

impl ClientAuth {
    fn parse(value: Option<String>) -> ClientAuth {
        match value.as_deref() {
            Some("request") => ClientAuth::Request,
            Some("required") => ClientAuth::Required,
            _ => ClientAuth::None,
        }
    }
}

/// The option names of one interface's key material.
struct Keys {
    cert: &'static str,
    key: &'static str,
    store: &'static str,
    password: &'static str,
    kind: &'static str,
}

const MAIN: Keys = Keys {
    cert: "https-certificate-file",
    key: "https-certificate-key-file",
    store: "https-key-store-file",
    password: "https-key-store-password",
    kind: "https-key-store-type",
};

const MANAGEMENT: Keys = Keys {
    cert: "https-management-certificate-file",
    key: "https-management-certificate-key-file",
    store: "https-management-key-store-file",
    password: "https-management-key-store-password",
    kind: "https-management-key-store-type",
};

/// One interface's resolved TLS configuration, as `TlsUtils` reads it while the configuration is mapped.
struct Material {
    key: KeyMaterial,
    client_auth: ClientAuth,
    /// The trust store's bytes, type and password; `None` trusts the default trust store.
    trust: Option<(Vec<u8>, String, String)>,
    /// The file the trust store came from, read again when the certificates are reloaded.
    trust_file: Option<String>,
    listener: Listener,
}

/// `https-protocols`, `https-cipher-suites` and `https-certificates-reload-period` of one interface (the
/// `https-management-*` ones fall back to them), as Vert.x applies them to the listener.
#[derive(Clone, Debug, Default)]
struct Listener {
    /// The comma-separated list; `None` is the default `TLSv1.3,TLSv1.2`.
    protocols: Option<String>,
    /// The comma-separated list; `None` is the default selection.
    cipher_suites: Option<String>,
    /// The reload period in milliseconds; `None` never reloads (`-1`, which the mapper turns into no value).
    reload_millis: Option<i128>,
}

enum KeyMaterial {
    Pem {
        cert: String,
        key: String,
    },
    Store {
        bytes: Vec<u8>,
        kind: String,
        password: String,
        /// The file the bytes came from, read again when the certificates are reloaded.
        file: Option<String>,
    },
}

/// Where a failure to start the listener is reported: the main HTTP server, or the management interface at host:port.
enum Interface {
    Main,
    Management(String),
}

/// The acceptors of the HTTPS listener and of the management interface (which inherits the `https-*` material unless
/// `http-management-scheme=http`; each `https-management-*` option falls back to its `https-*` one). The error is the
/// lines `ExecutionExceptionHandler` prints between `Failed to start server` and the `--verbose` hint.
pub fn load(
    config: &Config,
    dev: bool,
) -> Result<(Option<TlsAcceptor>, Option<TlsAcceptor>), Vec<String>> {
    let inherited = config
        .value("http-management-scheme")
        .is_none_or(|v| v == "inherited");
    let main = material(config, &MAIN, None, dev)?;
    let management = if inherited {
        material(config, &MANAGEMENT, Some(&MAIN), dev)?
    } else {
        None
    };
    let main = main.map(|m| acceptor(m, &Interface::Main)).transpose()?;
    let host = config
        .value("http-management-host")
        .unwrap_or_else(|| "0.0.0.0".into());
    let port = config
        .value("http-management-port")
        .unwrap_or_else(|| "9000".into());
    let management = management
        .map(|m| acceptor(m, &Interface::Management(format!("{host}:{port}"))))
        .transpose()?;
    Ok((main, management))
}

/// `TlsUtils.computeKeyStoreOptions` / `computeTrustOptions` for one interface: `None` without key material.
fn material(
    config: &Config,
    keys: &Keys,
    parent: Option<&Keys>,
    dev: bool,
) -> Result<Option<Material>, Vec<String>> {
    // A management option falls back to its `https-*` one unless it is set (its own default does not count).
    let value = |pick: fn(&Keys) -> &'static str| match parent {
        None => config.value(pick(keys)),
        Some(p) => explicit(config, pick(keys)).or_else(|| config.value(pick(p))),
    };
    let key = if let Some(cert) = value(|k| k.cert) {
        let Some(key) = value(|k| k.key) else {
            // Quarkus's `IllegalArgumentException`, wrapped with the same message.
            let message =
                "ERROR: You must specify the key files when specifying the certificate files"
                    .to_owned();
            return Err(vec![message.clone(), message]);
        };
        for path in [&cert, &key] {
            if !std::path::Path::new(path).exists() {
                return Err(missing_file(config, path, dev));
            }
        }
        KeyMaterial::Pem { cert, key }
    } else {
        // `HttpPropertyMappers.getDefaultKeystorePathValue`: `conf/server.keystore` when it exists.
        let default = std::path::Path::new(&config.home())
            .join("conf")
            .join("server.keystore");
        let Some(store) = value(|k| k.store).or_else(|| {
            default
                .exists()
                .then(|| default.to_string_lossy().into_owned())
        }) else {
            return Ok(None);
        };
        let kind = match value(|k| k.kind) {
            Some(kind) => kind,
            None => store_type(&store, false).ok_or_else(|| undetermined(&store, false))?,
        };
        let bytes = std::fs::read(&store).map_err(|_| missing_file(config, &store, dev))?;
        let password = value(|k| k.password).unwrap_or_else(|| "password".into());
        KeyMaterial::Store {
            bytes,
            kind,
            password,
            file: Some(store),
        }
    };
    let client_auth = ClientAuth::parse(match parent {
        None => config.value("https-client-auth"),
        Some(_) => explicit(config, "https-management-client-auth")
            .or_else(|| config.value("https-client-auth")),
    });
    // The management interface has no trust store options: Quarkus's management TLS trusts the default trust store.
    let trust = match parent {
        Some(_) => None,
        None => trust_store(config, dev)?,
    };
    let option = |main: &str, management: &str| match parent {
        None => config.value(main),
        Some(_) => explicit(config, management).or_else(|| config.value(main)),
    };
    let listener = Listener {
        protocols: option("https-protocols", "https-management-protocols"),
        cipher_suites: option("https-cipher-suites", "https-management-cipher-suites"),
        // `HttpPropertyMappers.transformNegativeReloadPeriod`: `-1` is no value. An unparsable period fails the
        // configuration validation before this point.
        reload_millis: option(
            "https-certificates-reload-period",
            "https-management-certificates-reload-period",
        )
        .filter(|v| v != "-1")
        .and_then(|v| crate::config::parse_duration(&v)),
    };
    let trust_file = trust
        .is_some()
        .then(|| config.value("https-trust-store-file"))
        .flatten();
    Ok(Some(Material {
        key,
        client_auth,
        trust,
        trust_file,
        listener,
    }))
}

/// An option's value when something sets it, not its declared default.
fn explicit(config: &Config, option: &str) -> Option<String> {
    config
        .get(option)
        .ok()
        .flatten()
        .filter(|r| r.source != crate::config::Source::Default)
        .map(|r| r.value)
}

/// `https-trust-store-*`: the type is determined first (the `https-trust-store-type` mapper's transformer, 26.5.3:
/// an undeterminable `not-there.ks` without a password fails on its type, `tests/process/
/// startup_validation_https_store_type`), then the password is checked, then the file is read.
fn trust_store(
    config: &Config,
    dev: bool,
) -> Result<Option<(Vec<u8>, String, String)>, Vec<String>> {
    let Some(file) = config.value("https-trust-store-file") else {
        return Ok(None);
    };
    let kind = match config.value("https-trust-store-type") {
        Some(kind) => kind,
        None => store_type(&file, true).ok_or_else(|| undetermined(&file, true))?,
    };
    let Some(password) = config.value("https-trust-store-password") else {
        let message = "ERROR: No trust store password provided".to_owned();
        return Err(vec![message.clone(), message]);
    };
    let bytes = std::fs::read(&file).map_err(|_| missing_file(config, &file, dev))?;
    Ok(Some((bytes, kind, password)))
}

/// `TlsUtils.getKeystoreTypeFromFileName` / `getTruststoreTypeFromFileName`.
fn store_type(path: &str, trust: bool) -> Option<String> {
    let lower = path.to_lowercase();
    let ends = |exts: &[&str]| exts.iter().any(|e| lower.ends_with(e));
    if ends(&[".p12", ".pkcs12", ".pfx"]) {
        Some("pkcs12".into())
    } else if ends(&[".jks", if trust { ".truststore" } else { ".keystore" }]) {
        Some("jks".into())
    } else if ends(if trust {
        &[".ca", ".crt", ".pem"]
    } else {
        &[".key", ".crt", ".pem"]
    }) {
        Some("pem".into())
    } else {
        None
    }
}

/// The `IllegalArgumentException` of `TlsUtils` for a file name without a known extension, as
/// `HttpPropertyMappers` transforms it.
fn undetermined(path: &str, trust: bool) -> Vec<String> {
    let (option, store, property) = if trust {
        (
            "https-trust-store-type",
            "truststore",
            "trust-store-file-type",
        )
    } else {
        ("https-key-store-type", "keystore", "key-store-file-type")
    };
    vec![
        format!(
            "ERROR: Unable to determine '{option}' automatically. Adjust the file extension or specify the property."
        ),
        format!(
            "ERROR: Could not determine the {store} type from the file name: {path}. Configure the `quarkus.http.ssl.certificate.{property}` property."
        ),
    ]
}

/// A `NoSuchFileException` from `TlsUtils`, transformed by `HttpPropertyMappers`, its cause, and the
/// `printErrorHints` line when the missing file is `https-certificate-file`.
fn missing_file(config: &Config, path: &str, dev: bool) -> Vec<String> {
    let mut lines = vec![
        format!("ERROR: Failed to load 'https-*' material: NoSuchFileException {path}"),
        format!("ERROR: {path}"),
    ];
    if config.value("https-certificate-file").as_deref() == Some(path) {
        let mut hint = "Key material not provided to setup HTTPS. Please configure your keys/certificates, or if HTTPS access is not needed see the `http-enabled` option.".to_owned();
        if !dev {
            hint.push_str(" If you meant to start the server in development mode, see the `start-dev` command.");
        }
        lines.push(hint);
    }
    lines
}

/// The acceptor of one interface: what Vert.x builds when the listener starts.
fn acceptor(material: Material, interface: &Interface) -> Result<TlsAcceptor, Vec<String>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = match &material.key {
        KeyMaterial::Pem { cert, key } => {
            Some(pem_key_cert(cert, key, &provider).map_err(|e| match e {
                // Vert.x fails the listener's start with the `RuntimeException` (26.5.3,
                // `tests/process/https_pem_without_certificate`).
                PemFailure::Vertx(message) => {
                    listener_failure("java.lang.RuntimeException", message)
                }
                PemFailure::Other(e) => {
                    vec![format!("ERROR: Failed to load 'https-*' material: {e}")]
                }
            })?)
        }
        KeyMaterial::Store {
            bytes,
            kind,
            password,
            ..
        } => {
            let store =
                load_store(bytes, kind, password).map_err(|e| start_failure(interface, &e))?;
            server_key(&store, password, &provider)
        }
    };
    let pem_trust = material
        .trust
        .as_ref()
        .is_some_and(|(_, kind, _)| kind.eq_ignore_ascii_case("pem"));
    // Quarkus `TlsCertificateReloader.initCertReloadingAction`, when the listener starts.
    let reload = match material.listener.reload_millis {
        Some(millis) if millis < 30_000 => {
            return Err(listener_failure(
                "java.lang.IllegalArgumentException",
                "Unable to configure TLS reloading - The reload period cannot be less than 30 seconds",
            ));
        }
        // A PEM trust store (`PemTrustOptions`) fails every reload with a `ClassCastException`: the reloader casts
        // the trust options to `KeyStoreOptions` before it reads anything, and keeps the current key material.
        Some(millis) => Some(Reload::new(
            Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX)),
            if pem_trust {
                None
            } else {
                reloader(&material.key, provider.clone())
            },
        )),
        None => None,
    };
    let verifier: Option<Arc<dyn ClientCertVerifier>> = match material.client_auth {
        ClientAuth::None => None,
        auth => {
            let trusted = match &material.trust {
                Some((bytes, kind, password)) => trusted_certificates(bytes, kind, password)
                    .map_err(|e| start_failure(interface, &e))?,
                None => crate::outgoing::trust().certificates.clone(),
            };
            let mandatory = auth == ClientAuth::Required;
            let verifier = JsseClientVerifier::new(trusted, mandatory, provider.clone());
            match (&material.trust, &material.trust_file, &reload) {
                (Some((bytes, kind, password)), Some(file), Some(reload)) if !pem_trust => {
                    Some(Arc::new(ReloadingVerifier::new(
                        verifier,
                        reload.period,
                        TrustSource {
                            file: file.clone(),
                            kind: kind.clone(),
                            password: password.clone(),
                            bytes: bytes.clone(),
                        },
                        provider.clone(),
                    )))
                }
                _ => Some(Arc::new(verifier)),
            }
        }
    };
    let key = ServerKey {
        current: RwLock::new(certified),
        reload,
        reject: false,
    };
    server_config_for(key, verifier, provider, &material.listener)
        .map(|c| TlsAcceptor::from(Arc::new(c)))
        .map_err(|e| vec![format!("ERROR: Failed to load 'https-*' material: {e}")])
}

/// The `Unable to start HTTP server` chain for an exception Quarkus throws while a listener starts; the management
/// interface fails with the same lines.
fn listener_failure(class: &str, message: &str) -> Vec<String> {
    vec![
        "ERROR: Unable to start HTTP server".to_owned(),
        format!("ERROR: {class}: {message}"),
        format!("ERROR: {message}"),
    ]
}

/// Reads an interface's key material again: the PEM files, or the key store file with its type and password.
fn reloader(key: &KeyMaterial, provider: Arc<CryptoProvider>) -> Option<Loader> {
    match key {
        KeyMaterial::Pem { cert, key } => {
            let (cert, key) = (cert.clone(), key.clone());
            Some(Box::new(move || {
                reloaded_pem(&cert, &key, &provider).map(Some)
            }))
        }
        KeyMaterial::Store {
            kind,
            password,
            file: Some(file),
            ..
        } => {
            let (kind, password, file) = (kind.clone(), password.clone(), file.clone());
            Some(Box::new(move || {
                let bytes = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
                let store =
                    load_store(&bytes, &kind, &password).map_err(|e| e.message().to_string())?;
                Ok(server_key(&store, &password, &provider))
            }))
        }
        KeyMaterial::Store { file: None, .. } => None,
    }
}

/// `KeyStore.getInstance(type)` then `load`: the type as Vert.x hands it to the JDK (upper case in messages).
fn load_store(
    bytes: &[u8],
    kind: &str,
    password: &str,
) -> Result<keystore::KeyStore, keystore::Error> {
    keystore::load(&kind.to_ascii_uppercase(), bytes, password)
}

/// The `Unable to start HTTP server` chain for a store the JDK cannot load: each throwable's message on a line.
fn start_failure(interface: &Interface, error: &keystore::Error) -> Vec<String> {
    let class = match error {
        keystore::Error::KeyStore(_) => "java.security.KeyStoreException",
        keystore::Error::Io(_) => "java.io.IOException",
        keystore::Error::NoSuchAlgorithm(_) => "java.security.NoSuchAlgorithmException",
        keystore::Error::Certificate(_) => "java.security.cert.CertificateException",
        keystore::Error::UnrecoverableKey(_) => "java.security.UnrecoverableKeyException",
        keystore::Error::Runtime { class, .. } => class,
    };
    let message = error.message();
    let mut lines = vec!["ERROR: Unable to start HTTP server".to_owned()];
    match interface {
        Interface::Main => lines.push(format!("ERROR: {class}: {message}")),
        Interface::Management(at) => {
            lines.push(format!(
                "ERROR: java.lang.IllegalStateException: Unable to start the management interface on {at}"
            ));
            lines.push(format!(
                "ERROR: Unable to start the management interface on {at}"
            ));
        }
    }
    lines.push(format!("ERROR: {message}"));
    if let Some(cause) = cause(error) {
        lines.push(format!("ERROR: {cause}"));
    }
    lines
}

/// The cause the JDK chains to a load failure, which its message does not carry.
fn cause(error: &keystore::Error) -> Option<String> {
    let message = error.message();
    match error {
        // `JavaKeyStore.engineLoad`.
        keystore::Error::Io(_) if message == "Keystore was tampered with, or password was incorrect" => {
            Some("Password verification failed".into())
        }
        // `PKCS12KeyStore.engineLoad`, decrypting an encrypted safe with the wrong password.
        keystore::Error::Io(_) if message == "keystore password was incorrect" => Some(
            "failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption."
                .into(),
        ),
        keystore::Error::Io(_) => message
            .strip_prefix("Integrity check failed: java.security.UnrecoverableKeyException: ")
            .map(str::to_owned),
        // `KeyStore.getInstance`: the provider lookup's `NoSuchAlgorithmException`.
        keystore::Error::KeyStore(_) => message
            .strip_suffix(" not found")
            .map(|kind| format!("{kind} KeyStore not available")),
        _ => None,
    }
}

/// The server's key: the first private key entry (recoverable with the store password) and its chain. A store
/// without one starts the listener and fails every handshake, as Vert.x's key manager does.
fn server_key(
    store: &keystore::KeyStore,
    password: &str,
    provider: &CryptoProvider,
) -> Option<Arc<CertifiedKey>> {
    store.aliases().iter().find_map(|alias| {
        let Ok(Some(Entry::PrivateKey { key, chain })) = store.entry(alias, password) else {
            return None;
        };
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8));
        let signing = provider.key_provider.load_private_key(der).ok()?;
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        Some(Arc::new(CertifiedKey::new(chain, signing)))
    })
}

/// The certificates a trust store makes trusted, or a PEM bundle. Vert.x builds the trust manager with
/// `TrustManagerFactory.init(KeyStore)`, whose `TrustStoreUtil.getTrustedCerts` takes every certificate entry and the
/// end-entity certificate of every key entry (`KeyStore.getCertificate`); a store holding only the client's own key
/// entry trusts that client (testcontainers-keycloak's `useMutualTls("keycloak.jks", …)`).
fn trusted_certificates(
    bytes: &[u8],
    kind: &str,
    password: &str,
) -> Result<Vec<CertificateDer<'static>>, keystore::Error> {
    if kind.eq_ignore_ascii_case("pem") {
        return Ok(CertificateDer::pem_slice_iter(bytes)
            .filter_map(Result::ok)
            .collect());
    }
    let store = load_store(bytes, kind, password)?;
    Ok(store
        .aliases()
        .iter()
        .filter_map(|alias| store.certificate(alias).map(CertificateDer::from))
        .collect())
}

fn certified_from_pem(
    cert_file: &str,
    key_file: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| format!("{cert_file}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert_file}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

/// Why a PEM key and certificate pair did not load: a file without the block Vert.x looks for, which fails as
/// `KeyStoreHelper.loadPems` does (a `RuntimeException` naming the delimiters, measured on 26.5.3 at startup by
/// `tests/process/https_pem_without_certificate` and on a reload by `tests/process/https_reload_failure`), or
/// anything else, in keyclaw's own words.
#[derive(Debug, PartialEq)]
enum PemFailure {
    Vertx(&'static str),
    Other(String),
}

impl PemFailure {
    /// The cause as the logs print it: the exception class and its message.
    fn cause(&self) -> String {
        match self {
            PemFailure::Vertx(message) => format!("java.lang.RuntimeException: {message}"),
            PemFailure::Other(cause) => cause.clone(),
        }
    }
}

/// Vert.x `KeyStoreHelper.loadKeyCert` over PEM files: the private key first, then the certificate chain; a file
/// holding no block of its kind fails instead of yielding no key or an empty chain.
fn pem_key_cert(
    cert_file: &str,
    key_file: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, PemFailure> {
    use rustls::pki_types::pem::Error as PemError;
    let key = match PrivateKeyDer::from_pem_file(key_file) {
        Ok(key) => key,
        Err(PemError::NoItemsFound) => {
            return Err(PemFailure::Vertx(
                "Missing -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY----- or -----BEGIN EC PRIVATE KEY----- delimiter",
            ));
        }
        Err(e) => return Err(PemFailure::Other(format!("{key_file}: {e}"))),
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| PemFailure::Other(format!("{cert_file}: {e}")))?
        .collect::<Result<_, _>>()
        .map_err(|e| PemFailure::Other(format!("{cert_file}: {e}")))?;
    if certs.is_empty() {
        return Err(PemFailure::Vertx(
            "Missing -----BEGIN CERTIFICATE----- delimiter",
        ));
    }
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| PemFailure::Other(e.to_string()))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

/// The PEM files read again on a reload, failing as at startup (`pem_key_cert`).
fn reloaded_pem(
    cert_file: &str,
    key_file: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, String> {
    pem_key_cert(cert_file, key_file, provider).map_err(|e| e.cause())
}

/// A reload of the key material: the new certificate (none when a key store holds no key), or why it failed.
type Loader = Box<dyn Fn() -> Result<Option<Arc<CertifiedKey>>, String> + Send + Sync>;

/// `https-certificates-reload-period`: the key material is read again once the period has passed since the last read
/// (Vert.x `updateSSLOptions` on a timer; here at the first handshake after it, which no client can tell apart). A
/// failed reload keeps the previous certificate, as Quarkus logs the failure and carries on.
struct Reload {
    period: Duration,
    next: Mutex<Instant>,
    load: Option<Loader>,
}

impl Reload {
    fn new(period: Duration, load: Option<Loader>) -> Reload {
        Reload {
            period,
            next: Mutex::new(Instant::now() + period),
            load,
        }
    }

    /// The new certificate when the period is over and the read succeeds.
    fn due(&self) -> Option<Option<Arc<CertifiedKey>>> {
        let load = self.load.as_ref()?;
        let now = Instant::now();
        {
            let mut next = self.next.lock().ok()?;
            if now < *next {
                return None;
            }
            *next = now + self.period;
        }
        match load() {
            Ok(fresh) => Some(fresh),
            Err(cause) => {
                // Quarkus `TlsCertificateReloader`: one ERROR record per failed reload, the old certificate stays.
                // Through the log handlers (`tracing` events have no subscriber in the server).
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Error,
                    category: RELOAD_FAILURE_CATEGORY,
                    logger_class: "org.jboss.logging.Logger",
                    thread: "tls-reload",
                    thread_id: 0,
                    message: &reload_failure_message(&cause),
                });
                None
            }
        }
    }
}

/// The category of the reload-failure record: upstream's logger, so `log-level` categories select it as on the oracle.
const RELOAD_FAILURE_CATEGORY: &str =
    "io.quarkus.vertx.http.runtime.options.TlsCertificateReloader";

/// The reload-failure record's text (`TlsCertificateReloader`, measured on 26.5.3).
fn reload_failure_message(cause: &str) -> String {
    format!("Unable to reload the TLS certificate, keeping the current one.: {cause}")
}

/// The certificate the server presents; none fails the handshake.
struct ServerKey {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    reload: Option<Reload>,
    /// The listener refuses every connection: `https-protocols` enables no protocol the JDK has, or
    /// `https-cipher-suites` names one it does not know (`Unsupported CipherSuite`, every channel closed).
    reject: bool,
}

impl ServerKey {
    /// Reads the key material again when the period is over (called by the timer and by handshakes alike; whoever
    /// comes first after the deadline does the read).
    fn refresh(&self) {
        if let Some(fresh) = self.reload.as_ref().and_then(Reload::due)
            && let Ok(mut current) = self.current.write()
        {
            *current = fresh;
        }
    }

    fn fixed(certified: Option<Arc<CertifiedKey>>) -> ServerKey {
        ServerKey {
            current: RwLock::new(certified),
            reload: None,
            reject: false,
        }
    }
}

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKey")
            .field("reload", &self.reload.as_ref().map(|r| r.period))
            .field("reject", &self.reject)
            .finish()
    }
}

impl ResolvesServerCert for ServerKey {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if self.reject {
            return None;
        }
        self.refresh();
        self.current.read().ok()?.clone()
    }
}

/// The cipher suites the JDK's SunJSSE provider supports (`SSLEngine.getSupportedCipherSuites()` on the oracle's
/// JDK 21): a name outside this list makes every connection fail; a name in it that rustls does not implement (CBC,
/// DHE, static RSA) is left out.
const JDK_CIPHER_SUITES: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
];

/// A rustls suite under its IANA / JSSE name (`TLS13_AES_128_GCM_SHA256` is `TLS_AES_128_GCM_SHA256`).
fn jsse_name(suite: &SupportedCipherSuite) -> String {
    let name = format!("{:?}", suite.suite());
    match name.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => name,
    }
}

/// `https-protocols`: the listed protocols the server implements, in TLS 1.3, 1.2 order; any other value (`TLSv1.1`,
/// which the JDK disables, or an unknown name) is ignored.
fn protocol_versions(protocols: Option<&str>) -> Vec<&'static SupportedProtocolVersion> {
    let list: Vec<&str> = protocols
        .unwrap_or("TLSv1.3,TLSv1.2")
        .split(',')
        .map(str::trim)
        .collect();
    let mut versions = Vec::new();
    if list.contains(&"TLSv1.3") {
        versions.push(&rustls::version::TLS13);
    }
    if list.contains(&"TLSv1.2") {
        versions.push(&rustls::version::TLS12);
    }
    versions
}

/// `https-cipher-suites`: the provider's suites restricted to the listed ones, or `None` when a name is not a JDK
/// suite and the listener refuses every connection.
fn restrict_suites(provider: &CryptoProvider, names: Option<&str>) -> Option<CryptoProvider> {
    let names: Vec<&str> = names
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return Some(provider.clone());
    }
    if names.iter().any(|n| !JDK_CIPHER_SUITES.contains(n)) {
        return None;
    }
    let mut restricted = provider.clone();
    restricted
        .cipher_suites
        .retain(|s| names.contains(&jsse_name(s).as_str()));
    Some(restricted)
}

fn server_config(
    certified: Option<Arc<CertifiedKey>>,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    provider: Arc<CryptoProvider>,
) -> Result<rustls::ServerConfig, String> {
    server_config_for(
        ServerKey::fixed(certified),
        verifier,
        provider,
        &Listener::default(),
    )
}

/// The listener's TLS configuration. Protocols and suites that leave nothing to negotiate refuse every connection.
fn server_config_for(
    mut key: ServerKey,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    provider: Arc<CryptoProvider>,
    listener: &Listener,
) -> Result<rustls::ServerConfig, String> {
    let versions = protocol_versions(listener.protocols.as_deref());
    let restricted = restrict_suites(&provider, listener.cipher_suites.as_deref());
    let builder = match restricted {
        Some(p) if !versions.is_empty() => rustls::ServerConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(&versions),
        _ => Err(rustls::Error::General("no protocol or cipher suite".into())),
    };
    let builder = match builder {
        Ok(b) => b,
        Err(_) => {
            key.reject = true;
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| e.to_string())?
        }
    };
    let builder = match verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let reject = key.reject;
    let key = Arc::new(key);
    // Vert.x re-reads on a timer, so a failed reload is logged without any client connecting. A thread of its own:
    // the listeners' TLS is loaded before the server's runtime starts (`commands.rs`), where no Tokio handle exists.
    if let Some(reload) = &key.reload {
        let (period, weak) = (reload.period, Arc::downgrade(&key));
        let _ = std::thread::Builder::new()
            .name("tls-reload".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(period);
                    match weak.upgrade() {
                        Some(key) => key.refresh(),
                        None => break,
                    }
                }
            });
    }
    let mut server = builder.with_cert_resolver(key);
    // Vert.x with HTTP/2 on: `h2` first, then `http/1.1` (the oracle answers `h2` to a client offering both). A
    // refusing listener negotiates nothing, and its empty list is what marks it ([`refuses_every_connection`]).
    if !reject {
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(server)
}

/// Whether the listener has nothing to negotiate (`https-protocols` with no protocol the JDK enables, or an
/// `https-cipher-suites` name it does not know): the oracle reads the ClientHello and closes the connection without
/// an alert, which the accept loop does instead of a handshake.
pub fn refuses_every_connection(acceptor: &TlsAcceptor) -> bool {
    acceptor.config().alpn_protocols.is_empty()
}

/// Whether the bytes a client opened with are a TLS (or SSLv2) record, judged as Netty's `SslHandler` judges them
/// before the JDK engine sees anything (`SslUtils.getEncryptedPacketLength(ByteBuf, int, probeSSLv2 = true)`,
/// netty-handler 4.1.130): `None` until there are enough bytes to decide (the 5-byte record header, 13 for DTLS).
/// `Some(false)` is Netty's `NOT_ENCRYPTED`: it throws `NotSslRecordException` and closes the connection with nothing
/// sent, no alert.
pub fn opens_with_tls_record(head: &[u8]) -> Option<bool> {
    const SSL_RECORD_HEADER_LENGTH: usize = 5;
    const DTLS_RECORD_HEADER_LENGTH: usize = 13;
    const GMSSL_PROTOCOL_VERSION: u16 = 0x0101;
    if head.len() < SSL_RECORD_HEADER_LENGTH {
        return None;
    }
    let u16_at = |i: usize| u16::from_be_bytes([head[i], head[i + 1]]);
    // change_cipher_spec, alert, handshake, application_data, heartbeat.
    let mut tls = matches!(head[0], 20..=24);
    if tls {
        let version = u16_at(1);
        if head[1] == 3 || version == GMSSL_PROTOCOL_VERSION {
            if u16_at(3) == 0 {
                tls = false;
            }
        } else if matches!(version, 0xfeff | 0xfefd | 0xfefc) {
            if head.len() < DTLS_RECORD_HEADER_LENGTH {
                return None;
            }
        } else {
            tls = false;
        }
    }
    if !tls {
        // SSLv2, or bad data.
        let header_length = if head[0] & 0x80 != 0 { 2 } else { 3 };
        if !matches!(head[header_length + 1], 2 | 3) {
            return Some(false);
        }
        let length = if header_length == 2 {
            (u16_at(0) & 0x7fff) as usize + 2
        } else {
            (u16_at(0) & 0x3fff) as usize + 3
        };
        if length <= header_length {
            return Some(false);
        }
    }
    Some(true)
}

/// [`opens_with_tls_record`] on what a fresh connection has received so far, peeked without consuming. A client that
/// stays below the record header for 10 s, or closes, is left to the TLS handshake.
pub async fn speaks_tls(stream: &tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 13];
    for _ in 0..2000 {
        let Ok(n) = stream.peek(&mut buf).await else {
            return true;
        };
        if n == 0 {
            return true;
        }
        match opens_with_tls_record(&buf[..n]) {
            Some(tls) => return tls,
            None if n == buf.len() => return true,
            None => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
        }
    }
    true
}

/// An acceptor for a PEM certificate chain and a PEM private key (PKCS#8, PKCS#1 or SEC1).
pub fn from_pem_files(cert_file: &str, key_file: &str) -> Result<TlsAcceptor, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = certified_from_pem(cert_file, key_file, &provider)?;
    server_config(Some(certified), None, provider).map(|c| TlsAcceptor::from(Arc::new(c)))
}

/// Client certificate checks as JSSE's `X509TrustManagerImpl` (PKIX) makes them for `want`/`needClientAuth`: the
/// CertificateRequest names the trusted certificates' subjects; a certificate found in the trust store is trusted as
/// is (`PKIXValidator`: the chain's first certificate is a trust anchor), any other must chain to one that may issue
/// ([`TrustAnchors`]).
#[derive(Debug)]
struct JsseClientVerifier {
    anchors: TrustAnchors,
    chained: Option<Arc<dyn ClientCertVerifier>>,
    hints: Vec<DistinguishedName>,
    mandatory: bool,
    provider: Arc<CryptoProvider>,
}

impl JsseClientVerifier {
    fn new(
        trusted: Vec<CertificateDer<'static>>,
        mandatory: bool,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(trusted.iter().cloned());
        // Every trusted certificate is named, one that may not issue too (`X509TrustManager.getAcceptedIssuers`).
        let hints = roots.subjects();
        let anchors = TrustAnchors::new(trusted);
        let issuing = anchors.issuing();
        let chained = (!issuing.is_empty())
            .then(|| {
                WebPkiClientVerifier::builder_with_provider(issuing.clone(), provider.clone())
                    .allow_unauthenticated()
                    .build()
                    .ok()
            })
            .flatten();
        JsseClientVerifier {
            anchors,
            chained,
            hints,
            mandatory,
            provider,
        }
    }
}

impl ClientCertVerifier for JsseClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if self.anchors.contains(end_entity) {
            return Ok(ClientCertVerified::assertion());
        }
        // webpki refuses a version 1 client certificate; the JDK takes one that a certificate which may issue signed.
        if let Some(cert) = Version1::parse(end_entity) {
            self.anchors.check_version_1(&cert, now)?;
            return Ok(ClientCertVerified::assertion());
        }
        match &self.chained {
            Some(v) => v.verify_client_cert(end_entity, &authorities(intermediates), now),
            None => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Where a reloading trust store is read from, and the bytes last read.
struct TrustSource {
    file: String,
    kind: String,
    password: String,
    bytes: Vec<u8>,
}

/// `https-certificates-reload-period` over the trust store: once the period has passed since the last read, the
/// trust store file is read again at the next handshake (Quarkus `TlsCertificateReloader` re-reads it on a timer and
/// hands Vert.x new trust options; new connections use them). A file that cannot be read or parsed keeps the previous
/// certificates, as Quarkus logs the failure and carries on.
struct ReloadingVerifier {
    current: RwLock<Arc<JsseClientVerifier>>,
    /// The current verifier's CertificateRequest names: `root_hint_subjects` lends them for the verifier's lifetime,
    /// so each changed trust store's list is leaked (one per actual change, not per period).
    hints: RwLock<&'static [DistinguishedName]>,
    period: Duration,
    state: Mutex<(Instant, TrustSource)>,
    mandatory: bool,
    provider: Arc<CryptoProvider>,
}

impl ReloadingVerifier {
    fn new(
        verifier: JsseClientVerifier,
        period: Duration,
        source: TrustSource,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        let hints: &'static [DistinguishedName] =
            Box::leak(verifier.hints.clone().into_boxed_slice());
        ReloadingVerifier {
            mandatory: verifier.mandatory,
            current: RwLock::new(Arc::new(verifier)),
            hints: RwLock::new(hints),
            period,
            state: Mutex::new((Instant::now() + period, source)),
            provider,
        }
    }

    /// Reads the trust store again when the period is over; a changed store replaces the verifier.
    fn refresh(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        if now < state.0 {
            return;
        }
        state.0 = now + self.period;
        let source = &mut state.1;
        let Ok(bytes) = std::fs::read(&source.file) else {
            return;
        };
        if bytes == source.bytes {
            return;
        }
        let Ok(trusted) = trusted_certificates(&bytes, &source.kind, &source.password) else {
            return;
        };
        source.bytes = bytes;
        let fresh = JsseClientVerifier::new(trusted, self.mandatory, self.provider.clone());
        let hints: &'static [DistinguishedName] = Box::leak(fresh.hints.clone().into_boxed_slice());
        if let (Ok(mut h), Ok(mut c)) = (self.hints.write(), self.current.write()) {
            *h = hints;
            *c = Arc::new(fresh);
        }
    }

    fn verifier(&self) -> Arc<JsseClientVerifier> {
        match self.current.read() {
            Ok(c) => c.clone(),
            Err(e) => e.into_inner().clone(),
        }
    }
}

impl std::fmt::Debug for ReloadingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadingVerifier")
            .field("period", &self.period)
            .finish()
    }
}

impl ClientCertVerifier for ReloadingVerifier {
    fn offer_client_auth(&self) -> bool {
        // The first call of a handshake that asks for a certificate.
        self.refresh();
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        match self.hints.read() {
            Ok(h) => *h,
            Err(e) => *e.into_inner(),
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verifier()
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier().supported_verify_schemes()
    }
}

tokio::task_local! {
    /// The client certificate chain (DER, end entity first) of the TLS connection a request arrived on.
    static PEER_CERTIFICATES: Arc<Vec<Vec<u8>>>;
}

/// Runs a connection's requests with its client certificate chain visible to [`client_certificates`].
pub async fn with_peer_certificates<F: std::future::Future>(
    chain: Vec<Vec<u8>>,
    f: F,
) -> F::Output {
    PEER_CERTIFICATES.scope(Arc::new(chain), f).await
}

/// The client certificate chain of the current request's TLS connection (`HttpRequest.getClientCertificateChain`):
/// empty over plain HTTP or when the client sent none.
pub fn client_certificates() -> Vec<Vec<u8>> {
    // A header provider (`--spi-x509cert-lookup--provider`): a failed lookup is the callers' `null` chain.
    if let Some(outcome) = crate::x509_lookup::current() {
        return outcome.unwrap_or_default();
    }
    PEER_CERTIFICATES
        .try_with(|c| c.as_ref().clone())
        .unwrap_or_default()
}

pub mod h2c;
pub mod http2;

#[cfg(test)]
mod tests;
