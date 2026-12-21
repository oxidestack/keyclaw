//! TLS to PostgreSQL as the oracle's pgjdbc sets it up with its default `LibPQFactory` (from probes):
//!
//! - `disable` and `allow` connect without TLS (`allow` tries that first, and the server accepts it); `prefer` and
//!   `require` negotiate TLS with any server certificate (pgjdbc's `NonValidatingTM`), `prefer` falling back to plain
//!   text when the server has no TLS and `require` failing with `The server does not support SSL.`;
//! - `verify-ca` checks the chain against `sslrootcert` (default `<user.home>/.postgresql/root.crt`), `verify-full`
//!   (also `ssl=true` without `sslmode`) checks the host name too, after the handshake, with
//!   `PgjdbcHostnameVerifier`'s message;
//! - an unknown `sslmode` fails every connection with `Invalid sslmode value: <value>`;
//! - a client certificate (`sslcert`, default `<user.home>/.postgresql/postgresql.crt`) and its DER PKCS#8 key
//!   (`sslkey`, default `postgresql.pk8` beside it; encrypted ones with `sslpassword`) are read only when the server
//!   asks for a certificate, as `LazyKeyManager` does, and sent only when the server names their issuer; a failure
//!   reading them fails the connection once the handshake is done (`LibPQFactory.throwKeyManagerException`), and a
//!   missing default file is no failure;
//! - `sslfactory` names `LibPQFactory` (the default), `NonValidatingFactory` (any server certificate, no client
//!   certificate) or a class pgjdbc cannot build; `sslnegotiation=direct` starts TLS without the SSLRequest, with the
//!   ALPN protocol `postgresql`.
//!
//! The failures carry pgjdbc's lines as the oracle's `ExecutionExceptionHandler` prints them under `Failed to obtain
//! JDBC connection`, including the JDK's PKIX text for a chain no root vouches for.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::url::{Datasource, SSL_MODES};

/// Marks a [`rustls::Error::General`] whose text is pgjdbc's failure lines, one per line.
const LINES: &str = "pgjdbc\n";

/// The JDK's text for a server certificate no trust anchor of `sslrootcert` vouches for, as the oracle prints the
/// causes of pgjdbc's `SSL error`.
const PKIX_LINES: [&str; 4] = [
    "SSL error: (certificate_unknown) PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target",
    "(certificate_unknown) PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target",
    "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target",
    "unable to find valid certification path to requested target",
];

/// `sslfactory` values that are pgjdbc's default `LibPQFactory` (`SocketFactoryFactory.getSslSocketFactory`).
const LIBPQ_FACTORIES: [&str; 2] = [
    "org.postgresql.ssl.jdbc4.LibPQFactory",
    "org.postgresql.ssl.LibPQFactory",
];

/// `sslfactory`'s factory that trusts any server certificate and sends no client certificate.
const NON_VALIDATING_FACTORY: &str = "org.postgresql.ssl.NonValidatingFactory";

/// The client key material's failure of one connection (`LazyKeyManager.error`), thrown once its handshake is done.
type KeyError = Arc<Mutex<Option<Vec<String>>>>;

/// The connector the pool opens every connection with; whether it is used at all is the `sslmode` of
/// [`Datasource::tokio_config`]. Each connection gets its own TLS set-up, as pgjdbc builds a `LibPQFactory` per
/// connection: the files are read when that connection needs them.
#[derive(Clone)]
pub(crate) struct Connector {
    ds: Arc<Datasource>,
}

pub(crate) fn connector(ds: &Datasource) -> Connector {
    Connector {
        ds: Arc::new(ds.clone()),
    }
}

impl<S> MakeTlsConnect<S> for Connector
where
    MakeRustlsConnect: MakeTlsConnect<S, Error = std::convert::Infallible>,
    <MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect: Send + 'static,
    <<MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect as TlsConnect<S>>::Future: Send + 'static,
    <<MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect as TlsConnect<S>>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
    S: 'static,
{
    type Stream = <MakeRustlsConnect as MakeTlsConnect<S>>::Stream;
    type TlsConnect = Connect<S>;
    type Error = std::convert::Infallible;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Connect<S>, Self::Error> {
        let key_error = KeyError::default();
        let mut make = MakeRustlsConnect::new(client_config(&self.ds, &key_error));
        let inner = make.make_tls_connect(domain)?;
        Ok(Connect { inner, key_error })
    }
}

/// One connection's handshake, then `LibPQFactory.throwKeyManagerException`.
pub(crate) struct Connect<S>
where
    MakeRustlsConnect: MakeTlsConnect<S>,
{
    inner: <MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect,
    key_error: KeyError,
}

impl<S> TlsConnect<S> for Connect<S>
where
    MakeRustlsConnect: MakeTlsConnect<S>,
    <<MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect as TlsConnect<S>>::Future: Send + 'static,
    <<MakeRustlsConnect as MakeTlsConnect<S>>::TlsConnect as TlsConnect<S>>::Error:
        Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Stream = <MakeRustlsConnect as MakeTlsConnect<S>>::Stream;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Stream, Self::Error>> + Send>,
    >;

    fn connect(self, stream: S) -> Self::Future {
        let handshake = self.inner.connect(stream);
        let key_error = self.key_error;
        Box::pin(async move {
            let stream = handshake.await.map_err(Into::into)?;
            let failed = key_error.lock().expect("key error lock").take();
            match failed {
                Some(lines) => Err(Box::new(lines_error(&lines)) as Self::Error),
                None => Ok(stream),
            }
        })
    }
}

/// The TLS set-up of one connection, as `SocketFactoryFactory` and `LibPQFactory` make it.
fn client_config(ds: &Datasource, key_error: &KeyError) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verify_full = ds.ssl_mode == "verify-full";
    let factory = ds
        .ssl_factory
        .as_deref()
        .filter(|f| !LIBPQ_FACTORIES.contains(f));
    let verifier: Arc<dyn ServerCertVerifier> = match factory {
        Some(NON_VALIDATING_FACTORY) => Arc::new(Trusting {
            provider: provider.clone(),
            host_name: verify_full,
        }),
        Some(other) => Arc::new(Refusing {
            lines: vec![
                format!("The SSLSocketFactory class provided {other} could not be instantiated."),
                other.to_owned(),
            ],
            provider: provider.clone(),
        }),
        None => match ds.ssl_mode.as_str() {
            "verify-ca" | "verify-full" => match trust_anchors(ds) {
                Ok(roots) => {
                    match WebPkiServerVerifier::builder_with_provider(
                        Arc::new(roots),
                        provider.clone(),
                    )
                    .build()
                    {
                        Ok(inner) => Arc::new(Verifying {
                            inner,
                            host_name: verify_full,
                        }),
                        Err(e) => Arc::new(Refusing {
                            lines: vec![format!("SSL error: {e}")],
                            provider: provider.clone(),
                        }),
                    }
                }
                Err(lines) => Arc::new(Refusing {
                    lines,
                    provider: provider.clone(),
                }),
            },
            _ => Arc::new(Trusting {
                provider: provider.clone(),
                host_name: false,
            }),
        },
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = if factory.is_none() {
        builder.with_client_cert_resolver(Arc::new(LazyKeyManager::new(ds, provider, key_error)))
    } else {
        builder.with_no_client_auth()
    };
    if ds.ssl_direct {
        config.alpn_protocols = vec![b"postgresql".to_vec()];
    }
    config
}

/// pgjdbc's failure for an `sslmode` it does not know, before any connection attempt.
pub(crate) fn invalid_mode(ds: &Datasource) -> Option<Vec<String>> {
    (!SSL_MODES.contains(&ds.ssl_mode.as_str()))
        .then(|| vec![format!("Invalid sslmode value: {}", ds.ssl_mode)])
}

/// pgjdbc's lines for a connection that failed in TLS, if `e` is such a failure.
pub(crate) fn failure_lines(e: &tokio_postgres::Error) -> Option<Vec<String>> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        let rustls_error = err.downcast_ref::<Error>().or_else(|| {
            err.downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .and_then(|inner| inner.downcast_ref::<Error>())
        });
        if let Some(rustls_error) = rustls_error {
            return Some(rustls_lines(rustls_error));
        }
        if err.to_string() == "server does not support TLS" {
            return Some(vec!["The server does not support SSL.".into()]);
        }
        source = err.source();
    }
    None
}

fn rustls_lines(e: &Error) -> Vec<String> {
    match e {
        Error::General(text) if text.starts_with(LINES) => {
            text[LINES.len()..].lines().map(str::to_owned).collect()
        }
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            PKIX_LINES.iter().map(|l| (*l).to_owned()).collect()
        }
        Error::InvalidCertificate(CertificateError::ExpiredContext { not_after, .. }) => {
            expired_lines(Some(*not_after))
        }
        Error::InvalidCertificate(CertificateError::Expired) => expired_lines(None),
        e => vec![format!("SSL error: {e}")],
    }
}

/// The JDK's text for a server certificate past its validity, with the certificate's `NotAfter` as `Date.toString()`
/// prints it in the image's zone.
fn expired_lines(not_after: Option<UnixTime>) -> Vec<String> {
    let failed = "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed";
    let mut lines = vec![
        format!("SSL error: (certificate_expired) {failed}"),
        format!("(certificate_expired) {failed}"),
        failed.to_owned(),
        "validity check failed".to_owned(),
    ];
    if let Some(not_after) = not_after {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(not_after.as_secs());
        // `Thu, 02 Jan 2020 00:00:00 GMT` -> `Thu Jan 02 00:00:00 GMT 2020`.
        let http = httpdate::fmt_http_date(at);
        let parts: Vec<&str> = http.split(' ').collect();
        if let [day, date, month, year, time, zone] = parts[..] {
            lines.push(format!(
                "NotAfter: {} {month} {date} {time} {zone} {year}",
                day.trim_end_matches(',')
            ));
        }
    }
    lines
}

fn lines_error(lines: &[String]) -> Error {
    Error::General(format!("{LINES}{}", lines.join("\n")))
}

/// `sslrootcert`'s certificates (PEM, or one DER certificate), with `LibPQFactory`'s failure when the file cannot be
/// opened or holds none.
fn trust_anchors(ds: &Datasource) -> Result<rustls::RootCertStore, Vec<String>> {
    let path = ds
        .ssl_root_cert
        .clone()
        .unwrap_or_else(|| format!("{}root.crt", default_dir()));
    let bytes = std::fs::read(&path).map_err(|e| {
        vec![
            format!("Could not open SSL root certificate file {path}."),
            format!("{path} ({})", java_io_reason(&e)),
        ]
    })?;
    let mut certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .filter_map(Result::ok)
        .collect();
    if certs.is_empty() {
        certs.push(CertificateDer::from(bytes));
    }
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(vec![format!(
            "Could not read SSL root certificate file {path}."
        )]);
    }
    Ok(roots)
}

/// The reason Java's `FileNotFoundException` puts in parentheses after the path.
fn java_io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".into(),
        std::io::ErrorKind::IsADirectory => "Is a directory".into(),
        _ => e.to_string(),
    }
}

fn verify_tls12(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    rustls::crypto::verify_tls12_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

fn verify_tls13(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    rustls::crypto::verify_tls13_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

/// pgjdbc's `NonValidatingTM` (`prefer`, `require`, and `NonValidatingFactory`): any server certificate; the
/// handshake's signatures are still checked, as JSSE does. With `host_name` (`verify-full` through
/// `NonValidatingFactory`) the host name is still checked, as `MakeSSL.verifyPeerName` does.
#[derive(Debug)]
struct Trusting {
    provider: Arc<CryptoProvider>,
    host_name: bool,
}

impl ServerCertVerifier for Trusting {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.host_name {
            let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
            if rustls::client::verify_server_name(&parsed, server_name).is_err() {
                return Err(host_name_error(server_name));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `PgjdbcHostnameVerifier`'s refusal of `server_name`.
fn host_name_error(server_name: &ServerName<'_>) -> Error {
    let host = match server_name {
        ServerName::DnsName(name) => name.as_ref().to_owned(),
        ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
        _ => String::new(),
    };
    lines_error(&[format!(
        "The hostname {host} could not be verified by hostnameverifier PgjdbcHostnameVerifier."
    )])
}

/// `verify-ca` and `verify-full`: the chain against `sslrootcert`; the host name with `verify-full` only.
#[derive(Debug)]
struct Verifying {
    inner: Arc<WebPkiServerVerifier>,
    host_name: bool,
}

impl ServerCertVerifier for Verifying {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => {
                if self.host_name {
                    Err(host_name_error(server_name))
                } else {
                    Ok(ServerCertVerified::assertion())
                }
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// `verify-ca`/`verify-full` without usable trust anchors: `LibPQFactory` fails once the server has agreed to TLS,
/// so a server without TLS still answers `The server does not support SSL.` first.
#[derive(Debug)]
struct Refusing {
    lines: Vec<String>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Refusing {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Err(lines_error(&self.lines))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// pgjdbc's `LazyKeyManager`: the client certificate and key, read when the server asks for a certificate, offered
/// only when the server names the certificate's issuer (or names none); a failure is kept for the end of the
/// handshake and no certificate is sent.
#[derive(Debug)]
struct LazyKeyManager {
    cert_file: Option<String>,
    key_file: Option<String>,
    password: Option<String>,
    /// Either file is pgjdbc's default: a missing file is then no failure (`LazyKeyManager.defaultfile`).
    default_file: bool,
    provider: Arc<CryptoProvider>,
    error: KeyError,
}

impl LazyKeyManager {
    fn new(ds: &Datasource, provider: Arc<CryptoProvider>, error: &KeyError) -> LazyKeyManager {
        let dir = default_dir();
        // An empty property is no file at all (`"".equals(sslcertfile) ? null : ...`).
        let file = |given: &Option<String>, default: &str| match given {
            Some(f) if f.is_empty() => None,
            Some(f) => Some(f.clone()),
            None => Some(format!("{dir}{default}")),
        };
        LazyKeyManager {
            cert_file: file(&ds.ssl_cert, "postgresql.crt"),
            key_file: file(&ds.ssl_key, "postgresql.pk8"),
            password: ds.ssl_password.clone(),
            default_file: ds.ssl_cert.is_none() || ds.ssl_key.is_none(),
            provider,
            error: error.clone(),
        }
    }

    fn fail(&self, lines: Vec<String>) {
        *self.error.lock().expect("key error lock") = Some(lines);
    }

    /// `getCertificateChain`: the certificates of `sslcert` (PEM, or one DER certificate).
    fn chain(&self) -> Option<Vec<CertificateDer<'static>>> {
        let path = self.cert_file.as_ref()?;
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                if !self.default_file {
                    self.fail(vec![
                        format!("Could not open SSL certificate file {path}."),
                        format!("{path} ({})", java_io_reason(&e)),
                    ]);
                }
                return None;
            }
        };
        let mut certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
            .filter_map(Result::ok)
            .collect();
        if certs.is_empty() {
            certs.push(CertificateDer::from(bytes));
        }
        if certs
            .iter()
            .any(|c| rustls::server::ParsedCertificate::try_from(c).is_err())
        {
            self.fail(vec![format!(
                "Loading the SSL certificate {path} into a KeyManager failed."
            )]);
            return None;
        }
        Some(certs)
    }

    /// `getPrivateKey`: `sslkey` as DER PKCS#8, else as an encrypted one decrypted with `sslpassword`.
    fn private_key(&self) -> Option<PrivateKeyDer<'static>> {
        let path = self.key_file.as_ref()?;
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.default_file => return None,
            Err(e) => {
                self.fail(vec![
                    format!("Could not read SSL key file {path}."),
                    format!("{path} ({})", java_io_reason(&e)),
                ]);
                return None;
            }
        };
        let plain = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(data.clone()));
        if self
            .provider
            .key_provider
            .load_private_key(plain.clone_key())
            .is_ok()
        {
            return Some(plain);
        }
        let encrypted = match pkcs8::EncryptedPrivateKeyInfo::try_from(data.as_slice()) {
            Ok(encrypted) => encrypted,
            Err(_) => {
                let mut lines = vec![format!("Could not read SSL key file {path}.")];
                lines.extend(der_failure(&data));
                self.fail(lines);
                return None;
            }
        };
        let Some(password) = &self.password else {
            self.fail(vec![
                "Could not read password for SSL key file, console is not available.".into(),
                "Console is not available".into(),
            ]);
            return None;
        };
        match encrypted.decrypt(password.as_bytes()) {
            Ok(document) => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                document.as_bytes().to_vec(),
            ))),
            Err(_) => {
                self.fail(vec![
                    format!("Could not decrypt SSL key file {path}."),
                    "Cannot retrieve the PKCS8EncodedKeySpec".into(),
                    BAD_PADDING.into(),
                ]);
                None
            }
        }
    }
}

/// The JDK's `BadPaddingException` text for a key decrypted with the wrong password.
const BAD_PADDING: &str = "Given final block not properly padded. Such issues can arise if a bad key is used during decryption.";

/// The cause line the JDK's `EncryptedPrivateKeyInfo` gives for bytes whose first DER element ends before the file
/// does (a PEM file, whose `-----` reads as a short element): `extra data at the end`. Other malformed bytes get no
/// cause line here (the JDK's texts for them are not ported).
fn der_failure(data: &[u8]) -> Vec<String> {
    let element_end = match data.get(1) {
        Some(&len) if len < 0x80 => Some(2 + usize::from(len)),
        Some(&len) => {
            let n = usize::from(len & 0x7f);
            data.get(2..2 + n).filter(|_| n > 0 && n <= 4).map(|bytes| {
                2 + n
                    + bytes
                        .iter()
                        .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
            })
        }
        None => None,
    };
    match element_end {
        Some(end) if end < data.len() => vec!["extra data at the end".into()],
        _ => Vec::new(),
    }
}

impl ResolvesClientCert for LazyKeyManager {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        // `chooseClientAlias`: the certificate is read (and may fail) first.
        self.cert_file.as_ref()?;
        let chain = self.chain()?;
        if !root_hint_subjects.is_empty() {
            let last = chain.last()?;
            let issuer = issuer_der(last)?;
            if !root_hint_subjects
                .iter()
                .any(|hint| *hint == issuer.as_slice())
            {
                return None;
            }
        }
        let key = self.private_key()?;
        let signing = self.provider.key_provider.load_private_key(key).ok()?;
        signing.choose_scheme(sigschemes)?;
        Some(Arc::new(CertifiedKey::new(chain, signing)))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The issuer name of `cert`, DER-encoded as a TLS `CertificateRequest` names certificate authorities.
fn issuer_der(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    use x509_cert::der::{Decode, Encode};
    let parsed = x509_cert::Certificate::from_der(cert.as_ref()).ok()?;
    parsed.tbs_certificate.issuer.to_der().ok()
}

/// pgjdbc's directory of default files, `<user.home>/.postgresql/`.
fn default_dir() -> String {
    let home = std::env::home_dir().unwrap_or_default();
    format!("{}/.postgresql/", home.display())
}
