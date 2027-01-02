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
//! - a client key whose `sslkey` ends in `.p12` or `.pfx` (any case) is read by `PKCS12KeyManager`: `sslcert` is
//!   ignored, the keystore is opened with `sslpassword` and the key and chain under the alias `user` are sent (no such
//!   alias, no certificate);
//! - `sslfactory` names `LibPQFactory` (the default), `NonValidatingFactory` (any server certificate, no client
//!   certificate), `DefaultJavaSSLFactory` (the JVM's trust roots for every `sslmode` but `disable`),
//!   `SingleCertValidatingFactory` (only the certificate of `sslfactoryarg` is trusted) or a class pgjdbc cannot build;
//!   `sslhostnameverifier` and `sslpasswordcallback` name classes pgjdbc builds only for `verify-full` and for
//!   `LibPQFactory` respectively, of which keyclaw knows the ones that ship with the oracle;
//!   `sslnegotiation=direct` starts TLS without the SSLRequest, with the ALPN protocol `postgresql`.
//!
//! X.509 version 1 certificates are read, as the JDK reads them ([`version1`]): a client certificate, a trust anchor,
//! and a server certificate, which a verifying mode accepts only from the anchor that signed it.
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
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, NameConstraints, SubjectAltName, SubjectKeyIdentifier,
};

use super::url::{Datasource, SSL_MODES};
use version1::Version1;

mod anchor;
mod names;
#[cfg(test)]
mod tests;
mod version1;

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

/// The JDK's text for a server certificate issued by a certificate that is no CA.
const BASIC_CONSTRAINTS_LINES: [&str; 5] = [
    "SSL error: (certificate_unknown) PKIX path validation failed: java.security.cert.CertPathValidatorException: basic constraints check failed: this is not a CA certificate",
    "(certificate_unknown) PKIX path validation failed: java.security.cert.CertPathValidatorException: basic constraints check failed: this is not a CA certificate",
    "PKIX path validation failed: java.security.cert.CertPathValidatorException: basic constraints check failed: this is not a CA certificate",
    "basic constraints check failed: this is not a CA certificate",
    "basic constraints check failed: this is not a CA certificate",
];

/// How many of the certificates a server sends a failed handshake tries as the issuer it names: the peer chooses how
/// many there are, and a chain is a few.
const ISSUERS_LOOKED_AT: usize = 8;

/// The JDK's text for a certificate an anchor's name issued and its key did not sign.
const SIGNATURE_LINES: [&str; 5] = [
    "SSL error: (bad_certificate) PKIX path validation failed: java.security.cert.CertPathValidatorException: signature check failed",
    "(bad_certificate) PKIX path validation failed: java.security.cert.CertPathValidatorException: signature check failed",
    "PKIX path validation failed: java.security.cert.CertPathValidatorException: signature check failed",
    "signature check failed",
    "Signature does not match.",
];

/// The JDK's text when the anchor of the issuer's name is not the one whose key the certificate says signed it.
const CHAIN_LINES: [&str; 4] = [
    "SSL error: (certificate_unknown) PKIX path validation failed: java.security.cert.CertPathValidatorException: Path does not chain with any of the trust anchors",
    "(certificate_unknown) PKIX path validation failed: java.security.cert.CertPathValidatorException: Path does not chain with any of the trust anchors",
    "PKIX path validation failed: java.security.cert.CertPathValidatorException: Path does not chain with any of the trust anchors",
    "Path does not chain with any of the trust anchors",
];

/// `sslfactory` values that are pgjdbc's default `LibPQFactory` (`SocketFactoryFactory.getSslSocketFactory`).
const LIBPQ_FACTORIES: [&str; 2] = [
    "org.postgresql.ssl.jdbc4.LibPQFactory",
    "org.postgresql.ssl.LibPQFactory",
];

/// `sslfactory`'s factory that trusts any server certificate and sends no client certificate.
const NON_VALIDATING_FACTORY: &str = "org.postgresql.ssl.NonValidatingFactory";

/// `sslfactory`'s factory that trusts the JVM's trust roots and sends no client certificate.
const DEFAULT_JAVA_FACTORY: &str = "org.postgresql.ssl.DefaultJavaSSLFactory";

/// `sslfactory`'s factory that trusts only the certificate `sslfactoryarg` names.
const SINGLE_CERT_FACTORY: &str = "org.postgresql.ssl.SingleCertValidatingFactory";

/// The `sslhostnameverifier` classes the oracle can build: pgjdbc's own, httpclient's two.
const PGJDBC_VERIFIER: &str = "org.postgresql.ssl.PGjdbcHostnameVerifier";
const APACHE_VERIFIER: &str = "org.apache.http.conn.ssl.DefaultHostnameVerifier";
const NOOP_VERIFIER: &str = "org.apache.http.conn.ssl.NoopHostnameVerifier";

/// Classes that exist in the oracle but are not what a property asks for: the `Class.forName` succeeds and the cast
/// fails, so the cause line is `class <name>` where an unknown class's is the bare name. Every `java.` class is taken
/// to exist.
const KNOWN_CLASSES: [&str; 8] = [
    "org.postgresql.ssl.jdbc4.LibPQFactory",
    "org.postgresql.ssl.LibPQFactory",
    NON_VALIDATING_FACTORY,
    DEFAULT_JAVA_FACTORY,
    SINGLE_CERT_FACTORY,
    PGJDBC_VERIFIER,
    APACHE_VERIFIER,
    NOOP_VERIFIER,
];

/// pgjdbc's refusal of a class it cannot build for a property, with the cause line `ObjectFactory` carries.
fn not_instantiated(what: &str, class: &str) -> Vec<String> {
    let cause = if class.starts_with("java.") || KNOWN_CLASSES.contains(&class) {
        format!("class {class}")
    } else {
        class.to_owned()
    };
    vec![
        format!("The {what} class provided {class} could not be instantiated."),
        cause,
    ]
}

/// What `sslhostnameverifier` makes of the host name check of `verify-full`.
#[derive(Clone, Debug)]
enum NameCheck {
    /// `PgjdbcHostnameVerifier` (the default; named so in the failure), `PGjdbcHostnameVerifier` and httpclient's
    /// `DefaultHostnameVerifier` (named by class): the name must be among the certificate's.
    Matching(&'static str),
    /// `NoopHostnameVerifier`: any name.
    Any,
    /// A class pgjdbc cannot build: the check fails, once the certificate chain is trusted.
    Refused(Vec<String>),
}

fn name_check(ds: &Datasource) -> NameCheck {
    match ds.ssl_hostname_verifier.as_deref() {
        None => NameCheck::Matching("PgjdbcHostnameVerifier"),
        Some(PGJDBC_VERIFIER) => NameCheck::Matching(PGJDBC_VERIFIER),
        Some(APACHE_VERIFIER) => NameCheck::Matching(APACHE_VERIFIER),
        Some(NOOP_VERIFIER) => NameCheck::Any,
        Some(other) => NameCheck::Refused(not_instantiated("HostnameVerifier", other)),
    }
}

/// The host a connection names, as the failures print it.
fn host_of(server_name: &ServerName<'_>) -> String {
    match server_name {
        ServerName::DnsName(name) => name.as_ref().to_owned(),
        ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
        _ => String::new(),
    }
}

/// Whether the common name of the version 3 certificate `cert` names `server_name` for `verifier`: only when the
/// certificate has no alternative name of the kinds that verifier reads (a DNS name for pgjdbc's, a DNS name or an
/// address for httpclient's), and never by a wildcard. `intermediates` are the certificates the server sent. The JDK
/// holds such a common name against the name constraints of the path's intermediates, which webpki does not, so when
/// any of them is constrained or cannot be read no common name counts. The constraints of a trust anchor, a root or an
/// intermediate, bind no common name, here as in the JDK.
fn common_name_matches(
    verifier: &str,
    cert: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
) -> bool {
    let Some(cert) = anchor::read(cert) else {
        return false;
    };
    let tbs = cert.tbs_certificate;
    let apache = verifier == APACHE_VERIFIER;
    // Stricter than pgjdbc, which only stops at a DNS name: when an address is asked for, an address entry keeps the
    // common name out too (docs/divergences.md).
    let addresses_count = apache || matches!(server_name, ServerName::IpAddress(_));
    let named = match tbs.get::<SubjectAltName>() {
        Ok(None) => false,
        Ok(Some((_, names))) => names.0.iter().any(|name| match name {
            GeneralName::DnsName(_) => true,
            GeneralName::IpAddress(_) => addresses_count,
            _ => false,
        }),
        Err(_) => true,
    };
    if named || intermediates.iter().any(constrains_names) {
        return false;
    }
    let pick = if apache {
        names::apache_common_name
    } else {
        names::pgjdbc_common_name
    };
    pick(&tbs.subject)
        .is_some_and(|cn| !cn.contains('*') && host_of(server_name).eq_ignore_ascii_case(&cn))
}

/// Whether `cert` has name constraints, or cannot be read.
fn constrains_names(cert: &CertificateDer<'_>) -> bool {
    anchor::read(cert)
        .is_none_or(|cert| !matches!(cert.tbs_certificate.get::<NameConstraints>(), Ok(None)))
}

/// The host name step of `verify-full`.
fn check_name(
    check: &NameCheck,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
) -> Result<(), Error> {
    match check {
        NameCheck::Any => Ok(()),
        NameCheck::Refused(lines) => Err(lines_error(lines)),
        NameCheck::Matching(verifier) => {
            let matches = match Version1::parse(end_entity) {
                Some(cert) => {
                    let pick = match *verifier {
                        APACHE_VERIFIER => names::apache_common_name,
                        _ => names::pgjdbc_common_name,
                    };
                    pick(cert.subject())
                        .is_some_and(|cn| version1::name_matches(&host_of(server_name), &cn))
                }
                None => {
                    let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
                    rustls::client::verify_server_name(&parsed, server_name).is_ok()
                        || common_name_matches(verifier, end_entity, intermediates, server_name)
                }
            };
            if matches {
                Ok(())
            } else {
                Err(host_name_error(server_name, verifier))
            }
        }
    }
}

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
    let host_name = (ds.ssl_mode == "verify-full").then(|| name_check(ds));
    let refusing = |lines: Vec<String>| -> Arc<dyn ServerCertVerifier> {
        Arc::new(Refusing {
            lines,
            provider: provider.clone(),
        })
    };
    let verifying = |roots| verifying(roots, host_name.clone(), &provider);
    let factory = ds.ssl_factory.as_deref();
    let libpq = factory.is_none_or(|f| LIBPQ_FACTORIES.contains(&f));
    let verifier: Arc<dyn ServerCertVerifier> = match factory {
        _ if libpq => match (&ds.ssl_password_callback, ds.ssl_mode.as_str()) {
            (Some(callback), _) => refusing(not_instantiated("password callback", callback)),
            (None, "verify-ca" | "verify-full") => match trust_anchors(ds) {
                Ok(roots) => verifying(roots),
                Err(lines) => refusing(lines),
            },
            (None, _) => Arc::new(Trusting {
                provider: provider.clone(),
                host_name: None,
            }),
        },
        Some(NON_VALIDATING_FACTORY) => Arc::new(Trusting {
            provider: provider.clone(),
            host_name,
        }),
        Some(DEFAULT_JAVA_FACTORY) => verifying(java_trust_roots()),
        Some(SINGLE_CERT_FACTORY) => match single_certificate(ds.ssl_factory_arg.as_deref()) {
            Ok(cert) => verifying(vec![cert]),
            Err(lines) => refusing(lines),
        },
        other => refusing(not_instantiated(
            "SSLSocketFactory",
            other.unwrap_or_default(),
        )),
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = if libpq {
        builder.with_client_cert_resolver(Arc::new(LazyKeyManager::new(ds, provider, key_error)))
    } else {
        builder.with_no_client_auth()
    };
    if ds.ssl_direct {
        config.alpn_protocols = vec![b"postgresql".to_vec()];
    }
    config
}

/// The verifier of the trust anchors `roots`.
fn verifying(
    roots: Vec<CertificateDer<'static>>,
    host_name: Option<NameCheck>,
    provider: &Arc<CryptoProvider>,
) -> Arc<dyn ServerCertVerifier> {
    let refusing = |lines: Vec<String>| -> Arc<dyn ServerCertVerifier> {
        Arc::new(Refusing {
            lines,
            provider: provider.clone(),
        })
    };
    let mut store = rustls::RootCertStore::empty();
    let mut issuing = rustls::RootCertStore::empty();
    let mut subjects = Vec::new();
    let mut trusted = Vec::new();
    for root in roots {
        subjects.extend(subject_der(&root));
        if store.add(root.clone()).is_ok() {
            if anchor::refusal(&root).is_none() {
                let _ = issuing.add(root.clone());
            }
            trusted.push(root);
        }
    }
    if store.is_empty() {
        return refusing(vec![
            "SSL error: (internal_error) Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty".into(),
            "(internal_error) Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty".into(),
            "Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty".into(),
            "the trustAnchors parameter must be non-empty".into(),
        ]);
    }
    let webpki = |store| {
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone()).build()
    };
    let issuing = if issuing.len() == trusted.len() {
        Issuing::All
    } else if issuing.is_empty() {
        Issuing::None
    } else {
        match webpki(issuing) {
            Ok(verifier) => Issuing::Only(verifier),
            Err(e) => return refusing(vec![format!("SSL error: {e}")]),
        }
    };
    match webpki(store) {
        Ok(inner) => Arc::new(Verifying {
            inner,
            issuing,
            host_name,
            subjects,
            roots: trusted,
            provider: provider.clone(),
        }),
        Err(e) => refusing(vec![format!("SSL error: {e}")]),
    }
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
            text[LINES.len()..].split('\n').map(str::to_owned).collect()
        }
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            PKIX_LINES.iter().map(|l| (*l).to_owned()).collect()
        }
        Error::InvalidCertificate(CertificateError::ExpiredContext { not_after, .. }) => {
            validity_lines("certificate_expired", "NotAfter", Some(*not_after))
        }
        Error::InvalidCertificate(CertificateError::Expired) => {
            validity_lines("certificate_expired", "NotAfter", None)
        }
        Error::InvalidCertificate(CertificateError::NotValidYetContext { not_before, .. }) => {
            validity_lines("bad_certificate", "NotBefore", Some(*not_before))
        }
        Error::InvalidCertificate(CertificateError::NotValidYet) => {
            validity_lines("bad_certificate", "NotBefore", None)
        }
        e => vec![format!("SSL error: {e}")],
    }
}

/// The JDK's text for a server certificate outside its validity (`alert` is the TLS alert it sends: `certificate_expired`
/// past `NotAfter`, `bad_certificate` before `NotBefore`), with that bound as `Date.toString()` prints it in the image's
/// zone.
fn validity_lines(alert: &str, bound: &str, at: Option<UnixTime>) -> Vec<String> {
    let failed = "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed";
    let mut lines = vec![
        format!("SSL error: ({alert}) {failed}"),
        format!("({alert}) {failed}"),
        failed.to_owned(),
        "validity check failed".to_owned(),
    ];
    if let Some(at) = at {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at.as_secs());
        // `Thu, 02 Jan 2020 00:00:00 GMT` -> `Thu Jan 02 00:00:00 GMT 2020`.
        let http = httpdate::fmt_http_date(at);
        let parts: Vec<&str> = http.split(' ').collect();
        if let [day, date, month, year, time, zone] = parts[..] {
            lines.push(format!(
                "{bound}: {} {month} {date} {time} {zone} {year}",
                day.trim_end_matches(',')
            ));
        }
    }
    lines
}

fn lines_error(lines: &[String]) -> Error {
    Error::General(format!("{LINES}{}", lines.join("\n")))
}

/// Whether the JDK's `CertificateFactory` reads `cert`, as far as this goes: what rustls parses, and version 1.
fn readable(cert: &CertificateDer<'_>) -> bool {
    rustls::server::ParsedCertificate::try_from(cert).is_ok() || Version1::parse(cert).is_some()
}

/// Why a file holds no certificates the JDK's `CertificateFactory` can read.
enum CertsError {
    /// No PEM block and no DER certificate (`No certificate data found`).
    NoData,
    /// A PEM block that is no certificate.
    Malformed,
    /// A certificate the JDK does not load, and its reason.
    Extension(&'static str),
}

/// The certificates of a PEM file (every block), or one DER certificate; an empty file holds none, as the JDK reads it.
fn read_certificates(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, CertsError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(bytes) {
        let cert = item.map_err(|_| CertsError::Malformed)?;
        if let Some(reason) = anchor::unloadable(&cert) {
            return Err(CertsError::Extension(reason));
        }
        if !readable(&cert) {
            return Err(CertsError::Malformed);
        }
        certs.push(cert);
    }
    if certs.is_empty() {
        let der = CertificateDer::from(bytes.to_vec());
        if let Some(reason) = anchor::unloadable(&der) {
            return Err(CertsError::Extension(reason));
        }
        if !readable(&der) {
            return Err(CertsError::NoData);
        }
        certs.push(der);
    }
    Ok(certs)
}

/// The JDK's lines for a certificate file `read_certificates` refused, after `first`.
fn certs_error_lines(first: String, e: CertsError) -> Vec<String> {
    match e {
        CertsError::NoData => vec![first, "No certificate data found".into()],
        CertsError::Extension(reason) => vec![
            first,
            format!("java.io.IOException: {reason}"),
            reason.into(),
        ],
        CertsError::Malformed => vec![
            first,
            "Unable to initialize, java.io.IOException: extra data at the end".into(),
            "extra data at the end".into(),
        ],
    }
}

/// `sslrootcert`'s certificates, with `LibPQFactory`'s failure when the file cannot be opened or read. An empty file
/// holds none, which fails the handshake.
fn trust_anchors(ds: &Datasource) -> Result<Vec<CertificateDer<'static>>, Vec<String>> {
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
    read_certificates(&bytes).map_err(|e| {
        certs_error_lines(
            format!("Loading the SSL root certificate {path} into a TrustManager failed."),
            e,
        )
    })
}

/// `DefaultJavaSSLFactory`'s trust: the JVM's default trust store, here the system's roots.
fn java_trust_roots() -> Vec<CertificateDer<'static>> {
    static ROOTS: std::sync::OnceLock<Vec<CertificateDer<'static>>> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| rustls_native_certs::load_native_certs().certs)
        .clone()
}

/// `SingleCertValidatingFactory`'s certificate, from `sslfactoryarg`: `file:<path>`, `classpath:<resource>`,
/// `env:<variable>`, `sys:<property>`, or the PEM text itself; the first certificate of the data is the one.
fn single_certificate(arg: Option<&str>) -> Result<CertificateDer<'static>, Vec<String>> {
    let first = format!(
        "The SSLSocketFactory class provided {SINGLE_CERT_FACTORY} could not be instantiated."
    );
    let fail = |lines: &[&str]| -> Vec<String> {
        std::iter::once(first.clone())
            .chain(lines.iter().map(|l| (*l).to_owned()))
            .collect()
    };
    let text = |pem: Vec<u8>| -> Result<CertificateDer<'static>, Vec<String>> {
        match CertificateDer::pem_slice_iter(&pem).next() {
            Some(Ok(cert)) if readable(&cert) => Ok(cert),
            Some(_) => Err(fail(&[
                "Unable to initialize, java.io.IOException: extra data at the end",
                "extra data at the end",
            ])),
            None => {
                let der = CertificateDer::from(pem);
                if readable(&der) {
                    Ok(der)
                } else {
                    Err(fail(&[
                        "Could not parse certificate: java.io.IOException: Empty input",
                        "Empty input",
                    ]))
                }
            }
        }
    };
    let arg = match arg {
        None | Some("") => return Err(fail(&["The sslfactoryarg property may not be empty."])),
        Some(arg) => arg,
    };
    if let Some(path) = arg.strip_prefix("file:") {
        match std::fs::read(path) {
            Ok(bytes) => text(bytes),
            Err(e) => {
                let reason = format!("{path} ({})", java_io_reason(&e));
                Err(fail(&[
                    "An error occurred reading the certificate",
                    &reason,
                ]))
            }
        }
    } else if let Some(resource) = arg.strip_prefix("classpath:") {
        let reason = format!(
            "Unable to find resource {resource} via Thread contextClassLoader io.quarkus.bootstrap.runner.RunnerClassLoader@1"
        );
        Err(fail(&[&reason]))
    } else if let Some(variable) = arg.strip_prefix("env:") {
        match std::env::var(variable) {
            Ok(value) if !value.is_empty() => text(value.into_bytes()),
            _ => Err(fail(&[
                "The environment variable containing the servers SSL certificate must not be empty.",
            ])),
        }
    } else if arg.starts_with("sys:") {
        // The JVM's system properties are not keyclaw's: none is set.
        Err(fail(&[
            "The system property containing the servers SSL certificate must not be empty.",
        ]))
    } else if arg.starts_with("-----BEGIN CERTIFICATE-----") {
        text(arg.as_bytes().to_vec())
    } else {
        Err(fail(&[
            "The sslfactoryarg property must start with the prefix file:, classpath:, env:, sys:, or -----BEGIN CERTIFICATE-----.",
        ]))
    }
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
    if let Some(cert) = Version1::parse(cert) {
        let algorithms = &provider.signature_verification_algorithms;
        return version1::verify_tls12_signature(&cert, message, dss, algorithms);
    }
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
    if let Some(cert) = Version1::parse(cert) {
        let algorithms = &provider.signature_verification_algorithms;
        return version1::verify_tls13_signature(&cert, message, dss, algorithms);
    }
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
    host_name: Option<NameCheck>,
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
        if let Some(check) = &self.host_name {
            check_name(check, end_entity, &[], server_name)?;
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

/// The host name verifier `verifier`'s refusal of `server_name`.
fn host_name_error(server_name: &ServerName<'_>, verifier: &str) -> Error {
    let host = host_of(server_name);
    lines_error(&[format!(
        "The hostname {host} could not be verified by hostnameverifier {verifier}."
    )])
}

/// Which of the trust anchors may issue ([`anchor`]).
#[derive(Debug)]
enum Issuing {
    All,
    None,
    /// The verifier of those that may.
    Only(Arc<WebPkiServerVerifier>),
}

/// `verify-ca` and `verify-full` (and the verifying factories): the chain against the trust anchors; the host name
/// with `verify-full` only.
///
/// A server certificate that is, byte for byte, one of the trust anchors is trusted as it stands, as the JDK's PKIX
/// trusts it: no issuer, validity period or purpose is looked at. The handshake still shows that the server holds its
/// key, and `verify-full` still checks the host name.
#[derive(Debug)]
struct Verifying {
    inner: Arc<WebPkiServerVerifier>,
    issuing: Issuing,
    host_name: Option<NameCheck>,
    /// The subjects of the trust anchors, DER: the JDK builds the path first, so a certificate nobody vouches for is an
    /// unknown issuer whatever its validity (WebPKI checks the validity first).
    subjects: Vec<Vec<u8>>,
    /// The trust anchors: a version 1 server certificate must come from one directly, or be one.
    roots: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
}

impl Verifying {
    /// Whether a trust anchor is the issuer of `top`, the last certificate the server sent.
    fn issuer_trusted(&self, top: &CertificateDer<'_>) -> bool {
        issuer_der(top).is_some_and(|issuer| self.subjects.contains(&issuer))
    }

    /// The host name step, once the chain is trusted.
    fn name_step(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(check) = &self.host_name {
            check_name(check, end_entity, intermediates, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    /// The JDK's refusal of a path through a version 1 certificate that a trust anchor signed: it is no CA.
    fn version1_issuer(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Option<Error> {
        let issuer = issuer_der(end_entity)?;
        let algorithms = &self.provider.signature_verification_algorithms;
        intermediates
            .iter()
            .take(ISSUERS_LOOKED_AT)
            .filter(|c| subject_der(c).as_ref() == Some(&issuer))
            .filter_map(Version1::parse)
            .any(|c| self.roots.iter().any(|root| c.issued_by(root, algorithms)))
            .then(|| lines_error(&BASIC_CONSTRAINTS_LINES.map(str::to_owned)))
    }

    /// The refusal of a path whose signatures do not verify, `top` being the last certificate the server sent.
    fn signature_failure(&self, top: &CertificateDer<'_>) -> Error {
        let signer = anchor::read(top).and_then(|top| {
            let key = top.tbs_certificate.get::<AuthorityKeyIdentifier>();
            let key = key.ok().flatten()?.1.key_identifier?;
            Some((top.tbs_certificate.issuer, key))
        });
        let elsewhere = signer.is_some_and(|(issuer, key)| {
            self.roots
                .iter()
                .filter_map(|root| anchor::read(root))
                .filter(|root| root.tbs_certificate.subject == issuer)
                .all(|root| {
                    let own = root.tbs_certificate.get::<SubjectKeyIdentifier>();
                    own.ok()
                        .flatten()
                        .is_some_and(|(_, own)| own.0.as_bytes() != key.as_bytes())
                })
        });
        if elsewhere {
            lines_error(&CHAIN_LINES.map(str::to_owned))
        } else {
            lines_error(&SIGNATURE_LINES.map(str::to_owned))
        }
    }

    /// A version 1 server certificate: signed by a trust anchor itself, and within its validity.
    fn verify_version1(
        &self,
        cert: &Version1<'_>,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        let issuers: Vec<_> = self
            .roots
            .iter()
            .filter(|root| cert.issued_by(root, algorithms))
            .collect();
        if issuers.is_empty() {
            return Err(if self.roots.iter().any(|root| cert.names(root)) {
                lines_error(&SIGNATURE_LINES.map(str::to_owned))
            } else {
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            });
        }
        Self::validity(end_entity, now)?;
        match issuers
            .iter()
            .map(|root| anchor::refusal(root))
            .collect::<Option<Vec<_>>>()
        {
            Some(refusals) => Err(lines_error(&refusals[0])),
            None => Ok(()),
        }
    }

    /// A version 3 server certificate: webpki's path, which must also end at an anchor that may issue.
    fn verify_path(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        let path = |verifier: &WebPkiServerVerifier| match verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(_)
            | Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(()),
            Err(e) => Err(e),
        };
        path(&self.inner).map_err(|e| match e {
            Error::InvalidCertificate(CertificateError::BadSignature) => {
                self.signature_failure(intermediates.last().unwrap_or(end_entity))
            }
            e => e,
        })?;
        match &self.issuing {
            Issuing::All => return Ok(()),
            Issuing::Only(verifier) if path(verifier).is_ok() => return Ok(()),
            Issuing::Only(_) | Issuing::None => {}
        }
        let issuers: Vec<Vec<u8>> = std::iter::once(end_entity)
            .chain(intermediates)
            .filter_map(issuer_der)
            .collect();
        let lines = self
            .roots
            .iter()
            .filter(|root| subject_der(root).is_some_and(|s| issuers.contains(&s)))
            .find_map(anchor::refusal);
        Err(lines.map_or(
            Error::InvalidCertificate(CertificateError::UnknownIssuer),
            |lines| lines_error(&lines),
        ))
    }

    /// The validity period of an end-entity certificate webpki does not check.
    fn validity(end_entity: &CertificateDer<'_>, now: UnixTime) -> Result<(), Error> {
        let Some(parsed) = anchor::read(end_entity) else {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        };
        let validity = &parsed.tbs_certificate.validity;
        let secs = |t: &x509_cert::time::Time| t.to_unix_duration().as_secs();
        if now.as_secs() < secs(&validity.not_before) {
            return Err(Error::InvalidCertificate(
                CertificateError::NotValidYetContext {
                    time: now,
                    not_before: UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs(
                        &validity.not_before,
                    ))),
                },
            ));
        }
        if now.as_secs() > secs(&validity.not_after) {
            return Err(Error::InvalidCertificate(
                CertificateError::ExpiredContext {
                    time: now,
                    not_after: UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs(
                        &validity.not_after,
                    ))),
                },
            ));
        }
        Ok(())
    }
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
        if self.roots.iter().any(|r| r.as_ref() == end_entity.as_ref()) {
            return self.name_step(end_entity, &[], server_name);
        }
        let path = match Version1::parse(end_entity) {
            Some(cert) => self.verify_version1(&cert, end_entity, now),
            None => self.verify_path(end_entity, intermediates, server_name, ocsp_response, now),
        };
        match path {
            Ok(()) => self.name_step(end_entity, intermediates, server_name),
            Err(Error::InvalidCertificate(
                CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. },
            )) if Version1::parse(end_entity).is_none()
                && !self.issuer_trusted(intermediates.last().unwrap_or(end_entity)) =>
            {
                Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
            }
            Err(e) => Err(self.version1_issuer(end_entity, intermediates).unwrap_or(e)),
        }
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
        let certs = match read_certificates(&bytes) {
            Ok(certs) => certs,
            Err(e) => {
                self.fail(certs_error_lines(
                    format!("Loading the SSL certificate {path} into a KeyManager failed."),
                    e,
                ));
                return None;
            }
        };
        if certs.is_empty() {
            // The JDK's key manager finds no last certificate to name the issuer of.
            self.fail(vec![
                "SSL error: (internal_error) Index -1 out of bounds for length 0".into(),
                "(internal_error) Index -1 out of bounds for length 0".into(),
                "Index -1 out of bounds for length 0".into(),
            ]);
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

/// The cause line the JDK's `EncryptedPrivateKeyInfo` gives for a key file that is neither a PKCS#8 key nor an
/// encrypted one: the first DER element ends after the file does (`not enough content`, as for text or a truncated
/// file) or before it (`extra data at the end`, as for a PEM file, whose `-----` reads as a short element), or the
/// file is one element that holds too little (`Too short`, as for an empty file). Other malformed bytes get no cause
/// line here (the JDK's texts for them are not ported).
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
        Some(end) if end > data.len() => vec!["not enough content".into()],
        Some(_) => vec!["Too short".into()],
        None if data.len() < 2 => vec!["Too short".into()],
        None => Vec::new(),
    }
}

/// `PKCS12KeyManager`'s name for the key and chain it reads from a key store.
const PKCS12_ALIAS: &str = "user";

/// The first line of every failure of `PKCS12KeyManager` reading its key store.
const PKCS12_FAILED: &str =
    "Could not find a java cryptographic algorithm: X.509 CertificateFactory not available.";

/// How far a key store file looks like a version 3 PFX (`PKCS12KeyStore.engineLoad`'s first checks).
enum Pfx {
    /// No DER SEQUENCE that starts with an INTEGER.
    Garbage,
    /// A SEQUENCE whose version is not 3.
    WrongVersion,
    Plausible,
}

fn pfx_shape(data: &[u8]) -> Pfx {
    let header = match data {
        [0x30, len, rest @ ..] if *len < 0x80 => Some(rest),
        [0x30, len, rest @ ..] => rest.get(usize::from(len & 0x7f)..),
        _ => None,
    };
    match header {
        Some([0x02, 0x01, version, ..]) if *version == 3 => Pfx::Plausible,
        Some([0x02, 0x01, ..]) => Pfx::WrongVersion,
        _ => Pfx::Garbage,
    }
}

impl LazyKeyManager {
    /// `sslkey` names a PKCS #12 key store (`.p12` or `.pfx`, any case): `PKCS12KeyManager` reads it, and `sslcert` is
    /// not used.
    fn is_pkcs12(&self) -> bool {
        self.key_file.as_ref().is_some_and(|f| {
            let f = f.to_ascii_lowercase();
            f.ends_with(".p12") || f.ends_with(".pfx")
        })
    }

    /// `PKCS12KeyManager`: the key store is read when the server asks for a certificate (a file that cannot be read,
    /// then a password, then the key store itself); the key and chain stored under the alias `user` are offered when
    /// the server names the chain's last issuer, or none.
    fn resolve_pkcs12(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let path = self.key_file.as_ref()?;
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(e) => {
                self.fail(vec![
                    PKCS12_FAILED.into(),
                    format!("{path} ({})", java_io_reason(&e)),
                ]);
                return None;
            }
        };
        match pfx_shape(&data) {
            Pfx::Garbage => {
                self.fail(vec![PKCS12_FAILED.into()]);
                return None;
            }
            Pfx::WrongVersion => {
                self.fail(vec![
                    PKCS12_FAILED.into(),
                    "PKCS12 keystore not in version 3 format".into(),
                ]);
                return None;
            }
            Pfx::Plausible => {}
        }
        let Some(password) = &self.password else {
            self.fail(vec![
                "Could not read password for SSL key file, console is not available.".into(),
                "Console is not available".into(),
            ]);
            return None;
        };
        let store = match p12_keystore::KeyStore::from_pkcs12(
            &data,
            password,
            p12_keystore::Pkcs12ImportPolicy::Strict,
        ) {
            Ok(store) => store,
            Err(_) => {
                self.fail(vec![
                    PKCS12_FAILED.into(),
                    "keystore password was incorrect".into(),
                    format!("failed to decrypt safe contents entry: javax.crypto.BadPaddingException: {BAD_PADDING}"),
                ]);
                return None;
            }
        };
        let Some(p12_keystore::KeyStoreEntry::PrivateKeyChain(entry)) = store.entry(PKCS12_ALIAS)
        else {
            return None;
        };
        let chain: Vec<CertificateDer<'static>> = entry
            .certs()
            .iter()
            .map(|c| CertificateDer::from(c.as_der().to_vec()))
            .collect();
        if !root_hint_subjects.is_empty() {
            let issuer = issuer_der(chain.last()?)?;
            if !root_hint_subjects
                .iter()
                .any(|hint| *hint == issuer.as_slice())
            {
                return None;
            }
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(entry.key().as_der().to_vec()));
        let signing = self.provider.key_provider.load_private_key(key).ok()?;
        signing.choose_scheme(sigschemes)?;
        Some(Arc::new(CertifiedKey::new(chain, signing)))
    }
}

impl ResolvesClientCert for LazyKeyManager {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if self.is_pkcs12() {
            return self.resolve_pkcs12(root_hint_subjects, sigschemes);
        }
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

/// The subject name of `cert`, DER-encoded as a TLS `CertificateRequest` names certificate authorities.
fn subject_der(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    use x509_cert::der::{Decode, Encode};
    let parsed = anchor::read(cert)?;
    parsed.tbs_certificate.subject.to_der().ok()
}

/// The issuer name of `cert`, DER-encoded as a TLS `CertificateRequest` names certificate authorities.
fn issuer_der(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    use x509_cert::der::{Decode, Encode};
    let parsed = anchor::read(cert)?;
    parsed.tbs_certificate.issuer.to_der().ok()
}

/// pgjdbc's directory of default files, `<user.home>/.postgresql/`.
fn default_dir() -> String {
    let home = std::env::home_dir().unwrap_or_default();
    format!("{}/.postgresql/", home.display())
}
