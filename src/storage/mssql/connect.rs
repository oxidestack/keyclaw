//! Opening a connection to SQL Server as `mssql-jdbc` 13.2.1 does: the `encrypt` and
//! `trustServerCertificate` properties of the URL, and the driver's failure messages for an unreachable host, a refused
//! login, an unknown database, a certificate that cannot be verified and a property it does not accept. The texts are
//! the lines of `ExecutionExceptionHandler`'s output under `Failed to obtain JDBC connection`, recorded from the oracle
//! (`tests/mssql/failures.golden.json`).
//!
//! `trustStore`, `trustStorePassword` and `trustStoreType` (default `JKS`; JKS and PKCS12 read either file) name the
//! certificates a verified session trusts, in place of the system roots as in the JVM; `hostNameInCertificate` is the name the server's certificate
//! must carry instead of the URL's host. The driver compares that name with the certificate's DNS alternative names
//! and its common name only (an `IP` alternative name does not count, recorded in `tests/mssql/tls.golden.json`).
//!
//! `encrypt` is `true` (the driver's default since 10.2), `false` or `strict`; `trustServerCertificate` is `false` by
//! default. With `encrypt=false` the server's certificate protects the login only and is never checked (a server
//! that forces encryption is then reached as with `true`: not told apart here, see `docs/divergences.md`); with `true`
//! the whole session is encrypted and the certificate is checked against the system's trust roots unless
//! `trustServerCertificate=true`; `strict` starts TLS before the TDS pre-login (TDS 8.0).
//!
//! Not ported: a `host\instance` name is resolved through the SQL Server Browser (UDP 1434) by the driver; here the
//! driver's refusal text is returned without asking, as the Browser is never reachable in the oracle's runs.

use std::sync::Arc;

use tiberius::{AuthMethod, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use super::url::Datasource;
use crate::storage::postgres::Failure;
use crate::trust_anchors::TrustAnchors;

pub(crate) type Client = tiberius::Client<Compat<TcpStream>>;

fn failed(lines: Vec<String>) -> Failure {
    let mut all = vec!["Failed to obtain JDBC connection".to_owned()];
    all.extend(lines);
    Failure(all)
}

/// How much of the session the URL asks to encrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encrypt {
    False,
    True,
    Strict,
}

impl Encrypt {
    fn word(self) -> &'static str {
        match self {
            Encrypt::False => "false",
            Encrypt::True => "true",
            Encrypt::Strict => "strict",
        }
    }
}

fn encrypt(ds: &Datasource) -> Result<Encrypt, Failure> {
    match ds.prop("encrypt").map(|v| v.to_ascii_lowercase()) {
        None => Ok(Encrypt::True),
        Some(v) if v == "true" => Ok(Encrypt::True),
        Some(v) if v == "false" => Ok(Encrypt::False),
        Some(v) if v == "strict" => Ok(Encrypt::Strict),
        Some(_) => Err(failed(vec![format!(
            "The EncryptOption value \"{}\" is not valid.",
            ds.prop("encrypt").unwrap_or_default()
        )])),
    }
}

/// Hibernate's `HHH000247` record (`org.hibernate.orm.jdbc.error`, WARN) for a server error that refuses the login:
/// the vendor code and the SQLState `mssql-jdbc` gives every server error (`S0001`). `MssqlSQLTest`'s wrong user and
/// password cases read `ErrorCode: 18456` in the start output; the oracle's other records for
/// the failure (Agroal's, `HHH000342`, the driver's message repeated) are library chatter and are not ported.
fn jdbc_error_message(code: u32) -> String {
    format!("HHH000247: ErrorCode: {code}, SQLState: S0001")
}

fn log_jdbc_error(code: u32) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.hibernate.orm.jdbc.error",
        logger_class: "org.jboss.logging.Logger",
        thread: "JPA Startup Thread",
        thread_id: 1,
        message: &jdbc_error_message(code),
    });
}

/// A random `ClientConnectionId` (the driver prints one on every connection failure).
fn connection_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

fn unreachable_lines(host: &str, port: &str, reason: &str) -> Vec<String> {
    vec![format!(
        "The TCP/IP connection to the host {host}, port {port} has failed. Error: \"{reason}. Verify the connection properties. Make sure that an instance of SQL Server is running on the host and accepting TCP/IP connections at the port. Make sure that TCP connections to the port are not blocked by a firewall.\"."
    )]
}

/// The four lines of a certificate the driver cannot verify (`SunCertPathBuilderException`), for `encrypt=<word>`.
fn certificate_lines(word: &str) -> Vec<String> {
    let path = "unable to find valid certification path to requested target";
    let pkix = format!(
        "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: {path}"
    );
    vec![
        format!(
            "\"encrypt\" property is set to \"{word}\" and \"trustServerCertificate\" property is set to \"false\" but the driver could not establish a secure connection to SQL Server by using Secure Sockets Layer (SSL) encryption: Error: (certificate_unknown) {pkix}. ClientConnectionId:{}",
            connection_id()
        ),
        format!("(certificate_unknown) {pkix}"),
        pkix,
        path.to_owned(),
    ]
}

/// The driver's lines for a failure while it sets up the certificate check: `first` is its `Error: ...` text.
fn verify_lines(word: &str, first: &str, rest: &[&str]) -> Vec<String> {
    let mut lines = vec![format!(
        "\"encrypt\" property is set to \"{word}\" and \"trustServerCertificate\" property is set to \"false\" but the driver could not establish a secure connection to SQL Server by using Secure Sockets Layer (SSL) encryption: Error: {first}. ClientConnectionId:{}",
        connection_id()
    )];
    lines.extend(rest.iter().map(|l| (*l).to_owned()));
    lines
}

/// The certificates (DER) of the trust store the URL names, or `None` for the system's roots. A store that cannot be
/// read fails as the driver's `TrustManagerFactory` does; a file that is absent or holds no trusted certificate leaves
/// the driver with no trust anchors.
fn trust_store(ds: &Datasource, word: &str) -> Result<Option<Vec<Vec<u8>>>, Failure> {
    use crate::crypto::keystore::{self, Entry};
    let Some(path) = ds.prop("trustStore").filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let no_anchors = || {
        failed(verify_lines(
            word,
            "(internal_error) Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty",
            &[
                "(internal_error) Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty",
                "Unexpected error: java.security.InvalidAlgorithmParameterException: the trustAnchors parameter must be non-empty",
                "the trustAnchors parameter must be non-empty",
            ],
        ))
    };
    let Ok(bytes) = std::fs::read(path) else {
        return Err(no_anchors());
    };
    let type_name = ds.prop("trustStoreType").unwrap_or("JKS");
    let password = ds.prop("trustStorePassword");
    let store = match password {
        Some(p) => keystore::load(type_name, &bytes, p),
        None => keystore::load_unprotected(type_name, &bytes),
    }
    .map_err(|e| {
        let message = e.message().to_owned();
        let mut rest = vec![message.clone()];
        if message == "Keystore was tampered with, or password was incorrect" {
            rest.push("Password verification failed".to_owned());
        }
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        failed(verify_lines(word, &message, &rest))
    })?;
    let certificates: Vec<Vec<u8>> = store
        .aliases()
        .into_iter()
        .filter_map(|alias| match store.entry(&alias, password.unwrap_or("")) {
            Ok(Some(Entry::TrustedCertificate(der))) => Some(der),
            _ => None,
        })
        .collect();
    if certificates.is_empty() {
        return Err(no_anchors());
    }
    Ok(Some(certificates))
}

/// The certificate's names rustls reports for a name that does not match (`certificate not valid for name "x";
/// certificate is only valid for DnsName("a")`), as the driver prints the certificate's name.
fn name_lines(host: &str, reason: &str) -> Vec<String> {
    let presented = reason
        .split("valid for ")
        .nth(1)
        .and_then(|rest| rest.split('"').nth(1))
        .unwrap_or_default();
    let detail = format!(
        "Failed to validate the server name \"{host}\"in a certificate during Secure Sockets Layer (SSL) initialization. Name in certificate \"{presented}\""
    );
    verify_lines(
        "true",
        &format!("(certificate_unknown) {detail}"),
        &[&format!("(certificate_unknown) {detail}"), &detail],
    )
}

/// What `strict` against a server without TDS 8.0 ends with in the driver.
fn strict_lines() -> Vec<String> {
    vec![
        format!(
            "\"encrypt\" property is set to \"strict\" and \"trustServerCertificate\" property is set to \"false\" but the driver could not establish a secure connection to SQL Server by using Secure Sockets Layer (SSL) encryption: Error: Remote host terminated the handshake. ClientConnectionId:{}",
            connection_id()
        ),
        "Remote host terminated the handshake".to_owned(),
        "SSL peer shut down incorrectly".to_owned(),
    ]
}

pub(crate) async fn open(ds: &Datasource) -> Result<Client, Failure> {
    open_with(ds, None).await
}

/// A connection whose commands may wait `wait` (instead of the driver's 30 s `Command Timeout`): the one that takes a
/// `DATABASECHANGELOGLOCK` row lock blocks while another node holds it, as Keycloak's lock provider does (up to its
/// 900 s `lockWaitTimeout`).
pub(crate) async fn open_waiting(ds: &Datasource) -> Result<Client, Failure> {
    open_with(ds, Some(std::time::Duration::from_secs(900))).await
}

async fn open_with(ds: &Datasource, wait: Option<std::time::Duration>) -> Result<Client, Failure> {
    let encrypt = encrypt(ds)?;
    let port_text = ds.port.clone().unwrap_or_else(|| "1433".to_owned());
    let port: u16 = match port_text.parse::<u32>() {
        Ok(p) if p <= 65535 => p as u16,
        _ => {
            return Err(failed(vec![format!(
                "The port number {port_text} is not valid."
            )]));
        }
    };
    if let Some(instance) = &ds.instance {
        return Err(failed(vec![format!(
            "The connection to the host {}, named instance {} failed. Error: \"java.net.SocketTimeoutException: Receive timed out\". Verify the server and instance names and check that no firewall is blocking UDP traffic to port 1434. For SQL Server 2005 or later, verify that the SQL Server Browser Service is running on the host.",
            ds.host,
            instance.to_ascii_lowercase()
        )]));
    }
    let trust = ds
        .prop("trustServerCertificate")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let mut config = Config::new();
    if let Some(wait) = wait {
        config.command_timeout(Some(wait));
    }
    config.host(&ds.host);
    config.port(port);
    if let Some(db) = &ds.database {
        config.database(db);
    }
    config.authentication(AuthMethod::sql_server(
        &ds.user,
        ds.password.clone().unwrap_or_default(),
    ));
    config.encryption(match encrypt {
        Encrypt::False => EncryptionLevel::Off,
        Encrypt::True => EncryptionLevel::Required,
        Encrypt::Strict => EncryptionLevel::Strict,
    });
    // `encrypt=false` encrypts the login only, with no check of the certificate; a server that insists on encryption
    // (`forceencryption`) makes the driver encrypt the session and check the certificate as `encrypt=true` does.
    let mut level = encrypt;
    if encrypt == Encrypt::False && !trust && server_forces_encryption(&ds.host, port).await {
        level = Encrypt::True;
        config.encryption(EncryptionLevel::Required);
    }
    if trust || level == Encrypt::False {
        config.trust_cert();
    } else {
        if let Some(name) = ds.prop("hostNameInCertificate").filter(|n| !n.is_empty()) {
            config.hostname_in_certificate(name);
        }
        // The driver matches names against DNS alternative names and the CN only (an IP alternative name never
        // matches), and a named store replaces the system roots.
        let store = trust_store(ds, level.word())?;
        let anchors = match &store {
            Some(roots) => Arc::new(TrustAnchors::new(
                roots.iter().cloned().map(Into::into).collect(),
            )),
            None => TrustAnchors::system().clone(),
        };
        config.verify_as_jdbc(tiberius::ChainCheck(Arc::new(
            move |server, intermediates, now| anchors.check_server(server, intermediates, now),
        )));
        if let Some(roots) = store {
            let mut roots = roots.into_iter();
            if let Some(first) = roots.next() {
                config.trust_only_cert_ca_bundle(first);
            }
            for der in roots {
                config.trust_cert_ca_bundle(der);
            }
        }
    }

    let tcp = match TcpStream::connect((ds.host.as_str(), port)).await {
        Ok(tcp) => tcp,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Err(failed(unreachable_lines(
                &ds.host,
                &port.to_string(),
                "Connection refused",
            )));
        }
        // A name that does not resolve: the driver's reason is the name itself.
        Err(_) => {
            return Err(failed(unreachable_lines(
                &ds.host,
                &port.to_string(),
                &ds.host,
            )));
        }
    };
    tcp.set_nodelay(true).ok();
    #[expect(clippy::disallowed_methods, reason = "the one opener")]
    let connected = tiberius::Client::connect(config, tcp.compat_write()).await;
    match connected {
        Ok(client) => Ok(client),
        Err(tiberius::error::Error::Server(e)) => {
            log_jdbc_error(e.code());
            Err(failed(vec![format!(
                "{} ClientConnectionId:{}",
                e.message(),
                connection_id()
            )]))
        }
        Err(_) if encrypt == Encrypt::Strict => Err(failed(strict_lines())),
        Err(tiberius::error::Error::Tls(reason))
            if !trust && reason.contains("not valid for name") =>
        {
            let name = ds
                .prop("hostNameInCertificate")
                .filter(|n| !n.is_empty())
                .unwrap_or(&ds.host);
            let mut lines = name_lines(name, &reason);
            lines[0] = lines[0].replace("\"true\" and", &format!("\"{}\" and", encrypt.word()));
            Err(failed(lines))
        }
        Err(tiberius::error::Error::Tls(_)) if !trust => {
            Err(failed(certificate_lines(encrypt.word())))
        }
        Err(e) => Err(failed(vec![e.to_string()])),
    }
}

/// Whether the server answers a client that asks for no encryption (`ENCRYPT_OFF`) with anything but `ENCRYPT_OFF`: the
/// pre-login exchange of MS-TDS 2.2.6.5 (a `VERSION` and an `ENCRYPTION` option out, the same two back).
async fn server_forces_encryption(host: &str, port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut tcp = TcpStream::connect((host, port)).await.ok()?;
        // Options: VERSION at offset 11 (6 bytes), ENCRYPTION at 17 (1 byte), terminator; then their data.
        let body: [u8; 18] = [
            0x00, 0x00, 11, 0x00, 6, 0x01, 0x00, 17, 0x00, 1, 0xFF, // the option table
            0, 0, 0, 0, 0, 0,    // version 0.0.0.0
            0x00, // ENCRYPT_OFF
        ];
        let body = &body[..];
        let mut packet = vec![0x12, 0x01, 0, (8 + body.len()) as u8, 0, 0, 1, 0];
        packet.extend_from_slice(body);
        tcp.write_all(&packet).await.ok()?;
        let mut head = [0u8; 8];
        tcp.read_exact(&mut head).await.ok()?;
        let len = u16::from_be_bytes([head[2], head[3]]) as usize;
        let mut data = vec![0u8; len.saturating_sub(8)];
        tcp.read_exact(&mut data).await.ok()?;
        let mut at = 0;
        while at + 5 <= data.len() && data[at] != 0xFF {
            let offset = u16::from_be_bytes([data[at + 1], data[at + 2]]) as usize;
            if data[at] == 0x01 {
                return data.get(offset).copied();
            }
            at += 5;
        }
        None
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(5), probe).await,
        Ok(Some(level)) if level != 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The oracle's record for a refused login (`MssqlDistTest#testWrongUsername`, items/1179/evidence).
    #[test]
    fn login_failure_record_names_the_vendor_code_and_state() {
        assert_eq!(
            jdbc_error_message(18456),
            "HHH000247: ErrorCode: 18456, SQLState: S0001"
        );
    }

    /// Whether a strict session with a server that presents `name` starts, trusting `trust-anchors/trust.p12`.
    async fn takes(name: &str) -> bool {
        use crate::trust_anchors::tests::{fixture, tls_server};
        let (port, server) = tls_server(name, Vec::new(), 0);
        let url = format!(
            "jdbc:sqlserver://localhost:{port};encrypt=strict;trustStore={};trustStorePassword=password",
            fixture("trust.p12").display()
        );
        let ds = Datasource::parse(url, Some("sa".into()), Some("x".into())).unwrap();
        // The server closes after the handshake.
        assert!(open(&ds).await.is_err());
        server.join().unwrap()
    }

    #[tokio::test]
    async fn a_server_is_checked_against_the_certificates_that_may_issue() {
        assert!(takes("by_ca.pem").await);
        assert!(!takes("by_notca.pem").await);
        assert!(!takes("by_pinned.pem").await);
    }
}
