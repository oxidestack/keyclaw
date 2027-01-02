//! Opening a connection to Oracle as `ojdbc17` does: the driver's failure messages for an unreachable host, a
//! refused login, an unknown service and a TLS refusal, the lines of `ExecutionExceptionHandler`'s output under `Failed to obtain
//! JDBC connection`, recorded from the oracle (`tests/oracle/failures.golden.json`). `oracledb` is blocking: every call runs
//! on a `spawn_blocking` thread.
//!
//! [`open_blocking`] is the only way to a connection (`clippy.toml` refuses `oracledb::connect` everywhere else). Over TLS
//! the server's chain must lead to a certificate of the trust store the URL names, or of the system's when it names none,
//! and its certificate must name the host ([`server_names`]); both are checked before anything is sent.

use std::sync::Arc;

use oracledb::{Config, Connection, Error};

use super::url::{Address, Datasource};
use crate::storage::postgres::Failure;
use crate::trust_anchors::TrustAnchors;

fn failed(lines: Vec<String>) -> Failure {
    let mut all = vec!["Failed to obtain JDBC connection".to_owned()];
    all.extend(lines);
    Failure(all)
}

fn connect_string(ds: &Datasource) -> String {
    match &ds.address {
        Address::Easy {
            tcps,
            host,
            port,
            service: Some(service),
        } => {
            let scheme = if *tcps { "tcps://" } else { "" };
            format!("{scheme}{host}:{port}/{service}")
        }
        // No service name: the listener routes to its default service, which a descriptor with an empty `CONNECT_DATA`
        // asks for (an Easy Connect string without one is not accepted by the driver).
        Address::Easy {
            tcps, host, port, ..
        } => format!(
            "(DESCRIPTION=(ADDRESS=(PROTOCOL={})(HOST={host})(PORT={port}))(CONNECT_DATA=))",
            if *tcps { "TCPS" } else { "TCP" }
        ),
        Address::Sid { host, port, sid } => format!(
            "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={host})(PORT={port}))(CONNECT_DATA=(SID={sid})))"
        ),
        Address::Descriptor(d) => d.clone(),
    }
}

/// A random connection id, as the driver prints (`CONNECTION_ID=<base64 of 16 bytes>`).
fn connection_id() -> String {
    use base64::Engine;
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn help_url(code: usize) -> String {
    format!("https://docs.oracle.com/error-help/db/ora-{code:05}/")
}

/// `ojdbc`'s `SQLException` text for a driver-side error: the message and the error-help link, which the exception
/// chain prints twice (the `SQLException` and its `NetException` cause) for the network ones.
fn net_lines(code: usize, message: &str) -> Vec<String> {
    let line = format!("ORA-{code:05}: {message}\n{}", help_url(code));
    vec![line.clone(), line]
}

/// The addresses the driver connects to, as it reads them; none when it cannot read the URL.
fn addresses(ds: &Datasource) -> Vec<oracledb::ServerAddress> {
    Config::default()
        .set_connect_string(&connect_string(ds))
        .map(|config| config.addresses())
        .unwrap_or_default()
}

/// What the URL's address names, for the messages: host, port, and whether it asks for TLS.
fn target(ds: &Datasource) -> (String, String, bool) {
    let addresses = addresses(ds);
    let tls = addresses
        .iter()
        .any(|address| address.protocol.as_deref() == Some("tcps"));
    match &ds.address {
        Address::Easy { host, port, .. } | Address::Sid { host, port, .. } => {
            (host.clone(), port.clone(), tls)
        }
        Address::Descriptor(_) => {
            let first = addresses.into_iter().next();
            let (host, port) = first.map_or_else(Default::default, |address| {
                (address.host, address.port.to_string())
            });
            (host, port, tls)
        }
    }
}

/// The checks `ojdbc` makes of the URL before it opens a socket.
fn precheck(ds: &Datasource) -> Result<(), Failure> {
    match &ds.address {
        Address::Easy { host, port, .. } | Address::Sid { host, port, .. } => {
            if host.is_empty() && port == "1521" && ds.url.ends_with('@') {
                return Err(failed(net_lines(17870, "Connect identifier was empty.")));
            }
            if !matches!(port.parse::<u32>(), Ok(p) if p <= 65535) {
                return Err(failed(net_lines(
                    17866,
                    "Invalid number format for port number",
                )));
            }
        }
        Address::Descriptor(descriptor) => {
            if let Some(text) = super::url::text_after(descriptor) {
                return Err(failed(net_lines(
                    18951,
                    &format!(
                        "NL exception was generated: TNS-04605: Invalid syntax error: Unexpected char or LITERAL \"{text}\""
                    ),
                )));
            }
            for address in addresses(ds) {
                let protocol = address.protocol.unwrap_or_default();
                match protocol.as_str() {
                    "tcp" | "tcps" => {}
                    "" => {
                        return Err(failed(net_lines(
                            18952,
                            "SO exception was generated: PROTOCOL is not specified",
                        )));
                    }
                    other => {
                        return Err(failed(net_lines(
                            17821,
                            &format!(
                                "The network adapter in use is invalid: protocol: {} (CONNECTION_ID={})",
                                other.to_ascii_uppercase(),
                                connection_id()
                            ),
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// How `ojdbc17` checks the names of the server's certificate, from the connection properties: always for an Easy Connect
/// URL unless `oracle.net.ssl_server_dn_match` is off, for a descriptor only when that property, its own
/// `SSL_SERVER_DN_MATCH` or a distinguished name asks for it.
fn server_names(ds: &Datasource) -> oracledb::ServerNames {
    let on = |value: &str| {
        ["true", "yes", "on"]
            .iter()
            .any(|v| value.eq_ignore_ascii_case(v))
    };
    let descriptor = matches!(ds.address, Address::Descriptor(_));
    oracledb::ServerNames {
        check: ds
            .prop("oracle.net.ssl_server_dn_match")
            .map(on)
            .or((!descriptor).then_some(true)),
        server_dn: ds.prop("oracle.net.ssl_server_cert_dn").map(str::to_owned),
        allow_service: ds
            .prop("oracle.net.ssl_allow_weak_dn_match")
            .is_some_and(on),
    }
}

/// The one place a connection is made.
#[expect(clippy::disallowed_methods, reason = "the one opener")]
pub(crate) fn open_blocking(ds: &Datasource) -> Result<Connection, Failure> {
    precheck(ds)?;
    let config = Config::default()
        .set_credentials(&ds.user, &ds.password)
        .set_connect_string(&connect_string(ds))
        .map_err(|e| failed(driver_lines(ds, &e, 0)))?;
    if ds.user.is_empty() {
        // The server refuses an empty login (the oracle's run).
        return Err(failed(db_lines(
            1017,
            "invalid credential or not authorized; logon denied",
        )));
    }
    let mut material = tls_material(ds)?;
    let config = config
        .set_server_chain_check(material.chain_check())
        .set_server_names(server_names(ds));
    let config = match &material.wallet_dir {
        Some(dir) => config.set_wallet_location(dir.to_string_lossy()),
        None => config,
    };
    let started = std::time::Instant::now();
    oracledb::connect(config)
        .map_err(|e| failed(driver_lines(ds, &e, started.elapsed().as_millis())))
}

/// A database error: the server's text, an empty line and the error-help link.
fn db_lines(code: usize, message: &str) -> Vec<String> {
    vec![format!("ORA-{code:05}: {message}\n\n{}", help_url(code))]
}

fn source_chain(e: &Error) -> Vec<String> {
    let mut out = Vec::new();
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        out.push(c.to_string());
        cause = c.source();
    }
    out
}

/// The driver's text for a failure, as `ojdbc17` words it; `lapse` is the milliseconds the connect attempt took.
fn driver_lines(ds: &Datasource, e: &Error, lapse: u128) -> Vec<String> {
    use oracledb::ErrorKind;
    let (host, port, tls) = target(ds);
    match e.kind() {
        ErrorKind::DbError(_) => {
            let text = e.to_string();
            let text = text.trim_end();
            match e.db_error_code() {
                Some(code) => vec![format!("{text}\n\n{}", help_url(code))],
                None => vec![text.to_owned()],
            }
        }
        ErrorKind::InvalidServiceName(id, service, ..) => net_lines(
            12514,
            &format!(
                "Cannot connect to database. Service {service} is not registered with the listener at host {host} port {port}. (CONNECTION_ID={id})"
            ),
        ),
        ErrorKind::InvalidSid(id, sid, ..) => net_lines(
            12505,
            &format!(
                "Cannot connect to database. SID {sid} is not registered with the listener at host {host} port {port}. (CONNECTION_ID={id})"
            ),
        ),
        ErrorKind::NoCredentials => {
            db_lines(1017, "invalid credential or not authorized; logon denied")
        }
        ErrorKind::StreamOperation => {
            let chain = source_chain(e);
            let first = chain.first().cloned().unwrap_or_default();
            if first.starts_with("Connection refused") {
                let mut lines = net_lines(
                    12541,
                    &format!(
                        "Cannot connect. No listener at host {host} port {port}. (CONNECTION_ID={})",
                        connection_id()
                    ),
                );
                lines.push("Connection refused".to_owned());
                lines
            } else if first.starts_with("failed to lookup address") {
                let mut lines = net_lines(17868, &format!("Unknown host specified.: {host}"));
                lines.push(host);
                lines
            } else if tls && let Some(lines) = certificate_lines(first.as_str(), lapse) {
                lines
            } else if tls {
                let tail = format!("Connection closed, connect lapse {lapse} ms.");
                vec![
                    format!(
                        "ORA-17002: I/O error: {tail}, Authentication lapse 0 ms.\n{}",
                        help_url(17002)
                    ),
                    format!("{tail}, Authentication lapse 0 ms."),
                    tail,
                    "Connection closed".to_owned(),
                ]
            } else {
                let mut lines = vec![e.to_string()];
                lines.extend(chain);
                lines
            }
        }
        _ => {
            let mut lines = vec![e.to_string()];
            lines.extend(source_chain(e));
            lines
        }
    }
}

/// Java's `Date.toString()` for a UTC instant: `Fri Jan 01 00:00:00 GMT 2021`.
fn java_date(epoch: i64) -> String {
    let (days, secs) = (epoch.div_euclid(86_400), epoch.rem_euclid(86_400));
    // civil-from-days (Howard Hinnant), days since 1970-01-01
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{} {} {day:02} {:02}:{:02}:{:02} GMT {year}",
        WEEKDAYS[days.rem_euclid(7) as usize],
        MONTHS[month as usize - 1],
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// The driver's text for a server certificate the TLS layer refused, as the JSSE `PKIX` messages come out of `ojdbc17`
/// (`tcps_*` cases of `tests/oracle/failures.golden.json`): an unknown issuer and an expired certificate. `first` is
/// rustls' message. A name the certificate does not carry has its own text (`ORA-17965`, the vendored driver's).
fn certificate_lines(first: &str, lapse: u128) -> Option<Vec<String>> {
    let (alert, tail): (&str, Vec<String>) = // A self-signed server certificate (a CA certificate used as the server's) is refused by rustls whether or not the
    // client trusts it, where the JVM accepts it once trusted (a verifier in the vendored driver would be needed).
    // Untrusted, the JVM's refusal is the same one as for an unknown issuer.
    if first.contains("UnknownIssuer") || first.contains("CaUsedAsEndEntity") {
        let path = "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
        (
            "certificate_unknown",
            vec![
                format!("PKIX path building failed: {path}"),
                "unable to find valid certification path to requested target".to_owned(),
            ],
        )
    } else if let Some(at) = first.find("not valid after ") {
        let epoch: i64 = first[at + 16..]
            .split(' ')
            .next()
            .and_then(|n| n.parse().ok())?;
        (
            "certificate_expired",
            vec![
                "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed".to_owned(),
                "validity check failed".to_owned(),
                format!("NotAfter: {}", java_date(epoch)),
            ],
        )
    } else {
        return None;
    };
    // the first tail line is the full text with the exception class
    let detail = &tail[0];
    let alerted = format!("({alert}) {detail}");
    let io = format!("IO Error {alerted}");
    let mut lines = vec![
        format!(
            "ORA-17002: I/O error: {io}, connect lapse {lapse} ms., Authentication lapse 0 ms.\n{}",
            help_url(17002)
        ),
        format!("{io}, connect lapse {lapse} ms., Authentication lapse 0 ms."),
        format!("{io}, connect lapse {lapse} ms."),
        io,
        alerted,
    ];
    lines.extend(tail);
    Some(lines)
}

/// `ORA-17957`/`ORA-17958` as the driver words a wallet or a trust store it cannot initialise: two copies of the
/// message (the `SQLException` and its cause), then the causes.
fn store_lines(code: usize, what: &str, causes: &[String]) -> Vec<String> {
    let line = format!(
        "ORA-{code:05}: Unable to initialize the {what}. (CONNECTION_ID={})\n{}",
        connection_id(),
        help_url(code)
    );
    let mut lines = vec![line.clone(), line];
    lines.extend(causes.iter().cloned());
    lines
}

/// What `ds` asks of the TLS layer through the connection properties of the URL: the trust store
/// (`javax.net.ssl.trustStore[Type|Password]`, which the JVM would read from system properties) becomes a directory
/// holding an `ewallet.pem` of its certificates, the one place `oracledb` takes extra trust anchors from, and a wallet
/// location (`oracle.net.wallet_location`, a descriptor's `MY_WALLET_DIRECTORY`) is refused as `ojdbc17` without
/// `oraclepki` does: it can only open an SSO wallet, and has not the classes to.
#[derive(Default)]
struct TlsMaterial {
    wallet_dir: Option<std::path::PathBuf>,
    /// The certificates of the trust store the URL names.
    named: Option<TrustAnchors>,
}

impl TlsMaterial {
    /// The check of the server's chain: to an anchor of the named trust store, or of the system's.
    fn chain_check(&mut self) -> oracledb::ChainCheck {
        let trusted = self
            .named
            .take()
            .map_or_else(|| Arc::clone(TrustAnchors::system()), Arc::new);
        oracledb::ChainCheck(Arc::new(move |server, intermediates, now| {
            trusted.check_server(server, intermediates, now)
        }))
    }
}

impl Drop for TlsMaterial {
    fn drop(&mut self) {
        if let Some(dir) = self.wallet_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The property that names the trust store.
const TRUST_STORE: &str = "javax.net.ssl.trustStore";

/// Whether the URL names a wallet, in a property or in the descriptor.
fn names_a_wallet(ds: &Datasource) -> bool {
    ds.prop("oracle.net.wallet_location").is_some()
        || Config::default()
            .set_connect_string(&connect_string(ds))
            .is_ok_and(|config| config.descriptor_names_a_wallet())
}

fn tls_material(ds: &Datasource) -> Result<TlsMaterial, Failure> {
    let mut material = TlsMaterial::default();
    if !target(ds).2 {
        // As in `ojdbc17`, nothing is read. Should the listener send the client to an address with TLS, the system's
        // certificates are trusted only when the URL names no others.
        material.named = ds
            .props
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(TRUST_STORE))
            .then(|| TrustAnchors::new(Vec::new()));
        return Ok(material);
    }
    if ds
        .props
        .iter()
        .any(|(n, _)| n != TRUST_STORE && n.eq_ignore_ascii_case(TRUST_STORE))
    {
        return Err(failed(vec![format!(
            "The database URL names a trust store in an option that is not read as it is written. Its name is '{TRUST_STORE}'."
        )]));
    }
    if let Some(path) = ds.prop(TRUST_STORE) {
        let type_name = crate::crypto::keystore::Format::type_name(
            ds.prop("javax.net.ssl.trustStoreType"),
            path,
            "PKCS12",
        );
        let fail = |causes: Vec<String>| failed(store_lines(17958, "trust store", &causes));
        let bytes = std::fs::read(path).map_err(|_| fail(vec![path.to_owned()]))?;
        let loaded = match ds.prop("javax.net.ssl.trustStorePassword") {
            Some(password) => crate::crypto::keystore::load(&type_name, &bytes, password),
            None => crate::crypto::keystore::load_unprotected(&type_name, &bytes),
        };
        let store = loaded.map_err(|e| {
            let mut causes = vec![e.message().to_owned()];
            if e.message() == "keystore password was incorrect" {
                causes.push("failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.".to_owned());
            }
            fail(causes)
        })?;
        let password = ds.prop("javax.net.ssl.trustStorePassword").unwrap_or("");
        let mut pem = String::new();
        let mut named = Vec::new();
        for alias in store.aliases() {
            if let Ok(Some(crate::crypto::keystore::Entry::TrustedCertificate(der))) =
                store.entry(&alias, password)
            {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
                named.push(der.into());
                pem.push_str("-----BEGIN CERTIFICATE-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                    pem.push('\n');
                }
                pem.push_str("-----END CERTIFICATE-----\n");
            }
        }
        material.named = Some(TrustAnchors::new(named));
        let dir = std::env::temp_dir().join(format!(
            "keyclaw-oracle-trust-{}",
            connection_id().replace(['/', '+', '='], "")
        ));
        std::fs::create_dir_all(&dir).map_err(|e| failed(vec![e.to_string()]))?;
        material.wallet_dir = Some(dir.clone());
        std::fs::write(dir.join("ewallet.pem"), pem).map_err(|e| failed(vec![e.to_string()]))?;
    }
    if names_a_wallet(ds) {
        return Err(failed(store_lines(
            17957,
            "key store",
            &[
                "SSO not found".to_owned(),
                "SSO KeyStore not available".to_owned(),
            ],
        )));
    }
    Ok(material)
}

/// Opens a connection and runs `job` on it, on a blocking thread.
pub(crate) async fn with_connection<T: Send + 'static>(
    ds: &Datasource,
    job: impl FnOnce(&Connection) -> Result<T, Error> + Send + 'static,
) -> Result<T, Failure> {
    let ds = ds.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = open_blocking(&ds)?;
        let out = job(&conn).map_err(|e| failed(driver_lines(&ds, &e, 0)));
        let _ = conn.close();
        out
    })
    .await
    .map_err(|e| failed(vec![e.to_string()]))?
}

/// As [`with_connection`], for a job that reports its own failures (the schema code's `Failed to update database.`).
pub(crate) async fn blocking<T: Send + 'static>(
    ds: &Datasource,
    job: impl FnOnce(&Connection) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    let ds = ds.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = open_blocking(&ds)?;
        let out = job(&conn);
        let _ = conn.close();
        out
    })
    .await
    .map_err(|e| failed(vec![e.to_string()]))?
}

#[cfg(test)]
mod tests;
