//! Opening a connection to MariaDB or MySQL as the oracle's drivers do: TLS from the `db-url`'s
//! `sslMode` / `useSSL` parameters, and the drivers' failure messages for an unreachable host, a refused login, an
//! unknown database and a server that insists on TLS (`--require_secure_transport`). The texts are the lines of
//! `ExecutionExceptionHandler`'s output under `Failed to obtain JDBC connection`, recorded from the oracle
//! (`tests/mysql/failures-*.golden.json`).
//!
//! MySQL Connector/J 8: `sslMode` is `DISABLED | PREFERRED (default) | REQUIRED | VERIFY_CA | VERIFY_IDENTITY`,
//! `useSSL=false` is `DISABLED`, `useSSL=true` without a `sslMode` is `REQUIRED`. MariaDB Connector/J 3: `sslMode` is
//! `disable (default) | trust | verify-ca | verify-full`, `useSSL=true` is `trust`.
//!
//! The verifying modes trust the certificates of the truststore the URL names (MySQL
//! `trustCertificateKeyStoreUrl`/`Password`/`Type`, default type JKS; MariaDB `trustStore`/`trustStorePassword`/
//! `trustStoreType` or the `trustCertificateKeyStore*` aliases, default type PKCS12; both formats read either; MariaDB
//! also `serverSslCert`, a PEM certificate), or else the system's trust roots (mysql_async's built-in web roots are
//! patched out; the oracle uses the JVM's cacerts). MariaDB Connector/J accepts a server certificate
//! that does not chain to those roots (the server's generated one) when the server proves it knows the password with
//! the SHA-256 fingerprint of that certificate in the OK packet that ends the handshake (`mysql_native_password`
//! only); without that proof the connection fails with the driver's "Self signed certificates" text.
//!
//! On top: MariaDB's `ed25519` proof (the hash is the public key), `parsec` (the 11.8 server's iteration
//! count is one Connector/J 3.5.6 refuses: `Wrong parsec authentication format`), a truststore entry that is the
//! server's own end-entity certificate with another issuer (Java trusts it as an anchor, webpki does not: MariaDB
//! accepts it and checks the host name itself; MySQL refuses it as webpki does), MariaDB's expired certificate (not
//! a refusal: PKIX wraps `CertificateExpiredException`, so the fingerprint decides), MySQL's check of the dates
//! even under `REQUIRED`/`PREFERRED`, a certificate without alternative names matched by its common name (and the
//! drivers' texts for its mismatch), `BCFKS` stores, no port in MariaDB's refusal text for port 3306, and a refused
//! connection reported before a bad truststore (the truststore is read when TLS starts, after the TCP connect).
//!
//! Not ported: a login that succeeds through the `sha256_password` plugin (mysql_async cannot speak it); only the
//! server's refusal through it is reproduced (`sha256_refusal`).

use std::io::ErrorKind;
use std::sync::Arc;

use mysql_async::{CertPolicy, DriverError, Error, SslOpts, UntrustedLeaf, Validity};
use rustls::pki_types::CertificateDer;

mod trust;

use super::url::Datasource;
use crate::storage::postgres::Failure;
use crate::trust_anchors::TrustAnchors;

/// How far the server's certificate is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls {
    /// Plain text.
    Off,
    /// TLS when the server offers it, with no check of its certificate (Connector/J's `PREFERRED`).
    Preferred,
    /// TLS, no check of the certificate.
    Trust,
    /// TLS, the certificate chain checked.
    VerifyCa,
    /// TLS, the chain and the host name checked.
    VerifyFull,
}

fn failed(lines: Vec<String>) -> Failure {
    let mut all = vec!["Failed to obtain JDBC connection".to_owned()];
    all.extend(lines);
    Failure(all)
}

/// The TLS mode the URL's parameters ask for, or the driver's refusal of a value it does not know.
pub(crate) fn tls_mode(ds: &Datasource) -> Result<Tls, Failure> {
    let ssl_mode = ds.param("sslMode");
    let use_ssl = ds.param("useSSL").map(|v| v.to_ascii_lowercase());
    if ds.vendor == "mysql" {
        if let Some(mode) = ssl_mode {
            return match mode.to_ascii_uppercase().as_str() {
                "DISABLED" => Ok(Tls::Off),
                "PREFERRED" => Ok(Tls::Preferred),
                "REQUIRED" => Ok(Tls::Trust),
                "VERIFY_CA" => Ok(Tls::VerifyCa),
                "VERIFY_IDENTITY" => Ok(Tls::VerifyFull),
                upper => {
                    let message = format!(
                        "The connection property 'sslMode' acceptable values are: 'DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA' or 'VERIFY_IDENTITY'. The value '{mode}' is not acceptable."
                    );
                    Err(failed(vec![
                        message.clone(),
                        message.clone(),
                        message,
                        format!(
                            "No enum constant com.mysql.cj.conf.PropertyDefinitions.SslMode.{upper}"
                        ),
                    ]))
                }
            };
        }
        return Ok(match use_ssl.as_deref() {
            Some("false") => Tls::Off,
            Some("true") => Tls::Trust,
            _ => Tls::Preferred,
        });
    }
    if let Some(mode) = ssl_mode {
        return match mode.to_ascii_lowercase().as_str() {
            "disable" => Ok(Tls::Off),
            "trust" => Ok(Tls::Trust),
            "verify-ca" => Ok(Tls::VerifyCa),
            "verify-full" => Ok(Tls::VerifyFull),
            _ => {
                let message = format!("Wrong argument value '{mode}' for SslMode");
                Err(failed(vec![
                    format!("error parsing url: {message}"),
                    message,
                ]))
            }
        };
    }
    Ok(match use_ssl.as_deref() {
        Some("true") => Tls::Trust,
        _ => Tls::Off,
    })
}

/// The system's trust roots, one DER certificate each (mysql_async has no built-in roots here).
fn system_roots() -> Vec<Vec<u8>> {
    rustls_native_certs::load_native_certs()
        .certs
        .into_iter()
        .map(|cert| cert.to_vec())
        .collect()
}

/// What a verifying connection trusts, and where it leaves a certificate that did not chain to it.
struct Trust {
    /// The certificates (DER) trusted; the system's when the URL names none.
    roots: Vec<Vec<u8>>,
    /// MariaDB: where the server's certificate is left when it did not chain (checked by fingerprint after login).
    leaf: Option<UntrustedLeaf>,
    /// The server's certificate whatever came of it (MySQL's refusal texts name its dates and names).
    seen: UntrustedLeaf,
}

/// The rules the verifier asks the caller for: MySQL checks the dates even when it trusts any
/// certificate, a certificate without alternative names is matched by its common name, and the chain must end at a
/// trusted certificate that may issue.
fn policy(ds: &Datasource, tls: Tls, trust: &Trust) -> CertPolicy {
    let validity: Option<Arc<dyn Fn(&[&[u8]]) -> Option<Validity> + Send + Sync>> =
        (ds.vendor == "mysql" && matches!(tls, Tls::Preferred | Tls::Trust))
            .then(|| Arc::new(trust::validity) as _);
    let name_fallback: Option<Arc<dyn Fn(&[u8], &str) -> bool + Send + Sync>> =
        (tls == Tls::VerifyFull).then(|| Arc::new(trust::name_fallback) as _);
    let chain: Option<mysql_async::ChainCheck> = matches!(tls, Tls::VerifyCa | Tls::VerifyFull)
        .then(|| {
            // Connector/J also checks the dates of the anchor it reached (`X509TrustManagerWrapper`).
            let current = |root: &&Vec<u8>| {
                ds.vendor != "mysql" || trust::validity(&[root.as_slice()]).is_none()
            };
            let roots = trust.roots.iter().filter(current).cloned();
            let anchors = TrustAnchors::new(roots.map(Into::into).collect());
            Arc::new(
                move |server: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now| {
                    anchors.check_server(server, intermediates, now)
                },
            ) as _
        });
    CertPolicy::new(validity, name_fallback).with_chain_check(chain)
}

fn ssl_opts(ds: &Datasource, tls: Tls, trust: &Trust) -> Option<SslOpts> {
    let opts = SslOpts::default()
        .with_leaf_sink(Some(trust.seen.clone()))
        .with_cert_policy(Some(policy(ds, tls, trust)));
    let verifying = |opts: SslOpts| {
        let roots = trust
            .roots
            .iter()
            .map(|der| mysql_async::PathOrBuf::Buf(der.clone().into()))
            .collect();
        opts.with_root_certs(roots)
            .with_untrusted_leaf(trust.leaf.clone())
    };
    match tls {
        Tls::Off => None,
        Tls::Preferred | Tls::Trust => Some(
            opts.with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true),
        ),
        Tls::VerifyCa => Some(verifying(opts).with_danger_skip_domain_validation(true)),
        Tls::VerifyFull => Some(verifying(opts)),
    }
}

/// A connection to `ds`, or the lines the oracle prints when the driver cannot open one.
pub(crate) async fn open(ds: &Datasource) -> Result<mysql_async::Conn, Failure> {
    let tls = tls_mode(ds)?;
    if tokio::net::lookup_host((ds.host.as_str(), ds.port))
        .await
        .is_err()
    {
        return Err(failed(unreachable_lines(ds, &ds.host)));
    }
    let verifying = matches!(tls, Tls::VerifyCa | Tls::VerifyFull);
    // The truststore is read when TLS starts, after the TCP connect: a refused connection comes first.
    if verifying
        && let Err(e) = tokio::net::TcpStream::connect((ds.host.as_str(), ds.port)).await
        && e.kind() == ErrorKind::ConnectionRefused
    {
        return Err(failed(unreachable_lines(ds, "Connection refused")));
    }
    let roots = if verifying {
        match trust::load(ds) {
            Ok(Some(roots)) => roots,
            Ok(None) => system_roots(),
            Err(refusal) => return Err(refused(ds, refusal).await),
        }
    } else {
        Vec::new()
    };
    let trust = Trust {
        roots,
        leaf: (verifying && ds.vendor == "mariadb").then(UntrustedLeaf::default),
        seen: UntrustedLeaf::default(),
    };
    let result = match connect_with(ds, tls, &trust).await {
        Err(Error::Driver(DriverError::NoClientSslFlagFromServer)) if tls == Tls::Preferred => {
            connect_with(ds, Tls::Off, &trust).await
        }
        other => other,
    };
    // MariaDB: a server certificate that is itself a trusted entry is an anchor to Java (webpki does not know it
    // as one); the driver then checks the host name, before the login.
    if let Some(leaf) = anchored(&trust) {
        if tls == Tls::VerifyFull && !trust::valid_for_host(&leaf, &ds.host) {
            return Err(host_name_refusal(ds, &trust).await);
        }
        return match result {
            Ok(conn) => Ok(conn),
            Err(e) => Err(failure(ds, &e, &trust).await),
        };
    }
    match result {
        Ok(conn) => match unproven_certificate(ds, &conn, &trust) {
            Some(message) => Err(failed(vec![format!("(conn={}) {message}", conn.id())])),
            None => Ok(conn),
        },
        Err(e) => Err(failure(ds, &e, &trust).await),
    }
}

async fn connect_with(
    ds: &Datasource,
    tls: Tls,
    trust: &Trust,
) -> Result<mysql_async::Conn, Error> {
    let builder = mysql_async::OptsBuilder::from_opts(ds.opts()).ssl_opts(ssl_opts(ds, tls, trust));
    mysql_async::Conn::new(builder).await
}

async fn refused(ds: &Datasource, refusal: trust::Refusal) -> Failure {
    let mut lines = refusal.lines;
    if refusal.conn {
        let id = connection_id_after(ds).await;
        lines[0] = format!("(conn={id}) {}", lines[0]);
    }
    failed(lines)
}

/// The server's certificate when it did not chain but is one of the trusted entries.
fn anchored(trust: &Trust) -> Option<Vec<u8>> {
    let leaf = trust.leaf.as_ref()?.0.lock().ok()?.clone()?;
    trust.roots.contains(&leaf).then_some(leaf)
}

/// The hash of the password the plugin proves the certificate with: `SHA-1(SHA-1(password))` for
/// `mysql_native_password`, the Ed25519 public key of `SHA-512(password)` for `ed25519`; `None` for another plugin
/// (not MitM-proof).
fn proof_hash(plugin: &[u8], password: &str) -> Option<Vec<u8>> {
    use sha1::Sha1;
    use sha2::{Digest, Sha512};
    match plugin {
        b"mysql_native_password" => Some(Sha1::digest(Sha1::digest(password.as_bytes())).to_vec()),
        b"client_ed25519" => {
            let digest = Sha512::digest(password.as_bytes());
            let mut key = [0u8; 32];
            key.copy_from_slice(&digest[..32]);
            Some(
                curve25519_dalek::EdwardsPoint::mul_base_clamped(key)
                    .compress()
                    .to_bytes()
                    .to_vec(),
            )
        }
        _ => None,
    }
}

/// MariaDB Connector/J accepts a server certificate that did not chain to the trusted ones when the OK packet that
/// ends the handshake carries `0x01` and the hex of `SHA-256(hash(password) || scramble || SHA-256(certificate))`,
/// which only a server that knows the password's hash can send; `hash` is [`proof_hash`]. The driver's refusal text
/// otherwise.
fn unproven_certificate(
    ds: &Datasource,
    conn: &mysql_async::Conn,
    trust: &Trust,
) -> Option<&'static str> {
    use sha2::{Digest, Sha256};

    let leaf = trust.leaf.as_ref()?.0.lock().ok()?.clone()?;
    const TEXT: &str = "Self signed certificates. Either set sslMode=trust, use password with a MitM-Proof authentication plugin or provide server certificate to client";
    let password = ds.password.clone().unwrap_or_default();
    let hash = match proof_hash(conn.auth_plugin_name(), &password) {
        Some(hash) if !password.is_empty() => hash,
        _ => return Some(TEXT),
    };
    let mut proof = Sha256::new();
    proof.update(hash);
    proof.update(conn.greeting_nonce());
    proof.update(Sha256::digest(&leaf));
    let expected: String = proof
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sent = conn.handshake_ok_info().unwrap_or_default();
    let matches = sent.split_first().is_some_and(|(first, hex)| {
        *first == 1 && String::from_utf8_lossy(hex).eq_ignore_ascii_case(&expected)
    });
    (!matches).then_some(TEXT)
}

/// MySQL Connector/J's `CommunicationsException` text, as the handler prints it for each link of the cause chain.
const LINK_FAILURE: &str = "Communications link failure\n\nThe last packet sent successfully to the server was 0 milliseconds ago. The driver has not received any packets from the server.";

/// The lines for a server that cannot be reached; `cause` is the last one (the host name for an unknown host,
/// `Connection refused`).
fn unreachable_lines(ds: &Datasource, cause: &str) -> Vec<String> {
    if ds.vendor == "mysql" {
        return vec![LINK_FAILURE.into(), LINK_FAILURE.into(), cause.into()];
    }
    // Connector/J's `HostAddress.toString()` leaves out the default port.
    let place = if cause == "Connection refused" && ds.port != 3306 {
        format!("{}:{}", ds.host, ds.port)
    } else {
        ds.host.clone()
    };
    vec![
        format!("Socket fail to connect to {place}. {cause}"),
        cause.into(),
    ]
}

async fn failure(ds: &Datasource, e: &Error, trust: &Trust) -> Failure {
    match e {
        Error::Server(server) => {
            if ds.vendor == "mariadb" {
                let id = connection_id_after(ds).await;
                failed(vec![format!("(conn={id}) {}", server.message)])
            } else {
                failed(vec![server.message.clone()])
            }
        }
        // MariaDB 11.8's parsec asks for more PBKDF2 iterations than Connector/J 3.5.6 accepts.
        Error::Driver(DriverError::InvalidParsecSalt) if ds.vendor == "mariadb" => {
            failed(vec!["Wrong parsec authentication format".into()])
        }
        Error::Driver(DriverError::UnknownAuthPlugin { name })
            if ds.vendor == "mysql" && name == "sha256_password" =>
        {
            match sha256_refusal(ds).await {
                Some(message) => failed(vec![message]),
                None => failed(vec![e.to_string()]),
            }
        }
        Error::Io(mysql_async::IoError::Io(io)) if io.kind() == ErrorKind::ConnectionRefused => {
            failed(unreachable_lines(ds, "Connection refused"))
        }
        Error::Io(mysql_async::IoError::Io(io)) => {
            let text = io.to_string();
            if text.contains("not valid for name") {
                return host_name_refusal(ds, trust).await;
            }
            if (text.contains("certificate expired")
                || text.contains("not valid yet")
                || text.contains("Expired")
                || text.contains("NotValidYet"))
                && ds.vendor == "mysql"
            {
                let leaf = trust.seen.0.lock().ok().and_then(|slot| slot.clone());
                if let Some(message) = leaf.as_deref().and_then(trust::validity_message) {
                    return failed(vec![
                        LINK_FAILURE.into(),
                        LINK_FAILURE.into(),
                        format!("(certificate_unknown) {message}"),
                        message,
                    ]);
                }
            }
            if text.contains("UnknownIssuer") && ds.vendor == "mysql" {
                let cause = "Path does not chain with any of the trust anchors";
                let class = "java.security.cert.CertPathValidatorException";
                return failed(vec![
                    LINK_FAILURE.into(),
                    LINK_FAILURE.into(),
                    format!("(certificate_unknown) {class}: {cause}"),
                    format!("{class}: {cause}"),
                    cause.into(),
                ]);
            }
            failed(unreachable_lines(ds, &text))
        }
        Error::Io(mysql_async::IoError::Tls(tls)) => failed(vec![tls.to_string()]),
        e => failed(vec![e.to_string()]),
    }
}

/// The driver's refusal of a certificate that is valid for the chain but not for the host name that was dialled.
async fn host_name_refusal(ds: &Datasource, trust: &Trust) -> Failure {
    if ds.vendor == "mysql" {
        let leaf = trust.seen.0.lock().ok().and_then(|slot| slot.clone());
        let message = match leaf.as_deref().filter(|l| trust::has_no_alt_names(l)) {
            // A certificate without alternative names is matched by its common name.
            Some(leaf) => format!(
                "Server identity verification failed. The certificate's Common Name '{}' does not match '{}'.",
                trust::describe(leaf).unwrap_or_default().0,
                ds.host
            ),
            None => format!(
                "Server identity verification failed. None of the certificate's DNS or IP Subject Alternative Name entries matched the server hostname/IP '{}'.",
                ds.host
            ),
        };
        return failed(vec![
            LINK_FAILURE.into(),
            LINK_FAILURE.into(),
            format!("java.security.cert.CertificateException: {message}"),
            message,
        ]);
    }
    let (common, names) = trust
        .leaf
        .as_ref()
        .and_then(|sink| sink.0.lock().ok()?.clone())
        .and_then(|leaf| trust::describe(&leaf))
        .unwrap_or_default();
    let names = if names.is_empty() {
        String::new()
    } else {
        format!(" and SAN[{names}]")
    };
    let kind = match ds.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "IPv4",
        Ok(std::net::IpAddr::V6(_)) => "IPv6",
        Err(_) => "DNS",
    };
    let id = connection_id_after(ds).await;
    failed(vec![format!(
        "(conn={id}) SSL hostname verification failed : {kind} host \"{}\" doesn't correspond to certificate CN \"{common}\"{names}\nThis verification can be disabled using the sslMode to VERIFY_CA but won't prevent man-in-the-middle attacks anymore",
        ds.host
    )])
}

/// MariaDB Connector/J prefixes a server's refusal with `(conn=<id>)`, the server's id of the connection that was
/// refused. That connection is gone; the one before the next to be opened is its id (the greeting's thread id).
async fn connection_id_after(ds: &Datasource) -> u32 {
    use tokio::io::AsyncReadExt;
    let Ok(mut socket) = tokio::net::TcpStream::connect((ds.host.as_str(), ds.port)).await else {
        return 0;
    };
    let mut head = [0u8; 128];
    let Ok(n) = socket.read(&mut head).await else {
        return 0;
    };
    // Packet header (4), protocol version (1), the server version as a C string, then the thread id.
    let body = &head[..n.min(head.len())];
    let Some(end) = body.iter().skip(5).position(|b| *b == 0) else {
        return 0;
    };
    let at = 5 + end + 1;
    body.get(at..at + 4).map_or(0, |b| {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]).saturating_sub(1)
    })
}

/// `sha256_password` is what a MySQL 8 server switches an unknown user to (which of its two default plugins it
/// fakes is drawn once per server start), and what a known user of that plugin has. mysql_async cannot speak it, so
/// the server's verdict is fetched with the exchange Connector/J makes over a plain connection: the caching_sha2
/// first response, the switch, a request for the RSA public key, then the password encrypted with it (OAEP, SHA-1,
/// XOR-ed with the nonce). Only a refusal is returned; `None` when the exchange does not end in one.
async fn sha256_refusal(ds: &Datasource) -> Option<String> {
    use rsa::pkcs8::DecodePublicKey;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read(s: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.ok()?;
        let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await.ok()?;
        Some(body)
    }
    async fn write(s: &mut tokio::net::TcpStream, seq: u8, body: &[u8]) -> Option<()> {
        let len = body.len();
        let head = [len as u8, (len >> 8) as u8, (len >> 16) as u8, seq];
        s.write_all(&head).await.ok()?;
        s.write_all(body).await.ok()
    }
    fn refusal(packet: &[u8]) -> Option<String> {
        if packet.first() != Some(&0xff) {
            return None;
        }
        let rest = packet.get(3..)?;
        let text = if rest.first() == Some(&b'#') {
            rest.get(6..)?
        } else {
            rest
        };
        Some(String::from_utf8_lossy(text).into_owned())
    }
    fn cstr(bytes: &[u8]) -> &[u8] {
        bytes.split(|b| *b == 0).next().unwrap_or_default()
    }

    let password = ds.password.clone().unwrap_or_default();
    let mut socket = tokio::net::TcpStream::connect((ds.host.as_str(), ds.port))
        .await
        .ok()?;
    let greeting = read(&mut socket).await?;
    // Protocol version, server version, thread id, nonce part 1 (8), filler, capabilities (2), charset, status (2),
    // capabilities (2), nonce length, reserved (10), nonce part 2.
    let at = 1 + cstr(greeting.get(1..)?).len() + 1 + 4;
    let mut nonce = greeting.get(at..at + 8)?.to_vec();
    let more = greeting.get(at + 8 + 1 + 2 + 1 + 2 + 2..)?;
    let total = usize::from(*more.first()?);
    let part2 = more.get(11..11 + total.saturating_sub(9).max(12))?;
    nonce.extend_from_slice(&part2[..12.min(part2.len())]);

    // The caching_sha2_password scramble the driver sends first.
    let scramble: Vec<u8> = if password.is_empty() {
        Vec::new()
    } else {
        let one = Sha256::digest(password.as_bytes());
        let two = Sha256::digest(one);
        let mut mix = Sha256::new();
        mix.update(two);
        mix.update(&nonce);
        let mix = mix.finalize();
        one.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect()
    };
    // LONG_PASSWORD | LONG_FLAG | TRANSACTIONS | PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH
    let caps: u32 = 0x1 | 0x4 | 0x2000 | 0x200 | 0x8000 | 0x80000;
    let mut response = caps.to_le_bytes().to_vec();
    response.extend_from_slice(&(1u32 << 24).to_le_bytes());
    response.push(45);
    response.extend_from_slice(&[0u8; 23]);
    response.extend_from_slice(ds.user.as_bytes());
    response.push(0);
    response.push(scramble.len() as u8);
    response.extend_from_slice(&scramble);
    response.extend_from_slice(b"caching_sha2_password\0");
    write(&mut socket, 1, &response).await?;

    let mut packet = read(&mut socket).await?;
    if packet.first() == Some(&0xfe) {
        let rest = packet.get(1..)?;
        let plugin = cstr(rest);
        if plugin != b"sha256_password" {
            return None;
        }
        let data = rest.get(plugin.len() + 1..)?;
        let nonce = &data[..data.len().min(20)];
        write(&mut socket, 3, &[1]).await?;
        let key = read(&mut socket).await?;
        if let Some(text) = refusal(&key) {
            return Some(text);
        }
        let pem = std::str::from_utf8(key.get(1..)?).ok()?;
        let key = rsa::PublicKey::from_public_key_pem(pem).ok()?;
        let mut clear = password.into_bytes();
        clear.push(0);
        for (i, b) in clear.iter_mut().enumerate() {
            *b ^= nonce[i % nonce.len()];
        }
        let sealed = key
            .encrypt(
                &mut rand_0_10::rngs::SysRng,
                rsa::Oaep::<sha1_0_11::Sha1>::new(),
                &clear,
            )
            .ok()?;
        write(&mut socket, 5, &sealed).await?;
        packet = read(&mut socket).await?;
    }
    refusal(&packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_anchors::tests::{fixture, tls_server};

    /// A MySQL 8 server's first packet: protocol 10, TLS and the 4.1 protocol among its capabilities.
    fn greeting() -> Vec<u8> {
        let mut packet = vec![10];
        packet.extend(b"8.0.36\0");
        packet.extend([1, 0, 0, 0]); // connection id
        packet.extend(b"12345678\0"); // the first part of the nonce
        packet.extend([0x00, 0x8a]); // CLIENT_PROTOCOL_41, CLIENT_SSL, CLIENT_SECURE_CONNECTION
        packet.extend([45, 2, 0]); // utf8mb4, autocommit
        packet.extend([0x08, 0x00]); // CLIENT_PLUGIN_AUTH
        packet.push(21);
        packet.extend([0; 10]);
        packet.extend(b"123456789012\0");
        packet.extend(b"mysql_native_password\0");
        let mut out = vec![u8::try_from(packet.len()).unwrap(), 0, 0, 0];
        out.extend(packet);
        out
    }

    /// Whether a `VERIFY_CA` session with a server that presents `name` starts, trusting `trust-anchors/trust.p12`.
    async fn takes(name: &str) -> bool {
        // `SSLRequest` is 32 bytes behind a packet header.
        let (port, server) = tls_server(name, greeting(), 36);
        let query = format!(
            "sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{}&trustCertificateKeyStorePassword=password",
            fixture("trust.p12").display()
        );
        let ds = Datasource {
            vendor: "mysql".into(),
            url: format!("jdbc:mysql://localhost:{port}/keycloak?{query}"),
            host: "localhost".into(),
            port,
            database: "keycloak".into(),
            user: "u".into(),
            password: Some("p".into()),
            max_lifetime: None,
            query,
        };
        // The server closes after the handshake.
        assert!(open(&ds).await.is_err());
        server.join().unwrap()
    }

    #[tokio::test]
    async fn a_server_is_checked_against_the_certificates_that_may_issue() {
        assert!(takes("by_ca.pem").await);
        assert!(!takes("by_notca.pem").await);
        assert!(!takes("by_pinned.pem").await);
        assert!(!takes("by_ca_expired.pem").await);
    }
}
