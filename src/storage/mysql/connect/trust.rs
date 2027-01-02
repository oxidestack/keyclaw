//! The trust of the verifying TLS modes: the truststore the JDBC URL names and the texts the drivers
//! print when it cannot be used, recorded from the oracle (`tests/mysql/failures-*.golden.json`).
//!
//! MySQL Connector/J 8: `trustCertificateKeyStoreUrl` (a `file:` URL), `trustCertificateKeyStorePassword` (none is
//! the empty password), `trustCertificateKeyStoreType` (default `JKS`). MariaDB Connector/J 3: `trustStore` (a path or
//! a `file:` URL) with the alias `trustCertificateKeyStoreUrl`, `trustStorePassword` (none is no password at all, so
//! no integrity check) with its alias, `trustStoreType` (default `PKCS12`) with its alias, and `serverSslCert`, a PEM
//! certificate (a path, a `file:` URL or the PEM text) that joins the trusted ones. JKS and PKCS12 are one dual-format
//! reader in the JDK, so either type name reads either file.

use rustls::pki_types::{CertificateDer, pem::PemObject};
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

use crate::crypto::keystore::{self, Entry, Format};
use crate::storage::mysql::{options, url::Datasource};

/// Why the trust could not be set up: the driver's lines, and whether MariaDB puts `(conn=<id>)` before the first.
pub(super) struct Refusal {
    pub lines: Vec<String>,
    pub conn: bool,
}

/// The certificates (DER) the URL asks to trust, or `None` for the system's roots, which
/// `fallbackToSystemTrustStore=false` takes away.
pub(super) fn load(ds: &Datasource) -> Result<Option<Vec<Vec<u8>>>, Refusal> {
    let mysql_url = ds.vendor == "mysql";
    let named = if mysql_url { mysql(ds)? } else { mariadb(ds)? };
    if named.is_none()
        && matches!(
            options::boolean(ds, "fallbackToSystemTrustStore"),
            Ok(Some(false))
        )
    {
        let lines = if mysql_url {
            let message = "Failed setting up server certificate validation because no X.509 Trust Manager was found.";
            vec![message.to_owned(); 2]
        } else {
            vec!["No X509TrustManager found".to_owned()]
        };
        return Err(Refusal { lines, conn: false });
    }
    Ok(named)
}

/// `java.io.FileNotFoundException`'s parenthesised reason.
fn reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".into(),
        _ if e.raw_os_error() == Some(21) => "Is a directory".into(),
        _ => e.to_string(),
    }
}

/// A `file:` URL's path (`file:/x`, `file:///x`), or the string itself.
fn path_of(given: &str) -> &str {
    match given.strip_prefix("file:") {
        Some(rest) => rest.strip_prefix("//").unwrap_or(rest),
        None => given,
    }
}

/// The cause line `java.security.UnrecoverableKeyException` adds under a wrong password.
fn cause(message: &str) -> Option<&'static str> {
    match message {
        "Keystore was tampered with, or password was incorrect" => {
            Some("Password verification failed")
        }
        "keystore password was incorrect" => Some(
            "failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.",
        ),
        _ => None,
    }
}

/// `KeyStore.getInstance(type)` then `load`, and the trusted certificate entries (`PKIXParameters(keyStore)` takes only
/// those). `password` `None` is Java's `null`.
fn read(
    bytes: &[u8],
    type_name: &str,
    password: Option<&str>,
) -> Result<Vec<Vec<u8>>, keystore::Error> {
    let store = match password {
        Some(p) => keystore::load(type_name, bytes, p),
        None => keystore::load_unprotected(type_name, bytes),
    }?;
    Ok(store
        .aliases()
        .into_iter()
        .filter_map(|alias| match store.entry(&alias, password.unwrap_or("")) {
            Ok(Some(Entry::TrustedCertificate(der))) => Some(der),
            _ => None,
        })
        .collect())
}

/// Whether the oracle has a store of this type: the JDK's `JKS` and `PKCS12`, and BouncyCastle's `BCFKS`, which
/// Keycloak registers (its file format is read by `crypto::keystore`). Type names are case-insensitive.
fn known_type(name: &str) -> bool {
    Format::named(name).is_some()
}

fn mysql(ds: &Datasource) -> Result<Option<Vec<Vec<u8>>>, Refusal> {
    let Some(given) = ds
        .param("trustCertificateKeyStoreUrl")
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let given = given.as_str();
    let type_name = ds
        .param("trustCertificateKeyStoreType")
        .unwrap_or_else(|| "JKS".into());
    let type_name = type_name.as_str();
    let password = ds
        .param("trustCertificateKeyStorePassword")
        .unwrap_or_default();
    let refuse = |lines: Vec<String>| Refusal { lines, conn: false };
    if !known_type(type_name) {
        let message = format!("Could not create KeyStore instance [{type_name} not found]");
        return Err(refuse(vec![
            message.clone(),
            message,
            format!("{type_name} not found"),
            format!("{type_name} KeyStore not available"),
        ]));
    }
    let Some(path) = given.strip_prefix("file:") else {
        let message = format!("{given} does not appear to be a valid URL.");
        let cause = match given.split_once(':') {
            Some((scheme, _)) if !scheme.is_empty() && !scheme.contains('/') => {
                format!("unknown protocol: {scheme}")
            }
            _ => format!("no protocol: {given}"),
        };
        return Err(refuse(vec![message.clone(), message, cause]));
    };
    let path = path.strip_prefix("//").unwrap_or(path);
    let open_failed = |message: String, cause: Option<&str>| {
        let outer = format!("Cannot open {given} [{message}]");
        let mut lines = vec![outer.clone(), outer, message];
        lines.extend(cause.map(str::to_owned));
        refuse(lines)
    };
    let bytes = std::fs::read(path).map_err(|e| {
        let text = format!("{path} ({})", reason(&e));
        open_failed(text.clone(), None)
    })?;
    read(&bytes, type_name, Some(&password))
        .map(Some)
        .map_err(|e| open_failed(e.message().to_owned(), cause(e.message())))
}

fn mariadb(ds: &Datasource) -> Result<Option<Vec<Vec<u8>>>, Refusal> {
    let first = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|n| ds.param(n))
            .filter(|v| !v.is_empty())
    };
    let store = first(["trustStore", "trustCertificateKeyStoreUrl"]);
    let cert = ds.param("serverSslCert").filter(|v| !v.is_empty());
    if store.is_none() && cert.is_none() {
        return Ok(None);
    }
    let mut roots = Vec::new();
    if let Some(given) = store.as_deref() {
        let password = first(["trustStorePassword", "trustCertificateKeyStorePassword"]);
        let password = password.as_deref();
        let type_name = first(["trustStoreType", "trustCertificateKeyStoreType"])
            .unwrap_or_else(|| "PKCS12".into());
        let type_name = type_name.as_str();
        if !known_type(type_name) {
            return Err(Refusal {
                lines: vec![
                    "Failed to create keystore instance".into(),
                    format!("{type_name} not found"),
                    format!("{type_name} KeyStore not available"),
                ],
                conn: true,
            });
        }
        let bytes = std::fs::read(path_of(given)).map_err(|e| Refusal {
            lines: vec![
                format!("Failed to find trustStore file. trustStore={given}"),
                format!("{given} ({})", reason(&e)),
            ],
            conn: false,
        })?;
        match read(&bytes, type_name, password) {
            Ok(found) => roots.extend(found),
            Err(e) => {
                let mut lines = vec!["Failed load keyStore".to_owned(), e.message().to_owned()];
                lines.extend(cause(e.message()).map(str::to_owned));
                return Err(Refusal { lines, conn: true });
            }
        }
    }
    if let Some(given) = cert.as_deref() {
        let text = if given.contains("-----BEGIN") {
            given.as_bytes().to_vec()
        } else {
            std::fs::read(path_of(given)).map_err(|_| Refusal {
                lines: vec![
                    "Failed load keyStore".into(),
                    format!("File not found for option `serverSslCert` (value: '{given}')"),
                    "URI is not absolute".into(),
                ],
                conn: true,
            })?
        };
        let certificates: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&text)
            .filter_map(Result::ok)
            .map(|c| c.as_ref().to_vec())
            .collect();
        if certificates.is_empty() {
            return Err(Refusal {
                lines: vec![
                    "Failed to store certificate from serverSslCert into a keyStore".into(),
                    "No certificate data found".into(),
                ],
                conn: true,
            });
        }
        roots.extend(certificates);
    }
    Ok(Some(roots))
}

/// A server certificate as MariaDB's host name check prints it: the subject's common name and the alternative names
/// as `{DNS:"a"},{IP:"1.2.3.4"}` (empty when the certificate has none).
pub(super) fn describe(leaf: &[u8]) -> Option<(String, String)> {
    let cert = Certificate::from_der(leaf).ok()?;
    let subject = cert.tbs_certificate.subject.to_string();
    let common = subject
        .split(',')
        .find_map(|part| part.trim().strip_prefix("CN="))
        .unwrap_or_default()
        .to_owned();
    let mut names = Vec::new();
    for extension in cert.tbs_certificate.extensions.iter().flatten() {
        if extension.extn_id != <SubjectAltName as x509_cert::der::oid::AssociatedOid>::OID {
            continue;
        }
        let Ok(alt) = SubjectAltName::from_der(extension.extn_value.as_bytes()) else {
            continue;
        };
        for name in alt.0 {
            match name {
                GeneralName::DnsName(dns) => names.push(format!("{{DNS:\"{}\"}}", dns.as_str())),
                GeneralName::IpAddress(ip) => {
                    let bytes = ip.as_bytes();
                    let text = match bytes.len() {
                        4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
                            .to_string(),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            std::net::Ipv6Addr::from(octets).to_string()
                        }
                        _ => continue,
                    };
                    names.push(format!("{{IP:\"{text}\"}}"));
                }
                _ => {}
            }
        }
    }
    Some((common, names.join(",")))
}

/// Seconds since the epoch of a certificate time.
fn seconds(time: &x509_cert::time::Time) -> i64 {
    i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

/// Which of the certificates (DER) is outside its validity now, the first one that is: Connector/J's own trust
/// manager for `REQUIRED` and `PREFERRED` calls `checkValidity()` on each certificate of the chain.
pub(super) fn validity(chain: &[&[u8]]) -> Option<mysql_async::Validity> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    chain.iter().find_map(|der| {
        let cert = Certificate::from_der(der).ok()?;
        let validity = &cert.tbs_certificate.validity;
        if now > seconds(&validity.not_after) {
            Some(mysql_async::Validity::Expired)
        } else if now < seconds(&validity.not_before) {
            Some(mysql_async::Validity::NotYetValid)
        } else {
            None
        }
    })
}

/// `java.util.Date.toString()` in GMT, as the JDK prints a certificate's dates: `Thu Jan 02 00:00:00 GMT 2020`.
fn java_date(unix: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let rest = unix.rem_euclid(86_400);
    // Civil date from the day number (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{} {} {day:02} {:02}:{:02}:{:02} GMT {year}",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The exception message of `X509Certificate.checkValidity()`: `NotAfter: <date>` or `NotBefore: <date>`, of the
/// first certificate (DER) of the chain that is outside its validity.
pub(super) fn validity_message(leaf: &[u8]) -> Option<String> {
    let cert = Certificate::from_der(leaf).ok()?;
    let validity = &cert.tbs_certificate.validity;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    if now > seconds(&validity.not_after) {
        Some(format!(
            "NotAfter: {}",
            java_date(seconds(&validity.not_after))
        ))
    } else if now < seconds(&validity.not_before) {
        Some(format!(
            "NotBefore: {}",
            java_date(seconds(&validity.not_before))
        ))
    } else {
        None
    }
}

/// The alternative names of a certificate: DNS names and addresses.
fn alt_names(cert: &Certificate) -> (Vec<String>, Vec<std::net::IpAddr>) {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    for extension in cert.tbs_certificate.extensions.iter().flatten() {
        if extension.extn_id != <SubjectAltName as x509_cert::der::oid::AssociatedOid>::OID {
            continue;
        }
        let Ok(alt) = SubjectAltName::from_der(extension.extn_value.as_bytes()) else {
            continue;
        };
        for name in alt.0 {
            match name {
                GeneralName::DnsName(d) => dns.push(d.as_str().to_owned()),
                GeneralName::IpAddress(ip) => {
                    let bytes = ip.as_bytes();
                    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                        ips.push(std::net::IpAddr::from(v4));
                    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
                        ips.push(std::net::IpAddr::from(v6));
                    }
                }
                _ => {}
            }
        }
    }
    (dns, ips)
}

/// A host name against a certificate name, case-insensitively, `*` standing for one whole left-most label.
fn name_matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => pattern == host,
    }
}

/// Whether the certificate has no alternative names (so that the drivers fall back to its common name).
pub(super) fn has_no_alt_names(leaf: &[u8]) -> bool {
    Certificate::from_der(leaf).is_ok_and(|cert| {
        let (dns, ips) = alt_names(&cert);
        dns.is_empty() && ips.is_empty()
    })
}

/// Host name verification as the drivers do it: the alternative names when the certificate has any, else the common
/// name.
pub(super) fn valid_for_host(leaf: &[u8], host: &str) -> bool {
    let Ok(cert) = Certificate::from_der(leaf) else {
        return false;
    };
    let (dns, ips) = alt_names(&cert);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return ips.contains(&ip)
            || (dns.is_empty() && ips.is_empty() && common_name_is(&cert, host));
    }
    if dns.is_empty() && ips.is_empty() {
        return common_name_matches(&cert, host);
    }
    dns.iter().any(|name| name_matches(name, host))
}

fn common_name(cert: &Certificate) -> String {
    cert.tbs_certificate
        .subject
        .to_string()
        .split(',')
        .find_map(|part| part.trim().strip_prefix("CN=").map(str::to_owned))
        .unwrap_or_default()
}

fn common_name_is(cert: &Certificate, host: &str) -> bool {
    common_name(cert).eq_ignore_ascii_case(host)
}

fn common_name_matches(cert: &Certificate, host: &str) -> bool {
    let common = common_name(cert);
    !common.is_empty() && name_matches(&common, host)
}

/// The fallback the verifier asks when webpki finds the certificate invalid for the host name: only a certificate
/// without alternative names can be saved, by its common name.
pub(super) fn name_fallback(leaf: &[u8], host: &str) -> bool {
    has_no_alt_names(leaf) && valid_for_host(leaf, host)
}
