//! The one reader of the driver parameters in the URL of MySQL and MariaDB: what is connected with
//! ([`super::connect`]) and what serverinfo prints ([`super::mariadb_url`]) come from here.
//!
//! The names, the values and their precedence are those of the drivers the oracle ships, recorded for every TLS option
//! in `tests/mysql/tls-options/golden.jsonl`:
//!
//! - MySQL Connector/J 8.3.0: names as the driver writes them, letter case included; of a repeated name the last counts.
//!   `sslMode` decides when it is given. Without it `useSSL=false` is `DISABLED`, `verifyServerCertificate=true` is
//!   `VERIFY_CA`, `requireSSL=true` is `REQUIRED`, and anything else `PREFERRED`, `useSSL=true` too.
//! - MariaDB Connector/J 3.5.6: names in any letter case, except the older ones. `sslMode` decides (`REQUIRED` and
//!   `VERIFY_IDENTITY` are names for `trust` and `verify-full`), unless `useSSL` or `useSsl` is `true`, `1` or has no
//!   value: then it is `verify-full`, `verify-ca` with `disableSslHostnameVerification`, or `trust` with
//!   `trustServerCertificate`.
//!
//! A driver drops a name or a value it does not know without a word. Here the start is refused when such an option asks
//! for more than what was selected ([`tls_mode`]).

use super::url::Datasource;
use crate::storage::postgres::Failure;

/// How far the server's certificate is checked, the weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

impl Tls {
    /// Whether the server's certificate is checked.
    pub(crate) fn verifies(self) -> bool {
        matches!(self, Tls::VerifyCa | Tls::VerifyFull)
    }

    /// The name of the mode in MariaDB Connector/J's `SslMode`.
    pub(super) fn mariadb_name(self) -> &'static str {
        match self {
            Tls::Off | Tls::Preferred => "DISABLE",
            Tls::Trust => "TRUST",
            Tls::VerifyCa => "VERIFY_CA",
            Tls::VerifyFull => "VERIFY_FULL",
        }
    }

    /// The name of the mode in MySQL Connector/J's `SslMode`.
    fn mysql_name(self) -> &'static str {
        match self {
            Tls::Off => "DISABLED",
            Tls::Preferred => "PREFERRED",
            Tls::Trust => "REQUIRED",
            Tls::VerifyCa => "VERIFY_CA",
            Tls::VerifyFull => "VERIFY_IDENTITY",
        }
    }
}

pub(super) fn failed(lines: Vec<String>) -> Failure {
    let mut all = vec!["Failed to obtain JDBC connection".to_owned()];
    all.extend(lines);
    Failure(all)
}

fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

/// Names and values: a repeated name keeps its first position and takes the last value.
pub(super) type Pairs = Vec<(String, String)>;

pub(super) fn put(pairs: &mut Pairs, name: String, value: String) {
    match pairs.iter_mut().find(|pair| pair.0 == name) {
        Some(pair) => pair.1 = value,
        None => pairs.push((name, value)),
    }
}

/// The properties the vendor's driver takes from a URL's query. MySQL's stops at `#`, trims and decodes; MariaDB's takes
/// names and values as they are written.
pub(super) fn pairs(vendor: &str, query: &str) -> Pairs {
    let mut out = Pairs::new();
    if vendor == "mysql" {
        let query = query.split('#').next().unwrap_or_default();
        for part in query.split('&') {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let name = decode(name.trim());
            if !name.is_empty() {
                put(&mut out, name, decode(&value.trim().replace('+', " ")));
            }
        }
        return out;
    }
    // `String.split`: empty parts at the end are dropped.
    for part in query.trim_end_matches('&').split('&') {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        if !(query.is_empty() && name.is_empty()) {
            put(&mut out, name.to_owned(), value.to_owned());
        }
    }
    out
}

/// The value the vendor's driver has for the option `name`, `None` when the URL does not give it.
pub(super) fn value(vendor: &str, query: &str, name: &str) -> Option<String> {
    let pairs = pairs(vendor, query);
    let exact = pairs.iter().find(|(n, _)| n == name);
    let found = if vendor == "mysql" {
        exact
    } else {
        exact.or_else(|| pairs.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)))
    };
    found.map(|(_, value)| value.clone())
}

/// A boolean option as the vendor's driver reads one, or its refusal of the value.
pub(super) fn boolean(ds: &Datasource, name: &str) -> Result<Option<bool>, Failure> {
    let Some(given) = ds.param(name) else {
        return Ok(None);
    };
    let lower = given.to_ascii_lowercase();
    if ds.vendor == "mysql" {
        return match lower.as_str() {
            "true" | "yes" => Ok(Some(true)),
            "false" | "no" => Ok(Some(false)),
            _ => Err(not_acceptable(
                name,
                "'TRUE', 'FALSE', 'YES' or 'NO'",
                &given,
                "BooleanPropertyDefinition.AllowableValues",
            )),
        };
    }
    match lower.as_str() {
        "" | "1" | "true" => Ok(Some(true)),
        "0" | "false" => Ok(Some(false)),
        _ => {
            let message = format!(
                "Optional parameter {name} must be boolean (true/false or 0/1) was '{given}'"
            );
            Err(failed(vec![
                format!("error parsing url: {message}"),
                message,
            ]))
        }
    }
}

/// MySQL Connector/J's refusal of a value that is none of the property's.
fn not_acceptable(name: &str, values: &str, given: &str, constant: &str) -> Failure {
    let message = format!(
        "The connection property '{name}' acceptable values are: {values}. The value '{given}' is not acceptable."
    );
    failed(vec![
        message.clone(),
        message.clone(),
        message,
        format!(
            "No enum constant com.mysql.cj.conf.{constant}.{}",
            given.to_uppercase()
        ),
    ])
}

/// MySQL Connector/J's `PropertyDefinitions.SslMode`.
fn mysql_ssl_mode(given: &str) -> Option<Tls> {
    [
        Tls::Off,
        Tls::Preferred,
        Tls::Trust,
        Tls::VerifyCa,
        Tls::VerifyFull,
    ]
    .into_iter()
    .find(|mode| mode.mysql_name().eq_ignore_ascii_case(given))
}

/// MariaDB Connector/J's `SslMode.from`.
pub(super) fn mariadb_ssl_mode(given: &str) -> Option<Tls> {
    match given.to_ascii_lowercase().as_str() {
        "disable" | "disabled" | "0" | "false" => Some(Tls::Off),
        "trust" | "required" => Some(Tls::Trust),
        "verify-ca" | "verify_ca" => Some(Tls::VerifyCa),
        "verify-full" | "verify_full" | "verify_identity" | "1" | "true" => Some(Tls::VerifyFull),
        _ => None,
    }
}

/// The mode MariaDB Connector/J's older options select, which goes before `sslMode`'s; `None` when they ask for none.
pub(super) fn mariadb_older(pairs: &Pairs) -> Option<Tls> {
    let set = |name: &str| {
        pairs
            .iter()
            .any(|(n, v)| n == name && matches!(v.as_str(), "1" | "true" | ""))
    };
    (set("useSsl") || set("useSSL")).then(|| {
        if set("trustServerCertificate") {
            Tls::Trust
        } else if set("disableSslHostnameVerification") {
            Tls::VerifyCa
        } else {
            Tls::VerifyFull
        }
    })
}

/// The mode the vendor's driver selects, or its refusal of a value it does not know.
fn selected(ds: &Datasource) -> Result<Tls, Failure> {
    let given = ds.param("sslMode");
    if ds.vendor == "mysql" {
        let use_ssl = boolean(ds, "useSSL")?;
        let require = boolean(ds, "requireSSL")?;
        let verify = boolean(ds, "verifyServerCertificate")?;
        return match given {
            Some(given) => mysql_ssl_mode(&given).ok_or_else(|| {
                not_acceptable(
                    "sslMode",
                    "'DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA' or 'VERIFY_IDENTITY'",
                    &given,
                    "PropertyDefinitions.SslMode",
                )
            }),
            None => Ok(mysql_older(use_ssl, require, verify)),
        };
    }
    let mode = match given.filter(|given| !given.is_empty()) {
        Some(given) => mariadb_ssl_mode(&given).ok_or_else(|| {
            let message = format!("Wrong argument value '{given}' for SslMode");
            failed(vec![format!("error parsing url: {message}"), message])
        })?,
        None => Tls::Off,
    };
    Ok(mariadb_older(&pairs(&ds.vendor, &ds.query)).unwrap_or(mode))
}

/// The mode MySQL Connector/J's older options select without `sslMode`.
fn mysql_older(use_ssl: Option<bool>, require: Option<bool>, verify: Option<bool>) -> Tls {
    if use_ssl == Some(false) {
        Tls::Off
    } else if verify == Some(true) {
        Tls::VerifyCa
    } else if require == Some(true) {
        Tls::Trust
    } else {
        Tls::Preferred
    }
}

/// The options of the query by what they say, however they are written: any letter case, with spaces, encoded, behind
/// another separator, with a value the driver does not know, with the other driver's name.
#[derive(Default)]
struct Asked {
    ssl_mode: Option<Tls>,
    use_ssl: Option<bool>,
    require: Option<bool>,
    verify: Option<bool>,
    trust_store: bool,
}

impl Asked {
    fn of(query: &str) -> Asked {
        let mut given = Pairs::new();
        for part in query.split(['&', ';', '?', '#']) {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            put(
                &mut given,
                decode(name).trim().to_owned(),
                decode(value).trim().to_ascii_lowercase(),
            );
        }
        let mut asked = Asked::default();
        for (name, value) in &given {
            let on = !matches!(
                value.as_str(),
                "false" | "no" | "0" | "off" | "disable" | "disabled"
            );
            let flag = match name.to_ascii_lowercase().as_str() {
                "sslmode" => {
                    let mode = match value.as_str() {
                        _ if !on => Tls::Off,
                        "" => Tls::Off,
                        "preferred" => Tls::Preferred,
                        // What no driver knows is not known to ask for less than everything.
                        other => mariadb_ssl_mode(other).unwrap_or(Tls::VerifyFull),
                    };
                    asked.ssl_mode = asked.ssl_mode.max(Some(mode));
                    continue;
                }
                "truststore" | "trustcertificatekeystoreurl" => {
                    asked.trust_store |= !value.is_empty();
                    continue;
                }
                "usessl" => &mut asked.use_ssl,
                "requiressl" => &mut asked.require,
                "verifyservercertificate" => &mut asked.verify,
                _ => continue,
            };
            *flag = (*flag).max(Some(on));
        }
        asked
    }

    /// The mode the driver would select had it understood all of them.
    fn mode(&self, ds: &Datasource) -> Tls {
        if ds.vendor == "mysql" {
            return self
                .ssl_mode
                .unwrap_or_else(|| mysql_older(self.use_ssl, self.require, self.verify));
        }
        let mut mode = self.ssl_mode.unwrap_or(Tls::Off);
        if self.use_ssl == Some(true) {
            mode = mariadb_older(&pairs(&ds.vendor, &ds.query)).unwrap_or(Tls::VerifyFull);
        }
        // MySQL's options, which MariaDB's driver does not have.
        if self.require == Some(true) {
            mode = mode.max(Tls::Trust);
        }
        if self.verify == Some(true) {
            mode = mode.max(Tls::VerifyCa);
        }
        mode
    }
}

/// The TLS mode the URL's options select. The start is refused for a value the driver refuses, and for an option that
/// asks for more than what the driver selects because it does not read it as it is written.
pub(crate) fn tls_mode(ds: &Datasource) -> Result<Tls, Failure> {
    let selected = selected(ds)?;
    for name in ["allowPublicKeyRetrieval", "fallbackToSystemTrustStore"] {
        boolean(ds, name)?;
    }
    let name = if ds.vendor == "mysql" {
        Tls::mysql_name
    } else {
        Tls::mariadb_name
    };
    let asked = Asked::of(&ds.query);
    let wanted = asked.mode(ds);
    if wanted > selected {
        return Err(failed(vec![format!(
            "The options of the database URL ask for the TLS mode {} but select {}: an option is not read as it is written. Check the letter case of its name and its value, or set 'sslMode'.",
            name(wanted),
            name(selected)
        )]));
    }
    if ds.vendor == "mysql" {
        if selected.verifies()
            && asked.trust_store
            && ds.param("trustCertificateKeyStoreUrl").is_none()
        {
            return Err(failed(vec![
                "The database URL names a trust store in an option that is not read as it is written. Its name is 'trustCertificateKeyStoreUrl'."
                    .to_owned(),
            ]));
        }
    } else {
        one_spelling(ds)?;
    }
    Ok(selected)
}

/// MariaDB Connector/J reads a name in any letter case, and of two spellings of one option it takes the one its hash
/// table gives last. Here they have to agree.
fn one_spelling(ds: &Datasource) -> Result<(), Failure> {
    let pairs = pairs(&ds.vendor, &ds.query);
    for name in [
        "sslMode",
        "trustStore",
        "trustStorePassword",
        "trustStoreType",
        "serverSslCert",
        "fallbackToSystemTrustStore",
        "enabledSslProtocolSuites",
        "enabledSslCipherSuites",
    ] {
        let mut values = pairs
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v);
        if let Some(first) = values.next()
            && values.any(|other| other != first)
        {
            return Err(failed(vec![format!(
                "The database URL gives the option '{name}' in more than one spelling, with different values."
            )]));
        }
    }
    Ok(())
}

/// The TLS versions and cipher suites the URL allows, by their numbers; `None` leaves the choice to the TLS library.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Allowed {
    pub versions: Option<Vec<u16>>,
    pub suites: Option<Vec<u16>>,
}

/// `tlsVersions` and `tlsCiphersuites` of MySQL (`enabledTLSProtocols` and `enabledSSLCipherSuites` are their older
/// names), `enabledSslProtocolSuites` and `enabledSslCipherSuites` of MariaDB. A suite that is not spoken here is
/// passed over; when none is left the connection is refused, as the JVM does.
pub(super) fn allowed(ds: &Datasource) -> Result<Allowed, Failure> {
    let mysql = ds.vendor == "mysql";
    let first = |names: [&str; 2]| names.iter().find_map(|n| ds.param(n));
    let list = |given: &str| -> Vec<String> {
        given
            .split(|c: char| c == ',' || (!mysql && (c == ';' || c.is_whitespace())))
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect()
    };
    let (versions, suites) = if mysql {
        (
            first(["tlsVersions", "enabledTLSProtocols"]),
            first(["tlsCiphersuites", "enabledSSLCipherSuites"]),
        )
    } else {
        // An empty value is no value to this driver.
        (
            ds.param("enabledSslProtocolSuites")
                .filter(|v| !v.is_empty()),
            ds.param("enabledSslCipherSuites").filter(|v| !v.is_empty()),
        )
    };
    let none_left = || {
        failed(vec![
            "No appropriate protocol (protocol is disabled or cipher suites are inappropriate)"
                .to_owned(),
        ])
    };
    let versions = match versions {
        None => None,
        Some(given) => Some(protocol_versions(mysql, &list(&given))?),
    };
    if versions.as_ref().is_some_and(Vec::is_empty) {
        return Err(none_left());
    }
    let suites = suites.map(|given| {
        let wanted = list(&given);
        rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .filter(|suite| {
                let name = format!("{:?}", suite.suite()).replace("TLS13_", "TLS_");
                let version = u16::from(suite.version().version);
                wanted.contains(&name) && versions.as_ref().is_none_or(|v| v.contains(&version))
            })
            .map(|suite| u16::from(suite.suite()))
            .collect::<Vec<u16>>()
    });
    if suites.as_ref().is_some_and(Vec::is_empty) {
        return Err(none_left());
    }
    Ok(Allowed { versions, suites })
}

fn protocol_versions(mysql: bool, wanted: &[String]) -> Result<Vec<u16>, Failure> {
    let code = |name: &str| match name {
        "TLSv1.2" => Some(0x0303),
        "TLSv1.3" => Some(0x0304),
        _ => None,
    };
    let older =
        |name: &str| matches!(name, "TLSv1" | "TLSv1.1") || (!mysql && name.starts_with("SSLv"));
    let found: Vec<u16> = wanted.iter().filter_map(|name| code(name)).collect();
    let unknown = wanted
        .iter()
        .find(|name| code(name).is_none() && !older(name));
    if !mysql {
        return match unknown {
            Some(name) => Err(failed(vec![format!(
                "Unsupported SSL protocol '{name}'. Supported protocols : TLSv1.3, TLSv1.2, TLSv1.1, TLSv1, SSLv3, SSLv2Hello"
            )])),
            None => Ok(found),
        };
    }
    if !found.is_empty() {
        return Ok(found);
    }
    let why = if wanted.is_empty() {
        "Specified list of TLS versions is empty."
    } else if wanted.iter().any(|name| older(name)) {
        "TLS protocols TLSv1 and TLSv1.1 are not supported."
    } else {
        "Specified list of TLS versions only contains non valid TLS protocols."
    };
    let message = format!("{why} Accepted values are TLSv1.2 and TLSv1.3.");
    Err(failed(vec![message.clone(), message]))
}

#[cfg(test)]
mod tests;
