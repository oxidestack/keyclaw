//! Where and as whom keyclaw connects to Oracle: the JDBC URL Keycloak builds from the `db-*` options
//! (`quarkus/config-api/.../Database.java:208-217`), `jdbc:oracle:thin:@//host:port/service`, read for the pieces
//! the thin driver (`ojdbc17` 23.26) accepts after `@`: `//host[:port]/service`, `host:port/service`, `host:port:SID`,
//! `tcps://...` and a connect descriptor `(DESCRIPTION=...)`; a `?name=value&...` tail holds connection properties.
//! `user` and `password` in the URL are not read (the options win, as in the other vendors' readers).

use crate::config::Config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Datasource {
    /// The JDBC URL as configured.
    pub url: String,
    pub user: String,
    pub password: String,
    /// What follows `jdbc:oracle:thin:@` without the `?properties` tail.
    pub address: Address,
    /// `?name=value&...` properties of the URL.
    pub props: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Address {
    /// `//host:port/service`, `host:port/service`, `tcps://...`: Easy Connect.
    Easy {
        tcps: bool,
        host: String,
        port: String,
        service: Option<String>,
    },
    /// `host:port:SID`.
    Sid {
        host: String,
        port: String,
        sid: String,
    },
    /// `(DESCRIPTION=...)`, handed to the driver as written.
    Descriptor(String),
}

/// `jdbc:oracle:thin:@//${kc.db-url-host:localhost}:${kc.db-url-port:1521}/${kc.db-url-database:keycloak}` unless
/// `db-url` is set.
pub(crate) fn jdbc_url(config: &Config) -> String {
    if let Some(url) = config.value("db-url").filter(|u| !u.is_empty()) {
        return url;
    }
    format!(
        "jdbc:oracle:thin:@//{}:{}/{}",
        config
            .value("db-url-host")
            .unwrap_or_else(|| "localhost".into()),
        config.value("db-url-port").unwrap_or_else(|| "1521".into()),
        config
            .value("db-url-database")
            .unwrap_or_else(|| "keycloak".into()),
    )
}

impl Datasource {
    pub(crate) fn from_config(config: &Config) -> Result<Datasource, String> {
        Datasource::parse(
            jdbc_url(config),
            config.value("db-username").unwrap_or_default(),
            config.value("db-password").unwrap_or_default(),
        )
    }

    pub(crate) fn parse(url: String, user: String, password: String) -> Result<Datasource, String> {
        let rest = url
            .strip_prefix("jdbc:oracle:thin:@")
            .ok_or_else(|| url.clone())?;
        let (target, props) = if rest.starts_with('(') {
            split_descriptor(rest)
        } else {
            rest.split_once('?').unwrap_or((rest, ""))
        };
        let address = parse_address(target);
        let easy = !matches!(address, Address::Descriptor(_));
        let props = properties(props)
            .into_iter()
            .map(|(name, value)| (property_name(name, easy), value))
            .collect();
        Ok(Datasource {
            url: url.clone(),
            user,
            password,
            address,
            props,
        })
    }

    /// A connection property of the URL, by exact name.
    pub(crate) fn prop(&self, name: &str) -> Option<&str> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The host as written, when the address names one.
    pub(crate) fn host(&self) -> Option<&str> {
        match &self.address {
            Address::Easy { host, .. } | Address::Sid { host, .. } => Some(host),
            Address::Descriptor(_) => None,
        }
    }
}

/// The `name=value` pairs between `&`, where a value may hold either in double quotes, and `\\` and `\"` stand for the
/// character (`EZConnectResolver.parseExtendedProperties`).
fn properties(text: &str) -> Vec<(String, String)> {
    let mut pairs = vec![(String::new(), None::<String>)];
    let mut quoted = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let (name, value) = pairs.last_mut().expect("starts with one");
        let c = match c {
            '"' => {
                quoted = !quoted;
                continue;
            }
            '\\' => chars.next().unwrap_or(c),
            '&' if !quoted => {
                pairs.push((String::new(), None));
                continue;
            }
            '=' if !quoted && value.is_none() => {
                *value = Some(String::new());
                continue;
            }
            c => c,
        };
        value.as_mut().unwrap_or(name).push(c);
    }
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
}

/// The connection property a short name of the URL stands for, of those that decide which server is trusted
/// (`EZConnectResolver`'s alias tables; the last two belong to the address, so a descriptor says them itself).
fn property_name(name: String, easy: bool) -> String {
    match name.to_ascii_lowercase().as_str() {
        "truststore" => "javax.net.ssl.trustStore",
        "truststore_type" => "javax.net.ssl.trustStoreType",
        "truststore_password" => "javax.net.ssl.trustStorePassword",
        "ssl_server_dn_match" => "oracle.net.ssl_server_dn_match",
        "ssl_server_cert_dn" if easy => "oracle.net.ssl_server_cert_dn",
        "wallet_location" if easy => "oracle.net.wallet_location",
        _ => return name,
    }
    .to_owned()
}

/// A descriptor and the `?name=value&...` properties after its closing parenthesis (`ojdbc17` reads them there; the
/// parentheses of the descriptor itself may hold `?` and `&` in values). An unbalanced descriptor is left whole.
fn split_descriptor(rest: &str) -> (&str, &str) {
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let (d, tail) = rest.split_at(i + 1);
                    return (d, tail.trim_start().strip_prefix('?').unwrap_or(""));
                }
            }
            _ => {}
        }
    }
    (rest, "")
}

fn parse_address(target: &str) -> Address {
    if target.starts_with('(') {
        return Address::Descriptor(target.to_owned());
    }
    let (tcps, body) = match target.strip_prefix("tcps://") {
        Some(b) => (true, b),
        None => (false, target.strip_prefix("tcp://").unwrap_or(target)),
    };
    let body = body.strip_prefix("//").unwrap_or(body);
    let explicit = target.starts_with("//") || target.contains("://");
    let (server, service) = match body.split_once('/') {
        Some((s, svc)) => (s, Some(svc.to_owned()).filter(|s| !s.is_empty())),
        None => (body, None),
    };
    // `host:port:SID` has two colons and no `//`.
    if !explicit && service.is_none() && server.matches(':').count() == 2 {
        let mut it = server.splitn(3, ':');
        let (host, port, sid) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        return Address::Sid {
            host: host.to_owned(),
            port: port.to_owned(),
            sid: sid.to_owned(),
        };
    }
    let (host, port) = match server.rsplit_once(':') {
        Some((h, p)) if !server.ends_with(']') => (h.to_owned(), p.to_owned()),
        _ => (server.to_owned(), "1521".to_owned()),
    };
    Address::Easy {
        tcps,
        host: host.trim_matches(|c| c == '[' || c == ']').to_owned(),
        port,
        service,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_forms() {
        assert_eq!(
            parse_address("//db:1521/FREEPDB1"),
            Address::Easy {
                tcps: false,
                host: "db".into(),
                port: "1521".into(),
                service: Some("FREEPDB1".into())
            }
        );
        assert_eq!(
            parse_address("db:1521:XE"),
            Address::Sid {
                host: "db".into(),
                port: "1521".into(),
                sid: "XE".into()
            }
        );
        assert!(matches!(
            parse_address("tcps://db:2484/svc"),
            Address::Easy { tcps: true, .. }
        ));
    }

    #[test]
    fn a_property_has_a_short_name_and_a_quoted_value() {
        let with = ds(
            r#"jdbc:oracle:thin:@tcps://h/s?SSL_Server_DN_Match=no&ssl_server_cert_dn="CN=a,O=\"b&c\""&truststore=/t&x"#,
        );
        assert_eq!(with.prop("oracle.net.ssl_server_dn_match"), Some("no"));
        assert_eq!(
            with.prop("oracle.net.ssl_server_cert_dn"),
            Some(r#"CN=a,O="b&c""#)
        );
        assert_eq!(with.prop("javax.net.ssl.trustStore"), Some("/t"));
        assert_eq!(with.props.len(), 3);
        let descriptor = ds("jdbc:oracle:thin:@(DESCRIPTION=)?ssl_server_cert_dn=x");
        assert_eq!(descriptor.prop("oracle.net.ssl_server_cert_dn"), None);
    }

    fn ds(url: &str) -> Datasource {
        Datasource::parse(url.to_owned(), "u".into(), "p".into()).unwrap()
    }

    #[test]
    fn descriptor_properties_after_the_closing_paren() {
        let d = "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=h)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=S)))";
        let with = ds(&format!(
            "jdbc:oracle:thin:@{d}?javax.net.ssl.trustStore=/t/ca.p12&javax.net.ssl.trustStoreType=PKCS12"
        ));
        assert_eq!(with.address, Address::Descriptor(d.into()));
        assert_eq!(with.prop("javax.net.ssl.trustStore"), Some("/t/ca.p12"));
        assert_eq!(with.prop("javax.net.ssl.trustStoreType"), Some("PKCS12"));
        let plain = ds(&format!("jdbc:oracle:thin:@{d}"));
        assert_eq!(plain.address, Address::Descriptor(d.into()));
        assert!(plain.props.is_empty());
    }
}
