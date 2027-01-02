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
        let (target, props) = if rest.trim_start().starts_with('(') {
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

    /// A connection property of the URL, by exact name; of a repeated one the last value counts.
    pub(crate) fn prop(&self, name: &str) -> Option<&str> {
        self.props
            .iter()
            .rev()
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

/// The `name=value` pairs between `&`, without the spaces around names and values. A value may hold either character in
/// double quotes, and `\\` and `\"` stand for the character (`EZConnectResolver.parseExtendedProperties`).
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
        .map(|(name, value)| (name.trim().to_owned(), value.map(|v| v.trim().to_owned())))
        .filter_map(|(name, value)| {
            // A trust store without a name is one that cannot be read.
            let store = property_name(name.clone(), true) == "javax.net.ssl.trustStore";
            Some((
                name,
                if store {
                    value.unwrap_or_default()
                } else {
                    value?
                },
            ))
        })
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
/// parentheses of the descriptor itself may hold `?` and `&` in values). An unbalanced descriptor is left whole, and so is
/// one with anything else behind it ([`text_after`]).
fn split_descriptor(rest: &str) -> (&str, &str) {
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let (d, tail) = rest.split_at(i + 1);
                    return match tail.trim_start().strip_prefix('?') {
                        Some(options) => (d, options),
                        None if tail.trim().is_empty() => (d, ""),
                        None => (rest, ""),
                    };
                }
            }
            _ => {}
        }
    }
    (rest, "")
}

/// What stands behind the closing parenthesis of a descriptor, where the driver takes nothing but `?` and the options.
pub(super) fn text_after(descriptor: &str) -> Option<&str> {
    let mut depth = 0usize;
    let end = descriptor.char_indices().find_map(|(i, c)| {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        (c == ')' && depth == 0).then_some(i + 1)
    })?;
    Some(descriptor[end..].trim()).filter(|text| !text.is_empty())
}

fn parse_address(target: &str) -> Address {
    let target = target.trim_start();
    if target.starts_with('(') {
        return Address::Descriptor(target.to_owned());
    }
    // The protocol in any letter case; the driver also takes it without the slashes.
    let protocol = |name: &str| {
        let (given, body) = target.split_once(':')?;
        let host = body.starts_with("//") || body.starts_with(|c: char| c.is_alphabetic());
        (given.eq_ignore_ascii_case(name) && host).then_some(body)
    };
    let (tcps, body) = match protocol("tcps") {
        Some(body) => (true, body),
        None => (false, protocol("tcp").unwrap_or(target)),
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
        for address in [
            "tcps://db:2484/svc",
            "TCPS://db:2484/svc",
            " tcps://db:2484/svc",
            "tcps:db:2484/svc",
        ] {
            assert_eq!(
                parse_address(address),
                Address::Easy {
                    tcps: true,
                    host: "db".into(),
                    port: "2484".into(),
                    service: Some("svc".into())
                },
                "{address}"
            );
        }
        // A host of that name.
        assert!(matches!(
            parse_address("tcps:2484/svc"),
            Address::Easy { tcps: false, host, .. } if host == "tcps"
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
