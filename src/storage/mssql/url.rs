//! Where and as whom keyclaw connects to SQL Server: the JDBC URL Keycloak builds from the `db-*` options
//! (`quarkus/config-api/.../Database.java:195-206`), `jdbc:sqlserver://host[\instance][:port][;name=value]...`, read for
//! the host, port, `databaseName` and the connection properties the driver (`mssql-jdbc` 13.2.1) takes from it. Property
//! names are case-insensitive, a value may be wrapped in `{}`; `user` and `password` in the URL win over `db-username`
//! and `db-password` as in the other vendors' readers.

use crate::config::Config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Datasource {
    /// The JDBC URL as configured.
    pub url: String,
    pub host: String,
    /// `\instance` of the server part, resolved through the SQL Browser (not supported).
    pub instance: Option<String>,
    /// The port as written (`None` when the URL has none: 1433).
    pub port: Option<String>,
    pub database: Option<String>,
    pub user: String,
    pub password: Option<String>,
    /// The properties after the first `;`, names as written, values unwrapped.
    pub props: Vec<(String, String)>,
}

/// `jdbc:sqlserver://${kc.db-url-host:localhost}:${kc.db-url-port:1433};databaseName=${kc.db-url-database:keycloak}${kc.db-url-properties:}`
/// unless `db-url` is set.
pub(crate) fn jdbc_url(config: &Config) -> String {
    if let Some(url) = config.value("db-url").filter(|u| !u.is_empty()) {
        return url;
    }
    format!(
        "jdbc:sqlserver://{}:{};databaseName={}{}",
        config
            .value("db-url-host")
            .unwrap_or_else(|| "localhost".into()),
        config.value("db-url-port").unwrap_or_else(|| "1433".into()),
        config
            .value("db-url-database")
            .unwrap_or_else(|| "keycloak".into()),
        config.value("db-url-properties").unwrap_or_default()
    )
}

/// `name=value;name={va;lue}` pairs: a braced value runs to its closing `}` and may hold `;`.
fn properties(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (name, after) = match rest.split_once('=') {
            Some((n, a)) if !n.contains(';') => (n, a),
            _ => {
                // `name` with no `=`: skipped up to the next `;`.
                rest = rest.split_once(';').map_or("", |(_, r)| r);
                continue;
            }
        };
        let (value, tail) = if let Some(braced) = after.strip_prefix('{') {
            // The value ends at the first `}` that is not doubled; `}}` is a literal `}`.
            let bytes = braced.as_bytes();
            let mut end = None;
            let mut k = 0;
            while k < bytes.len() {
                if bytes[k] == b'}' {
                    if bytes.get(k + 1) == Some(&b'}') {
                        k += 2;
                        continue;
                    }
                    end = Some(k);
                    break;
                }
                k += 1;
            }
            match end {
                Some(end) => (
                    braced[..end].replace("}}", "}"),
                    braced[end + 1..].trim_start_matches(';'),
                ),
                None => (braced.to_owned(), ""),
            }
        } else {
            match after.split_once(';') {
                Some((v, t)) => (v.to_owned(), t),
                None => (after.to_owned(), ""),
            }
        };
        out.push((name.trim().to_owned(), value));
        rest = tail;
    }
    out
}

impl Datasource {
    pub(crate) fn from_config(config: &Config) -> Result<Datasource, String> {
        Self::parse(
            jdbc_url(config),
            config.value("db-username"),
            config.value("db-password"),
        )
    }

    /// The datasource a JDBC `url` names; `user` and `password` are the `db-username` and `db-password` options,
    /// which the URL's own `user` and `password` properties override.
    pub(crate) fn parse(
        url: String,
        user: Option<String>,
        password: Option<String>,
    ) -> Result<Datasource, String> {
        let rest = url
            .strip_prefix("jdbc:sqlserver://")
            .ok_or_else(|| format!("Unsupported JDBC URL '{url}'"))?;
        let (server, props) = rest.split_once(';').unwrap_or((rest, ""));
        let (name, port) = match server.rsplit_once(':') {
            Some((h, p)) if !server.ends_with(']') => (h, Some(p.to_owned())),
            _ => (server, None),
        };
        let (host, instance) = match name.split_once('\\') {
            Some((h, i)) => (h, Some(i.to_owned())),
            None => (name, None),
        };
        let props = properties(props);
        let get = |wanted: &str| {
            props
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(wanted))
                .map(|(_, v)| v.clone())
        };
        let user = get("user").or(user).unwrap_or_default();
        let password = get("password").or(password);
        Ok(Datasource {
            url: url.clone(),
            host: host.trim_matches(|c| c == '[' || c == ']').to_owned(),
            instance,
            port,
            database: get("databaseName").or_else(|| get("database")),
            user,
            password,
            props,
        })
    }

    /// A connection property of the URL, case-insensitive by name.
    pub(crate) fn prop(&self, name: &str) -> Option<&str> {
        self.props
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::properties;

    #[test]
    fn braced_values_hold_semicolons() {
        let p = properties("databaseName=kc;password={a;b}}c};encrypt=false");
        assert_eq!(
            p,
            vec![
                ("databaseName".to_owned(), "kc".to_owned()),
                ("password".to_owned(), "a;b}c".to_owned()),
                ("encrypt".to_owned(), "false".to_owned()),
            ]
        );
    }
}
