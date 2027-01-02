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
    /// The driver refuses the URL for how its properties are written.
    pub malformed: bool,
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

/// The properties of the URL as the driver reads them (`Util.parseUrl`): `name=value` pairs between `;`, names and values
/// without the spaces around them, a value in braces up to its closing `}` (`}}` stands for one), which may hold `;`. Names
/// are case-insensitive, and of a repeated one the last value counts. `None` for what the driver calls badly formed: a
/// name without `=`, braces that are not closed, and anything between them and the next `;`.
fn properties(text: &str) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find([';', '=']).unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        let name = name.trim();
        let Some(after) = after.strip_prefix('=') else {
            if !name.is_empty() {
                return None;
            }
            rest = after.strip_prefix(';').unwrap_or("");
            continue;
        };
        let (value, tail) = match after.trim_start().strip_prefix('{') {
            Some(braced) => {
                let mut value = String::new();
                let mut chars = braced.char_indices().peekable();
                let end = loop {
                    match chars.next()? {
                        (_, '}') if chars.peek().is_some_and(|(_, c)| *c == '}') => {
                            chars.next();
                            value.push('}');
                        }
                        (at, '}') => break at + 1,
                        (_, c) => value.push(c),
                    }
                };
                let (between, tail) = braced[end..]
                    .split_once(';')
                    .unwrap_or((&braced[end..], ""));
                if !between.trim().is_empty() {
                    return None;
                }
                (value, tail)
            }
            None => {
                let (value, tail) = after.split_once(';').unwrap_or((after, ""));
                (value.trim().to_owned(), tail)
            }
        };
        match out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            Some(pair) => pair.1 = value,
            None => out.push((name.to_owned(), value)),
        }
        rest = tail;
    }
    Some(out)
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
        let (props, malformed) = match properties(props) {
            Some(props) => (props, false),
            None => (Vec::new(), true),
        };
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
            malformed,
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
        let p = properties("databaseName=kc;password={a;b}}c};encrypt=false").unwrap();
        assert_eq!(
            p,
            vec![
                ("databaseName".to_owned(), "kc".to_owned()),
                ("password".to_owned(), "a;b}c".to_owned()),
                ("encrypt".to_owned(), "false".to_owned()),
            ]
        );
    }

    #[test]
    fn a_repeated_name_keeps_its_last_value() {
        let p = properties(";; encrypt = true ;x={};ENCRYPT={ strict } ;y").is_none();
        assert!(p);
        let p = properties(";; encrypt = true ;x={};ENCRYPT={ strict } ;").unwrap();
        let p: Vec<(&str, &str)> = p.iter().map(|(n, v)| (&**n, &**v)).collect();
        assert_eq!(p, [("encrypt", " strict "), ("x", "")]);
    }
}
