//! Where and as whom keyclaw connects to MariaDB or MySQL: the JDBC URL Keycloak builds from the `db-*` options
//! (`quarkus/config-api/.../Database.java:146-180`), read for host, port, database and the `user`/`password`
//! parameters; the driver's other parameters are not interpreted.

use crate::config::Config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Datasource {
    /// `mariadb` or `mysql`, as `Database.Vendor` prints it in the `wait_timeout` warning.
    pub vendor: String,
    /// The JDBC URL as configured: what MySQL Connector/J returns from `getURL()`.
    pub url: String,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: Option<String>,
    /// `db-pool-max-lifetime`, when set.
    pub max_lifetime: Option<std::time::Duration>,
    /// The URL's query: its driver parameters (`sslMode`, `useSSL`), by [`Datasource::param`].
    pub query: String,
}

/// `jdbc:<vendor>://${kc.db-url-host:localhost}:${kc.db-url-port:3306}/${kc.db-url-database:keycloak}${kc.db-url-properties:}`
/// unless `db-url` is set.
pub(crate) fn jdbc_url(config: &Config, vendor: &str) -> String {
    if let Some(url) = config.value("db-url").filter(|u| !u.is_empty()) {
        return url;
    }
    format!(
        "jdbc:{vendor}://{}:{}/{}{}",
        config
            .value("db-url-host")
            .unwrap_or_else(|| "localhost".into()),
        config.value("db-url-port").unwrap_or_else(|| "3306".into()),
        config
            .value("db-url-database")
            .unwrap_or_else(|| "keycloak".into()),
        config.value("db-url-properties").unwrap_or_default()
    )
}

fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

impl Datasource {
    pub(crate) fn from_config(config: &Config, vendor: &str) -> Result<Datasource, String> {
        let url = jdbc_url(config, vendor);
        let rest = url
            .strip_prefix("jdbc:mysql://")
            .or_else(|| url.strip_prefix("jdbc:mariadb://"))
            .ok_or_else(|| format!("Unsupported JDBC URL '{url}'"))?;
        let (location, tail) = rest.split_once('/').unwrap_or((rest, ""));
        let (database, query) = tail.split_once('?').unwrap_or((tail, ""));
        // Only the first host of a list is used.
        let first = location.split(',').next().unwrap_or(location);
        let (host, port) = match first.rsplit_once(':') {
            Some((h, p)) if !first.ends_with(']') => {
                (h, p.parse().map_err(|_| format!("bad port in '{url}'"))?)
            }
            _ => (first, 3306),
        };
        let param = |name: &str| {
            query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| decode(v))
        };
        let user = param("user")
            .or_else(|| config.value("db-username"))
            .unwrap_or_default();
        let password = param("password").or_else(|| config.value("db-password"));
        let max_lifetime = config
            .value("db-pool-max-lifetime")
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| crate::config::parse_duration(v.trim()))
            .map(|ms| std::time::Duration::from_millis(ms.max(0) as u64));
        Ok(Datasource {
            vendor: vendor.to_owned(),
            url: url.clone(),
            host: host.trim_matches(|c| c == '[' || c == ']').to_owned(),
            port,
            database: decode(database),
            user,
            password,
            max_lifetime,
            query: query.to_owned(),
        })
    }

    /// A parameter of the URL's query, case-insensitive by name, as the drivers read them.
    pub(crate) fn param(&self, name: &str) -> Option<String> {
        self.query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| decode(v))
    }

    pub(crate) fn opts(&self) -> mysql_async::Opts {
        mysql_async::OptsBuilder::default()
            .ip_or_hostname(self.host.clone())
            .tcp_port(self.port)
            .user(Some(self.user.clone()))
            .pass(self.password.clone())
            .db_name(Some(self.database.clone()))
            .into()
    }

    /// `db-pool-max-lifetime` in seconds; unset is the vendor default `PT7H50M` (`transformPoolMaxLifetime`).
    pub(crate) fn pool_max_lifetime_secs(&self, _wait_timeout: i64) -> i64 {
        self.max_lifetime
            .map_or(7 * 3600 + 50 * 60, |d| d.as_secs() as i64)
    }

    /// `DatabaseMetaData.getURL()`: Connector/J returns the URL as given; MariaDB Connector/J rebuilds it from the
    /// host and database, with the port only when it is not 3306 and without parameters.
    pub(crate) fn metadata_url(&self) -> String {
        if self.vendor == "mysql" {
            return self.url.clone();
        }
        let port = if self.port == 3306 {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!("jdbc:mariadb://{}{port}/{}", self.host, self.database)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mariadb_metadata_url_drops_the_default_port_and_parameters() {
        let ds = Datasource {
            vendor: "mariadb".into(),
            url: "jdbc:mariadb://h:3306/kc?connectTimeout=5000".into(),
            host: "h".into(),
            port: 3306,
            database: "kc".into(),
            user: "u".into(),
            password: None,
            max_lifetime: None,
            query: "connectTimeout=5000".into(),
        };
        assert_eq!(ds.metadata_url(), "jdbc:mariadb://h/kc");
        assert_eq!(ds.pool_max_lifetime_secs(28800), 28200);
    }

    /// The `--  Against: ` line of the manual-migration export (`export.rs` `against`) for the shapes the oracle was
    /// asked (`tests/mysql/export-headers-<vendor>.golden.jsonl`, `record-export-headers.sh`): `<user>@`
    /// (MySQL: `USER()` as well) and Liquibase's URL, which on MariaDB is host, a port other than 3306 and database
    /// without parameters, `user` or `password` (unlike serverinfo's), and on MySQL the URL as given. So
    /// `metadata_url` is right for the header and the MariaDB `?user=..&password=***` belongs to serverinfo only.
    #[test]
    fn the_export_header_url_equals_the_oracles() {
        for vendor in ["mariadb", "mysql"] {
            let text = std::fs::read_to_string(format!(
                "tests/mysql/export-headers-{vendor}.golden.jsonl"
            ))
            .unwrap();
            let mut n = 0;
            for line in text.lines() {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let port = v["port"].as_str().unwrap();
                let query = v["query"].as_str().unwrap();
                let host = if port == "default" {
                    "127.0.0.1".to_owned()
                } else {
                    format!("127.0.0.1:{port}")
                };
                let ds = Datasource {
                    vendor: vendor.into(),
                    url: format!("jdbc:{vendor}://{host}/kc1346{query}"),
                    host: "127.0.0.1".into(),
                    port: port.parse().unwrap_or(3306),
                    database: "kc1346".into(),
                    user: "test".into(),
                    password: Some("test".into()),
                    max_lifetime: None,
                    query: query.trim_start_matches('?').into(),
                };
                let against = v["against"].as_str().unwrap();
                let url = against.rsplit_once('@').map(|(_, u)| u).unwrap();
                assert_eq!(ds.metadata_url(), url, "{vendor} {}", v["name"]);
                n += 1;
            }
            assert!(n >= 9, "{vendor}: {n}");
        }
    }
}
