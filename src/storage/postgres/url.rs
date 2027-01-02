//! Where and as whom keyclaw connects: the PostgreSQL JDBC URL Keycloak builds from the `db-*` options
//! (`quarkus/config-api/src/main/java/org/keycloak/config/database/Database.java:182-191`), parsed the way pgjdbc's
//! `Driver.parseURL` reads it, and turned into a tokio-postgres configuration.

use crate::config::Config;

/// One server address from the URL's host list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub name: String,
    pub port: u16,
}

/// What a JDBC URL plus Keycloak's datasource options say about the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datasource {
    pub url: String,
    pub hosts: Vec<Host>,
    pub database: String,
    pub user: String,
    pub password: Option<String>,
    /// `db-schema`: Liquibase's and Hibernate's default schema; `None` means the connection's current schema.
    pub schema: Option<String>,
    pub application_name: Option<String>,
    pub connect_timeout_secs: Option<u64>,
    /// pgjdbc's `SslMode`: `sslmode` when given, else `verify-full` with `ssl` (empty or `true`), else `prefer`.
    pub ssl_mode: String,
    /// `sslrootcert`: the trust anchors of `verify-ca` and `verify-full`; `None` is pgjdbc's default,
    /// `<user.home>/.postgresql/root.crt`.
    pub ssl_root_cert: Option<String>,
    /// `sslcert`: the client certificate; `None` is pgjdbc's default, `<user.home>/.postgresql/postgresql.crt`, and
    /// an empty value sends none.
    pub ssl_cert: Option<String>,
    /// `sslkey`: the client key (DER PKCS#8, plain or encrypted); `None` is `<user.home>/.postgresql/postgresql.pk8`.
    pub ssl_key: Option<String>,
    /// `sslpassword`: the password of an encrypted `sslkey`.
    pub ssl_password: Option<String>,
    /// `sslfactory`: the class pgjdbc builds its TLS sockets with; `None` is `LibPQFactory`.
    pub ssl_factory: Option<String>,
    /// `sslfactoryarg`: the argument of `SingleCertValidatingFactory` (`file:`, `classpath:`, `env:`, `sys:` or an inline PEM
    /// certificate).
    pub ssl_factory_arg: Option<String>,
    /// `sslhostnameverifier`: the class `verify-full` checks the host name with; `None` is `PgjdbcHostnameVerifier`.
    pub ssl_hostname_verifier: Option<String>,
    /// `sslpasswordcallback`: the class `LibPQFactory` asks for a key's password.
    pub ssl_password_callback: Option<String>,
    /// `sslnegotiation=direct` (exactly that value; anything else is pgjdbc's `postgres`): TLS from the first byte,
    /// without PostgreSQL's SSLRequest.
    pub ssl_direct: bool,
    /// The `db-pool-*` options, which size Agroal's pool (`DatabasePropertyMappers.java:84-102`).
    pub pool: PoolSizes,
}

/// The `db-pool-*` options as Quarkus hands them to Agroal (`quarkus.datasource.jdbc.initial-size`, `min-size`,
/// `max-size`, `max-lifetime`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSizes {
    /// `db-pool-initial-size`: connections opened when the pool starts; unset is none.
    pub initial: usize,
    /// `db-pool-min-size`: connections the pool keeps once it has them; unset is 0.
    pub min: usize,
    /// `db-pool-max-size`, default 100 (`DatabaseOptions.DB_POOL_MAX_SIZE`).
    pub max: usize,
    /// `db-pool-max-lifetime`: a connection older than this is closed when it comes back; unset (PostgreSQL's
    /// `transformPoolMaxLifetime` gives `""`) is no limit.
    pub max_lifetime: Option<std::time::Duration>,
}

impl Default for PoolSizes {
    fn default() -> PoolSizes {
        PoolSizes {
            initial: 0,
            min: 0,
            max: 100,
            max_lifetime: None,
        }
    }
}

impl PoolSizes {
    /// The options from `config`; an unparsable value (rejected by the option validation before a start) is the
    /// default.
    pub fn from_config(config: &Config) -> PoolSizes {
        let size = |option: &str| {
            config
                .value(option)
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        let default = PoolSizes::default();
        PoolSizes {
            initial: size("db-pool-initial-size").unwrap_or(default.initial),
            min: size("db-pool-min-size").unwrap_or(default.min),
            max: size("db-pool-max-size").unwrap_or(default.max),
            max_lifetime: config
                .value("db-pool-max-lifetime")
                .filter(|v| !v.trim().is_empty())
                .and_then(|v| crate::config::parse_duration(v.trim()))
                .filter(|ms| *ms > 0)
                .map(|ms| std::time::Duration::from_millis(ms as u64)),
        }
    }
}

/// `jdbc:postgresql://${kc.db-url-host:localhost}:${kc.db-url-port:5432}/${kc.db-url-database:keycloak}${kc.db-url-properties:}`
/// unless `db-url` is set.
pub fn jdbc_url(config: &Config) -> String {
    if let Some(url) = config.value("db-url").filter(|u| !u.is_empty()) {
        return url;
    }
    format!(
        "jdbc:postgresql://{}:{}/{}{}",
        config
            .value("db-url-host")
            .unwrap_or_else(|| "localhost".into()),
        config.value("db-url-port").unwrap_or_else(|| "5432".into()),
        config
            .value("db-url-database")
            .unwrap_or_else(|| "keycloak".into()),
        config.value("db-url-properties").unwrap_or_default()
    )
}

/// The user pgjdbc falls back to without `user`: the JVM's `user.name` (`keycloak` in the image).
fn default_user() -> String {
    std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "keycloak".into())
}

impl Datasource {
    pub fn from_config(config: &Config) -> Result<Datasource, String> {
        let url = jdbc_url(config);
        let mut ds = parse(&url)?;
        // Quarkus hands username and password to the driver as properties; the URL's own parameters win.
        if !ds.user_from_url
            && let Some(u) = config.value("db-username")
        {
            ds.inner.user = u;
        }
        if !ds.password_from_url
            && let Some(p) = config.value("db-password")
        {
            ds.inner.password = Some(p);
        }
        ds.inner.schema = config
            .value("db-schema")
            .filter(|s| !s.is_empty())
            .map(schema_name);
        ds.inner.pool = PoolSizes::from_config(config);
        Ok(ds.inner)
    }

    pub fn tokio_config(&self) -> tokio_postgres::Config {
        let mut c = tokio_postgres::Config::new();
        for h in &self.hosts {
            c.host(&h.name);
            c.port(h.port);
        }
        c.dbname(&self.database);
        c.user(&self.user);
        if let Some(p) = &self.password {
            c.password(p);
        }
        if let Some(a) = &self.application_name {
            c.application_name(a);
        }
        if let Some(t) = self.connect_timeout_secs.filter(|t| *t > 0) {
            c.connect_timeout(std::time::Duration::from_secs(t));
        }
        // pgjdbc's `allow` tries without TLS first; an invalid mode reaches the TLS connector, which refuses it.
        // `prefer` with direct negotiation starts TLS as `require` does (pgjdbc's `MakeSSL.convert` before any
        // answer of the server); its second attempt without TLS is the pool's (`super::pool`).
        c.ssl_mode(match self.ssl_mode.as_str() {
            "disable" | "allow" => tokio_postgres::config::SslMode::Disable,
            "prefer" if !self.ssl_direct => tokio_postgres::config::SslMode::Prefer,
            _ => tokio_postgres::config::SslMode::Require,
        });
        if self.ssl_direct {
            c.ssl_negotiation(tokio_postgres::config::SslNegotiation::Direct);
        }
        c
    }

    /// The schema prefix for qualified names (`schema.`), empty for the connection's current schema.
    pub fn qualifier(&self) -> String {
        match &self.schema {
            Some(s) => format!("{}.", quote_identifier(s)),
            None => String::new(),
        }
    }
}

/// The schema `db-schema` names. Keycloak writes the name unquoted, so PostgreSQL folds its case; one with a dash is
/// quoted (Liquibase's `PRESERVE_SCHEMA_CASE`, which Keycloak sets for it) and keeps it.
fn schema_name(option: String) -> String {
    if option.contains('-') {
        option
    } else {
        option.to_ascii_lowercase()
    }
}

/// Lower-case identifiers stay bare, as Liquibase and Hibernate write them; anything else is quoted.
pub fn quote_identifier(name: &str) -> String {
    let bare = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if bare {
        name.to_owned()
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
}

struct Parsed {
    inner: Datasource,
    user_from_url: bool,
    password_from_url: bool,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or(())
                {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// pgjdbc's `SslMode` values, matched ignoring case.
pub const SSL_MODES: [&str; 6] = [
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

/// pgjdbc's URL grammar: `jdbc:postgresql:[//host[:port][,host[:port]...]/]database[?k=v[&k=v...]]`.
fn parse(url: &str) -> Result<Parsed, String> {
    let rest = url
        .strip_prefix("jdbc:postgresql:")
        .ok_or_else(|| format!("No suitable driver found for {url}"))?;
    let (location, query) = match rest.split_once('?') {
        Some((l, q)) => (l, q),
        None => (rest, ""),
    };
    let mut hosts = Vec::new();
    let database;
    if let Some(after) = location.strip_prefix("//") {
        let (host_list, db) = after
            .split_once('/')
            .ok_or_else(|| format!("No suitable driver found for {url}"))?;
        database = percent_decode(db);
        for spec in host_list.split(',') {
            let (name, port) = if let Some(v6) = spec.strip_prefix('[') {
                let (addr, tail) = v6
                    .split_once(']')
                    .ok_or_else(|| format!("No suitable driver found for {url}"))?;
                (addr.to_owned(), tail.strip_prefix(':').unwrap_or(""))
            } else {
                match spec.rsplit_once(':') {
                    Some((h, p)) => (h.to_owned(), p),
                    None => (spec.to_owned(), ""),
                }
            };
            let port = if port.is_empty() {
                5432
            } else {
                port.parse()
                    .map_err(|_| format!("No suitable driver found for {url}"))?
            };
            hosts.push(Host {
                name: if name.is_empty() {
                    "localhost".into()
                } else {
                    name
                },
                port,
            });
        }
    } else {
        database = percent_decode(location.trim_start_matches('/'));
        hosts.push(Host {
            name: "localhost".into(),
            port: 5432,
        });
    }
    let mut ds = Datasource {
        url: url.to_owned(),
        hosts,
        database,
        user: default_user(),
        password: None,
        schema: None,
        application_name: None,
        connect_timeout_secs: Some(10),
        ssl_mode: "prefer".into(),
        ssl_root_cert: None,
        ssl_cert: None,
        ssl_key: None,
        ssl_password: None,
        ssl_factory: None,
        ssl_factory_arg: None,
        ssl_hostname_verifier: None,
        ssl_password_callback: None,
        ssl_direct: false,
        pool: PoolSizes::default(),
    };
    let mut user_from_url = false;
    let mut password_from_url = false;
    let mut ssl_mode = None;
    let mut ssl = false;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v);
        match k {
            "user" => {
                ds.user = v;
                user_from_url = true;
            }
            "password" => {
                ds.password = Some(v);
                password_from_url = true;
            }
            "ApplicationName" => ds.application_name = Some(v),
            "connectTimeout" => ds.connect_timeout_secs = v.parse().ok(),
            "sslmode" => ssl_mode = Some(v),
            "ssl" => ssl = v.is_empty() || v.eq_ignore_ascii_case("true"),
            "sslrootcert" => ds.ssl_root_cert = Some(v),
            "sslcert" => ds.ssl_cert = Some(v),
            "sslkey" => ds.ssl_key = Some(v),
            "sslpassword" => ds.ssl_password = Some(v),
            "sslfactory" => ds.ssl_factory = Some(v),
            "sslfactoryarg" => ds.ssl_factory_arg = Some(v),
            "sslhostnameverifier" => ds.ssl_hostname_verifier = Some(v),
            "sslpasswordcallback" => ds.ssl_password_callback = Some(v),
            "sslnegotiation" => ds.ssl_direct = v == "direct",
            _ => {}
        }
    }
    // `SslMode.of`: an explicit `sslmode` wins over `ssl`; an unknown one fails each connection attempt
    // (`super::tls`), so it is kept as given.
    ds.ssl_mode = match ssl_mode {
        Some(mode) => {
            let lower = mode.to_ascii_lowercase();
            if SSL_MODES.contains(&lower.as_str()) {
                lower
            } else {
                mode
            }
        }
        None if ssl => "verify-full".into(),
        None => "prefer".into(),
    };
    if ds.database.is_empty() {
        ds.database = ds.user.clone();
    }
    Ok(Parsed {
        inner: ds,
        user_from_url,
        password_from_url,
    })
}

/// The datasource of a URL alone.
#[cfg(test)]
pub(super) fn of(url: &str) -> Datasource {
    parse(url).unwrap().inner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(url: &str) -> Datasource {
        parse(url).unwrap().inner
    }

    #[test]
    fn host_port_database_and_properties() {
        let ds = p("jdbc:postgresql://db.example:6543/kc?ApplicationName=x&connectTimeout=3");
        assert_eq!(
            ds.hosts,
            vec![Host {
                name: "db.example".into(),
                port: 6543
            }]
        );
        assert_eq!(ds.database, "kc");
        assert_eq!(ds.application_name.as_deref(), Some("x"));
        assert_eq!(ds.connect_timeout_secs, Some(3));
    }

    #[test]
    fn defaults_and_host_lists() {
        let ds = p("jdbc:postgresql://a,b:5433,[::1]:5434/kc");
        let hosts: Vec<(String, u16)> = ds.hosts.into_iter().map(|h| (h.name, h.port)).collect();
        assert_eq!(
            hosts,
            vec![("a".into(), 5432), ("b".into(), 5433), ("::1".into(), 5434)]
        );
        let short = p("jdbc:postgresql:kc");
        assert_eq!(short.hosts[0].name, "localhost");
        assert_eq!(short.database, "kc");
    }

    #[test]
    fn url_credentials_win_and_are_decoded() {
        let parsed = parse("jdbc:postgresql://h/kc?user=a%40b&password=p%26q").unwrap();
        assert!(parsed.user_from_url && parsed.password_from_url);
        assert_eq!(parsed.inner.user, "a@b");
        assert_eq!(parsed.inner.password.as_deref(), Some("p&q"));
    }

    #[test]
    fn ssl_mode_follows_pgjdbc() {
        assert_eq!(p("jdbc:postgresql://h/kc").ssl_mode, "prefer");
        assert_eq!(p("jdbc:postgresql://h/kc?ssl=true").ssl_mode, "verify-full");
        assert_eq!(p("jdbc:postgresql://h/kc?ssl").ssl_mode, "verify-full");
        assert_eq!(p("jdbc:postgresql://h/kc?ssl=false").ssl_mode, "prefer");
        assert_eq!(
            p("jdbc:postgresql://h/kc?sslmode=prefer&ssl=true").ssl_mode,
            "prefer"
        );
        assert_eq!(
            p("jdbc:postgresql://h/kc?ssl=true&sslmode=require").ssl_mode,
            "require"
        );
        let ds = p("jdbc:postgresql://h/kc?sslmode=verify-ca&sslrootcert=%2Fc%2Fca.crt");
        assert_eq!(ds.ssl_root_cert.as_deref(), Some("/c/ca.crt"));
    }

    #[test]
    fn client_certificate_properties_follow_pgjdbc() {
        let ds = p(
            "jdbc:postgresql://h/kc?sslcert=%2Fc%2Fc.crt&sslkey=%2Fc%2Fc.pk8&sslpassword=s%26t\
             &sslfactory=org.postgresql.ssl.NonValidatingFactory&sslnegotiation=direct",
        );
        assert_eq!(ds.ssl_cert.as_deref(), Some("/c/c.crt"));
        assert_eq!(ds.ssl_key.as_deref(), Some("/c/c.pk8"));
        assert_eq!(ds.ssl_password.as_deref(), Some("s&t"));
        assert_eq!(
            ds.ssl_factory.as_deref(),
            Some("org.postgresql.ssl.NonValidatingFactory")
        );
        assert!(ds.ssl_direct);
        let plain = p("jdbc:postgresql://h/kc");
        assert_eq!((plain.ssl_cert, plain.ssl_key), (None, None));
        // `SslNegotiation.of` matches the value exactly.
        assert!(!p("jdbc:postgresql://h/kc?sslnegotiation=DIRECT").ssl_direct);
        assert!(!p("jdbc:postgresql://h/kc?sslnegotiation=postgres").ssl_direct);
    }

    #[test]
    fn other_drivers_are_refused() {
        assert!(parse("jdbc:mysql://h/kc").is_err());
    }

    #[test]
    fn identifiers_are_quoted_only_when_needed() {
        assert_eq!(quote_identifier("kc_schema"), "kc_schema");
        assert_eq!(quote_identifier("my-schema"), "\"my-schema\"");
        assert_eq!(quote_identifier("Upper"), "\"Upper\"");
        // `--db-schema=KEYCLOAK` is the schema `CREATE SCHEMA KEYCLOAK` makes.
        assert_eq!(schema_name("KEYCLOAK".into()), "keycloak");
        assert_eq!(schema_name("Keycloak-T".into()), "Keycloak-T");
    }
}
