//! The running server's resolved options, for the run-on-server lambdas that read them: `Configuration
//! .getConfigValue(option).getValue()` and a provider factory's `Config.Scope`, read the way the oracle's property
//! mappers and `MicroProfileConfigProvider` resolve them. The `Config` is installed once when the server starts
//! (`src/commands.rs`, next to [`super::install`]) and only read afterwards.

use std::sync::OnceLock;

use crate::config::Config;

static OPTIONS: OnceLock<Config> = OnceLock::new();

/// Keeps the server's resolved configuration; later calls are ignored (one server per process).
pub fn install(config: &Config) {
    OPTIONS.get_or_init(|| config.clone());
}

/// The installed configuration; an empty one (every option at its default) before [`install`].
pub fn get() -> &'static Config {
    static EMPTY: OnceLock<Config> = OnceLock::new();
    OPTIONS
        .get()
        .unwrap_or_else(|| EMPTY.get_or_init(Config::default))
}

/// `Database.Vendor.POSTGRES` (`quarkus/config-api/.../database/Database.java:182-194`): database kind `postgresql`,
/// alias `postgres`.
fn is_postgres(db: &str) -> bool {
    db == "postgres" || db == "postgresql"
}

/// `Database.getDriver(db, xa)` for PostgreSQL; other vendors are never compared against it here.
fn postgres_driver(xa: bool) -> &'static str {
    if xa {
        "org.postgresql.xa.PGXADataSource"
    } else {
        "org.postgresql.Driver"
    }
}

/// Every vendor's drivers (`Database.java`), `(aliases, xa, non-XA)`, for `db-driver`'s mapping from `db`.
const DRIVERS: &[(&[&str], &str, &str)] = &[
    (
        &["dev-file", "dev-mem", "h2"],
        "org.h2.jdbcx.JdbcDataSource",
        "org.h2.Driver",
    ),
    (
        &["mysql"],
        "com.mysql.cj.jdbc.MysqlXADataSource",
        "com.mysql.cj.jdbc.Driver",
    ),
    (
        &["mariadb"],
        "org.mariadb.jdbc.MariaDbDataSource",
        "org.mariadb.jdbc.Driver",
    ),
    (
        &["postgres", "postgresql"],
        "org.postgresql.xa.PGXADataSource",
        "org.postgresql.Driver",
    ),
    (
        &["mssql"],
        "com.microsoft.sqlserver.jdbc.SQLServerXADataSource",
        "com.microsoft.sqlserver.jdbc.SQLServerDriver",
    ),
    (
        &["oracle"],
        "oracle.jdbc.xa.client.OracleXADataSource",
        "oracle.jdbc.driver.OracleDriver",
    ),
    (
        &["tidb"],
        "com.mysql.cj.jdbc.MysqlXADataSource",
        "com.mysql.cj.jdbc.Driver",
    ),
];

/// `db`: `dev-file` by default (option default and the `dev` profile alike).
pub fn db(config: &Config) -> String {
    config.value("db").unwrap_or_else(|| "dev-file".into())
}

/// `db-driver`: the configured value, else mapped from `db` (`DatabasePropertyMappers.getXaOrNonXaDriver`, XA when
/// `transaction-xa-enabled` is true).
pub fn db_driver(config: &Config) -> Option<String> {
    if let Some(d) = config.value("db-driver") {
        return Some(d);
    }
    let db = db(config);
    let xa = config.flag("transaction-xa-enabled");
    DRIVERS
        .iter()
        .find(|(aliases, _, _)| aliases.contains(&db.as_str()))
        .map(|(_, x, n)| (if xa { *x } else { *n }).to_owned())
}

/// `db-postgres-target-server-type` (`DatabasePropertyMappers.getPostgresqlTargetServerType`, `:128-148`): `primary`
/// for PostgreSQL with its own driver and a URL that does not name `targetServerType`; otherwise the mapper is
/// disabled and the value null.
pub fn postgres_target_server_type(config: &Config) -> Option<String> {
    let db = db(config);
    if !is_postgres(&db) {
        return None;
    }
    let driver = db_driver(config);
    if driver.as_deref() != Some(postgres_driver(true))
        && driver.as_deref() != Some(postgres_driver(false))
    {
        // A custom JDBC driver (an AWS wrapper, for one).
        return None;
    }
    if crate::storage::postgres::url::jdbc_url(config).contains("targetServerType") {
        return None;
    }
    Some(
        config
            .value("db-postgres-target-server-type")
            .unwrap_or_else(|| "primary".into()),
    )
}

/// `Config.scope(spi, provider).get(property)` (`MicroProfileConfigProvider`): `spi-<spi>--<provider>--<property>`,
/// else its legacy single-dash form; `spi` and `provider` in kebab case.
pub fn scope_get(config: &Config, spi: &str, provider: &str, property: &str) -> Option<String> {
    config
        .value(&format!("spi-{spi}--{provider}--{property}"))
        .or_else(|| config.value(&format!("spi-{spi}-{provider}-{property}")))
}

/// The id of `HttpClientProvider`'s default factory (`getProviderFactory(HttpClientProvider.class)`): the configured
/// `spi-connections-http-client--provider`, else the highest `order()` among supported factories, which is
/// `OTelHttpClientFactory` (`opentelemetry`, order default + 10) when the `opentelemetry` feature is on and
/// `tracing-enabled` is true, otherwise `DefaultHttpClientFactory` (`default`).
pub fn http_client_provider(config: &Config, opentelemetry_feature: bool) -> String {
    if let Some(p) = config
        .value("spi-connections-http-client--provider")
        .or_else(|| config.value("spi-connections-http-client-provider"))
        .filter(|p| !p.is_empty())
    {
        return p;
    }
    if opentelemetry_feature && config.flag("tracing-enabled") {
        "opentelemetry".into()
    } else {
        "default".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(cli: &[(&str, &str)]) -> Config {
        Config {
            cli: cli
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), (*v).to_owned()))
                .collect(),
            ..Config::default()
        }
    }

    #[test]
    fn target_server_type_is_primary_only_for_postgres_with_its_driver() {
        assert_eq!(
            postgres_target_server_type(&config(&[("db", "dev-mem")])),
            None
        );
        assert_eq!(postgres_target_server_type(&config(&[])), None);
        assert_eq!(
            postgres_target_server_type(&config(&[("db", "postgres")])).as_deref(),
            Some("primary")
        );
        let xa = config(&[("db", "postgres"), ("transaction-xa-enabled", "true")]);
        assert_eq!(
            db_driver(&xa).as_deref(),
            Some("org.postgresql.xa.PGXADataSource")
        );
        assert_eq!(postgres_target_server_type(&xa).as_deref(), Some("primary"));
        let custom = config(&[
            ("db", "postgres"),
            ("db-driver", "software.amazon.jdbc.Driver"),
        ]);
        assert_eq!(postgres_target_server_type(&custom), None);
        let in_url = config(&[
            ("db", "postgres"),
            ("db-url", "jdbc:postgresql://h/db?targetServerType=any"),
        ]);
        assert_eq!(postgres_target_server_type(&in_url), None);
        let in_props = config(&[
            ("db", "postgres"),
            ("db-url-properties", "?targetServerType=preferSecondary"),
        ]);
        assert_eq!(postgres_target_server_type(&in_props), None);
        assert_eq!(
            db_driver(&config(&[("db", "dev-mem")])).as_deref(),
            Some("org.h2.Driver")
        );
    }

    #[test]
    fn http_client_scope_and_provider() {
        let c = config(&[
            ("tracing-enabled", "true"),
            (
                "spi-connections-http-client-default-connection-ttl-millis",
                "1",
            ),
            (
                "spi-connections-http-client--default--socket-timeout-millis",
                "2222",
            ),
        ]);
        assert_eq!(
            scope_get(
                &c,
                "connections-http-client",
                "default",
                "connection-ttl-millis"
            )
            .as_deref(),
            Some("1")
        );
        assert_eq!(
            scope_get(
                &c,
                "connections-http-client",
                "default",
                "socket-timeout-millis"
            )
            .as_deref(),
            Some("2222")
        );
        assert_eq!(
            scope_get(
                &c,
                "connections-http-client",
                "default",
                "max-pooled-per-route"
            ),
            None
        );
        assert_eq!(http_client_provider(&c, true), "opentelemetry");
        assert_eq!(http_client_provider(&c, false), "default");
        assert_eq!(http_client_provider(&config(&[]), true), "default");
        let pinned = config(&[
            ("tracing-enabled", "true"),
            ("spi-connections-http-client--provider", "default"),
        ]);
        assert_eq!(http_client_provider(&pinned, true), "default");
    }
}
