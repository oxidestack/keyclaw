//! MariaDB and MySQL in `start`: the part of `QuarkusJpaConnectionProviderFactory.postInit` that
//! keyclaw carries out for these vendors without a store of its own yet.
//!
//! - `checkMySQLWaitTimeout` (`:303-325`): a WARN when `db-pool-max-lifetime` is not below the server's `wait_timeout`.
//! - `createOrUpdateSchema`'s `MANUAL` arm on an empty database with `initialize-empty=false` (`:250-258`): Liquibase's
//!   creation script goes to `migration-export` and the start fails with `Database not initialized, please
//!   initialize database with <file>` ([`export`]).
//!
//! - an empty database is initialised with the oracle's schema ([`init`]), `validate` and `manual` judge
//!   the changelog as `createOrUpdateSchema` does, and `migrateModel` stores the model version.
//!
//! - an outdated schema (a Keycloak 26.x database) is updated by running the change sets that have not run
//!   ([`init::update`]) and its data by the model migrators after 26.0.0 ([`init`]'s `migrate_data`); `manual` writes
//!   the incremental script ([`export`]).
//!
//! Not done: initialising any other state, a model older than 26.0.0, and serving realms from the database (the
//! server then runs on the in-memory master realm, as for the other vendors without a store). A server that cannot be
//! reached is a failure with the driver's message, and so are a refused login, an unknown database and a bad `sslMode`
//! ([`connect`]).

pub(crate) mod connect;
pub(crate) mod export;
pub(crate) mod init;
pub(crate) mod mariadb_url;
pub(crate) mod pool;
pub(crate) mod store;
pub(crate) mod url;

use mysql_async::prelude::Queryable;

use super::postgres::Failure;
use crate::config::Config;
use crate::logging;
use url::Datasource;

const FACTORY: &str =
    "org.keycloak.quarkus.runtime.storage.database.jpa.QuarkusJpaConnectionProviderFactory";

/// The databases this module handles: `mariadb` and `mysql` (`tidb` speaks MySQL's protocol but has its own
/// Liquibase dialect, and is not covered).
pub(crate) fn handles(db: &str) -> bool {
    matches!(db, "mariadb" | "mysql")
}

/// Whether a store error is MariaDB's or MySQL's unique key refusal: errno 1062 `ER_DUP_ENTRY`, which `mysql_async`
/// prints as `ERROR 1062 (23000): Duplicate entry '<value>' for key '<index>'` (Hibernate's
/// `ConstraintViolationException`, a `ModelDuplicateException` to Keycloak).
pub(crate) fn is_unique_violation(message: &str) -> bool {
    message.contains("ERROR 1062 (23000)") || message.contains("Duplicate entry '")
}

/// `connectionsJpa`'s `databaseDriver` on MariaDB (`DatabaseMetaData.getDriverName` + `getDriverVersion` of the
/// Connector/J the oracle image ships; recorded on 26.5.3, `tests/mysql/serverinfo-mariadb.golden.json`).
pub(crate) const DRIVER_MARIADB: &str = "MariaDB Connector/J 3.5.6";
/// The same on MySQL (`mysql-connector-j-8.3.0`; `tests/mysql/serverinfo-mysql.golden.json`).
pub(crate) const DRIVER_MYSQL: &str = "MySQL Connector/J mysql-connector-j-8.3.0 (Revision: 805f872a57875f311cb82487efcfb070411a3fa0)";

/// `connectionsJpa`'s `databaseDriver` for `vendor`.
pub(crate) fn driver(vendor: &str) -> &'static str {
    if vendor == "mysql" {
        DRIVER_MYSQL
    } else {
        DRIVER_MARIADB
    }
}

/// `connectionsJpa`'s `databaseProduct`: the product name and `getDatabaseProductVersion`, the server's `VERSION()`
/// (`MariaDB 11.8.9-MariaDB-ubu2404`, `MySQL 8.4.13`).
pub(crate) fn database_product(vendor: &str, version: &str) -> String {
    let name = if vendor == "mysql" {
        "MySQL"
    } else {
        "MariaDB"
    };
    format!("{name} {}", version.trim())
}

/// MariaDB Connector/J's `getURL()` as the oracle answers it: Keycloak hands the driver the user and password as
/// properties, so the URL lists `user=<user>&password=***` (the password only when one is set), then the URL's own
/// parameters. Two parameter names are recorded (`useSsl` listed before `connectTimeout`, whatever their order in the
/// URL); others follow in the URL's order. MySQL's Connector/J returns the URL as given.
pub(crate) fn metadata_url(ds: &Datasource) -> String {
    if ds.vendor == "mysql" {
        return ds.url.clone();
    }
    if let Some(url) = mariadb_url::metadata_url(&ds.url, &ds.user, ds.password.is_some()) {
        return url;
    }
    let base = ds.metadata_url();
    let mut params = vec![format!("user={}", ds.user)];
    if ds.password.is_some() {
        params.push("password=***".to_owned());
    }
    const LISTED_FIRST: [&str; 2] = ["useSsl", "connectTimeout"];
    let own: Vec<&str> = ds.query.split('&').filter(|kv| !kv.is_empty()).collect();
    let name = |kv: &str| {
        kv.split_once('=')
            .map_or(kv.to_owned(), |(k, _)| k.to_owned())
    };
    for first in LISTED_FIRST {
        params.extend(
            own.iter()
                .filter(|kv| name(kv).eq_ignore_ascii_case(first))
                .map(|kv| (*kv).to_owned()),
        );
    }
    params.extend(
        own.iter()
            .filter(|kv| {
                !LISTED_FIRST
                    .iter()
                    .any(|f| name(kv).eq_ignore_ascii_case(f))
            })
            .map(|kv| (*kv).to_owned()),
    );
    format!("{base}?{}", params.join("&"))
}

/// The server's `VERSION()` and `USER()` over a connection of its own: `databaseProduct`, and MySQL's `databaseUser`
/// (Connector/J's `getUserName` is `USER()`, `test@127.0.0.1`; MariaDB's is the configured user).
pub(crate) async fn product_of(ds: &Datasource) -> Option<(String, String)> {
    let mut conn = mysql_async::Conn::new(ds.opts()).await.ok()?;
    let version: Option<String> = conn.query_first("SELECT VERSION()").await.ok()?;
    let user: Option<String> = conn.query_first("SELECT USER()").await.ok()?;
    let _ = conn.disconnect().await;
    Some((database_product(&ds.vendor, &version?), user?))
}

/// What `postInit` does against `db` (`mariadb` or `mysql`) before the server serves: the `wait_timeout` check, then
/// `createOrUpdateSchema` (`QuarkusJpaConnectionProviderFactory.java:240-275`) and `migrateModel`.
/// Then the store the server serves from ([`store::Store`]), with the model version as
/// `RESOURCES_VERSION`; `None` when the configuration names no database keyclaw can reach this way.
pub(crate) async fn bootstrap(config: &Config, db: &str) -> Result<Option<store::Store>, Failure> {
    let ds = match Datasource::from_config(config, db) {
        Ok(ds) => ds,
        Err(_) => return Ok(None),
    };
    let mut conn = connect::open(&ds).await?;
    check_wait_timeout(&mut conn, &ds).await;
    let result = schema(config, &mut conn, &ds).await;
    let _ = conn.disconnect().await;
    let tag = result?;
    let _ = super::RESOURCES_VERSION.set(tag);
    let store = store::Store::open(&ds).await?;
    // the pool of the readiness probe and of the connections the store takes from it, sized by the
    // `db-pool-*` options (`transformPoolMaxLifetime`'s default when no lifetime is set).
    let mut sizes = crate::storage::postgres::url::PoolSizes::from_config(config);
    sizes.max_lifetime = Some(std::time::Duration::from_secs(
        ds.pool_max_lifetime_secs(0).max(0) as u64,
    ));
    pool::install(&ds, &sizes).await;
    store.release_boot().await;
    Ok(Some(store))
}

/// `requiresMigration` and the strategy's arm: initialise an empty database, refuse an outdated one, and store the
/// model version. Serving from the database is not done: the server then runs on the
/// in-memory master realm.
async fn schema(
    config: &Config,
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Result<String, Failure> {
    use crate::storage::postgres::{Status, Strategy, initialize_empty, not_up_to_date, strategy};
    let strategy = strategy(config);
    let latest = init::latest_migration(conn).await;
    let requires_migration =
        !matches!(&latest, Some((_, v)) if v == crate::storage::postgres::VERSION);
    if requires_migration {
        crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
            "Validating if database is updated".to_owned()
        });
        match init::judge(conn, &ds.vendor).await {
            Status::Valid => {}
            Status::Empty if initialize_empty(config) || strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds).await?;
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                // A node that held the lock before us may have initialised the database in the meantime.
                let run = if init::judge(conn, &ds.vendor).await == Status::Empty {
                    init::initialize(conn, ds).await
                } else {
                    Ok(0)
                };
                let released = lock.release().await;
                let run = run?;
                released?;
                crate::storage::log_update_summary(run, 0);
                init::log_completed();
            }
            Status::Empty if strategy == Strategy::Manual => {
                return Err(export::export_empty(config, conn, ds).await);
            }
            Status::Empty => return Err(crate::storage::postgres::not_initialized(strategy)),
            Status::Outdated { .. } if strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds).await?;
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                // A node that held the lock before us may have updated the database in the meantime.
                let run = if init::judge(conn, &ds.vendor).await == Status::Valid {
                    Ok((0, init::changesets(&ds.vendor).len()))
                } else {
                    init::update(conn, ds).await
                };
                let released = lock.release().await;
                let (run, previously) = run?;
                released?;
                crate::storage::log_update_summary(run, previously);
                init::log_completed();
            }
            Status::Outdated { .. } if strategy == Strategy::Manual => {
                return Err(export::export_outdated(config, conn, ds).await);
            }
            Status::Outdated { first_unrun, unrun } => {
                return Err(not_up_to_date(strategy, &first_unrun, unrun));
            }
        }
    }
    let lock = init::Lock::acquire(ds).await?;
    let tag = init::migrate_model(conn).await;
    lock.release().await?;
    tag
}

/// `checkMySQLWaitTimeout`: `SHOW VARIABLES LIKE 'wait_timeout'`, compared with the pool's `max-lifetime`.
async fn check_wait_timeout(conn: &mut mysql_async::Conn, ds: &Datasource) {
    let row: Result<Option<(String, String)>, _> =
        conn.query_first("SHOW VARIABLES LIKE 'wait_timeout'").await;
    let Ok(Some((_, value))) = row else {
        return;
    };
    let Ok(wait_timeout) = value.trim().parse::<i64>() else {
        return;
    };
    let lifetime = ds.pool_max_lifetime_secs(wait_timeout);
    if lifetime >= wait_timeout {
        let vendor = &ds.vendor;
        logging::log(&logging::Record {
            level: logging::Level::Warn,
            category: FACTORY,
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: &format!(
                "{vendor} 'wait_timeout={wait_timeout}' is less than or equal to the configured 'db-pool-max-lifetime' duration. This can cause 'No operations allowed after connection closed' exceptions, which can impact Keycloak operations. To avoid such issues, set 'db-pool-max-lifetime' to a duration smaller than '{wait_timeout}' seconds."
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn errno_1062_is_a_unique_violation() {
        let dup = "ERROR 1062 (23000): Duplicate entry 'a-b' for key 'UK_CLIENT'";
        assert!(super::is_unique_violation(dup));
        assert!(!super::is_unique_violation(
            "ERROR 1048 (23000): Column 'NAME' cannot be null"
        ));
    }

    fn ds(vendor: &str, url: &str, query: &str, password: Option<&str>) -> super::Datasource {
        super::Datasource {
            vendor: vendor.into(),
            url: url.into(),
            host: "localhost".into(),
            port: 3306,
            database: "oracle1254".into(),
            user: "test".into(),
            password: password.map(Into::into),
            max_lifetime: None,
            query: query.into(),
        }
    }

    #[test]
    fn product_and_driver_are_the_oracles() {
        let golden = |v: &str| -> serde_json::Value {
            let text =
                std::fs::read_to_string(format!("tests/mysql/serverinfo-{v}.golden.json")).unwrap();
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["providers"]["quarkus"]["operationalInfo"].clone()
        };
        let (m, y) = (golden("mariadb"), golden("mysql"));
        assert_eq!(
            super::database_product("mariadb", "11.8.9-MariaDB-ubu2404"),
            m["databaseProduct"]
        );
        assert_eq!(
            super::database_product("mysql", "8.4.13"),
            y["databaseProduct"]
        );
        assert_eq!(super::driver("mariadb"), m["databaseDriver"]);
        assert_eq!(super::driver("mysql"), y["databaseDriver"]);
    }

    #[test]
    fn metadata_url_is_the_recorded_one() {
        let golden = |f: &str| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(format!("tests/mysql/{f}")).unwrap())
                .unwrap()
        };
        let m = golden("serverinfo-mariadb.golden.json");
        let url = &m["providers"]["quarkus"]["operationalInfo"]["databaseUrl"];
        let plain = ds(
            "mariadb",
            "jdbc:mariadb://localhost:3306/oracle1254",
            "",
            Some("test"),
        );
        assert_eq!(super::metadata_url(&plain), url.as_str().unwrap());
        let p = golden("serverinfo-mariadb-params.golden.json");
        let with = ds(
            "mariadb",
            "jdbc:mariadb://localhost:3306/oracle1254?connectTimeout=5000&useSsl=false",
            "connectTimeout=5000&useSsl=false",
            Some("test"),
        );
        assert_eq!(
            super::metadata_url(&with),
            p["databaseUrl"].as_str().unwrap()
        );
        let y = golden("serverinfo-mysql.golden.json");
        let my = ds(
            "mysql",
            "jdbc:mysql://localhost:3306/oracle1254",
            "",
            Some("test"),
        );
        assert_eq!(
            super::metadata_url(&my),
            y["providers"]["quarkus"]["operationalInfo"]["databaseUrl"]
                .as_str()
                .unwrap()
        );
    }

    /// Every shape the oracle (26.5.3) answered on a stand for `databaseUrl` (
    /// `tests/mysql/serverinfo-shapes-<vendor>.golden.jsonl`, recorded by `record-serverinfo-shapes.sh`): non-default
    /// port, URL parameters and their order. A shape the oracle would not start with is recorded as failed and skipped.
    #[test]
    fn metadata_url_equals_every_shape_the_oracle_answered() {
        for vendor in ["mariadb", "mysql"] {
            let text = std::fs::read_to_string(format!(
                "tests/mysql/serverinfo-shapes-{vendor}.golden.jsonl"
            ))
            .unwrap();
            let mut n = 0;
            for line in text.lines() {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let Some(want) = v["info"]["databaseUrl"].as_str() else {
                    continue;
                };
                let port = v["port"].as_str().unwrap();
                let host = if port == "default" {
                    "127.0.0.1".to_owned()
                } else {
                    format!("127.0.0.1:{port}")
                };
                let query = v["query"].as_str().unwrap();
                let url = format!("jdbc:{vendor}://{host}/kc1346{query}");
                let d = ds(vendor, &url, query.trim_start_matches('?'), Some("test"));
                let sort = |u: &str| {
                    if vendor == "mariadb" {
                        super::mariadb_url::sorted_unknown(u)
                    } else {
                        u.to_owned()
                    }
                };
                assert_eq!(
                    sort(&super::metadata_url(&d)),
                    sort(want),
                    "{vendor} {}",
                    v["name"]
                );
                n += 1;
            }
            assert!(n >= 8, "{vendor}: {n} shapes");
        }
    }
}
