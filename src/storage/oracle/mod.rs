//! Oracle in `start`: the connection to the database as `ojdbc17` opens it, through `oracledb`, Oracle's
//! pure-Rust thin client.
//!
//! `QuarkusJpaConnectionProviderFactory.postInit` has no Oracle-specific check at start (only SQL Server has one,
//! `checkMSSQLIsolationLevel`, `:327-351`; verified against 26.5.3 sources, `rg -i oracle` finds nothing else in it): the
//! start-time behaviour is the connection itself and the schema judgement every vendor shares. The latter is taken here as far
//! as telling an empty database from an initialised one: an empty one is refused under `validate` (`Database not
//! initialized, please enable database initialization`).
//!
//! an empty schema is initialised with the oracle's schema ([`init`]), `validate` and `manual` judge the
//! changelog as `createOrUpdateSchema` does, and `migrateModel` stores the model version; `manual` writes the creation
//! script ([`export`]).
//!
//! an outdated schema is updated ([`upgrade`]: the change sets that have not run, the custom changes and the
//! `MigrateTo*` data migrators), and `manual` writes the update script ([`export::export_outdated`]).
//!
//! the database is the store ([`store`]): the master realm and the realms the admin API creates are rows of it.
//! the connections are pooled ([`pool`], `db-pool-*`) and `/health/ready` follows the database.
//! the store's requests take their sessions from the pool, so concurrent requests use several sessions; the boot
//! transaction and the `KEYCLOAK_BOOT` lock keep connections of their own.
//! the boot runs under the `KEYCLOAK_BOOT` lock row and ORA-00001 is answered as Keycloak's conflict. A server that cannot be reached, a refused login,
//! an unknown service and a TLS refusal are failures with the driver's lines ([`connect`], the oracle's recordings in
//! `tests/oracle/failures.golden.json`).

pub(crate) mod connect;
pub(crate) mod export;
pub(crate) mod init;
pub(crate) mod pool;
pub(crate) mod store;
pub(crate) mod upgrade;
pub(crate) mod url;

use super::postgres::Failure;
use crate::config::Config;
use url::Datasource;

/// The database this module handles.
pub(crate) fn handles(db: &str) -> bool {
    db == "oracle"
}

/// Whether a store error is Oracle's unique constraint refusal: `ORA-00001: unique constraint (<SCHEMA>.<CONSTRAINT>) violated`
/// (Hibernate's `ConstraintViolationException`, a `ModelDuplicateException` to Keycloak).
pub(crate) fn is_unique_violation(message: &str) -> bool {
    message.contains("ORA-00001")
}

/// The `databaseDriver` text: `ojdbc17`'s `getDriverName` and `getDriverVersion` (recorded from the oracle).
pub(crate) const DRIVER: &str = "Oracle JDBC driver 23.26.4.0.0";

/// The `databaseProduct` text: the product name `Oracle` and `getDatabaseProductVersion`, the server's `v$version.banner_full`
/// (the banner, a newline, `Version 23.26.4.0.0`; the oracle's answer reads `Oracle Oracle AI Database 26ai Free ...`).
pub(crate) fn database_product(banner_full: &str) -> String {
    format!("Oracle {banner_full}")
}

/// The server's `v$version.banner_full` and `USER` over a connection of its own: `databaseProduct` and `databaseUser` (the
/// driver's `getUserName` is the session user, upper-cased as Oracle names it).
pub(crate) async fn product_of(ds: &Datasource) -> Option<(String, String)> {
    connect::with_connection(ds, |conn| {
        let one = |sql: &str| -> Result<String, oracledb::Error> {
            let mut rows = conn.query(sql, &[])?;
            match rows.next() {
                Some(row) => row?.get::<String>(0),
                None => Ok(String::new()),
            }
        };
        let banner = one("SELECT banner_full FROM v$version")?;
        let user = one("SELECT USER FROM dual")?;
        Ok((database_product(&banner), user))
    })
    .await
    .ok()
}

/// What `postInit` does against Oracle before the server serves: open the connection, judge the schema and initialise
/// it, store the model version; then the database is the store. `Ok(None)` when the configuration names no
/// database keyclaw can reach this way.
pub(crate) async fn bootstrap(config: &Config) -> Result<Option<store::Store>, Failure> {
    use crate::storage::postgres::{initialize_empty, strategy};
    let ds = Datasource::from_config(config).map_err(|url| {
        Failure(vec![
            "Failed to obtain JDBC connection".to_owned(),
            format!("Driver does not support the provided URL: {url}"),
        ])
    })?;
    let (strategy, initialize_empty) = (strategy(config), initialize_empty(config));
    let file = crate::storage::postgres::export::update_file(config);
    let tag = connect::blocking(&ds.clone(), {
        let ds = ds.clone();
        move |conn| schema(&file, conn, &ds, strategy, initialize_empty)
    })
    .await?;
    let _ = super::RESOURCES_VERSION.set(tag);
    let store = store::Store::open(&ds).await?;
    // the pool of the readiness probe and of the store's requests.
    pool::install(
        &ds,
        &crate::storage::postgres::url::PoolSizes::from_config(config),
    )
    .await;
    Ok(Some(store))
}

/// `requiresMigration` and the strategy's arm: initialise an empty schema, update an outdated one, and store
/// the model version. Returns the model version's tag.
fn schema(
    file: &std::path::Path,
    conn: &oracledb::Connection,
    ds: &Datasource,
    strategy: crate::storage::postgres::Strategy,
    initialize_empty: bool,
) -> Result<String, Failure> {
    use crate::storage::postgres::{Status, Strategy, debug, not_initialized, not_up_to_date};
    let latest = init::latest_migration(conn);
    let requires_migration =
        !matches!(&latest, Some((_, v)) if v == crate::storage::postgres::VERSION);
    if requires_migration {
        debug(crate::storage::postgres::UPDATER, || {
            "Validating if database is updated".to_owned()
        });
        match init::judge(conn) {
            Status::Valid => {}
            Status::Empty if initialize_empty || strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds, conn)?;
                debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                // A node that held the lock before us may have initialised the schema in the meantime.
                let run = if init::judge(conn) == Status::Empty {
                    init::initialize(conn, &init::schema_of(ds))
                } else {
                    Ok(0)
                };
                let released = lock.release();
                let run = run?;
                released?;
                crate::storage::log_update_summary(run, 0);
                init::log_completed();
            }
            Status::Empty if strategy == Strategy::Manual => {
                return Err(export::export_empty(file, conn, ds));
            }
            Status::Empty => return Err(not_initialized(strategy)),
            Status::Outdated { .. } if strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds, conn)?;
                debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                // A node that held the lock before us may have updated the database in the meantime.
                let run = if init::judge(conn) == Status::Valid {
                    Ok((0, init::changesets().len()))
                } else {
                    upgrade::update(conn, &init::schema_of(ds))
                };
                let released = lock.release();
                let (run, previously) = run?;
                released?;
                crate::storage::log_update_summary(run, previously);
                init::log_completed();
            }
            Status::Outdated { .. } if strategy == Strategy::Manual => {
                return Err(export::export_outdated(file, conn, ds));
            }
            Status::Outdated { first_unrun, unrun } => {
                return Err(not_up_to_date(strategy, &first_unrun, unrun));
            }
        }
    }
    let lock = init::Lock::acquire(ds, conn)?;
    let tag = init::migrate_model(conn);
    lock.release()?;
    tag
}

#[cfg(test)]
mod unique_violation_tests {
    use super::is_unique_violation;

    #[test]
    fn recognises_ora_00001() {
        assert!(is_unique_violation(
            "ORA-00001: unique constraint (KC.UK_B71CJLBENV945RB6GCON438AT) violated on table KC.CLIENT columns (REALM_ID, CLIENT_ID)"
        ));
        assert!(!is_unique_violation(
            "ORA-00942: table or view does not exist"
        ));
    }

    #[test]
    fn product_and_driver_are_the_recorded_ones() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/oracle/serverinfo.golden.json"))
                .unwrap();
        let info = &golden["providers"]["quarkus"]["operationalInfo"];
        let banner = "Oracle AI Database 26ai Free Release 23.26.4.0.0 - Develop, Learn, and Run for Free\nVersion 23.26.4.0.0";
        assert_eq!(
            super::database_product(banner),
            info["databaseProduct"].as_str().unwrap()
        );
        assert_eq!(super::DRIVER, info["databaseDriver"].as_str().unwrap());
    }
}
