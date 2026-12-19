//! SQL Server in `start`: the connection to the database and the check of
//! `QuarkusJpaConnectionProviderFactory.checkMSSQLIsolationLevel` (`:327-351`) that `postInit` runs against it.
//!
//! an empty database is initialised with the oracle's schema ([`init`]), `validate` and `manual` judge the
//! changelog as `createOrUpdateSchema` does, and `migrateModel` stores the model version; `manual` writes the creation
//! script ([`export`]).
//!
//! an outdated schema is updated ([`upgrade`]: the change sets that have not run, their custom changes and
//! the `MigrateTo*` data migrators).
//!
//! the database is the store ([`store`]): the master realm and the realms the admin API creates are rows
//! of it. Not done yet: the `KEYCLOAK_BOOT` lock (1294) and the rest of 1270's children. A server that cannot be reached, a refused
//! login, an unknown database and a TLS refusal are failures with the driver's lines ([`connect`], the oracle's
//! recordings in `tests/mssql/failures.golden.json`).

pub(crate) mod connect;
pub(crate) mod export;
pub(crate) mod init;
pub(crate) mod pool;
pub(crate) mod store;
pub(crate) mod upgrade;
pub(crate) mod url;

use super::postgres::Failure;
use crate::config::Config;
use crate::logging;
use url::Datasource;

const FACTORY: &str =
    "org.keycloak.quarkus.runtime.storage.database.jpa.QuarkusJpaConnectionProviderFactory";

/// The database this module handles.
pub(crate) fn handles(db: &str) -> bool {
    db == "mssql"
}

/// Whether a store error is SQL Server's unique key refusal: error 2627 (`Violation of UNIQUE KEY constraint ...`,
/// also primary keys) or 2601 (`Cannot insert duplicate key row in object ... with unique index`), which tiberius prints
/// as `Token error: '<message>' on server ... (code: 2627, ...)` (Hibernate's `ConstraintViolationException`, a
/// `ModelDuplicateException` to Keycloak). A deadlock victim (error 1205, `Transaction (Process ID n) was deadlocked
/// on lock resources with another process and has been chosen as the deadlock victim`) counts too: Hibernate raises a
/// `PessimisticLockException` and `PersistenceExceptionConverter` turns it into the same `ModelDuplicateException`,
/// which the realm creation answers 409 `Duplicate resource error` (concurrent `POST /admin/realms` on
/// SQL Server 2022 deadlock on the oracle too, and its victims answer 409).
pub(crate) fn is_unique_violation(message: &str) -> bool {
    message.contains("(code: 1205,")
        || message.contains("was deadlocked on lock resources")
        || message.contains("(code: 2627,")
        || message.contains("(code: 2601,")
        || message.contains("Violation of UNIQUE KEY constraint")
        || message.contains("Violation of PRIMARY KEY constraint")
        || message.contains("Cannot insert duplicate key row")
}

/// `connectionsJpa`'s `databaseDriver`: `SQLServerDatabaseMetaData.getDriverName()` and
/// `getDriverVersion()` of the `mssql-jdbc` 13.2.1 the oracle ships
/// (`tests/mssql/serverinfo.golden.json`).
pub(crate) const DRIVER: &str = "Microsoft JDBC Driver 13.2 for SQL Server 13.2.1.0";

/// `connectionsJpa`'s `databaseProduct`: the product name and `getDatabaseProductVersion`, which mssql-jdbc takes from
/// the login acknowledgement: `ProductVersion` `16.0.4325.4` as `16.00.4325` (minor padded to two digits, the revision
/// dropped; oracle on SQL Server 2022 CU28 answered `Microsoft SQL Server 16.00.4325`). `None` for a text that is not
/// a dotted version.
pub(crate) fn database_product(product_version: &str) -> Option<String> {
    let mut parts = product_version.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let build: u32 = parts.next()?.parse().ok()?;
    Some(format!("Microsoft SQL Server {major}.{minor:02}.{build}"))
}

/// Asks the server for the `databaseProduct` text (`SERVERPROPERTY('ProductVersion')`).
pub(crate) async fn read_database_product(client: &mut connect::Client) -> Option<String> {
    let row = client
        .simple_query("SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(64))")
        .await
        .ok()?
        .into_row()
        .await
        .ok()??;
    database_product(row.get::<&str, _>(0)?)
}

/// The connection properties the driver lists in `getURL()` after the host and port, in its order, for a URL that
/// sets only `databaseName` and `encrypt=false` (the one shape recorded from the oracle;
/// `tests/mssql/serverinfo.golden.json`). `{database}` is `databaseName`'s value.
const METADATA_PROPERTIES: &str = "concatNullYieldsNull=ON;quotedIdentifier=ON;connectRetryInterval=10;connectRetryCount=1;maxResultBuffer=-1;sendTemporalDataTypesAsStringForBulkCopy=true;delayLoadingLobs=true;useFmtOnly=false;vectorTypeSupport=v1;cacheBulkCopyMetadata=false;bulkCopyForBatchInsertAllowEncryptedValueModifications=false;bulkCopyForBatchInsertTableLock=false;bulkCopyForBatchInsertKeepNulls=false;bulkCopyForBatchInsertKeepIdentity=false;bulkCopyForBatchInsertFireTriggers=false;bulkCopyForBatchInsertCheckConstraints=false;bulkCopyForBatchInsertBatchSize=0;useBulkCopyForBatchInsert=false;cancelQueryTimeout=-1;sslProtocol=TLS;calcBigDecimalPrecision=false;useDefaultJaasConfig=false;jaasConfigurationName=SQLJDBCDriver;statementPoolingCacheSize=0;serverPreparedStatementDiscardThreshold=10;enablePrepareOnFirstPreparedStatementCall=false;fips=false;socketTimeout=0;authentication=NotSpecified;authenticationScheme=nativeAuthentication;xopenStates=false;datetimeParameterType=datetime2;sendTimeAsDatetime=true;replication=false;trustStoreType=JKS;trustServerCertificate=false;TransparentNetworkIPResolution=true;iPAddressPreference=IPv4First;serverNameAsACE=false;sendStringParametersAsUnicode=true;selectMethod=direct;responseBuffering=adaptive;queryTimeout=-1;packetSize=8000;multiSubnetFailover=false;loginTimeout=30;lockTimeout=-1;lastUpdateCount=true;useDefaultGSSCredential=false;prepareMethod=prepexec;encrypt=false;disableStatementPooling=true;databaseName={database};columnEncryptionSetting=Disabled;applicationName=Microsoft JDBC Driver for SQL Server;applicationIntent=readwrite;";

/// `connectionsJpa`'s `databaseUrl`: what `DatabaseMetaData.getURL()` reports, the driver's normalised URL: the
/// server part (`host[\instance]:port`, the instance in lower case, the port 1433 when none is given), then every
/// connection property the driver knows in its own fixed order with the URL's value, or its default for a property
/// the URL leaves out (`tests/mssql/serverinfo-urls.golden.json`, recorded from the oracle for the default and
/// `false` `encrypt`, `trustServerCertificate`, `db-url-properties`, a named instance and credentials in the URL).
/// `user` and `password` are not properties of the reported URL. `None` without a database name (not recorded).
/// Not recorded: a property the driver does not know (shown as given or dropped, unknown), values other than the
/// recorded ones normalised by the driver (`encrypt=TRUE`, ...), `encrypt=strict`.
pub(crate) fn metadata_url(ds: &Datasource) -> Option<String> {
    let database = ds.database.as_deref()?;
    let server = match &ds.instance {
        Some(instance) => format!("{}\\{}", ds.host, instance.to_lowercase()),
        None => ds.host.clone(),
    };
    let mut url = format!(
        "jdbc:sqlserver://{server}:{};",
        ds.port.as_deref().unwrap_or("1433")
    );
    for property in METADATA_PROPERTIES.split_terminator(';') {
        let (name, default) = property.split_once('=')?;
        let given = ds
            .props
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str());
        let value = match name {
            "databaseName" => database,
            // The 13.x default is `True`, as the driver writes it.
            "encrypt" => given.unwrap_or("True"),
            _ => given.unwrap_or(default),
        };
        url.push_str(name);
        url.push('=');
        url.push_str(value);
        url.push(';');
    }
    Some(url)
}

/// The `databaseProduct` text of the server `ds` names: opens a connection of its own for the one query.
pub(crate) async fn product_of(ds: &Datasource) -> Option<String> {
    let mut client = connect::open(ds).await.ok()?;
    let product = read_database_product(&mut client).await;
    let _ = client.close().await;
    product
}

/// What `postInit` does against SQL Server before the server serves: open the connection, then the isolation level
/// check, the schema; then the database is the store. `Ok(None)` when the configuration names no
/// database keyclaw can reach this way.
pub(crate) async fn bootstrap(config: &Config) -> Result<Option<store::Store>, Failure> {
    let Ok(ds) = Datasource::from_config(config) else {
        return Ok(None);
    };
    let mut client = connect::open(&ds).await?;
    check_isolation_level(&mut client).await;
    let tag = schema(config, &mut client, &ds).await?;
    let _ = super::RESOURCES_VERSION.set(tag);
    let _ = client.close().await;
    let store = store::Store::open(&ds).await?;
    // the pool of the readiness probe (and of the connections the store will take from it).
    pool::install(&ds, &super::postgres::url::PoolSizes::from_config(config)).await;
    store.release_boot_connection().await;
    Ok(Some(store))
}

/// Liquibase's `MSSQLDatabase.setDefaultSchemaName`: `db-schema` must be the login's own default schema, because SQL
/// Server cannot set one per session (oracle on SQL Server 2022: `--db-schema=kc_schema` as `sa`, whose schema is
/// `dbo`, ends the start with this message). Tables are then reached unqualified, as the login resolves them.
async fn check_default_schema(
    config: &Config,
    client: &mut connect::Client,
) -> Result<(), Failure> {
    let Some(wanted) = config.value("db-schema").filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let login = match client.simple_query("SELECT SCHEMA_NAME()").await {
        Ok(stream) => match stream.into_first_result().await {
            Ok(rows) => rows
                .first()
                .and_then(|r| r.get::<&str, _>(0))
                .map(str::to_owned),
            Err(_) => None,
        },
        Err(_) => None,
    };
    match login {
        Some(login) if login != wanted => Err(Failure(vec![format!(
            "Cannot use default schema name {wanted} on Microsoft SQL Server because the login schema of the current user ({login}) is different and MSSQL does not support setting the default schema per session."
        )])),
        _ => Ok(()),
    }
}

/// `requiresMigration` and the strategy's arm: initialise an empty database, refuse an outdated one, and update an older one
///, and store the model version. Returns the model version's tag.
async fn schema(
    config: &Config,
    client: &mut connect::Client,
    ds: &Datasource,
) -> Result<String, Failure> {
    use crate::storage::postgres::{
        Status, Strategy, initialize_empty, not_initialized, not_up_to_date, strategy,
    };
    let strategy = strategy(config);
    log_operational_info(client, ds).await;
    init::set_schema_option(config.value("db-schema").is_some_and(|s| !s.is_empty()));
    check_default_schema(config, client).await?;
    let latest = init::latest_migration(client).await;
    let requires_migration =
        !matches!(&latest, Some((_, v)) if v == crate::storage::postgres::VERSION);
    crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
        "Validating if database is updated".to_owned()
    });
    if !requires_migration {
        // `requiresMigration` is false: the master changelog is not judged.
        crate::storage::postgres::debug(FACTORY, || "Database is up-to-date".to_owned());
    } else {
        init::log_default_schema(client).await;
    }
    if requires_migration {
        match init::judge(client).await {
            Status::Valid => {
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    format!(
                        "Validation passed. Database is up-to-date for changelog {}",
                        crate::storage::postgres::CHANGELOG
                    )
                });
                crate::storage::postgres::debug(FACTORY, || "Database is up-to-date".to_owned());
            }
            Status::Empty if initialize_empty(config) || strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds).await?;
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                init::log_default_schema(client).await;
                // A node that held the lock before us may have initialised the database in the meantime.
                let run = if init::judge(client).await == Status::Empty {
                    init::initialize(client).await
                } else {
                    Ok(0)
                };
                if let Ok(run) = &run {
                    crate::storage::log_update_summary(*run, 0);
                    init::log_completed();
                }
                let released = lock.release().await;
                let run = run?;
                released?;
            }
            Status::Empty if strategy == Strategy::Manual => {
                return Err(export::export_empty(config, client, ds).await);
            }
            Status::Empty => return Err(not_initialized(strategy)),
            Status::Outdated { .. } if strategy == Strategy::Update => {
                let lock = init::Lock::acquire(ds).await?;
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                init::log_default_schema(client).await;
                // A node that held the lock before us may have updated the database in the meantime.
                let run = if init::judge(client).await == Status::Valid {
                    Ok((0, init::changesets().len()))
                } else {
                    upgrade::update(client).await
                };
                if let Ok((run, previously)) = &run {
                    crate::storage::log_update_summary(*run, *previously);
                    init::log_completed();
                }
                let released = lock.release().await;
                let (_, _) = run?;
                released?;
            }
            Status::Outdated { .. } if strategy == Strategy::Manual => {
                return Err(export::export_outdated(config, client, ds).await);
            }
            Status::Outdated { first_unrun, unrun } => {
                return Err(not_up_to_date(strategy, &first_unrun, unrun));
            }
        }
    }
    // The old suite JAR's example changelog runs after the master one (`QuarkusJpaUpdaterProvider.update`).
    if init::example_enabled() && !init::example_ran(client).await {
        match strategy {
            Strategy::Update => {
                let lock = init::Lock::acquire(ds).await?;
                crate::storage::postgres::debug(crate::storage::postgres::UPDATER, || {
                    "Starting database update".to_owned()
                });
                let run = if init::example_ran(client).await {
                    Ok(())
                } else {
                    init::initialize_example(client).await
                };
                let released = lock.release().await;
                run?;
                released?;
                crate::storage::log_update_summary(
                    crate::storage::postgres::snapshot::example_changesets().len(),
                    0,
                );
            }
            // Keycloak exports the custom changelog too under `manual`: not rendered for SQL Server yet.
            _ => return Err(not_up_to_date(strategy, "", 0)),
        }
    }
    if !requires_migration {
        // `postInit` runs no `initSchema` on a database at the current version: no `migrateModel`, no lock.
        return Ok(latest.map(|(id, _)| id).unwrap_or_default());
    }
    crate::storage::postgres::debug(FACTORY, || "Calling migrateModel".to_owned());
    let lock = init::Lock::acquire(ds).await?;
    let tag = init::migrate_model(client).await;
    lock.release().await?;
    tag
}

/// `QuarkusJpaConnectionProviderFactory.createOperationalInfo`: the driver's `DatabaseMetaData` as a `LinkedHashMap`'s
/// `toString`. Nothing when the URL's shape has no recording ([`metadata_url`]) or the query fails.
async fn log_operational_info(client: &mut connect::Client, ds: &Datasource) {
    if !logging::enabled(logging::Level::Debug, FACTORY) {
        return;
    }
    let (Some(url), Some(product)) = (metadata_url(ds), read_database_product(client).await) else {
        return;
    };
    crate::storage::postgres::debug(FACTORY, || {
        format!(
            "Database info: {{databaseUrl={url}, databaseUser={}, databaseProduct={product}, databaseDriver={DRIVER}}}",
            ds.user
        )
    });
}

/// `checkMSSQLIsolationLevel`: `DBCC USEROPTIONS` row `isolation level`, a WARN when it is not `read committed
/// snapshot`. A failure of either query is Keycloak's `Unable to validate mssql 'isolation level' due to database
/// exception` WARN with the exception; not reproduced beyond the first line.
async fn check_isolation_level(client: &mut connect::Client) {
    match isolation_level(client).await {
        Ok(Some((db, value))) if !value.eq_ignore_ascii_case("read committed snapshot") => {
            logging::log(&logging::Record {
                level: logging::Level::Warn,
                category: FACTORY,
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message: &format!(
                    "mssql 'isolation level' for database '{db}' is set to '{value}'. Keycloak recommends 'read committed snapshot' isolation level to avoid deadlocks under high load. Please adjust the isolation level by executing 'ALTER DATABASE {db} SET READ_COMMITTED_SNAPSHOT ON'."
                ),
            });
        }
        Ok(_) => {}
        Err(e) => {
            logging::log(&logging::Record {
                level: logging::Level::Warn,
                category: FACTORY,
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message: &format!(
                    "Unable to validate mssql 'isolation level' due to database exception: {e}"
                ),
            });
        }
    }
}

async fn isolation_level(
    client: &mut connect::Client,
) -> Result<Option<(String, String)>, tiberius::error::Error> {
    let db: Option<String> = client
        .simple_query("SELECT DB_NAME() as db")
        .await?
        .into_row()
        .await?
        .and_then(|r| r.get::<&str, _>(0).map(str::to_owned));
    let rows = client
        .simple_query("DBCC USEROPTIONS")
        .await?
        .into_first_result()
        .await?;
    for row in rows {
        let option: Option<&str> = row.get(0);
        if option.is_some_and(|o| o.eq_ignore_ascii_case("isolation level")) {
            let value: Option<&str> = row.get(1);
            return Ok(db.zip(value.map(str::to_owned)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod unique_violation_tests {
    use super::{Datasource, database_product, is_unique_violation, metadata_url};

    /// Every shape the oracle started with (`tests/mssql/serverinfo-urls.golden.json`): the driver's URL, with the
    /// recorded host and database name.
    #[test]
    fn metadata_url_is_the_oracles_for_each_recorded_url_shape() {
        let golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/mssql/serverinfo-urls.golden.json"
        ))
        .unwrap();
        let mut compared = 0;
        for (shape, rec) in golden.as_object().unwrap() {
            if rec["status"] != "ok" {
                continue;
            }
            let configured = rec["configured"].as_str().unwrap();
            let url = match configured.strip_prefix("host=") {
                Some(rest) => {
                    let props = rest.split_once(" properties=").unwrap().1;
                    format!("jdbc:sqlserver://localhost:1433;databaseName=kc1343_{shape}{props}")
                }
                None => configured.to_owned(),
            };
            let ds = Datasource::parse(url, Some("sa".into()), Some("x".into())).unwrap();
            assert_eq!(
                metadata_url(&ds).as_deref(),
                rec["info"]["databaseUrl"].as_str(),
                "{shape}"
            );
            compared += 1;
        }
        assert_eq!(compared, 7);
    }

    #[test]
    fn metadata_url_needs_a_database_name() {
        let ds = Datasource::parse("jdbc:sqlserver://h:1433".into(), None, None).unwrap();
        assert_eq!(metadata_url(&ds), None);
    }

    #[test]
    fn product_text_is_the_oracles_from_the_product_version() {
        assert_eq!(
            database_product("16.0.4325.4").as_deref(),
            Some("Microsoft SQL Server 16.00.4325")
        );
        assert_eq!(
            database_product("15.0.2000.5").as_deref(),
            Some("Microsoft SQL Server 15.00.2000")
        );
        assert_eq!(database_product("x"), None);
    }

    #[test]
    fn recognises_errors_2627_and_2601() {
        let key = "Token error: 'Violation of UNIQUE KEY constraint 'UK_B71CJLBENV945RB6GCON438AT'. Cannot insert duplicate key in object 'dbo.CLIENT'. The duplicate key value is (a, b).' on server x executing  on line 1 (code: 2627, state: 1, class: 14)";
        let index = "Token error: 'Cannot insert duplicate key row in object 'dbo.T' with unique index 'I'. The duplicate key value is (1).' on server x executing  on line 1 (code: 2601, state: 1, class: 14)";
        assert!(is_unique_violation(key));
        assert!(is_unique_violation(index));
        let deadlock = "Token error: 'Transaction (Process ID 81) was deadlocked on lock resources with another process and has been chosen as the deadlock victim. Rerun the transaction.' on server x executing  on line 1 (code: 1205, state: 51, class: 13)";
        assert!(is_unique_violation(deadlock));
        assert!(!is_unique_violation(
            "Token error: 'Invalid object name 'X'.' on server x executing  on line 1 (code: 208, state: 1, class: 16)"
        ));
    }
}
