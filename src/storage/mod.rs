//! Persistence: what the server does with its database before it serves: PostgreSQL and the dev-file
//! store; the other vendors come with their own tickets.

pub mod collation;
pub mod h2;
pub(crate) mod mirror;
pub(crate) mod model_upgrade;
pub mod mssql;
pub mod mysql;
pub mod oracle;
pub mod postgres;
pub mod transaction;

use std::sync::OnceLock;

use crate::config::Config;
use crate::logging;

/// keyclaw's migration target: where Keycloak's Liquibase records (`liquibase.*`) have their counterpart. It is not under `org.keycloak`: on Keycloak Liquibase's records show only under `liquibase:debug`, so
/// `org.keycloak:debug` does not gain records here either. Select it with `--log-level=keyclaw.storage.migration:debug`.
pub(crate) const MIGRATION: &str = "keyclaw.storage.migration";

/// Liquibase's `UPDATE SUMMARY` (`liquibase.util.ShowSummaryUtil`, DEBUG) after an update that ran `run` change sets
/// with `previously_run` already recorded, in the oracle's seven records.
pub(crate) fn log_update_summary(run: usize, previously_run: usize) {
    if !logging::enabled(logging::Level::Debug, MIGRATION) {
        return;
    }
    let row = |label: &str, n: usize| format!("{label:<28}{n:>3}");
    for message in [
        "UPDATE SUMMARY".to_owned(),
        row("Run:", run),
        row("Previously run:", previously_run),
        row("Filtered out:", 0),
        "-".repeat(31),
        row("Total change sets:", run + previously_run),
        "Update summary generated".to_owned(),
    ] {
        logging::log_lazy(logging::Level::Debug, MIGRATION, "main", 1, || message);
    }
}

/// `Version.RESOURCES_VERSION`: the newest `MIGRATION_MODEL.ID`, the theme resource segment (`/resources/<id>/...`).
pub static RESOURCES_VERSION: OnceLock<String> = OnceLock::new();

/// Prepares the configured database as Keycloak's JPA `postInit` does (or the in-memory master realm). On failure of
/// either, prints the lines `ExecutionExceptionHandler` logs and returns the exit status (1).
pub async fn bootstrap(config: &Config) -> Result<(), i32> {
    // `KeycloakApplication.startup`: `Profile.logUnsupportedFeatures` before the session factory (and its database
    // migration) is created. A profile that does not resolve never gets here (the startup checks reject it).
    if let Ok(profile) = crate::realm::features::configure(config) {
        crate::realm::features::log_unsupported_features(&profile);
    }
    // `HostnameV2ProviderFactory.init`, with the other factories' `init`, before the database migration.
    let strict_ignored = config.mapped_value("hostname").is_some()
        && !config
            .value("hostname-strict")
            .map_or(config.profile != "dev", |v| {
                v.trim().eq_ignore_ascii_case("true")
            });
    if strict_ignored {
        logging::info(
            "org.keycloak.url.HostnameV2ProviderFactory",
            "main",
            "If hostname is specified, hostname-strict is effectively ignored",
        );
    }
    x509_lookup_init(config);
    factories_init(config);
    // `InfinispanUserSessionProviderFactory.init` (its WARN for a period below 60 s) runs with the other factories'
    // `init`, before any `postInit` migrates the database; its `postInit` starts the expiration task.
    crate::oidc::session::init_expiration(config);
    match config.value("db").as_deref().unwrap_or("dev-file") {
        "postgres" => {}
        // dev-file: Keycloak's H2 database in `data/h2`; dev-mem: the same schema in
        // `jdbc:h2:mem:keycloakdb`, empty on every run, so `postInit` always creates it.
        "dev-file" | "dev-mem" => {
            let (store, tag) = h2::bootstrap(config).map_err(|h2| fail(config, h2.0))?;
            let _ = RESOURCES_VERSION.set(tag);
            return application_bootstrap(config, true, crate::realm::bootstrap_h2(config, store))
                .await
                .map_err(|postgres::Failure(lines)| fail(config, lines));
        }
        // MariaDB and MySQL: what `postInit` does against the database, then the database is the
        // store. The vendors without a store yet: a fresh master realm in memory.
        db => {
            if mssql::handles(db)
                && let Some(store) = mssql::bootstrap(config)
                    .await
                    .map_err(|postgres::Failure(lines)| fail(config, lines))?
            {
                return application_bootstrap(
                    config,
                    true,
                    crate::realm::bootstrap_database(config, crate::store::Database::MsSql(store)),
                )
                .await
                .map_err(|postgres::Failure(lines)| fail(config, lines));
            }
            if oracle::handles(db)
                && let Some(store) = oracle::bootstrap(config)
                    .await
                    .map_err(|postgres::Failure(lines)| fail(config, lines))?
            {
                return application_bootstrap(
                    config,
                    true,
                    crate::realm::bootstrap_database(config, crate::store::Database::Oracle(store)),
                )
                .await
                .map_err(|postgres::Failure(lines)| fail(config, lines));
            }
            if mysql::handles(db)
                && let Some(store) = mysql::bootstrap(config, db)
                    .await
                    .map_err(|postgres::Failure(lines)| fail(config, lines))?
            {
                return application_bootstrap(
                    config,
                    true,
                    crate::realm::bootstrap_database(config, crate::store::Database::MySql(store)),
                )
                .await
                .map_err(|postgres::Failure(lines)| fail(config, lines));
            }
            return application_bootstrap(config, false, async {
                crate::realm::bootstrap_in_memory(config)
            })
            .await
            .map_err(|message| fail(config, vec![message]));
        }
    }
    match postgres::bootstrap(config).await {
        Ok(tag) => {
            let _ = RESOURCES_VERSION.set(tag);
            Ok(())
        }
        Err(postgres::Failure(lines)) => Err(fail(config, lines)),
    }
}

/// `KeycloakApplication.startup`'s `runJobInTransaction` around `bootstrap()` (master realm, imports, temporary admin):
/// its transaction's records and `bootstrap`'s DEBUG records (`LoggingDistTest.java:68`, `:76`, `:112`
/// read them). `bootstrap()` runs its own job in a second transaction, suspending the startup job's and resuming it at
/// its end (`KeycloakApplication.java:114-163`): both are `Non-HTTP task`s.
///
/// Then, once the job committed, `sessionFactory.publish(new PostMigrationEvent(...))`
/// (`KeycloakApplication.java:93-99`): the `scheduled.interval` cleanup tasks and, on a store that
/// persists, the persisted revoked tokens loaded before the server serves. An invalid interval is a startup failure
/// after the master realm exists. A startup import whose providers could not be built ended the bootstrap early; the
/// start fails, so no event (the event is not part of the job, as the scheduling records show).
pub(crate) async fn application_bootstrap<T, E: From<String>>(
    config: &Config,
    persisted: bool,
    job: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    // The startup job's session starts the cache container when `initSchema`'s did not.
    cluster_health_init(config).map_err(|lines| E::from(lines.join("\nERROR: ")))?;
    let transaction = transaction::begin(transaction::Context::Task, "main");
    let debug = |message: &str| {
        logging::log_lazy(
            logging::Level::Debug,
            "org.keycloak.services.resources.KeycloakApplication",
            "main",
            1,
            || message.to_owned(),
        )
    };
    debug("bootstrap");
    let bootstrap = transaction.suspend_for(transaction::Context::Task);
    // `JtaTransactionManagerLookup`'s current transaction: the job's, active (`Status.STATUS_ACTIVE`).
    debug("bootstrap current transaction? true");
    debug("bootstrap current transaction status? 0");
    let result = job.await;
    // A failed job rolls back both: `runJobInTransaction` rethrows into the startup job's.
    match result {
        Ok(_) => {
            bootstrap.commit();
            transaction.commit();
        }
        Err(_) => {
            bootstrap.rollback();
            transaction.rollback();
        }
    }
    let value = result?;
    if !crate::exportimport::startup_import_failed() {
        if persisted {
            crate::scheduled::init(config).await.map_err(E::from)?;
        } else {
            crate::scheduled::schedule(config).map_err(E::from)?;
        }
        // `UserStorageEventListener` on `PostMigrationEvent`: every realm's user storage sync tasks scheduled.
        crate::user_storage_sync::reschedule_all().await;
    }
    Ok(value)
}

/// The `init` of the `x509cert-lookup` factories that read reverse-proxy headers, with the other factories' `init`:
/// their TRACE records of what they read from `spi-x509cert-lookup--<id>--<key>` (`LoggingDistTest.java:246` reads
/// some `TRACE [org.keycloak`). Upstream inits them in its provider map's order, which is not contract.
fn x509_lookup_init(config: &Config) {
    const HEADERS: &str =
        "org.keycloak.services.x509.AbstractClientCertificateFromHttpHeadersLookupFactory";
    const RFC9440: &str = "org.keycloak.services.x509.Rfc9440ClientCertificateLookupFactory";
    const NGINX: &str = "org.keycloak.services.x509.NginxProxySslClientCertificateLookupFactory";
    let trace = |category: &str, message: String| {
        logging::log_lazy(logging::Level::Trace, category, "main", 1, || message)
    };
    // `MicroProfileScope.getValue`: `spi-x509cert-lookup--<id>--<dash-case key>`, else the legacy single-dash name.
    let get = |id: &str, key: &str| {
        let dash = dash_case(key);
        config
            .value(&format!("spi-x509cert-lookup--{id}--{dash}"))
            .or_else(|| config.value(&format!("spi-x509cert-lookup-{id}-{dash}")))
    };
    let int = |id: &str, key: &str, default: i32| {
        get(id, key)
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(default)
    };
    // SmallRye's boolean converter.
    let boolean =
        |id: &str, key: &str, default: bool| get(id, key).map_or(default, |v| smallrye_bool(&v));
    // `AbstractClientCertificateFromHttpHeadersLookupFactory.init`.
    let headers = |id: &str| {
        trace(
            HEADERS,
            format!(
                "certificateChainLength: '{}'",
                message_format_int(int(id, "certificateChainLength", 1))
            ),
        );
        trace(
            HEADERS,
            format!(
                "sslClientCert:   '{}'",
                get(id, "sslClientCert").unwrap_or_default()
            ),
        );
        match get(id, "sslCertChainPrefix") {
            Some(prefix) => trace(HEADERS, format!("sslCertChainPrefix:  '{prefix}'")),
            None => trace(HEADERS, "sslCertChainPrefix was not configured".into()),
        }
    };
    headers("apache");
    trace(
        RFC9440,
        format!(
            "sslClientCert:   '{}'",
            get("rfc9440", "sslClientCert").unwrap_or_else(|| "Client-Cert".into())
        ),
    );
    trace(
        RFC9440,
        format!(
            "sslCertChain:   '{}'",
            get("rfc9440", "sslCertChain").unwrap_or_else(|| "Client-Cert-Chain".into())
        ),
    );
    trace(
        RFC9440,
        format!(
            "certificateChainLength:   '{}'",
            message_format_int(int("rfc9440", "certificateChainLength", 1))
        ),
    );
    headers("nginx");
    trace(
        NGINX,
        format!(
            "trust-proxy-verification: '{}'",
            boolean("nginx", "trust-proxy-verification", false)
        ),
    );
    trace(
        NGINX,
        format!(
            "cert-is-url-encoded: '{}'",
            boolean("nginx", "cert-is-url-encoded", true)
        ),
    );
    headers("haproxy");
}

/// The DEBUG records of the other factories' `init` that report a setting keyclaw reads from the same
/// `spi-<spi>--<provider>--<property>` options. Upstream inits factories in its provider map's order,
/// which differs between runs and is not contract. A value Keycloak's `Config.Scope.getInt` / `getLong` would reject
/// (the start fails there) prints nothing.
fn factories_init(config: &Config) {
    use crate::providers::server_options::scope_get;
    let debug = |category: &str, message: String| {
        logging::log_lazy(logging::Level::Debug, category, "main", 1, || message)
    };
    let int = |spi: &str, provider: &str, property: &str, default: i64| -> Option<i64> {
        match scope_get(config, spi, provider, property) {
            None => Some(default),
            Some(v) => v.trim().parse::<i64>().ok(),
        }
    };
    let boolean = |spi: &str, provider: &str, property: &str, default: bool| {
        scope_get(config, spi, provider, property).map_or(default, |v| smallrye_bool(&v))
    };
    const LIQUIBASE: &str =
        "org.keycloak.connections.jpa.updater.liquibase.conn.DefaultLiquibaseConnectionProvider";
    // `DefaultLiquibaseConnectionProvider.init` (`QuarkusLiquibaseConnectionProvider`, id `quarkus`), :99-110.
    if let Some(threshold) = int(
        "connections-liquibase",
        "quarkus",
        "index-creation-threshold",
        300_000,
    ) {
        debug(LIQUIBASE, format!("indexCreationThreshold is {threshold}"));
    }
    let db = config.value("db").unwrap_or_else(|| "dev-file".into());
    debug(LIQUIBASE, format!("dbAlias is {db}"));
    // `LiquibaseDBLockProviderFactory.init`, :47-51.
    if let Some(wait) =
        int("dblock", "jpa", "lock-wait-timeout", 900).filter(|w| i32::try_from(*w).is_ok())
    {
        debug(
            "org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProviderFactory",
            format!("Liquibase lock provider configured with lockWaitTime: {wait} seconds"),
        );
    }
    // `DefaultScriptingProviderFactory.init`, :51-54.
    debug(
        "org.keycloak.scripting.DefaultScriptingProviderFactory",
        format!(
            "Enable script engine cache: {}",
            boolean("scripting", "default", "enable-script-engine-cache", true)
        ),
    );
    // `InfinispanStickySessionEncoderProviderFactory.init` / `setShouldAttachRoute`, :63-70.
    debug(
        "org.keycloak.models.sessions.infinispan.InfinispanStickySessionEncoderProviderFactory",
        format!(
            "Should attach route to the sticky session cookie: {}",
            boolean(
                "sticky-session-encoder",
                "infinispan",
                "should-attach-route",
                true
            )
        ),
    );
    // `OIDCWellKnownProviderFactory.init`, :54-61, for itself and for `OAuth2WellKnownProviderFactory`, which extends it:
    // `include-client-scopes` and the `openid-configuration-override` file.
    crate::realm::http::well_known_init(config);
    // `InfinispanPublicKeyStorageProviderFactory.init`, :103-112.
    let min = int(
        "public-key-storage",
        "infinispan",
        "min-time-between-requests",
        10,
    );
    let max = int(
        "public-key-storage",
        "infinispan",
        "max-cache-time",
        24 * 60 * 60,
    );
    if let (Some(min), Some(max)) = (min, max)
        && i32::try_from(min).is_ok()
        && i32::try_from(max).is_ok()
    {
        debug(
            "org.keycloak.keys.infinispan.InfinispanPublicKeyStorageProviderFactory",
            format!("minTimeBetweenRequests is {min} maxCacheTime is {max}"),
        );
    }
}

/// `JdbcPingClusterHealthImpl.inject` (`JdbcPingClusterHealthImpl.java:60-64`) when the embedded cache container
/// starts, on the first session that needs it: with `cache=local` there is no transport, so no cluster health check.
/// keyclaw runs none either; with `cache=ispn` upstream checks JGroups' `JDBC_PING2`, which keyclaw does not
/// have before clustering (M7), and says nothing. Once per process.
///
/// A clustered stack without `KEYCLOAK_JDBC_PING2` (every stack but `jdbc-ping` and `jdbc-ping-udp`) gets
/// `inject`'s WARN that the health cannot be checked (`:66-69`). A stack that cannot make a channel ends
/// the start before (`crate::realm::start_cache_container`), its causes returned.
pub(crate) fn cluster_health_init(config: &Config) -> Result<(), Vec<String>> {
    // The container's start prints its Node name record first.
    crate::realm::start_cache_container(config)?;
    const CATEGORY: &str = "org.keycloak.infinispan.health.impl.JdbcPingClusterHealthImpl";
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if config.value("cache").as_deref() == Some("local") {
            logging::log_lazy(logging::Level::Debug, CATEGORY, "main", 1, || {
                "Cluster health check disabled. Local mode".to_owned()
            })
        } else if crate::config::caches::health_check_unavailable(config) {
            logging::log(&logging::Record {
                level: logging::Level::Warn,
                category: CATEGORY,
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message: "Stack 'jdbc-ping' not used. Unable to check cluster health.",
            });
        }
    });
    Ok(())
}

/// SmallRye's boolean converter: `true`, `1`, `yes`, `y`, `on` (any case) are true, anything else false.
pub(crate) fn smallrye_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "y" | "on"
    )
}

/// `Configuration.toDashCase`: `certificateChainLength` becomes `certificate-chain-length`.
fn dash_case(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for c in key.chars() {
        if c.is_ascii_uppercase() {
            out.push('-');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// An integer as `java.text.MessageFormat` prints it: grouped by thousands with commas.
fn message_format_int(n: i32) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// `ExecutionExceptionHandler`'s report of an exception thrown while the server starts: the mode line, one line per
/// cause, the `--verbose` hint, all on the log (stdout). Returns the exit status (1).
fn fail(config: &Config, lines: Vec<String>) -> i32 {
    let mode = if config.profile == "dev" {
        "development"
    } else {
        "production"
    };
    let mut all = vec![format!("ERROR: Failed to start server in ({mode}) mode")];
    all.extend(lines.into_iter().map(|l| format!("ERROR: {l}")));
    all.push("For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.".into());
    for line in all {
        logging::log(&logging::Record {
            level: logging::Level::Error,
            category: "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: &line,
        });
    }
    1
}
