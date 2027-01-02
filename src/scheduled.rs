//! The cluster-aware scheduled tasks Keycloak runs every `scheduled.interval` seconds
//! (`DefaultDatastoreProviderFactory.setupScheduledTasks` and `setupClearExpiredRevokedTokensScheduledTask`, both on
//! the `PostMigrationEvent`): `BasicTimerProvider.schedule(task, interval)` puts each one on the single
//! `java.util.Timer` with the interval as both its delay and its fixed-delay period, and `ScheduledTaskRunner` logs a
//! failure and keeps the schedule.
//!
//! keyclaw runs the tasks of [`TASKS`] in order on one loop: first one interval after start, then one interval
//! after the previous run. One node, so `ClusterAwareScheduledTaskRunner`'s cluster lock always succeeds.
//!
//! Tasks of other tickets join by adding a row to [`TASKS`]. `ClearExpiredUserSessions` is a no-op with persistent sessions; the session expiry task
//! has its own period (`crate::oidc::session::init_expiration`).

use std::future::Future;
use std::pin::Pin;

use crate::config::Config;

/// `Config.scope("scheduled").getLong("interval", 900L)`: `spi-scheduled--interval` (or the legacy
/// `spi-scheduled-interval`), seconds.
pub const DEFAULT_INTERVAL: u64 = 900;

type TaskFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// A `ScheduledTask`: its `getTaskName()` and its `run`.
pub struct Task {
    pub name: &'static str,
    pub run: fn() -> TaskFuture,
}

/// The scheduled tasks, in the order Keycloak schedules them.
pub const TASKS: &[Task] = &[
    // `ClearExpiredEvents`: `EventStoreProvider.clearExpiredEvents()`.
    Task {
        name: "ClearExpiredEvents",
        run: || Box::pin(crate::admin::event_store::clear_expired_events()),
    },
    // `ClearExpiredAdminEvents`: `session.invalidate(JPA_EVENT_STORE)`, `JpaEventStoreProvider.clearExpiredAdminEvents()`.
    Task {
        name: "ClearExpiredAdminEvents",
        run: || Box::pin(crate::admin::event_store::clear_expired_admin_events()),
    },
    // `ClearExpiredClientInitialAccessTokens`: `RealmProvider.removeExpiredClientInitialAccess()`.
    Task {
        name: "ClearExpiredClientInitialAccessTokens",
        run: || Box::pin(crate::admin::client_initial_access::remove_expired()),
    },
    // `ClearExpiredRevokedTokens`: `RevokedTokenPersisterProvider.expireTokens()` (with `persistRevokedTokens`, the
    // default).
    Task {
        name: "ClearExpiredRevokedTokens",
        run: || Box::pin(crate::oidc::verify::expire_persisted_revoked_tokens()),
    },
];

/// `scheduled.interval` in seconds, or the startup error Keycloak fails with. The value goes through SmallRye's
/// trimming `Long` converter (an empty value is the default, anything `Long.valueOf` rejects is `SRCFG00030`), and
/// `BasicTimerProvider.schedule` hands `interval * 1000` to `java.util.Timer.schedule(task, delay, period)` as both
/// the delay and the period, which throws `Negative delay.` before `Non-positive period.`.
pub fn interval(config: &Config) -> Result<u64, String> {
    let Some(raw) = config
        .value("spi-scheduled--interval")
        .or_else(|| config.value("spi-scheduled-interval"))
    else {
        return Ok(DEFAULT_INTERVAL);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(DEFAULT_INTERVAL);
    }
    let seconds = value
        .parse::<i64>()
        .map_err(|_| format!("SRCFG00030: Expected a long value, got \"{value}\""))?;
    match seconds {
        s if s < 0 => Err("Negative delay.".into()),
        0 => Err("Non-positive period.".into()),
        s => Ok(s as u64),
    }
}

/// The `PostMigrationEvent` hooks on a store that persists: the interval checked, the persisted revoked tokens loaded
/// into the node-local store (`InfinispanSingleUseObjectProviderFactory.initialize`), then the timer. Called once the
/// store is installed and awaited before the server serves, so the first request already sees every revoked token.
///
/// An invalid `scheduled.interval` is the startup failure the oracle's `PostMigrationEvent` throws, after the master
/// realm exists; the caller reports it as its other startup failures (`ExecutionExceptionHandler`, exit status 1).
pub async fn init(config: &Config) -> Result<(), String> {
    let period = interval(config)?;
    if let Err(e) = crate::oidc::verify::load_persisted_revoked_tokens().await {
        failed("InfinispanSingleUseObjectProviderFactory", &e);
    }
    log_scheduled(period);
    start(period);
    Ok(())
}

/// [`init`] for the stores that keep nothing between runs (dev-mem and the vendors without a store yet): no persisted
/// revoked tokens to load.
pub fn schedule(config: &Config) -> Result<(), String> {
    let period = interval(config)?;
    log_scheduled(period);
    start(period);
    Ok(())
}

/// The DEBUG records of scheduling each task (`QuarkusPropertiesDistTest.java:194` reads
/// `DEBUG [org.keycloak.timer`): `BasicTimerProvider.schedule`'s `Starting task '%s' with interval '%d'` and
/// `DefaultDatastoreProviderFactory.scheduleTask`'s `Scheduled cluster task %s with interval %s ms`, in the oracle's
/// order. `ClearExpiredUserSessions` is among them: its work is the session expiry task's here
/// (`crate::oidc::session::init_expiration`), but Keycloak schedules it as well.
fn log_scheduled(period: u64) {
    let millis = period.saturating_mul(1000);
    // `setupScheduledTasks` schedules `ClearExpiredUserSessions` right after `ClearExpiredClientInitialAccessTokens`.
    let names = TASKS.iter().flat_map(|t| {
        let sessions = (t.name == "ClearExpiredClientInitialAccessTokens")
            .then_some("ClearExpiredUserSessions");
        std::iter::once(t.name).chain(sessions)
    });
    for name in names {
        crate::logging::log_lazy(
            crate::logging::Level::Debug,
            "org.keycloak.timer.basic.BasicTimerProvider",
            "main",
            1,
            || format!("Starting task '{name}' with interval '{millis}'"),
        );
        crate::logging::log_lazy(
            crate::logging::Level::Debug,
            "org.keycloak.storage.datastore.DefaultDatastoreProviderFactory",
            "main",
            1,
            || format!("Scheduled cluster task {name} with interval {millis} ms"),
        );
    }
}

/// The timer: [`run_all`] one `period` after start, then one `period` after each run. Started once per process.
fn start(period: u64) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(period)).await;
                run_all().await;
            }
        });
    });
}

/// One run of every task; a failing task is logged and the others still run.
pub async fn run_all() {
    for task in TASKS {
        let result = (task.run)().await;
        // What the task threw, as `ScheduledTaskRunner`'s `trace` records it: keyclaw's failures carry a message only.
        let thrown = result
            .as_ref()
            .err()
            .map(|e| crate::tracing_provider::Throwable::new("java.lang.RuntimeException", e));
        crate::tracing_provider::trace_scheduled_task(task.name, thrown.as_ref());
        if let Err(e) = result {
            failed(task.name, &e);
        }
        // `ClearExpiredUserSessions` runs right after it (its work is the session expiry task's here); traced alone.
        if task.name == "ClearExpiredClientInitialAccessTokens" {
            crate::tracing_provider::trace_scheduled_task("ClearExpiredUserSessions", None);
        }
    }
}

/// `ScheduledTaskRunner.run`'s `logger.errorf(t, "Failed to run scheduled task %s", ...)`.
fn failed(task: &str, error: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services.scheduled.ScheduledTaskRunner",
        logger_class: "org.jboss.logging.Logger",
        thread: "Timer-0",
        thread_id: 1,
        message: &format!("Failed to run scheduled task {task}: {error}"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{Table, Tables};
    use serde_json::json;

    /// `InfinispanSingleUseObjectProviderFactory.initialize` runs before the server serves: a token revoked by an
    /// earlier run (or by the oracle on a shared database) is rejected by the very first request.
    #[tokio::test]
    async fn persisted_revoked_tokens_are_loaded_when_init_returns() {
        let now = crate::clock::current_time();
        crate::store::install(crate::store::Backend::Memory(std::sync::Mutex::new(
            Tables(vec![Table {
                name: "revoked_token".into(),
                columns: vec!["id".into(), "expire".into()],
                rows: vec![
                    vec![json!("revoked-before-start"), json!(now + 300)],
                    vec![json!("expired-before-start"), json!(now - 1)],
                ],
            }]),
        )));
        init(&Config::default()).await.unwrap();
        assert!(crate::oidc::verify::is_revoked(
            Some("revoked-before-start"),
            now
        ));
        assert!(!crate::oidc::verify::is_revoked(
            Some("expired-before-start"),
            now
        ));

        // `use_once` beside another node: a mark that node put after this one started is found in the database, one that
        // has expired is replaced, and a mark of this node holds without it.
        let marks = [
            ("used-by-another-node", now + 300),
            ("used-long-ago", now - 1),
        ];
        let writes = marks.map(|(id, expire)| crate::store::Write::Insert {
            table: "revoked_token",
            values: vec![("id", json!(id)), ("expire", json!(expire))],
        });
        crate::store::backend().execute(&writes).await.unwrap();
        for (mark, first) in [
            ("used-by-another-node", false),
            ("used-long-ago", true),
            ("used-long-ago", false),
            ("never-used", true),
            ("never-used", false),
        ] {
            let used = crate::oidc::verify::use_once(mark, now, 300).await;
            assert_eq!(used, Ok(first), "{mark}");
        }
        let rows = crate::store::backend()
            .select("revoked_token", &[("id", json!("used-long-ago"))])
            .await
            .unwrap();
        let expiries: Vec<_> = rows.iter().map(|r| r.value("expire").as_i64()).collect();
        assert_eq!(expiries, [Some(now + 300)]);
    }
}
