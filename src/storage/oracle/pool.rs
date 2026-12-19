//! The Oracle connections of keyclaw, as Agroal pools them on the oracle and as `storage::mssql::pool` does
//! for SQL Server: one deadpool pool sized by the `db-pool-*` options ([`PoolSizes`], as on PostgreSQL),
//! connections opened on demand, a request that finds every connection in use waiting Quarkus's default
//! `acquisition-timeout` (5 s) and then failing, a connection past `db-pool-max-lifetime` closed instead of reused,
//! `initial-size` and `min-size` connections opened first. `oracledb` is blocking: each connection is opened and used
//! on a `spawn_blocking` thread.
//!
//! [`healthy`] is the readiness check's probe (`AgroalDataSource.isHealthy(false)`): a connection from the pool that
//! answers a trivial query, within the acquisition timeout.

use std::sync::OnceLock;
use std::time::Duration;

use deadpool::managed::{self, Metrics, RecycleError, RecycleResult};
use oracledb::Connection as Session;

use super::connect;
use super::url::Datasource;
use crate::storage::postgres::url::PoolSizes;

/// Quarkus's default `quarkus.datasource.jdbc.acquisition-timeout`; Keycloak does not set it.
pub(crate) const ACQUISITION_TIMEOUT: Duration = Duration::from_secs(5);

/// How often the housekeeping closes connections past their lifetime and refills the pool to `min-size`.
const HOUSEKEEPING_TICK: Duration = Duration::from_secs(1);

/// A pooled session. The driver is blocking, so a job takes the session out, runs on a blocking thread and puts it back
/// ([`Held::run`]).
pub(crate) struct Held(Option<Session>);

impl Held {
    /// A pooled session around a connection that was opened outside the pool (the store's boot connection).
    pub(crate) fn new(session: Session) -> Held {
        Held(Some(session))
    }

    /// Runs `job` on a blocking thread with the session; the session is dropped (closed) when the job panics.
    pub(crate) async fn run<T: Send + 'static>(
        &mut self,
        job: impl FnOnce(&Session) -> T + Send + 'static,
    ) -> Option<T> {
        let session = self.0.take()?;
        let (session, out) = tokio::task::spawn_blocking(move || {
            let out = job(&session);
            (session, out)
        })
        .await
        .ok()?;
        self.0 = Some(session);
        Some(out)
    }
}

/// Opens connections to one datasource.
pub(crate) struct Manager {
    ds: Datasource,
    lifetime: Option<Duration>,
}

impl managed::Manager for Manager {
    type Type = Held;
    type Error = String;

    async fn create(&self) -> Result<Held, String> {
        let ds = self.ds.clone();
        tokio::task::spawn_blocking(move || connect::open_blocking(&ds))
            .await
            .map_err(|e| e.to_string())?
            .map(|session| Held(Some(session)))
            .map_err(|failure| failure.0.join("\n"))
    }

    /// An idle connection that is past its lifetime, or that the server closed, is dropped for a new one.
    async fn recycle(&self, held: &mut Held, metrics: &Metrics) -> RecycleResult<String> {
        if self.lifetime.is_some_and(|l| metrics.age() >= l) {
            return Err(RecycleError::message("max lifetime"));
        }
        // Idle for a moment only: not worth a round trip. Past that a dead connection (server restarted) is found here.
        if metrics.last_used() >= Duration::from_secs(1) {
            let ping = held.run(|session| session.ping().is_ok());
            match tokio::time::timeout(ACQUISITION_TIMEOUT, ping).await {
                Ok(Some(true)) => {}
                _ => return Err(RecycleError::message("closed")),
            }
        }
        Ok(())
    }
}

pub(crate) type Pool = managed::Pool<Manager>;
pub(crate) type Connection = managed::Object<Manager>;

static POOL: OnceLock<Pool> = OnceLock::new();

/// Builds a pool for `ds` (a `max-size` below 1 as 1); not stored anywhere.
pub(crate) fn build(ds: &Datasource, sizes: &PoolSizes) -> Pool {
    Pool::builder(Manager {
        ds: ds.clone(),
        lifetime: sizes.max_lifetime,
    })
    .max_size(sizes.max.max(1))
    .runtime(deadpool::Runtime::Tokio1)
    .wait_timeout(Some(ACQUISITION_TIMEOUT))
    .build()
    .expect("a pool with the Tokio runtime builds")
}

/// Installs the process's pool for `ds` with its `db-pool-*` sizes and opens the `initial-size` and `min-size`
/// connections; the first datasource wins.
pub(crate) async fn install(ds: &Datasource, sizes: &PoolSizes) {
    let mut fresh = false;
    let pool = POOL.get_or_init(|| {
        fresh = true;
        build(ds, sizes)
    });
    if fresh {
        fill(pool, sizes.initial.max(sizes.min)).await;
        tokio::spawn(housekeeping(pool.clone(), sizes.clone()));
    }
}

/// The installed pool, if an Oracle datasource is in use.
pub(crate) fn installed() -> Option<&'static Pool> {
    POOL.get()
}

/// Opens connections until the pool has `target`, without waiting; stops at the first failure. The connections are
/// opened together, as Agroal's pool fills.
pub(crate) async fn fill(pool: &Pool, target: usize) {
    let now = managed::Timeouts {
        wait: Some(Duration::ZERO),
        ..pool.timeouts()
    };
    let missing = target.saturating_sub(pool.status().size);
    let mut opening = tokio::task::JoinSet::new();
    for _ in 0..missing {
        let (pool, now) = (pool.clone(), now.clone());
        opening.spawn(async move { pool.timeout_get(&now).await.ok() });
    }
    // Held until all are open, so the pool does not reuse one connection for them all.
    let mut held = Vec::new();
    while let Some(connection) = opening.join_next().await {
        held.extend(connection.ok().flatten());
    }
}

async fn housekeeping(pool: Pool, sizes: PoolSizes) {
    loop {
        tokio::time::sleep(HOUSEKEEPING_TICK).await;
        if pool.is_closed() {
            return;
        }
        if let Some(lifetime) = sizes.max_lifetime {
            pool.retain(|_, metrics| metrics.age() < lifetime);
        }
        fill(&pool, sizes.min).await;
    }
}

/// A connection from the pool, as a request takes one; the failure as Hibernate words it.
pub(crate) async fn get(pool: &Pool) -> Result<Connection, String> {
    pool.get().await.map_err(|e| match e {
        managed::PoolError::Timeout(_) => {
            crate::storage::postgres::pool::ACQUISITION_TIMEOUT_MESSAGE.to_owned()
        }
        e => e.to_string(),
    })
}

/// The readiness probe over `pool`: a connection that answers `SELECT 1 FROM dual`, within the acquisition timeout (the
/// whole attempt, connecting included). A connection that fails is dropped from the pool.
pub(crate) async fn probe(pool: &Pool) -> bool {
    let attempt = async {
        let mut connection = pool.get().await.ok()?;
        let ok = connection
            .run(|session| {
                session
                    .query("SELECT 1 FROM dual", &[])
                    .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
                    .is_ok()
            })
            .await
            .unwrap_or(false);
        if !ok {
            let _ = managed::Object::take(connection);
        }
        ok.then_some(())
    };
    matches!(
        tokio::time::timeout(ACQUISITION_TIMEOUT, attempt).await,
        Ok(Some(()))
    )
}

/// The readiness check's answer for the installed pool: `None` without an Oracle datasource.
pub(crate) async fn healthy() -> Option<bool> {
    Some(probe(installed()?).await)
}
