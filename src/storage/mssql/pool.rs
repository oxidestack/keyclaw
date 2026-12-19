//! The SQL Server connections of keyclaw, as Agroal pools them on the oracle: one deadpool pool sized by
//! the `db-pool-*` options ([`PoolSizes`], as on PostgreSQL), connections opened on demand, a request that finds every
//! connection in use waiting Quarkus's default `acquisition-timeout` (5 s) and then failing, a connection past
//! `db-pool-max-lifetime` closed instead of reused, `initial-size` and `min-size` connections opened first.
//!
//! [`healthy`] is the readiness check's probe (`AgroalDataSource.isHealthy(false)`): a connection from the pool that
//! answers a trivial query, within the acquisition timeout.

use std::sync::OnceLock;
use std::time::Duration;

use deadpool::managed::{self, Metrics, RecycleError, RecycleResult};

use super::connect::{self, Client};
use super::url::Datasource;
use crate::storage::postgres::url::PoolSizes;

/// Quarkus's default `quarkus.datasource.jdbc.acquisition-timeout`; Keycloak does not set it.
pub(crate) const ACQUISITION_TIMEOUT: Duration = Duration::from_secs(5);

/// The connections the oracle's boot leaves in Agroal's pool when the options ask for fewer: observed, a new database
/// with `db-pool-max-size=4` and the default sizes shows 2 sessions once started
/// (`tests/mssql/pool_sizes.golden.json`; the boot's two concurrent users of the pool, the `KEYCLOAK_BOOT`
/// lock and the boot transaction, are the likely cause, not established). Here both run beside the pool, so the pool
/// is filled to this many.
const BOOT_PEAK: usize = 2;

/// How often the housekeeping closes connections past their lifetime and refills the pool to `min-size`.
const HOUSEKEEPING_TICK: Duration = Duration::from_secs(1);

/// Opens connections to one datasource.
pub(crate) struct Manager {
    ds: Datasource,
    lifetime: Option<Duration>,
}

impl managed::Manager for Manager {
    type Type = Client;
    type Error = String;

    async fn create(&self) -> Result<Client, String> {
        connect::open(&self.ds)
            .await
            .map_err(|failure| failure.0.join("\n"))
    }

    /// An idle connection that is past its lifetime, or that the server closed, is dropped for a new one.
    async fn recycle(&self, client: &mut Client, metrics: &Metrics) -> RecycleResult<String> {
        if self.lifetime.is_some_and(|l| metrics.age() >= l) {
            return Err(RecycleError::message("max lifetime"));
        }
        // Idle for a moment only: not worth a round trip. Past that a dead connection (server restarted) is found here.
        if metrics.last_used() >= Duration::from_secs(1) {
            let probe = async { client.simple_query("SELECT 1").await?.into_results().await };
            match tokio::time::timeout(ACQUISITION_TIMEOUT, probe).await {
                Ok(Ok(_)) => {}
                _ => return Err(RecycleError::message("closed")),
            }
        }
        Ok(())
    }
}

pub(crate) type Pool = managed::Pool<Manager>;
#[allow(dead_code)] // for the store's requests, once it takes its connections from the pool (1295's file)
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
        fill(
            pool,
            sizes
                .initial
                .max(sizes.min)
                .max(BOOT_PEAK.min(sizes.max.max(1))),
        )
        .await;
        tokio::spawn(housekeeping(pool.clone(), sizes.clone()));
    }
}

/// The installed pool, if a SQL Server datasource is in use.
pub(crate) fn installed() -> Option<&'static Pool> {
    POOL.get()
}

/// Opens connections until the pool has `target`, without waiting; stops at the first failure.
pub(crate) async fn fill(pool: &Pool, target: usize) {
    let now = managed::Timeouts {
        wait: Some(Duration::ZERO),
        ..pool.timeouts()
    };
    let mut held = Vec::new();
    while pool.status().size < target {
        match pool.timeout_get(&now).await {
            Ok(connection) => held.push(connection),
            Err(_) => break,
        }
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

/// The readiness probe over `pool`: a connection that answers `SELECT 1`, within the acquisition timeout (the whole
/// attempt, connecting included). A connection that fails is dropped from the pool.
pub(crate) async fn probe(pool: &Pool) -> bool {
    let attempt = async {
        let mut connection = pool.get().await.ok()?;
        let ok = async {
            connection
                .simple_query("SELECT 1")
                .await?
                .into_results()
                .await
        }
        .await
        .is_ok();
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

/// The readiness check's answer for the installed pool: `None` without a SQL Server datasource.
pub(crate) async fn healthy() -> Option<bool> {
    Some(probe(installed()?).await)
}
