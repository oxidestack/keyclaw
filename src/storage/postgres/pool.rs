//! The PostgreSQL connections of keyclaw: as on the oracle, where every connection in
//! `pg_stat_activity` is one of Agroal's, every connection comes from one deadpool-postgres pool sized by the
//! `db-pool-*` options as Quarkus sizes Agroal's ([`super::url::PoolSizes`]): the startup connection and the
//! `DATABASECHANGELOGLOCK` holders ([`super::connect`]), the store's own (`store::StoreClient`: the boot transaction,
//! the read model's reloads, readiness) and each request's. Connections open on demand, with the session settings of
//! [`super::session_config`]; a closed one is dropped when it is taken again, and a new one opened instead.
//!
//! Agroal keeps what it opened until the idle reap, so the connections left after a start are the boot's peak of
//! connections held at once: on a new database the lock, the
//! session inside `migrateModel`, and with `cache=ispn` the two the cache container's start takes then (JGroups'
//! `JDBC_PING2` and the `crt_jgroups` transaction, [`cache_container_start`]).
//!
//! Agroal's behaviour kept here: a request that finds every connection in use waits Quarkus's default
//! `acquisition-timeout` (5 s, Keycloak does not set it) and then fails; `initial-size` connections open when the pool
//! starts and `min-size` stay open; a connection idle for Quarkus's default `idle-removal-interval` (5 min) is closed
//! by the next reap above `min-size`; one older than `db-pool-max-lifetime` is closed instead of reused.

use std::sync::OnceLock;
use std::time::Duration;

use super::url::{Datasource, PoolSizes};
use crate::metrics::Agroal;
use deadpool_postgres::{Hook, HookError, Metrics};
use deadpool_postgres::{
    Manager, ManagerConfig, Object, Pool, PoolError, RecyclingMethod, Runtime, Timeouts,
};

/// Quarkus's default `quarkus.datasource.jdbc.acquisition-timeout`.
const ACQUISITION_TIMEOUT: Duration = Duration::from_secs(5);

/// Quarkus's default `quarkus.datasource.jdbc.idle-removal-interval`: Agroal's reap task runs this often and closes
/// the connections idle for at least as long, keeping `min-size`.
const IDLE_REMOVAL_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the housekeeping looks for connections past `db-pool-max-lifetime` and below `min-size`.
const HOUSEKEEPING_TICK: Duration = Duration::from_secs(1);

/// Agroal's message for a request that waited the acquisition timeout out (`ConnectionPool.java:403`), as Hibernate
/// wraps it.
pub(crate) const ACQUISITION_TIMEOUT_MESSAGE: &str =
    "Unable to acquire JDBC Connection [Sorry, acquisition timeout!] [n/a]";

/// Agroal's `ConnectionPoolMetrics` for the `agroal_*` families (`quarkus.datasource.metrics.enabled`, which
/// `metrics-enabled` turns on): the pool's counts, kept as the pool changes. The gauges (active, available, awaiting)
/// are read off the pool when scraped ([`agroal`]).
mod counters {
    use std::sync::atomic::AtomicU64;

    pub static ACQUIRED: AtomicU64 = AtomicU64::new(0);
    pub static CREATED: AtomicU64 = AtomicU64::new(0);
    pub static DESTROYED: AtomicU64 = AtomicU64::new(0);
    pub static REAPED: AtomicU64 = AtomicU64::new(0);
    pub static MAX_USED: AtomicU64 = AtomicU64::new(0);
    pub static BLOCKING_TOTAL_NANOS: AtomicU64 = AtomicU64::new(0);
    pub static BLOCKING_MAX_NANOS: AtomicU64 = AtomicU64::new(0);
    pub static CREATION_TOTAL_NANOS: AtomicU64 = AtomicU64::new(0);
    pub static CREATION_MAX_NANOS: AtomicU64 = AtomicU64::new(0);
}

fn bump(counter: &std::sync::atomic::AtomicU64, by: u64) {
    counter.fetch_add(by, std::sync::atomic::Ordering::Relaxed);
}

fn read(counter: &std::sync::atomic::AtomicU64) -> u64 {
    counter.load(std::sync::atomic::Ordering::Relaxed)
}

/// The pool's [`Agroal`] values now, or `None` while there is no pool (not yet started).
fn agroal() -> Option<Agroal> {
    let status = POOL.get()?.status();
    let millis = |nanos: u64| nanos as f64 / 1_000_000.0;
    let acquired = read(&counters::ACQUIRED);
    let created = read(&counters::CREATED);
    let blocking_total = millis(read(&counters::BLOCKING_TOTAL_NANOS));
    let creation_total = millis(read(&counters::CREATION_TOTAL_NANOS));
    Some(Agroal {
        active: status.size.saturating_sub(status.available) as u64,
        available: status.available as u64,
        awaiting: status.waiting as u64,
        max_used: read(&counters::MAX_USED),
        acquired,
        created,
        destroyed: read(&counters::DESTROYED),
        reaped: read(&counters::REAPED),
        invalid: closed_found() as u64,
        blocking_total,
        blocking_average: if acquired == 0 {
            0.0
        } else {
            blocking_total / acquired as f64
        },
        blocking_max: millis(read(&counters::BLOCKING_MAX_NANOS)),
        creation_total,
        creation_average: if created == 0 {
            0.0
        } else {
            creation_total / created as f64
        },
        creation_max: millis(read(&counters::CREATION_MAX_NANOS)),
    })
}

/// A connection taken from the pool; it goes back when dropped.
pub(crate) type Connection = Object;

static POOL: OnceLock<Pool> = OnceLock::new();

/// How many idle connections were found closed when taken (and so dropped for a new one): Agroal's `invalidCount`
/// as the readiness check sees it (`management::database`).
static CLOSED_FOUND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// [`CLOSED_FOUND`] now.
pub(crate) fn closed_found() -> usize {
    CLOSED_FOUND.load(std::sync::atomic::Ordering::SeqCst)
}

/// Configures the pool for `ds` with its `db-pool-*` sizes (a `max-size` below 1 as 1); the first datasource wins (a
/// process has one). Opens the `initial-size` and `min-size` connections first, as Agroal's pool start does.
pub(crate) async fn install(ds: &Datasource) {
    let sizes = PoolSizes {
        max: ds.pool.max.max(1),
        ..ds.pool.clone()
    };
    let mut fresh = false;
    let pool = POOL.get_or_init(|| {
        fresh = true;
        let manager = Manager::from_connect(
            super::session_config(ds),
            PgjdbcConnect {
                tls: super::tls::connector(ds),
                ssl_mode: ds.ssl_mode.clone(),
            },
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let builder = Pool::builder(manager)
            .max_size(sizes.max)
            .runtime(Runtime::Tokio1)
            .wait_timeout(Some(ACQUISITION_TIMEOUT));
        let lifetime = sizes.max_lifetime;
        let builder = builder.pre_recycle(Hook::sync_fn(move |client, metrics: &Metrics| {
            if client.is_closed() {
                CLOSED_FOUND.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                bump(&counters::DESTROYED, 1);
                return Err(HookError::message("closed"));
            }
            match lifetime {
                Some(lifetime) if metrics.age() >= lifetime => {
                    bump(&counters::DESTROYED, 1);
                    Err(HookError::message("max lifetime"))
                }
                _ => Ok(()),
            }
        }));
        let builder = builder.post_create(Hook::sync_fn(|_, _| {
            bump(&counters::CREATED, 1);
            Ok(())
        }));
        builder
            .build()
            .expect("a pool with the Tokio runtime builds")
    });
    if fresh {
        crate::metrics::agroal_source(agroal);
        // Before the first connection is taken: a boot step that took one while the fill held them all would open one
        // more than Agroal, whose requests wait for the connections its fill is opening.
        fill(pool, sizes.initial.max(sizes.min)).await;
        tokio::spawn(housekeeping(pool.clone(), sizes));
    }
}

/// How pgjdbc's `ConnectionFactoryImpl.openConnectionImpl` opens a connection: with `prefer`, an attempt the server
/// refuses with SQLState 28000 (a `pg_hba.conf` refusal) is made again without TLS, and with `allow` again with TLS;
/// when the second attempt fails too, the first one's failure is the connection's.
struct PgjdbcConnect {
    tls: super::tls::Connector,
    ssl_mode: String,
}

impl deadpool_postgres::Connect for PgjdbcConnect {
    fn connect(
        &self,
        pg_config: &tokio_postgres::Config,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        (tokio_postgres::Client, tokio::task::JoinHandle<()>),
                        tokio_postgres::Error,
                    >,
                > + Send
                + '_,
        >,
    > {
        let pg_config = pg_config.clone();
        Box::pin(async move {
            let first = self.attempt(&pg_config).await;
            let second_mode = match self.ssl_mode.as_str() {
                "prefer" => tokio_postgres::config::SslMode::Disable,
                "allow" => tokio_postgres::config::SslMode::Require,
                _ => return first,
            };
            match first {
                Err(e)
                    if e.code()
                        == Some(
                            &tokio_postgres::error::SqlState::INVALID_AUTHORIZATION_SPECIFICATION,
                        ) =>
                {
                    let mut second = pg_config.clone();
                    second.ssl_mode(second_mode);
                    self.attempt(&second).await.map_err(|_| e)
                }
                other => other,
            }
        })
    }
}

impl PgjdbcConnect {
    async fn attempt(
        &self,
        pg_config: &tokio_postgres::Config,
    ) -> Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>), tokio_postgres::Error> {
        let started = std::time::Instant::now();
        #[expect(clippy::disallowed_methods, reason = "the one opener")]
        let (client, connection) = pg_config.connect(self.tls.clone()).await?;
        let took = started.elapsed().as_nanos() as u64;
        bump(&counters::CREATION_TOTAL_NANOS, took);
        counters::CREATION_MAX_NANOS.fetch_max(took, std::sync::atomic::Ordering::Relaxed);
        let task = tokio::spawn(async move {
            // pgjdbc and Agroal log nothing when a pooled connection drops; the pool notices on the next use.
            let _ = connection.await;
        });
        Ok((client, task))
    }
}

/// Agroal's housekeeping after the initial fill: on every tick connections past their lifetime closed, idle ones
/// reaped every [`IDLE_REMOVAL_INTERVAL`] down to `min`, and the pool filled back to `min`.
async fn housekeeping(pool: Pool, sizes: PoolSizes) {
    let mut since_reap = Duration::ZERO;
    loop {
        tokio::time::sleep(HOUSEKEEPING_TICK).await;
        if pool.is_closed() {
            return;
        }
        if let Some(lifetime) = sizes.max_lifetime {
            let gone = pool
                .retain(|_, metrics| metrics.age() < lifetime)
                .removed
                .len();
            bump(&counters::DESTROYED, gone as u64);
        }
        since_reap += HOUSEKEEPING_TICK;
        if since_reap >= IDLE_REMOVAL_INTERVAL {
            since_reap = Duration::ZERO;
            let mut removable = pool.status().size.saturating_sub(sizes.min);
            let gone = pool
                .retain(|_, metrics| {
                    if removable > 0 && metrics.last_used() >= IDLE_REMOVAL_INTERVAL {
                        removable -= 1;
                        false
                    } else {
                        true
                    }
                })
                .removed
                .len() as u64;
            bump(&counters::DESTROYED, gone);
            bump(&counters::REAPED, gone);
        }
        fill(&pool, sizes.min).await;
    }
}

/// Opens connections until the pool has `target`: takes connections without waiting, which reuses the idle ones and
/// then creates new ones, and gives them all back. Stops at the first failure (the next tick tries again).
async fn fill(pool: &Pool, target: usize) {
    let now = Timeouts {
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

/// A connection from the pool; `None` when there is none (no PostgreSQL datasource). Waiting longer than the
/// acquisition timeout fails with [`PoolError::Timeout`].
pub(crate) async fn acquire() -> Option<Result<Object, PoolError>> {
    let pool = POOL.get()?;
    let started = std::time::Instant::now();
    let taken = pool.get().await;
    if taken.is_ok() {
        // Agroal counts the acquisitions that succeeded, and the time they blocked for.
        let waited = started.elapsed().as_nanos() as u64;
        bump(&counters::ACQUIRED, 1);
        bump(&counters::BLOCKING_TOTAL_NANOS, waited);
        counters::BLOCKING_MAX_NANOS.fetch_max(waited, std::sync::atomic::Ordering::Relaxed);
        let status = pool.status();
        counters::MAX_USED.fetch_max(
            status.size.saturating_sub(status.available) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    Some(taken)
}

/// [`acquire`] with the failure as Hibernate reports it to a request: Agroal's timeout message, else the error's text.
pub(crate) async fn get() -> Option<Result<Object, String>> {
    Some(acquire().await?.map_err(|e| message(&e)))
}

/// A failure to get a connection as Hibernate words it.
pub(crate) fn message(e: &PoolError) -> String {
    match e {
        PoolError::Timeout(_) => ACQUISITION_TIMEOUT_MESSAGE.to_owned(),
        e => e.to_string(),
    }
}

/// The pool's share in the embedded cache container's first start with `cache=ispn` (the production default): JGroups'
/// `KEYCLOAK_JDBC_PING2` discovery takes a connection (`SELECT/INSERT ... JGROUPS_PING`), and while it holds it the
/// JGroups certificate is read and stored (`SERVER_CONFIG` row `crt_jgroups`) in a transaction of its own, on another
/// (probed: pids 84 and 85). keyclaw runs no JGroups, but takes and returns
/// the same two connections at the same point of the boot, so the pool holds what Agroal's does afterwards and a pool
/// too small for the boot fails it as the oracle's does. Once per process; nothing with `cache=local` or without a
/// pool.
pub(crate) async fn cache_container_start(clustered: bool) -> Result<(), PoolError> {
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !clustered || STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    let Some(ping) = acquire().await else {
        return Ok(());
    };
    let ping = ping?;
    // The certificate's load. A pool without room for it waits the acquisition timeout twice on the oracle before the
    // boot fails (two `HHH000327: Error performing load command` records 5 s apart, `0502/probe/max3.txt`).
    let certificate = match acquire().await {
        Some(Err(PoolError::Timeout(_))) => acquire().await,
        other => other,
    };
    let certificate = certificate.transpose()?;
    // Both held at once, then given back.
    drop((ping, certificate));
    Ok(())
}

#[cfg(test)]
mod tests {
    use deadpool_postgres::Connect;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// What a client sends to a server that answers its request for TLS with `N`, or says nothing to anything else,
    /// and the lines of its failure.
    async fn without_tls(options: &str) -> (Vec<u8>, Option<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut sent = vec![0; 8];
            stream.read_exact(&mut sent).await.unwrap();
            if sent == SSL_REQUEST {
                stream.write_all(b"N").await.unwrap();
            }
            let mut more = vec![0; 1024];
            let read = stream.read(&mut more).await.unwrap_or(0);
            sent.extend(&more[..read]);
            sent
        });
        let ds = super::super::url::of(&format!("jdbc:postgresql://127.0.0.1:{port}/kc{options}"));
        let connect = PgjdbcConnect {
            tls: super::super::tls::connector(&ds),
            ssl_mode: ds.ssl_mode.clone(),
        };
        let mut config = ds.tokio_config();
        config.user("kc-user");
        let error = connect.connect(&config).await.err().unwrap();
        let lines = super::super::tls::failure_lines(&error);
        (server.await.unwrap(), lines)
    }

    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

    #[tokio::test]
    async fn a_server_without_tls_gets_the_login_only_where_the_mode_allows_it() {
        let names_the_user = |sent: &[u8]| sent.windows(7).any(|part| part == b"kc-user");
        for (options, asks) in [
            ("?sslmode=disable", false),
            ("?sslmode=allow", false),
            ("?ssl=false", true),
            ("?sslmode=prefer", true),
            ("", true),
        ] {
            let (sent, _) = without_tls(options).await;
            assert_eq!(sent.starts_with(&SSL_REQUEST), asks, "{options}");
            assert!(names_the_user(&sent), "{options}");
        }
        for options in [
            "?sslmode=require",
            "?sslmode=verify-ca",
            "?sslmode=verify-full",
            "?ssl=true",
            "?ssl",
        ] {
            let (sent, lines) = without_tls(options).await;
            assert_eq!(sent, SSL_REQUEST, "{options}");
            let text = "The server does not support SSL.".to_owned();
            assert_eq!(lines, Some(vec![text]), "{options}");
        }
    }
}
