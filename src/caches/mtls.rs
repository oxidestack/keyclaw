//! Mutual TLS of the cluster's connections (`cache-embedded-mtls-enabled`, on by default). The certificate is the one
//! every node reads from `SERVER_CONFIG` (`DatabaseJGroupsCertificateProvider`), made by the first node and replaced by
//! the view's coordinator before it expires (`CertificateReloadManager`), or the operator's key and trust stores
//! (`stores`).
//!
//! Keycloak's coordinator also tells the others to read a new certificate, through Infinispan's cluster executor, which
//! keyclaw does not answer. A node here reads it at every view, and when a handshake is refused, as Keycloak's trust
//! manager does.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jgroups::transport::BoxFuture;
use jgroups::transport::tcp::socket::{
    Accepting, Connection, Listener, SocketFactory, SocketOptions,
};
use jgroups::transport::tcp::tls::{TlsConfig, TlsSockets, rustls};
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, sleep_until};

use super::certificate::{self, Material};
use super::stores::{self, Store, StoreSockets};
use crate::config::Config;
use crate::logging::{self, Level, Record};
use crate::storage::postgres::{driver_message, pool};

const ROW: &str = "crt_jgroups";
const MANAGER: &str = "org.keycloak.jgroups.certificates.CertificateReloadManager";

const DAY: Duration = Duration::from_secs(86_400);

/// `DatabaseJGroupsCertificateProvider.STARTUP_RETRIES` and its pause.
const ATTEMPTS: u32 = 5;
const PAUSE: Duration = Duration::from_millis(500);

/// How often the row is read until the first view (`CertificateReloadManager.BOOT_PERIOD`).
const BOOT: Duration = Duration::from_millis(500);

/// `CertificateReloadManager.RETRY_WAIT_TIME`.
const RETRY: Duration = Duration::from_secs(60);

/// The longest pause between rotations that leave the certificate due.
const STALLED_PAUSE: Duration = Duration::from_secs(3600);

/// The least time between two readings that refused handshakes ask for: anyone who reaches the port can make one.
const REFUSED_PAUSE: Duration = Duration::from_secs(1);

/// What a view tells the node: whether it coordinates. `None` before the first.
pub(super) type Coordinator = Option<bool>;

/// The channel's TLS, until it is started.
pub(super) enum Mtls {
    Database(Box<Database>),
    Stores(Arc<StoreSockets>),
}

/// What keeps the certificate current while the channel runs.
pub(super) struct Manager {
    task: AbortHandle,
    /// Whether this is `CertificateReloadManager`, which the database's certificate alone has.
    announced: bool,
}

/// `None` with `cache-embedded-mtls-enabled=false`.
pub(super) async fn open(config: &Config, qualifier: &str) -> Result<Option<Mtls>, Vec<String>> {
    let option = |name| config.mapped_value(name).filter(|v| !v.is_empty());
    let enabled =
        option("cache-embedded-mtls-enabled").is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
    if !enabled {
        return Ok(None);
    }
    let key_file = option("cache-embedded-mtls-key-store-file");
    let trust_file = option("cache-embedded-mtls-trust-store-file");
    if key_file.is_some() || trust_file.is_some() {
        let store = |file: Option<String>, file_option: &str, name: &str, password: &str| {
            let required =
                |option: &str| vec![format!("Property '{option}' required but not specified")];
            let path = PathBuf::from(file.ok_or_else(|| required(file_option))?);
            if !path.exists() {
                return Err(vec![format!(
                    "Property '{name}' file '{}' does not exist.",
                    path.display()
                )]);
            }
            let password = config
                .mapped_value(password)
                .ok_or_else(|| required(password))?;
            Ok(Store { path, password })
        };
        let key_store = store(
            key_file,
            "cache-embedded-mtls-key-store-file",
            "keystoreFile",
            "cache-embedded-mtls-key-store-password",
        )?;
        let trust_store = store(
            trust_file,
            "cache-embedded-mtls-trust-store-file",
            "truststoreFile",
            "cache-embedded-mtls-trust-store-password",
        )?;
        let sockets = StoreSockets::open(key_store, trust_store)?;
        return Ok(Some(Mtls::Stores(Arc::new(sockets))));
    }
    let days = option("cache-embedded-mtls-rotation-interval-days")
        .map_or(Ok(30), |v| v.trim().parse::<u32>())
        .map_err(|_| {
            vec!["cache-embedded-mtls-rotation-interval-days is not a number".to_owned()]
        })?;
    let database = Database::open(qualifier, DAY * days)
        .await
        .map_err(|e| vec!["Should never happen!".to_owned(), e])?;
    Ok(Some(Mtls::Database(Box::new(database))))
}

impl Mtls {
    /// Where the channel's transport takes its sockets from, and what asks for a reading after a refusal.
    pub(super) fn sockets(&self) -> Arc<dyn SocketFactory> {
        match self {
            Mtls::Database(database) => Arc::new(Watching {
                inner: database.sockets.clone(),
                refused: database.refused.clone(),
            }),
            Mtls::Stores(sockets) => sockets.clone(),
        }
    }

    /// Starts what keeps the certificate current; `views` says what each view of the channel does.
    pub(super) fn start(self, views: watch::Receiver<Coordinator>) -> Manager {
        match self {
            Mtls::Database(database) => {
                logging::info(
                    MANAGER,
                    "main",
                    "Starting JGroups certificate reload manager",
                );
                Manager {
                    task: tokio::spawn(database.run(views)).abort_handle(),
                    announced: true,
                }
            }
            Mtls::Stores(sockets) => Manager {
                task: tokio::spawn(watch_files(sockets)).abort_handle(),
                announced: false,
            },
        }
    }
}

impl Manager {
    pub(super) fn stop(&self) {
        if self.announced {
            logging::info(
                MANAGER,
                "Shutdown thread",
                "Stopping JGroups certificate reload manager",
            );
        }
        self.task.abort();
    }
}

fn warn(message: &str) {
    logging::log(&Record {
        level: Level::Warn,
        category: MANAGER,
        logger_class: "org.jboss.logging.Logger",
        thread: "jgroups",
        thread_id: 0,
        message,
    });
}

async fn watch_files(sockets: Arc<StoreSockets>) {
    // As the files were before the start read them, which may be a while ago.
    let mut seen = sockets.opened();
    loop {
        sleep(stores::WATCH).await;
        let now = sockets.stamps();
        if now == seen {
            continue;
        }
        seen = now;
        if let Err(lines) = sockets.reload() {
            warn(&format!(
                "Failed to reload JGroups certificate: {}",
                lines.join(": ")
            ));
        }
    }
}

/// What is known of the certificate in use.
struct Held {
    alias: String,
    generated: SystemTime,
    not_after: SystemTime,
}

pub(super) struct Database<R = Row> {
    row: R,
    rotation: Duration,
    sockets: Arc<TlsSockets>,
    refused: Arc<Notify>,
    held: Held,
}

/// The two configurations rustls needs, and what to remember of the certificate they came from.
fn configure(material: Material) -> Result<(TlsConfig, Held), String> {
    let config = TlsConfig::pinned(
        material.certificate.clone(),
        material.key,
        vec![material.certificate],
    )
    .map_err(|e| format!("the certificate in SERVER_CONFIG '{ROW}' cannot be used: {e}"))?;
    let held = Held {
        alias: material.alias,
        generated: material.generated,
        not_after: material.not_after,
    };
    Ok((config, held))
}

/// `delayUntilNextRotation`: at the configured period after the certificate was made, and no later than half its
/// validity.
fn until_rotation(held: &Held, period: Duration, now: SystemTime) -> Duration {
    let lifetime = held
        .not_after
        .duration_since(held.generated)
        .unwrap_or_default();
    let due = held.generated.checked_add(period.min(lifetime / 2));
    due.and_then(|due| due.duration_since(now).ok())
        .unwrap_or_default()
}

impl Database {
    async fn open(qualifier: &str, rotation: Duration) -> Result<Database, String> {
        let row = Row {
            qualifier: qualifier.into(),
        };
        let mut attempt = 1;
        let value = loop {
            match row.load_or_create(rotation * 2).await {
                Ok(value) => break value,
                Err(e) if attempt == ATTEMPTS => return Err(e),
                Err(_) => attempt += 1,
            }
            sleep(PAUSE).await;
        };
        let (config, held) = configure(certificate::read(&value)?)?;
        Ok(Database {
            row,
            rotation,
            sockets: Arc::new(TlsSockets::new(config)),
            refused: Arc::new(Notify::new()),
            held,
        })
    }
}

impl<R: CertificateRow> Database<R> {
    /// `doReload`: takes the row's certificate if it is another than the one in use, and says whether it did.
    async fn reload(&mut self) -> Result<bool, String> {
        let Some((value, _)) = self.row.find().await? else {
            return Ok(false);
        };
        let material = certificate::read(&value)?;
        if material.alias == self.held.alias {
            return Ok(false);
        }
        let (config, held) = configure(material)?;
        self.sockets.replace(config);
        self.held = held;
        Ok(true)
    }

    /// Replaces the row's certificate, unless another node has already done it.
    async fn rotate(&self) -> Result<(), String> {
        self.row.replace(&self.held.alias, self.rotation * 2).await
    }

    /// The coordinator's next rotation. One that has just `rotated` and left the certificate due (the row is gone, say)
    /// is tried again after a pause that doubles, and is recorded once; Keycloak tries again at once, without end.
    fn next_rotation(
        &self,
        scheduled: Option<Instant>,
        rotated: bool,
        stalled: &mut Option<Duration>,
    ) -> Instant {
        let due = until_rotation(&self.held, self.rotation, SystemTime::now());
        if !due.is_zero() {
            *stalled = None;
            return Instant::now() + due;
        }
        if rotated {
            if stalled.is_none() {
                warn(&format!(
                    "The certificate is still due after its rotation: SERVER_CONFIG '{ROW}' is gone or holds no newer \
                     one. Trying again at growing intervals"
                ));
            }
            let pause = stalled.map_or(RETRY, |pause| (pause * 2).min(STALLED_PAUSE));
            *stalled = Some(pause);
            return Instant::now() + pause;
        }
        match (scheduled, *stalled) {
            // A view does not bring the next attempt forward.
            (Some(at), Some(_)) => at,
            (None, Some(pause)) => Instant::now() + pause,
            (_, None) => Instant::now(),
        }
    }

    async fn run(mut self: Box<Self>, mut views: watch::Receiver<Coordinator>) {
        let refused = self.refused.clone();
        let mut coordinator: Coordinator = None;
        let mut rotate_at: Option<Instant> = None;
        // The pause between rotations, while they leave the certificate due.
        let mut stalled: Option<Duration> = None;
        // A reading that failed, to be made again.
        let mut retry_at: Option<Instant> = None;
        loop {
            let mut rotated = false;
            // Whether to read the row, and whether that reading is the manager's own, which it announces.
            let announce = tokio::select! {
                changed = views.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    coordinator = *views.borrow_and_update();
                    true
                }
                () = refused.notified() => false,
                () = sleep(BOOT), if coordinator.is_none() => false,
                () = sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => true,
                () = sleep_until(rotate_at.unwrap_or_else(Instant::now)), if rotate_at.is_some() => {
                    if stalled.is_none() {
                        logging::info(MANAGER, "", "Rotating JGroups certificate");
                    }
                    if let Err(e) = self.rotate().await {
                        warn(&format!("Failed to rotate JGroups certificate: {e}"));
                        rotate_at = Some(Instant::now() + RETRY);
                        continue;
                    }
                    rotate_at = None;
                    rotated = true;
                    true
                }
            };
            if announce && !(rotated && stalled.is_some()) {
                logging::info(MANAGER, "jgroups", "Reloading JGroups Certificate");
            }
            retry_at = None;
            let changed = self.reload().await.unwrap_or_else(|e| {
                warn(&format!("Failed to reload JGroups certificate: {e}"));
                retry_at = Some(Instant::now() + RETRY);
                false
            });
            // Another certificate has another time to be replaced, however it was read.
            if announce || changed {
                rotate_at = (coordinator == Some(true))
                    .then(|| self.next_rotation(rotate_at, rotated, &mut stalled));
            }
            if !announce {
                sleep(REFUSED_PAUSE).await;
            }
        }
    }
}

/// `SERVER_CONFIG`'s `crt_jgroups`, through the server's pool (`JpaServerConfigStorageProvider`). Errors carry the
/// server's message only, never a value.
pub(super) struct Row {
    qualifier: Box<str>,
}

/// What the manager needs of the certificate's row.
pub(super) trait CertificateRow: Send + Sync {
    /// The value and its version.
    fn find(&self) -> impl Future<Output = Result<Option<(String, i32)>, String>> + Send;

    /// `replace`: writes a new certificate over the one with `alias`.
    fn replace(
        &self,
        alias: &str,
        validity: Duration,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

impl Row {
    async fn connection() -> Result<pool::Connection, String> {
        pool::get()
            .await
            .ok_or("no PostgreSQL datasource for the cluster's certificate")?
    }

    /// `loadOrCreate`: of nodes that find none at once, one writes its certificate and all read that one.
    async fn load_or_create(&self, validity: Duration) -> Result<String, String> {
        if let Some((value, _)) = self.find().await? {
            return Ok(value);
        }
        let value = new_certificate(validity).await?;
        Self::connection()
            .await?
            .execute(
                &format!(
                    "INSERT INTO {}SERVER_CONFIG (SERVER_CONFIG_KEY, VALUE, VERSION) VALUES ($1, $2, 0) \
                     ON CONFLICT (SERVER_CONFIG_KEY) DO NOTHING",
                    self.qualifier
                ),
                &[&ROW, &value],
            )
            .await
            .map_err(|e| driver_message(&e))?;
        match self.find().await? {
            Some((value, _)) => Ok(value),
            None => Err(format!(
                "SERVER_CONFIG '{ROW}' was removed while it was written"
            )),
        }
    }
}

impl CertificateRow for Row {
    /// The value and its version.
    async fn find(&self) -> Result<Option<(String, i32)>, String> {
        let row = Self::connection()
            .await?
            .query_opt(
                &format!(
                    "SELECT VALUE, VERSION FROM {}SERVER_CONFIG WHERE SERVER_CONFIG_KEY=$1",
                    self.qualifier
                ),
                &[&ROW],
            )
            .await
            .map_err(|e| driver_message(&e))?;
        Ok(row.map(|row| (row.get(0), row.get::<_, Option<i32>>(1).unwrap_or(0))))
    }

    /// The entity's `@Version` keeps a second writer from overwriting the first's.
    async fn replace(&self, alias: &str, validity: Duration) -> Result<(), String> {
        let Some((stored, version)) = self.find().await? else {
            return Ok(());
        };
        if certificate::read(&stored)?.alias != alias {
            return Ok(());
        }
        let value = new_certificate(validity).await?;
        let changed = Self::connection()
            .await?
            .execute(
                &format!(
                    "UPDATE {}SERVER_CONFIG SET VALUE=$1, VERSION=$2 WHERE SERVER_CONFIG_KEY=$3 AND VERSION=$4",
                    self.qualifier
                ),
                &[&value, &version.wrapping_add(1), &ROW, &version],
            )
            .await
            .map_err(|e| driver_message(&e))?;
        if changed == 1 {
            Ok(())
        } else {
            Err(format!("SERVER_CONFIG '{ROW}' was changed by another node"))
        }
    }
}

/// An RSA key takes a while: off the runtime's threads.
async fn new_certificate(validity: Duration) -> Result<String, String> {
    tokio::task::spawn_blocking(move || certificate::generate(validity))
        .await
        .map_err(|_| "the certificate's generation did not finish".to_owned())?
}

/// The sockets of jgroups' TLS, with a refused handshake told to the manager (`ReloadingX509ExtendedTrustManager`'s
/// exception handler): the peer may hold a newer certificate than this node has read.
struct Watching {
    inner: Arc<TlsSockets>,
    refused: Arc<Notify>,
}

fn note<T>(result: &io::Result<T>, refused: &Notify) {
    if let Err(e) = result
        && e.get_ref().is_some_and(|e| e.is::<rustls::Error>())
    {
        refused.notify_one();
    }
}

impl SocketFactory for Watching {
    fn bind(
        &self,
        addr: SocketAddr,
        options: SocketOptions,
    ) -> BoxFuture<'_, io::Result<Box<dyn Listener>>> {
        Box::pin(async move {
            let inner = self.inner.bind(addr, options).await?;
            Ok(Box::new(WatchedListener {
                inner,
                refused: self.refused.clone(),
            }) as Box<dyn Listener>)
        })
    }

    fn connect(
        &self,
        addr: SocketAddr,
        options: SocketOptions,
    ) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(async move {
            let connected = self.inner.connect(addr, options).await;
            note(&connected, &self.refused);
            connected
        })
    }
}

struct WatchedListener {
    inner: Box<dyn Listener>,
    refused: Arc<Notify>,
}

impl Listener for WatchedListener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn accept(&self) -> BoxFuture<'_, io::Result<Accepting>> {
        Box::pin(async move { Ok(self.accept_from().await?.0) })
    }

    // The peer's address, which the transport names in its record of a refused connection.
    fn accept_from(&self) -> BoxFuture<'_, io::Result<(Accepting, Option<SocketAddr>)>> {
        Box::pin(async move {
            let (accepting, peer) = self.inner.accept_from().await?;
            let refused = self.refused.clone();
            let accepting = Box::pin(async move {
                let accepted = accepting.await;
                note(&accepted, &refused);
                accepted
            }) as Accepting;
            Ok((accepting, peer))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A row in memory, and when it was asked to be replaced. With no value it is gone, and nothing is written over it.
    #[derive(Default)]
    struct Memory {
        value: Mutex<Option<String>>,
        replaced: Mutex<Vec<Instant>>,
    }

    impl CertificateRow for Arc<Memory> {
        async fn find(&self) -> Result<Option<(String, i32)>, String> {
            Ok(self.value.lock().unwrap().clone().map(|value| (value, 0)))
        }

        async fn replace(&self, _: &str, _: Duration) -> Result<(), String> {
            self.replaced.lock().unwrap().push(Instant::now());
            Ok(())
        }
    }

    async fn settle() {
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_certificate_that_cannot_be_replaced_is_tried_at_growing_intervals() {
        let row = Arc::new(Memory::default());
        let material = certificate::read(&certificate::generate(DAY * 60).unwrap()).unwrap();
        let (config, mut held) = configure(material).unwrap();
        // A day past the period.
        held.generated = SystemTime::now() - DAY * 31;
        held.not_after = held.generated + DAY * 60;
        let database = Database {
            row: row.clone(),
            rotation: DAY * 30,
            sockets: Arc::new(TlsSockets::new(config)),
            refused: Arc::new(Notify::new()),
            held,
        };
        let refused = database.refused.clone();
        let (views, seen) = watch::channel(None);
        let manager = tokio::spawn(Box::new(database).run(seen));
        let attempts = || row.replaced.lock().unwrap().len();

        views.send(Some(true)).unwrap();
        settle().await;
        assert_eq!(attempts(), 1);

        sleep(Duration::from_secs(5 * 3600)).await;
        let times = row.replaced.lock().unwrap().clone();
        let pauses: Vec<u64> = times.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        assert_eq!(pauses[..8], [60, 120, 240, 480, 960, 1920, 3600, 3600]);

        // A view does not bring the next attempt forward.
        let before = attempts();
        views.send(Some(true)).unwrap();
        settle().await;
        assert_eq!(attempts(), before);

        // A node that starts writes the row again, and a refusal has it read: it is not replaced before it is due.
        *row.value.lock().unwrap() = Some(certificate::generate(DAY * 60).unwrap());
        refused.notify_one();
        sleep(DAY * 2).await;
        assert_eq!(attempts(), before);
        manager.abort();
    }

    #[tokio::test]
    async fn one_store_alone_ends_the_start_and_tls_is_on_unasked() {
        for (given, missing) in [
            ("key-store", "cache-embedded-mtls-trust-store-file"),
            ("trust-store", "cache-embedded-mtls-key-store-file"),
        ] {
            let option = |name: &str, value: &str| {
                (format!("kc.cache-embedded-mtls-{name}"), value.to_owned())
            };
            // `cache-embedded-mtls-enabled` is not among them. Any file that exists will do.
            let config = Config {
                cli: [
                    option(
                        &format!("{given}-file"),
                        concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                    ),
                    option(&format!("{given}-password"), "password"),
                ]
                .into_iter()
                .collect(),
                ..Config::default()
            };
            let failed = open(&config, "").await.err().expect("the start ends");
            assert!(failed.join(" ").contains(missing), "{failed:?}");
        }
    }

    #[test]
    fn a_certificate_is_replaced_at_its_period_or_half_its_life() {
        let now = SystemTime::now();
        let held = |age: u32, life: u32| Held {
            alias: String::new(),
            generated: now - DAY * age,
            not_after: now - DAY * age + DAY * life,
        };
        assert_eq!(until_rotation(&held(0, 60), DAY * 30, now), DAY * 30);
        assert_eq!(until_rotation(&held(10, 60), DAY * 30, now), DAY * 20);
        assert_eq!(until_rotation(&held(31, 60), DAY * 30, now), Duration::ZERO);
        // A period cut after the certificate was made, and one made longer.
        assert_eq!(until_rotation(&held(2, 60), DAY, now), Duration::ZERO);
        assert_eq!(until_rotation(&held(10, 60), DAY * 90, now), DAY * 20);
        // Expired.
        assert_eq!(until_rotation(&held(90, 60), DAY * 90, now), Duration::ZERO);
    }

    #[test]
    fn only_a_refused_handshake_asks_for_a_reading() {
        let refused = Notify::new();
        note::<()>(&Err(io::Error::other("reset")), &refused);
        let tls = rustls::Error::General("bad".into());
        note::<()>(
            &Err(io::Error::new(io::ErrorKind::InvalidData, tls)),
            &refused,
        );
        // One permit: the second call's.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(10), refused.notified())
                .await
                .expect("asked");
        });
    }
}
