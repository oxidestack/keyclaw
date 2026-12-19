//! The `ImportSynchronization` user storage factories of the testing JARs, as
//! [`crate::user_storage_sync`] calls them:
//!
//! - `DummyUserFederationProviderFactory` (`dummy`; the old suite's testing providers JAR and
//!   `keycloak-tests-custom-providers`): `sync` and `syncSince` count their calls and answer empty.
//! - `sync.SyncDummyUserFederationProviderFactory` (`sync-dummy`, old suite): `sync` as the dummy's (its own counter);
//!   `syncSince` once per [`restart_latches`]: it counts `latchStarted` down, removes and re-adds the local users
//!   `dummyuser-0` … `dummyuser-9`, waits on `latchWait` for `wait-time` seconds, then counts `latchFinished` down.
//! - `sync.IgnoredDummyUserFederationProviderFactory` (`ignored-dummy`, old suite): both syncs ignored.
//!
//! Sources: `testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/src/main/java/org/
//! keycloak/testsuite/federation/{DummyUserFederationProviderFactory,sync/*}.java`.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use crate::user_storage_sync::{BoxFuture, ImportSynchronization, ProviderModel, SyncResult};

/// `DummyUserFederationProviderFactory.PROVIDER_NAME`.
pub const DUMMY: &str = "dummy";
/// `SyncDummyUserFederationProviderFactory.SYNC_PROVIDER_ID`.
pub const SYNC_DUMMY: &str = "sync-dummy";
/// `IgnoredDummyUserFederationProviderFactory.IGNORED_PROVIDER_ID`.
pub const IGNORED_DUMMY: &str = "ignored-dummy";
/// `SyncDummyUserFederationProviderFactory.WAIT_TIME`.
pub const WAIT_TIME: &str = "wait-time";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavour {
    Dummy,
    Sync,
    Ignored,
}

/// One factory instance with its `fullSyncCounter` and `changedSyncCounter`.
pub struct Factory {
    flavour: Flavour,
    full: AtomicI32,
    changed: AtomicI32,
}

impl Factory {
    const fn new(flavour: Flavour) -> Factory {
        Factory {
            flavour,
            full: AtomicI32::new(0),
            changed: AtomicI32::new(0),
        }
    }

    /// `getFullSyncCounter()`.
    pub fn full_sync_counter(&self) -> i64 {
        i64::from(self.full.load(Ordering::SeqCst))
    }

    /// `getChangedSyncCounter()`.
    pub fn changed_sync_counter(&self) -> i64 {
        i64::from(self.changed.load(Ordering::SeqCst))
    }
}

static DUMMY_FACTORY: Factory = Factory::new(Flavour::Dummy);
static SYNC_DUMMY_FACTORY: Factory = Factory::new(Flavour::Sync);
static IGNORED_DUMMY_FACTORY: Factory = Factory::new(Flavour::Ignored);

/// The deployed factory of `provider_id`: `dummy` with either testing JAR, the other two with the old suite's.
pub fn factory_of(provider_id: &str) -> Option<&'static Factory> {
    use crate::providers::{Known, enabled};
    match provider_id {
        DUMMY if crate::providers::custom_storage::deployed() => Some(&DUMMY_FACTORY),
        SYNC_DUMMY if enabled(Known::TestsuiteProviders) => Some(&SYNC_DUMMY_FACTORY),
        IGNORED_DUMMY if enabled(Known::TestsuiteProviders) => Some(&IGNORED_DUMMY_FACTORY),
        _ => None,
    }
}

/// [`factory_of`] as an `ImportSynchronization`.
pub fn factory(provider_id: &str) -> Option<&'static dyn ImportSynchronization> {
    factory_of(provider_id).map(|f| f as &'static dyn ImportSynchronization)
}

impl ImportSynchronization for Factory {
    fn sync(
        &'static self,
        _realm_id: String,
        _model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>> {
        Box::pin(async move {
            if self.flavour == Flavour::Ignored {
                return Ok(SyncResult::ignored());
            }
            dummy_info("syncAllUsers invoked");
            self.full.fetch_add(1, Ordering::SeqCst);
            Ok(SyncResult::empty())
        })
    }

    fn sync_since(
        &'static self,
        _last_sync: i64,
        realm_id: String,
        model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>> {
        Box::pin(async move {
            match self.flavour {
                Flavour::Ignored => Ok(SyncResult::ignored()),
                Flavour::Dummy => {
                    dummy_info("syncChangedUsers invoked");
                    self.changed.fetch_add(1, Ordering::SeqCst);
                    Ok(SyncResult::empty())
                }
                Flavour::Sync => sync_dummy_since(&realm_id, &model).await,
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `SyncDummyUserFederationProviderFactory`'s latches

/// A `CountDownLatch(1)`.
pub struct Latch(tokio::sync::watch::Sender<bool>);

impl Latch {
    fn new() -> Latch {
        Latch(tokio::sync::watch::channel(false).0)
    }

    /// `getCount()`.
    pub fn count(&self) -> u64 {
        if *self.0.borrow() { 0 } else { 1 }
    }

    /// `countDown()`.
    pub fn count_down(&self) {
        self.0.send_replace(true);
    }

    /// `await(millis, MILLISECONDS)`: whether the count reached zero in time.
    pub async fn wait(&self, millis: u64) -> bool {
        let mut rx = self.0.subscribe();
        tokio::time::timeout(Duration::from_millis(millis), rx.wait_for(|done| *done))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}

struct Latches {
    started: Arc<Latch>,
    wait: Arc<Latch>,
    finished: Arc<Latch>,
}

impl Latches {
    fn new() -> Latches {
        Latches {
            started: Arc::new(Latch::new()),
            wait: Arc::new(Latch::new()),
            finished: Arc::new(Latch::new()),
        }
    }
}

static LATCHES: LazyLock<Mutex<Latches>> = LazyLock::new(|| Mutex::new(Latches::new()));

/// `SyncDummyUserFederationProviderFactory.restartLatches()`.
pub fn restart_latches() {
    *LATCHES.lock().unwrap_or_else(|e| e.into_inner()) = Latches::new();
}

/// The static field `latchStarted` as it is now.
pub fn latch_started() -> Arc<Latch> {
    LATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .started
        .clone()
}

/// The static field `latchWait` as it is now.
pub fn latch_wait() -> Arc<Latch> {
    LATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .wait
        .clone()
}

/// The static field `latchFinished` as it is now.
pub fn latch_finished() -> Arc<Latch> {
    LATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finished
        .clone()
}

/// `SyncDummyUserFederationProviderFactory.syncSince`. Its `runJobInTransaction` commits the users once the wait is
/// over, so they are written here after it.
async fn sync_dummy_since(realm_id: &str, model: &ProviderModel) -> Result<SyncResult, String> {
    if latch_started().count() == 0 {
        info("Already executed, returning".into());
        return Ok(SyncResult::empty());
    }
    latch_started().count_down();
    // `Integer.parseInt(model.getConfig().getFirst(WAIT_TIME))`.
    let raw = model.first(WAIT_TIME);
    let wait_time: i64 = raw
        .and_then(|v| v.parse::<i32>().ok())
        .map(i64::from)
        .ok_or_else(|| match raw {
            Some(v) => format!("java.lang.NumberFormatException: For input string: \"{v}\""),
            None => "java.lang.NumberFormatException: Cannot parse null string: null".to_owned(),
        })?;
    info(format!(
        "Starting sync of changed users. Wait time is: {wait_time}"
    ));
    let realm = crate::realm::realm_by_id(realm_id)
        .ok_or_else(|| "java.lang.NullPointerException".to_owned())?;
    info(format!(
        "Finished sync of changed users. Waiting now for {wait_time} seconds"
    ));
    latch_wait()
        .wait((wait_time.max(0) as u64).saturating_mul(1000))
        .await;
    info("Finished waiting".into());
    // KEYCLOAK-2412: just remove and add some users for testing purposes (local storage).
    for i in 0..10 {
        let username = format!("dummyuser-{i}");
        if let Some(user) = crate::users::by_username(&realm.id, &username).await? {
            crate::store::backend()
                .execute(&crate::admin::users::removal_writes(&user.id).await?)
                .await?;
        }
        super::super::lambdas::add_user(&realm, &username, None).await?;
    }
    latch_finished().count_down();
    Ok(SyncResult::empty())
}

/// `DummyUserFederationProviderFactory`'s logger.
fn dummy_info(message: &'static str) {
    crate::logging::log_lazy(
        crate::logging::Level::Info,
        "org.keycloak.testsuite.federation.DummyUserFederationProviderFactory",
        "Timer-0",
        1,
        || message.to_owned(),
    );
}

/// `SyncDummyUserFederationProviderFactory`'s logger.
fn info(message: String) {
    crate::logging::log_lazy(
        crate::logging::Level::Info,
        "org.keycloak.testsuite.federation.sync.SyncDummyUserFederationProviderFactory",
        "Timer-0",
        1,
        || message,
    );
}
