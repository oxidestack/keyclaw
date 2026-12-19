//! Periodic and on-demand synchronization of user storage providers whose factory is `ImportSynchronization`
//! : `UserStorageSyncTask`, `UserStorageEventListener`'s `StoreSyncEvent` handling and
//! `UserStoragePrivateUtil.runFullSync` / `runPeriodicSync` (`model/storage-private/src/main/java/org/keycloak/
//! storage/`).
//!
//! - A provider gets one timer task per [`SyncMode`], named `UserStorageSyncTask-<component id>-<FULL|CHANGED>`,
//!   scheduled when the provider is enabled, imports users and its period (`fullSyncPeriod` / `changedSyncPeriod`,
//!   seconds) is positive; `BasicTimerProvider.schedule` runs it first one period after scheduling, then one period
//!   after each run (`java.util.Timer.schedule(task, delay, period)`), and scheduling a name again cancels the task
//!   already under it.
//! - A timer run syncs only when more than one period has passed since the mode's `lastSync_<MODE>`
//!   (`isSyncPeriod`); the manual runs always sync.
//! - Every sync of a provider holds the cluster lock `<component id>::sync` (`ClusterProvider.executeIfNotExecuted`,
//!   lifespan `max(30, period)` seconds): a sync that finds it held is ignored. A result that is not ignored stores
//!   the current time (`Time.currentTime()`) as the mode's `lastSync_<MODE>`.
//!
//! keyclaw runs one node, so the cluster lock is a node-local table and `notifyStoreSyncClusterUpdate` has nobody
//! to notify. `java.util.Timer` runs every task on one thread; here each task is its own tokio task, and a cancelled
//! task finishes a run already under way, as `TimerTask.cancel` lets it.
//!
//! The factories that synchronize are `ldap` ([`crate::ldap::sync`]) and the old suite's dummies
//! ([`factory`]).
//!
//! `StoreSyncEvent` fires from the admin component endpoints (`UserStorageManager.onCreate`, `onUpdate`
//! when [`sync_settings_updated`], `preRemove`), from realm creation, import, update and removal (`RealmManager.
//! importRealm` / `removeRealm`, `RealmAdminResource.updateRealm`) through [`fire`] / [`fire_realm`], from the old
//! suite's run-on-server lambdas through [`refresh`], and at startup ([`reschedule_all`], `PostMigrationEvent`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::store::{self, Write};

/// `UserStorageProvider.class.getName()`.
const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";

/// `UserStorageSyncTask.TASK_EXECUTION_TIMEOUT`: the minimal lifespan of the sync lock, seconds.
const TASK_EXECUTION_TIMEOUT: i64 = 30;

const CATEGORY: &str = "org.keycloak.storage.UserStorageSyncTask";

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// `UserStorageProviderModel.SyncMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Full,
    Changed,
}

impl SyncMode {
    pub fn name(self) -> &'static str {
        match self {
            SyncMode::Full => "FULL",
            SyncMode::Changed => "CHANGED",
        }
    }
}

/// `SynchronizationResult`: its counters and whether the sync was ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncResult {
    pub ignored: bool,
    pub added: i32,
    pub updated: i32,
    pub removed: i32,
    pub failed: i32,
}

impl SyncResult {
    /// `SynchronizationResult.empty()`.
    pub fn empty() -> SyncResult {
        SyncResult::default()
    }

    /// `SynchronizationResult.ignored()`.
    pub fn ignored() -> SyncResult {
        SyncResult {
            ignored: true,
            ..SyncResult::default()
        }
    }

    /// `getStatus()`.
    pub fn status(&self) -> String {
        if self.ignored {
            return "Synchronization ignored as it's already in progress".to_owned();
        }
        let mut status = format!(
            "{} imported users, {} updated users",
            self.added, self.updated
        );
        if self.removed > 0 {
            status.push_str(&format!(", {} removed users", self.removed));
        }
        if self.failed != 0 {
            status.push_str(&format!(
                ", {} users failed sync! See server log for more details",
                self.failed
            ));
        }
        status
    }
}

/// A user storage component as `UserStorageProviderModel` reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderModel {
    pub id: String,
    pub name: String,
    /// `getParentId()`: the realm's id.
    pub parent_id: String,
    pub provider_id: String,
    pub config: Vec<(String, Vec<String>)>,
}

impl ProviderModel {
    /// `getConfig().getFirst(key)`.
    pub fn first(&self, key: &str) -> Option<&str> {
        self.config
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }

    /// `Integer.valueOf(getConfig().getFirst(key))`, -1 when absent. A value `Integer.valueOf` rejects is -1 here,
    /// where Keycloak throws `NumberFormatException`.
    fn period(&self, key: &str) -> i64 {
        self.first(key)
            .and_then(|v| v.parse::<i32>().ok())
            .map_or(-1, i64::from)
    }

    /// `getFullSyncPeriod()`.
    pub fn full_sync_period(&self) -> i64 {
        self.period("fullSyncPeriod")
    }

    /// `getChangedSyncPeriod()`.
    pub fn changed_sync_period(&self) -> i64 {
        self.period("changedSyncPeriod")
    }

    fn sync_period(&self, mode: SyncMode) -> i64 {
        match mode {
            SyncMode::Full => self.full_sync_period(),
            SyncMode::Changed => self.changed_sync_period(),
        }
    }

    /// `isImportEnabled()`: `Boolean.parseBoolean`, true when absent.
    pub fn import_enabled(&self) -> bool {
        self.first("importEnabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// `isEnabled()`: `Boolean.valueOf`, true when absent.
    pub fn enabled(&self) -> bool {
        self.first("enabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// `getLastSync(mode)`: `lastSync_<MODE>`, 0 when absent.
    pub fn last_sync_of(&self, mode: SyncMode) -> i64 {
        self.first(&format!("lastSync_{}", mode.name()))
            .and_then(|v| v.parse::<i32>().ok())
            .map_or(0, i64::from)
    }

    /// `getLastSync()`: the later of both modes'.
    pub fn last_sync(&self) -> i64 {
        self.last_sync_of(SyncMode::Full)
            .max(self.last_sync_of(SyncMode::Changed))
    }
}

/// `realm.getComponent(id)` of the realm `realm_id`, when it exists.
pub async fn load(realm_id: &str, id: &str) -> Result<Option<ProviderModel>, String> {
    let backend = store::backend();
    let rows = backend
        .select(
            "component",
            &[("id", json!(id)), ("realm_id", json!(realm_id))],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let model = ProviderModel {
        id: row.str("id").to_owned(),
        name: row.str("name").to_owned(),
        parent_id: row.str("parent_id").to_owned(),
        provider_id: row.str("provider_id").to_owned(),
        config: config_of(id).await?,
    };
    Ok(Some(model))
}

/// The component's configuration, values grouped per name in row order.
async fn config_of(id: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    let rows = store::backend()
        .select("component_config", &[("component_id", json!(id))])
        .await?;
    let mut config: Vec<(String, Vec<String>)> = Vec::new();
    for r in rows.iter() {
        let name = r.str("name").to_owned();
        let value = r.str("value").to_owned();
        match config.iter_mut().find(|(k, _)| *k == name) {
            Some((_, v)) => v.push(value),
            None => config.push((name, vec![value])),
        }
    }
    Ok(config)
}

/// The realm's user storage components (`StorageProviderRealmModel.getUserStorageProvidersStream`).
pub async fn user_storage_providers(realm_id: &str) -> Result<Vec<ProviderModel>, String> {
    let rows = store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm_id)),
                ("provider_type", json!(USER_STORAGE)),
            ],
        )
        .await?;
    let mut found = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        found.push(ProviderModel {
            name: r.str("name").to_owned(),
            parent_id: r.str("parent_id").to_owned(),
            provider_id: r.str("provider_id").to_owned(),
            config: config_of(&id).await?,
            id,
        });
    }
    Ok(found)
}

// ---------------------------------------------------------------------------------------------------------------
// The factories

/// `ImportSynchronization`: a user storage factory that synchronizes.
pub trait ImportSynchronization: Send + Sync {
    /// `sync(sessionFactory, realmId, model)`.
    fn sync(
        &'static self,
        realm_id: String,
        model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>>;

    /// `syncSince(lastSync, sessionFactory, realmId, model)`; `last_sync` in seconds.
    fn sync_since(
        &'static self,
        last_sync: i64,
        realm_id: String,
        model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>>;
}

/// The deployed `UserStorageProviderFactory` of `provider_id` when it is an `ImportSynchronization`.
pub fn factory(provider_id: &str) -> Option<&'static dyn ImportSynchronization> {
    if provider_id == crate::ldap::PROVIDER_ID {
        return Some(&crate::ldap::sync::FACTORY);
    }
    crate::providers::testsuite::sync_dummy::factory(provider_id)
}

// ---------------------------------------------------------------------------------------------------------------
// The timer (`BasicTimerProvider`)

/// The scheduled tasks by name: each one's cancellation flag.
static TIMER: LazyLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = LazyLock::new(Default::default);

/// `TimerProvider.schedule(runnable, intervalMillis, taskName)`: any task under `name` cancelled, then `run` one
/// interval after now and one interval after each run, until cancelled. Nothing without a tokio runtime.
fn schedule_timer(
    name: String,
    interval: Duration,
    run: impl Fn() -> BoxFuture<()> + Send + Sync + 'static,
) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    if let Some(existing) = TIMER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name.clone(), cancelled.clone())
    {
        debug(|| format!("Existing timer task '{name}' found. Cancelling it"));
        existing.store(true, Ordering::SeqCst);
    }
    debug(|| {
        format!(
            "Starting task '{name}' with interval '{}'",
            interval.as_millis()
        )
    });
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            if cancelled.load(Ordering::SeqCst) {
                break;
            }
            run().await;
        }
    });
}

/// `TimerProvider.cancelTask(taskName)`: whether a task was scheduled under `name`.
fn cancel_timer(name: &str) -> bool {
    let existing = TIMER.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
    match existing {
        Some(flag) => {
            debug(|| format!("Cancelling task '{name}'"));
            flag.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// Whether a timer task is scheduled under `name` (`TimerProvider.getTasks().containsKey`).
pub fn scheduled(name: &str) -> bool {
    TIMER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(name)
}

// ---------------------------------------------------------------------------------------------------------------
// The cluster lock (`InfinispanClusterProvider.executeIfNotExecuted`)

static LOCKS: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);

/// `executeIfNotExecuted(taskKey, taskTimeoutInSeconds, task)`: `task`'s result when the lock under `key` was free
/// (or expired), `None` when another holder has it. The lock goes when `task` ends.
async fn execute_if_not_executed<T>(
    key: &str,
    timeout_seconds: i64,
    task: impl Future<Output = T>,
) -> Option<T> {
    {
        let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if locks.get(key).is_some_and(|until| *until > now) {
            return None;
        }
        locks.insert(
            key.to_owned(),
            now + Duration::from_secs(timeout_seconds.max(0) as u64),
        );
    }
    struct Release<'a>(&'a str);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            LOCKS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(self.0);
        }
    }
    let _release = Release(key);
    Some(task.await)
}

/// The `runJobInTransaction` sessions of an LDAP sync (`LDAPStorageProviderFactory.syncImpl`): `syncMappers`,
/// `createQuery`, and one per entry imported (added, updated or failed), each creating only `session.realms()`
/// (oracle, 2026-11-20, `tracing_ldap_sync`). A sync that failed before importing has no such sessions, a case the
/// scenario does not cover.
fn ldap_sync_jobs(result: &SyncResult) -> Vec<Vec<crate::tracing_provider::Enlisting>> {
    let entries = (result.added + result.updated + result.failed).max(0) as usize;
    vec![vec![crate::tracing_provider::Enlisting::RealmCache]; 2 + entries]
}

// ---------------------------------------------------------------------------------------------------------------
// `UserStorageSyncTask`

/// One provider's sync in one mode.
#[derive(Debug, Clone)]
pub struct SyncTask {
    provider_id: String,
    realm_id: String,
    mode: SyncMode,
    /// The mode's period of the model the task was made from, seconds.
    period: i64,
}

impl SyncTask {
    pub fn new(model: &ProviderModel, mode: SyncMode) -> SyncTask {
        SyncTask {
            provider_id: model.id.clone(),
            realm_id: model.parent_id.clone(),
            mode,
            period: model.sync_period(mode),
        }
    }

    /// `getTaskName()`.
    pub fn task_name(&self) -> String {
        format!(
            "UserStorageSyncTask-{}-{}",
            self.provider_id,
            self.mode.name()
        )
    }

    /// `getStorageModel(session)`: the component, or the `ModelIllegalStateException` message (the task cancelled
    /// first when the component is gone).
    async fn storage_model(&self) -> Result<ProviderModel, String> {
        let Some(realm) = crate::realm::realm_by_id(&self.realm_id) else {
            return Err(format!("Realm with id {} not found", self.realm_id));
        };
        match load(&self.realm_id, &self.provider_id).await? {
            Some(m) => Ok(m),
            None => {
                self.cancel_task();
                Err(format!(
                    "User storage provider with id {} not found in realm {}",
                    self.provider_id, realm.name
                ))
            }
        }
    }

    /// `run(session)` as `ScheduledTaskRunner` calls it: a sync when the period since the last one has passed; a
    /// failure logged. Traced as `ScheduledTaskRunner` traces it ([`crate::tracing_provider::trace_timer_run`]): the
    /// job resolves the realm (`session.realms()`, `setRealm`), and a sync that was not ignored writes `lastSync`
    /// with `realm.updateComponent`, whose component listeners create `session.users()` (oracle, 2026-11-04,
    /// `tracing_user_storage_sync`).
    async fn run_scheduled(&self) {
        use crate::tracing_provider::{
            Enlisting, Throwable, TimerRun, collect_timer_spans, trace_timer_run,
            trace_timer_run_with,
        };
        let mut traced = TimerRun {
            realm_name: crate::realm::realm_by_id(&self.realm_id).map(|r| r.name.clone()),
            enlisted: vec![Enlisting::RealmCache],
            jobs: Vec::new(),
            thrown: None,
        };
        let provider = match self.storage_model().await {
            Ok(p) => p,
            Err(e) => {
                traced.thrown = Some(Throwable::new(
                    "org.keycloak.models.ModelIllegalStateException",
                    &e,
                ));
                trace_timer_run(&self.task_name(), &traced);
                error(&format!(
                    "Failed to run scheduled task {}: {e}",
                    self.task_name()
                ));
                return;
            }
        };
        if self.is_sync_period(&provider) {
            let (result, spans) = collect_timer_spans(self.run_with_result()).await;
            if !result.ignored {
                traced.enlisted.push(Enlisting::UserCache);
            }
            if provider.provider_id == crate::ldap::PROVIDER_ID && !result.ignored {
                traced.jobs = ldap_sync_jobs(&result);
            }
            trace_timer_run_with(&self.task_name(), &traced, &spans);
            return;
        }
        trace_timer_run(&self.task_name(), &traced);
        debug(|| {
            format!(
                "Ignored LDAP {} users-sync with storage provider {} due small time since last sync in realm {}",
                self.mode.name(),
                provider.name,
                self.realm_id
            )
        });
    }

    /// `runWithResult(session)`: the sync's result; a failure is logged and answers empty.
    pub async fn run_with_result(&self) -> SyncResult {
        match Box::pin(self.run_sync()).await {
            Ok(r) => r,
            Err(e) => {
                error(&format!(
                    "Error occurred during {} users-sync in realm {} and user provider {}: {e}",
                    self.mode.name(),
                    self.realm_id,
                    self.provider_id
                ));
                SyncResult::empty()
            }
        }
    }

    /// `runSync(session, syncFunction)`.
    async fn run_sync(&self) -> Result<SyncResult, String> {
        let provider = Box::pin(self.storage_model()).await?;
        let Some(factory) = factory(&provider.provider_id) else {
            return Ok(SyncResult::ignored());
        };
        let key = format!("{}::sync", provider.id);
        let timeout = TASK_EXECUTION_TIMEOUT.max(self.period);
        let executed = Box::pin(execute_if_not_executed(&key, timeout, async {
            let result = match self.mode {
                SyncMode::Full => {
                    factory
                        .sync(self.realm_id.clone(), provider.clone())
                        .await?
                }
                SyncMode::Changed => {
                    // `model.getLastSync()`: the later of both modes'.
                    let old_last_sync = provider.last_sync();
                    factory
                        .sync_since(old_last_sync, self.realm_id.clone(), provider.clone())
                        .await?
                }
            };
            if !result.ignored {
                self.update_last_sync().await?;
            }
            Ok::<_, String>(result)
        }))
        .await;
        match executed {
            Some(result) => result,
            None => {
                debug(|| {
                    format!(
                        "syncing users for federation provider {} was ignored as it's already in progress",
                        provider.name
                    )
                });
                Ok(SyncResult::ignored())
            }
        }
    }

    /// `updateLastSyncInterval(session)`: `lastSync_<MODE>` set to now, `realm.updateComponent(provider)`.
    async fn update_last_sync(&self) -> Result<(), String> {
        let provider = Box::pin(self.storage_model()).await?;
        let name = format!("lastSync_{}", self.mode.name());
        let value = crate::clock::current_time().to_string();
        let write = if provider.first(&name).is_some() {
            Write::Update {
                table: "component_config",
                key: vec![("component_id", json!(provider.id)), ("name", json!(name))],
                set: vec![("value", json!(value))],
            }
        } else {
            Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(provider.id)),
                    ("name", json!(name)),
                    ("value", json!(value)),
                ],
            }
        };
        Box::pin(commit(&self.realm_id, &[write])).await
    }

    /// `isSyncPeriod(provider)`.
    fn is_sync_period(&self, provider: &ProviderModel) -> bool {
        let last = provider.last_sync_of(self.mode);
        if last <= 0 {
            return true;
        }
        crate::clock::current_time() - last > self.period
    }

    /// `isSchedulable(provider)`.
    fn is_schedulable(&self, provider: &ProviderModel) -> bool {
        provider.import_enabled() && provider.enabled() && self.period > 0
    }

    /// `schedule(session)`: whether the task was put on the timer.
    async fn schedule(&self) -> Result<bool, String> {
        let provider = self.storage_model().await?;
        if !self.is_schedulable(&provider) {
            debug(|| {
                format!(
                    "Not scheduling periodic sync settings for provider '{}' in realm '{}'",
                    provider.name, self.realm_id
                )
            });
            return Ok(false);
        }
        debug(|| {
            format!(
                "Scheduling user periodic sync task '{}' for user storage provider '{}' in realm '{}' with period {} seconds",
                self.task_name(),
                provider.name,
                self.realm_id,
                self.period
            )
        });
        let task = self.clone();
        schedule_timer(
            self.task_name(),
            Duration::from_millis((self.period as u64).saturating_mul(1000)),
            move || {
                let task = task.clone();
                Box::pin(async move { task.run_scheduled().await })
            },
        );
        Ok(true)
    }

    /// `cancel(session)`.
    pub fn cancel_task(&self) {
        if cancel_timer(&self.task_name()) {
            debug(|| {
                format!(
                    "Cancelled periodic sync task with task-name '{}' for provider with id '{}'",
                    self.task_name(),
                    self.provider_id
                )
            });
        }
    }
}

/// `UserStoragePrivateUtil.runFullSync(sessionFactory, provider)`.
pub async fn run_full_sync(provider: &ProviderModel) -> SyncResult {
    Box::pin(SyncTask::new(provider, SyncMode::Full).run_with_result()).await
}

/// `UserStoragePrivateUtil.runPeriodicSync(sessionFactory, provider)`.
pub async fn run_periodic_sync(provider: &ProviderModel) -> SyncResult {
    Box::pin(SyncTask::new(provider, SyncMode::Changed).run_with_result()).await
}

/// `UserStorageEventListener.onEvent(StoreSyncEvent)` for one provider (`refreshScheduledTasks`): both tasks
/// cancelled when `removed`, otherwise rescheduled when the factory is an `ImportSynchronization` (a task that is
/// not schedulable cancelled).
pub async fn refresh(model: &ProviderModel, removed: bool) -> Result<(), String> {
    let tasks = [
        SyncTask::new(model, SyncMode::Full),
        SyncTask::new(model, SyncMode::Changed),
    ];
    if removed {
        for t in &tasks {
            t.cancel_task();
        }
        return Ok(());
    }
    let realm_name = crate::realm::realm_by_id(&model.parent_id)
        .map_or_else(|| model.parent_id.clone(), |r| r.name.clone());
    if factory(&model.provider_id).is_none() {
        debug(|| {
            format!(
                "Not refreshing periodic sync settings for provider '{}' in realm '{realm_name}'",
                model.name
            )
        });
        return Ok(());
    }
    debug(|| {
        format!(
            "Going to refresh periodic sync settings for provider '{}' in realm '{realm_name}' with realmId '{}'. Full \
             sync period: {} , changed users sync period: {}",
            model.name,
            model.parent_id,
            model.full_sync_period(),
            model.changed_sync_period()
        )
    });
    for t in &tasks {
        if !t.schedule().await? {
            t.cancel_task();
        }
    }
    Ok(())
}

/// `StoreSyncEvent.fire(session, realm, removed)` without a model: [`refresh`] of each of the realm's user storage
/// providers.
pub async fn refresh_realm(realm_id: &str, removed: bool) -> Result<(), String> {
    for p in user_storage_providers(realm_id).await? {
        refresh(&p, removed).await?;
    }
    Ok(())
}

/// `StoreSyncEvent.fire(session, realm, model, removed)` after the transaction that changed `model` committed: [`refresh`],
/// a failure logged (an after-completion listener's exception does not undo the commit).
pub async fn fire(model: &ProviderModel, removed: bool) {
    if let Err(e) = refresh(model, removed).await {
        error(&format!(
            "Failed to refresh the periodic sync tasks of provider '{}': {e}",
            model.id
        ));
    }
}

/// `StoreSyncEvent.fire(session, realm, removed)` after the transaction committed: [`fire`] for each of the realm's user
/// storage providers.
pub async fn fire_realm(realm_id: &str, removed: bool) {
    match user_storage_providers(realm_id).await {
        Ok(providers) => {
            for p in &providers {
                fire(p, removed).await;
            }
        }
        Err(e) => error(&format!(
            "Failed to read the user storage providers of realm '{realm_id}': {e}"
        )),
    }
}

/// `UserStorageEventListener.onEvent(PostMigrationEvent)`: every realm's user storage providers rescheduled
/// (`getRealmsWithProviderTypeStream(UserStorageProvider.class)`, `reScheduleTasks`).
pub async fn reschedule_all() {
    for realm in crate::realm::realms() {
        fire_realm(&realm.id, false).await;
    }
}

/// `UserStorageManager.onUpdate`'s `isSyncSettingsUpdated(previous, actual)`.
pub fn sync_settings_updated(previous: &ProviderModel, actual: &ProviderModel) -> bool {
    previous.changed_sync_period() != actual.changed_sync_period()
        || previous.full_sync_period() != actual.full_sync_period()
        || previous.import_enabled() != actual.import_enabled()
        || previous.enabled() != actual.enabled()
}

/// The writes stored, the realm's model refreshed when they touch it.
pub async fn commit(realm_id: &str, writes: &[Write]) -> Result<(), String> {
    store::backend().execute(writes).await?;
    if crate::realm::model_reads(writes) {
        crate::realm::apply_writes(realm_id, writes).await?;
    }
    Ok(())
}

fn debug(message: impl FnOnce() -> String) {
    crate::logging::log_lazy(
        crate::logging::Level::Debug,
        CATEGORY,
        "Timer-0",
        1,
        message,
    );
}

fn error(message: &str) {
    crate::logging::log_lazy(crate::logging::Level::Error, CATEGORY, "Timer-0", 1, || {
        message.to_owned()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(id: &str) -> ProviderModel {
        ProviderModel {
            id: id.to_owned(),
            name: "p".to_owned(),
            parent_id: "realm-0633".to_owned(),
            provider_id: "dummy".to_owned(),
            config: vec![("changedSyncPeriod".to_owned(), vec!["1".to_owned()])],
        }
    }

    /// `preRemove` / `removeRealm`: a removed provider's tasks are cancelled whatever its factory, with no store read.
    #[tokio::test]
    async fn firing_removed_cancels_both_tasks() {
        let m = model("c-0633-removed");
        let names: Vec<String> = [SyncMode::Full, SyncMode::Changed]
            .iter()
            .map(|mode| SyncTask::new(&m, *mode).task_name())
            .collect();
        for name in &names {
            schedule_timer(name.clone(), Duration::from_secs(3600), || {
                Box::pin(async {})
            });
            assert!(scheduled(name));
        }
        fire(&m, true).await;
        for name in &names {
            assert!(!scheduled(name), "{name} still scheduled");
        }
    }

    #[test]
    fn status_reads_as_synchronization_result_does() {
        let mut r = SyncResult::empty();
        assert_eq!(r.status(), "0 imported users, 0 updated users");
        r.added = 2;
        r.updated = 1;
        r.failed = 3;
        assert_eq!(
            r.status(),
            "2 imported users, 1 updated users, 3 users failed sync! See server log for more details"
        );
        r.removed = 1;
        assert_eq!(
            r.status(),
            "2 imported users, 1 updated users, 1 removed users, 3 users failed sync! See server log for more details"
        );
        assert_eq!(
            SyncResult::ignored().status(),
            "Synchronization ignored as it's already in progress"
        );
    }

    #[test]
    fn sync_settings_changes_are_the_periods_and_flags() {
        let before = model("c");
        let mut after = model("c");
        assert!(!sync_settings_updated(&before, &after));
        after
            .config
            .push(("priority".to_owned(), vec!["5".to_owned()]));
        assert!(!sync_settings_updated(&before, &after));
        after.config[0].1 = vec!["-1".to_owned()];
        assert!(sync_settings_updated(&before, &after));
    }
}
