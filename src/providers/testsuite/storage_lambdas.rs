//! The old suite's user and client storage lambdas: `org.keycloak.testsuite.federation.storage.*`,
//! matched by capturing class and synthetic method name (`javap -p` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`; captured-argument order from the bytecode: a lambda captures
//! the variables it uses in order of first use).
//!
//! - `ClientStorageTest`: whether `realm.getClientByClientId("hardcoded-client")` is served by the realm cache
//!   (`instanceof org.keycloak.models.cache.infinispan.ClientAdapter`) under the component's cache policy and
//!   Keycloak's clock, and `testSearchTimeout`'s searches. keyclaw keeps no client cache, so [`CACHE`] holds the one
//!   residency fact the lambdas can see: the cache timestamp of each storage client's entry (`RealmCacheSession.
//!   getClientById` / `cacheClient` / `validateCache`, `CacheableStorageProviderModel.shouldInvalidate`).
//!
//! - `UserStorageTest`: the user cache's residency of the property-file users under the provider's cache policy
//!   (`UserCacheSession.validateCache`, same rules as the clients'; [`USER_CACHE`] holds the cache timestamp and the
//!   first name the entry was filled with, so a federated write behind the cache stays hidden until the policy
//!   evicts it), `afterTestCleanUp`, the role and attribute lambdas and `testLifecycle`.
//! - `BrokenUserStorageTest`: a component of a provider id no factory has, imported without validation.
//! - `AbstractUserStorageDirtyDeletionTest.remove20UsersFromStorageProvider`: the first hundred names removed from the
//!   `user-password-map-arq` map.
//!
//! Boundary: `testEntityRemovalHooks`'s four lambdas (`UserMapStorage.groupRemovals` etc. count `preRemove` hooks of
//! group, role and realm removals, which the admin deletions do not call) and `testCredentialCRUD` /
//! `testCRUDCredentialsOfDifferentUser` are not recognised. No other client is looked up through this model (the token endpoint's lookups do not fill [`CACHE`]), a
//! realm or component removal does not evict, and `testRefreshWithOfflineToken` (a serialized `RefreshToken`) is not
//! recognised.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::json;

use super::federated_storage as fed;
use crate::java::jser::Value;
use crate::providers::boxed;
use crate::providers::custom_storage as cs;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Captured, Entry, Kind, Thrown, recognise};
use crate::realm::Realm;
use crate::realm::keys::{self, Config};
use crate::store::Write;

const CLIENT_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.ClientStorageTest";
const USER_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.UserStorageTest";
const BROKEN_TEST: &str = "org.keycloak.testsuite.federation.storage.BrokenUserStorageTest";
const FAILURE_TEST: &str = "org.keycloak.testsuite.federation.storage.UserStorageFailureTest";
const ROLE_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.RoleStorageTest";
const GROUP_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.GroupStorageTest";
const BACKWARDS_TEST: &str =
    "org.keycloak.testsuite.federation.storage.BackwardsCompatibilityUserStorageTest";
const DIRTY_DELETION: &str =
    "org.keycloak.testsuite.federation.storage.AbstractUserStorageDirtyDeletionTest";

/// The realm every lambda of these classes works in (`AuthRealm.TEST`).
const TEST_REALM: &str = "test";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lambda {
    /// `testIsCached`: the hardcoded client is not null and is served by the realm cache.
    IsCached,
    /// `testNotCached`: the hardcoded client is not null and is not a cache adapter.
    NotCached,
    /// `setDefaultCachePolicy`: the first client storage provider's policy `DEFAULT`.
    SetDefault,
    /// `testNoCache`: its policy `NO_CACHE`.
    NoCache,
    /// `testMaxLifespan`: `MAX_LIFESPAN` of one hour.
    MaxLifespan,
    /// `testDailyEviction`: `EVICT_DAILY` at this time tomorrow's hour (an hour from now).
    Daily,
    /// `testWeeklyEviction`: `EVICT_WEEKLY` four days from now.
    Weekly,
    /// `testSearchTimeout`'s first lambda (hardcoded client id, provider id, the delay key): the three searches, then
    /// the delay switched on.
    SearchThenDelay,
    /// `testSearchTimeout`'s second lambda (hardcoded client id): the delayed provider's client is left out.
    SearchDelayed,
    /// `testClientStats`: the user and offline session counts of `hardcoded-client` and `direct-grant`.
    ClientStats,
    /// `UserStorageTest.afterTestCleanUp`: `thor`'s local copy removed, the user cache and the map factory cleared.
    UserCleanup,
    /// `clearUserCache`.
    UserClearCache,
    /// `setFirstname(username, firstname)` (`userStorageManager()`, behind the cache).
    UserSetFirstName,
    /// `validateFirstname(username, firstname)` (`session.users()`, through the cache).
    UserValidateFirstName,
    /// `testNoCache`: the user is not a `CachedUserModel` (its first two lambdas).
    UserNotCached,
    /// `testNoCache`'s third lambda: the user is a `CachedUserModel`.
    UserCached,
    /// `testGrantRoleTwice`.
    UserGrantTwice,
    /// `testRoleMembership`.
    UserRoleMembers,
    /// `testQuery`'s search by a single attribute.
    UserQueryAttribute,
    /// `storeAndReadUserWithLongAttributeValue`.
    UserLongAttribute,
    /// `searchByLongAttributeValue`.
    UserSearchLongAttribute,
    /// `testLifecycle`'s first lambda (counters reset, a user added and a lookup, then the session closes).
    UserLifecycleOpen,
    /// `testLifecycle`'s second lambda (the counters after that session closed).
    UserLifecycleClosed,
    /// `BackwardsCompatibilityUserStorageTest.assertUserDontHaveDBCredentials`.
    BackwardsNoDbCredentials,
    /// `assertUserHasOTPCredentialInUserStorage`'s fetch: `BackwardsCompatibilityUserStorageFactory.hasUserOTP("otp1")`.
    BackwardsHasOtp,
    /// `assertUserHasRecoveryKeysCredentialInUserStorage`'s fetch: `hasRecoveryCodes("otp1")`.
    BackwardsHasRecoveryCodes,
    /// `RoleStorageTest.testGetRole`: `realm.getRole("hardcoded-role")` is not null.
    RoleGet,
    /// `testGetRoleById` (the provider id): `realm.getRoleById(f:<provider>:hardcoded-role)` is not null.
    RoleGetById,
    /// `testSearchTimeout`'s first lambda (role name, provider id, delay key): the search, then the delay switched on.
    RoleSearchThenDelay,
    /// Its second (role name): the delayed provider's role is left out.
    RoleSearchDelayed,
    /// `GroupStorageTest.testGetGroupById` (the provider id).
    GroupGetById,
    /// `testSearchTimeout`'s first lambda (group name, provider id, delay key).
    GroupSearchThenDelay,
    /// Its second (group name).
    GroupSearchDelayed,
    /// `testEntityRemovalHooks`'s first lambda: the three removal counters reset.
    HooksReset,
    /// Its second: two group removals counted, the realm counter reset.
    HooksGroups,
    /// Its third: two role removals counted, the realm counter reset.
    HooksRoles,
    /// Its fourth: one realm removal counted, the counter reset.
    HooksRealm,
    /// `testCRUDCredentialsOfDifferentUser`'s lambda: an OTP credential (no label) for `thor` in the federated storage.
    DifferentUserOtp,
    /// `BrokenUserStorageTest.testBootWithBadProviderId`.
    BrokenImport,
    /// `BrokenUserStorageTest.resetSystemProperty`.
    BrokenReset,
    /// `AbstractUserStorageDirtyDeletionTest.remove20UsersFromStorageProvider`.
    DirtyDeletion,
    /// `UserStorageFailureTest.addProvidersBeforeTest`'s lambda (captured: the auth server root).
    FailureSetup,
    /// `evictUser(username)`.
    FailureEvict,
    /// `toggleForceFail(failureProviderId, toggle)`.
    FailureToggleFail,
    /// `toggleProviderEnabled(failureProviderId, toggle)`.
    FailureToggleEnabled,
    /// `testKeycloak5926`'s first lambda: `billb`'s local copy removed.
    FailureRemoveLocal,
    /// Its second: `billb` is found (imported).
    FailureImported,
    /// Its third: the searches, counts and the read-only user while the provider is disabled.
    FailureDisabled,
    /// Its fourth and fifth: `billb` is not cached.
    FailureNotCached,
    /// Its sixth: `billb` is cached again.
    FailureCached,
}

const fn entry(method: &'static str, args: &'static [Kind], lambda: Lambda) -> Entry<Lambda> {
    of(CLIENT_STORAGE_TEST, method, args, lambda)
}

const fn user(method: &'static str, args: &'static [Kind], lambda: Lambda) -> Entry<Lambda> {
    of(USER_STORAGE_TEST, method, args, lambda)
}

const fn of(
    class: &'static str,
    method: &'static str,
    args: &'static [Kind],
    lambda: Lambda,
) -> Entry<Lambda> {
    Entry {
        class,
        method,
        args,
        lambda,
    }
}

const TABLE: &[Entry<Lambda>] = &[
    of(
        BACKWARDS_TEST,
        "lambda$assertUserDontHaveDBCredentials$26a8868a$1",
        &[],
        Lambda::BackwardsNoDbCredentials,
    ),
    of(
        BACKWARDS_TEST,
        "lambda$assertUserHasOTPCredentialInUserStorage$921612f2$1",
        &[],
        Lambda::BackwardsHasOtp,
    ),
    of(
        BACKWARDS_TEST,
        "lambda$assertUserHasRecoveryKeysCredentialInUserStorage$4f9c453f$1",
        &[],
        Lambda::BackwardsHasRecoveryCodes,
    ),
    of(
        ROLE_STORAGE_TEST,
        "lambda$testGetRole$26a8868a$1",
        &[],
        Lambda::RoleGet,
    ),
    of(
        ROLE_STORAGE_TEST,
        "lambda$testGetRoleById$a0cd7b4$1",
        &[Kind::Str],
        Lambda::RoleGetById,
    ),
    of(
        ROLE_STORAGE_TEST,
        "lambda$testSearchTimeout$656f6118$1",
        &[Kind::Str, Kind::Str, Kind::Str],
        Lambda::RoleSearchThenDelay,
    ),
    of(
        ROLE_STORAGE_TEST,
        "lambda$testSearchTimeout$bb7656$1",
        &[Kind::Str],
        Lambda::RoleSearchDelayed,
    ),
    of(
        GROUP_STORAGE_TEST,
        "lambda$testGetGroupById$a0cd7b4$1",
        &[Kind::Str],
        Lambda::GroupGetById,
    ),
    of(
        GROUP_STORAGE_TEST,
        "lambda$testSearchTimeout$7a165ae1$1",
        &[Kind::Str, Kind::Str, Kind::Str],
        Lambda::GroupSearchThenDelay,
    ),
    of(
        GROUP_STORAGE_TEST,
        "lambda$testSearchTimeout$419edad$1",
        &[Kind::Str],
        Lambda::GroupSearchDelayed,
    ),
    entry("lambda$testIsCached$26a8868a$1", &[], Lambda::IsCached),
    entry("lambda$testNotCached$26a8868a$1", &[], Lambda::NotCached),
    entry(
        "lambda$setDefaultCachePolicy$26a8868a$1",
        &[],
        Lambda::SetDefault,
    ),
    entry("lambda$testNoCache$26a8868a$1", &[], Lambda::NoCache),
    entry(
        "lambda$testMaxLifespan$26a8868a$1",
        &[],
        Lambda::MaxLifespan,
    ),
    entry("lambda$testDailyEviction$26a8868a$1", &[], Lambda::Daily),
    entry("lambda$testWeeklyEviction$26a8868a$1", &[], Lambda::Weekly),
    entry(
        "lambda$testSearchTimeout$bdd1246d$1",
        &[Kind::Str, Kind::Str, Kind::Str],
        Lambda::SearchThenDelay,
    ),
    entry(
        "lambda$testSearchTimeout$a0f1f5a1$1",
        &[Kind::Str],
        Lambda::SearchDelayed,
    ),
    entry(
        "lambda$testClientStats$26a8868a$1",
        &[],
        Lambda::ClientStats,
    ),
    user(
        "lambda$afterTestCleanUp$26a8868a$1",
        &[],
        Lambda::UserCleanup,
    ),
    user(
        "lambda$clearUserCache$26a8868a$1",
        &[],
        Lambda::UserClearCache,
    ),
    user(
        "lambda$setFirstname$4d561149$1",
        &[Kind::Str, Kind::Str],
        Lambda::UserSetFirstName,
    ),
    user(
        "lambda$validateFirstname$4d561149$1",
        &[Kind::Str, Kind::Str],
        Lambda::UserValidateFirstName,
    ),
    user("lambda$testNoCache$26a8868a$1", &[], Lambda::UserNotCached),
    user("lambda$testNoCache$26a8868a$2", &[], Lambda::UserNotCached),
    user("lambda$testNoCache$26a8868a$3", &[], Lambda::UserCached),
    user(
        "lambda$testGrantRoleTwice$26a8868a$1",
        &[],
        Lambda::UserGrantTwice,
    ),
    user(
        "lambda$testRoleMembership$26a8868a$1",
        &[],
        Lambda::UserRoleMembers,
    ),
    user(
        "lambda$testQuery$26a8868a$1",
        &[],
        Lambda::UserQueryAttribute,
    ),
    user(
        "lambda$storeAndReadUserWithLongAttributeValue$26a8868a$1",
        &[],
        Lambda::UserLongAttribute,
    ),
    user(
        "lambda$searchByLongAttributeValue$26a8868a$1",
        &[],
        Lambda::UserSearchLongAttribute,
    ),
    user(
        "lambda$testLifecycle$26a8868a$1",
        &[],
        Lambda::UserLifecycleOpen,
    ),
    user(
        "lambda$testLifecycle$26a8868a$2",
        &[],
        Lambda::UserLifecycleClosed,
    ),
    user(
        "lambda$testCRUDCredentialsOfDifferentUser$26a8868a$1",
        &[],
        Lambda::DifferentUserOtp,
    ),
    user(
        "lambda$testEntityRemovalHooks$26a8868a$1",
        &[],
        Lambda::HooksReset,
    ),
    user(
        "lambda$testEntityRemovalHooks$26a8868a$2",
        &[],
        Lambda::HooksGroups,
    ),
    user(
        "lambda$testEntityRemovalHooks$26a8868a$3",
        &[],
        Lambda::HooksRoles,
    ),
    user(
        "lambda$testEntityRemovalHooks$26a8868a$4",
        &[],
        Lambda::HooksRealm,
    ),
    of(
        BROKEN_TEST,
        "lambda$testBootWithBadProviderId$26a8868a$1",
        &[],
        Lambda::BrokenImport,
    ),
    of(
        BROKEN_TEST,
        "lambda$resetSystemProperty$26a8868a$1",
        &[],
        Lambda::BrokenReset,
    ),
    of(
        DIRTY_DELETION,
        "remove20UsersFromStorageProvider",
        &[],
        Lambda::DirtyDeletion,
    ),
    of(
        FAILURE_TEST,
        "lambda$addProvidersBeforeTest$d5467633$1",
        &[Kind::Str],
        Lambda::FailureSetup,
    ),
    of(
        FAILURE_TEST,
        "lambda$evictUser$b18dd794$1",
        &[Kind::Str],
        Lambda::FailureEvict,
    ),
    of(
        FAILURE_TEST,
        "lambda$toggleForceFail$dceb957a$1",
        &[Kind::Str, Kind::Bool],
        Lambda::FailureToggleFail,
    ),
    of(
        FAILURE_TEST,
        "lambda$toggleProviderEnabled$dceb957a$1",
        &[Kind::Str, Kind::Bool],
        Lambda::FailureToggleEnabled,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$1",
        &[],
        Lambda::FailureRemoveLocal,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$2",
        &[],
        Lambda::FailureImported,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$3",
        &[],
        Lambda::FailureDisabled,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$4",
        &[],
        Lambda::FailureNotCached,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$5",
        &[],
        Lambda::FailureNotCached,
    ),
    of(
        FAILURE_TEST,
        "lambda$testKeycloak5926$26a8868a$6",
        &[],
        Lambda::FailureCached,
    ),
];

/// The cache timestamps (Keycloak's clock, milliseconds) of the storage clients' cached entries, by client id.
static CACHE: Mutex<Option<HashMap<String, i64>>> = Mutex::new(None);

fn cache<T>(f: impl FnOnce(&mut HashMap<String, i64>) -> T) -> T {
    let mut guard = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(HashMap::new))
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const HOUR_MS: i64 = 60 * 60 * 1000;
const MINUTE_MS: i64 = 60 * 1000;

/// A component's cache policy, as `CacheableStorageProviderModel` reads its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Policy {
    enabled: bool,
    kind: Option<String>,
    max_lifespan: i64,
    hour: i64,
    minute: i64,
    day: i64,
    invalid_before: i64,
}

impl Policy {
    fn of(config: &Config) -> Policy {
        let num = |k: &str| {
            keys::get(config, k)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(-1)
        };
        Policy {
            enabled: keys::get(config, "enabled").is_none_or(|v| v.eq_ignore_ascii_case("true")),
            kind: keys::get(config, "cachePolicy").map(str::to_owned),
            max_lifespan: num("maxLifespan"),
            hour: num("evictionHour"),
            minute: num("evictionMinute"),
            day: num("evictionDay"),
            invalid_before: num("cacheInvalidBefore"),
        }
    }

    /// `CacheableStorageProviderModel.shouldInvalidate(cached)` at `now`.
    fn should_invalidate(&self, cached_at: i64, now: i64) -> bool {
        if !self.enabled {
            return true;
        }
        let Some(kind) = self.kind.as_deref() else {
            return false;
        };
        match kind {
            "NO_CACHE" => true,
            _ if cached_at < self.invalid_before => true,
            "MAX_LIFESPAN" => cached_at + self.max_lifespan < now,
            "EVICT_DAILY" => cached_at <= daily_eviction_boundary(self.hour, self.minute, now),
            "EVICT_WEEKLY" => {
                cached_at <= weekly_timeout(self.day, self.hour, self.minute, now) - 7 * DAY_MS
            }
            _ => false,
        }
    }

    /// Whether `cacheClient` stores an entry at all (a disabled provider or `NO_CACHE` is served straight).
    fn cacheable(&self) -> bool {
        self.enabled && self.kind.as_deref() != Some("NO_CACHE")
    }
}

/// `Calendar` arithmetic in UTC with Sunday-first weeks (the JVM's default in the oracle's container).
fn day_start(ms: i64) -> i64 {
    ms.div_euclid(DAY_MS) * DAY_MS
}

/// `Calendar.DAY_OF_WEEK` (Sunday is 1) of a day's start.
fn day_of_week(ms: i64) -> i64 {
    (ms.div_euclid(DAY_MS) + 4).rem_euclid(7) + 1
}

/// `CacheableStorageProviderModel.dailyEvictionBoundary`.
fn daily_eviction_boundary(hour: i64, minute: i64, now: i64) -> i64 {
    let at = day_start(now) + hour * HOUR_MS + minute * MINUTE_MS;
    if at > now { at - DAY_MS } else { at }
}

/// `CacheableStorageProviderModel.weeklyTimeout`: the given weekday (Sunday is 1) of the current week at `hour:minute`,
/// a week later when that has passed.
fn weekly_timeout(day: i64, hour: i64, minute: i64, now: i64) -> i64 {
    let week_start = day_start(now) - (day_of_week(now) - 1) * DAY_MS;
    let at = week_start + (day - 1) * DAY_MS + hour * HOUR_MS + minute * MINUTE_MS;
    if at < now { at + 7 * DAY_MS } else { at }
}

/// The first client storage provider of the realm (`getClientStorageProvidersStream().findFirst()`).
fn client_provider(realm: &Realm) -> Option<&crate::realm::model::Component> {
    realm
        .components
        .iter()
        .find(|c| c.provider_type.as_deref() == Some(cs::CLIENT_STORAGE))
}

/// `realm.getClientByClientId(client_id)` past the local clients: the storage client and whether the realm cache
/// serves it (`true`) or the provider directly (`false`).
async fn lookup(realm: &Realm, client_id: &str) -> Result<Option<bool>, Stop> {
    if realm.client_by_client_id(client_id).is_some() {
        // A local client is always a cache adapter here.
        return Ok(Some(true));
    }
    let Some(found) = cs::hardcoded_by_client_id(&realm.id, client_id)
        .await
        .map_err(Stop::Server)?
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let Some(component) = cs::component(&found.component)
        .await
        .map_err(Stop::Server)?
    else {
        return Ok(None);
    };
    let policy = Policy::of(&component.config);
    let now = crate::clock::current_time_millis();
    let id = found.id();
    let cached_at = cache(|c| c.get(&id).copied());
    Ok(Some(match cached_at {
        // `validateCache`: an entry the policy invalidates is dropped and the provider answers directly.
        Some(at) if policy.should_invalidate(at, now) => {
            cache(|c| c.remove(&id));
            false
        }
        Some(_) => true,
        // `cacheClient`: a miss is stored unless the policy keeps it out.
        None if policy.cacheable() => {
            cache(|c| c.insert(id, now));
            true
        }
        None => false,
    }))
}

fn test_realm() -> Result<std::sync::Arc<Realm>, Stop> {
    crate::realm::realm(TEST_REALM).ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `realm.updateComponent(model)` after `changes` of the configuration: the stored rows replaced, the realm reloaded.
async fn update_component(id: &str, changes: &[(&str, String)]) -> Result<(), Stop> {
    let component = cs::component(id)
        .await
        .map_err(Stop::Server)?
        .ok_or(Stop::Thrown(Thrown::NullPointer))?;
    let mut config: Config = component.config.clone();
    for (k, v) in changes {
        keys::put(&mut config, k, v.clone());
    }
    let mut writes = vec![Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(id))],
    }];
    for (k, values) in &config {
        for v in values {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            });
        }
    }
    crate::store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    // `realm.updateComponent` evicts the provider's clients from the realm cache ("updating component should evict").
    let prefix = format!("f:{id}:");
    cache(|c| c.retain(|k, _| !k.starts_with(&prefix)));
    Ok(())
}

/// `searchClientsByClientIdStream(realm, "client", first, max)`: the local clients first (by `clientId`), then the
/// storage providers', paged over the whole.
async fn search_client_ids(
    realm: &Realm,
    first: Option<usize>,
    max: Option<usize>,
) -> Result<Vec<String>, Stop> {
    let mut local: Vec<String> = realm
        .clients
        .iter()
        .filter(|c| crate::user_profile::java_lower(&c.client_id).contains("client"))
        .map(|c| c.client_id.clone())
        .collect();
    local.sort();
    let stored = cs::hardcoded_search(&realm.id, "client")
        .await
        .map_err(Stop::Server)?;
    local.extend(stored.into_iter().filter_map(|c| c.client_id));
    let skip = first.unwrap_or(0);
    Ok(local
        .into_iter()
        .skip(skip)
        .take(max.unwrap_or(usize::MAX))
        .collect())
}

/// `session.roles().searchForRolesStream(realm, "role", null, null)` / `session.groups().searchForGroupByNameStream(
/// realm, "group", false, null, null)`: the local ones whose name contains the search, ignoring case, then the
/// providers' (a provider with `delayed_search` sleeps past the manager's timeout and is dropped).
async fn search_names(realm: &Realm, group: bool) -> Result<Vec<String>, Stop> {
    let search = if group { "group" } else { "role" };
    let mut found: Vec<String> = if group {
        crate::store::backend()
            .select("keycloak_group", &[("realm_id", json!(realm.id))])
            .await?
            .iter()
            .filter_map(|r| r.opt("name").map(str::to_owned))
            .collect()
    } else {
        realm
            .roles
            .values()
            .filter(|r| r.client.is_none())
            .map(|r| r.name.clone())
            .collect()
    };
    found.retain(|n| crate::user_profile::java_lower(n).contains(search));
    found.sort();
    let stored = cs::hardcoded_names(&realm.id, group)
        .await
        .map_err(Stop::Server)?;
    found.extend(
        stored
            .into_iter()
            .filter(|n| !n.delayed_search && n.matches(search))
            .map(|n| n.name),
    );
    Ok(found)
}

/// Hamcrest's `assertThat(list, allOf(hasItem(a), not(hasItem(b))))` failure as keyclaw reports it.
fn mismatch(found: &[String]) -> Stop {
    Stop::Thrown(Thrown::Assertion(format!(
        "\nExpected: the clients searched\n     but: was {found:?}"
    )))
}

fn expect(found: &[String], has: &[&str], hasnt: &[&str]) -> Result<(), Stop> {
    let ok = has.iter().all(|h| found.iter().any(|f| f == h))
        && hasnt.iter().all(|h| !found.iter().any(|f| f == h));
    if ok { Ok(()) } else { Err(mismatch(found)) }
}

/// The user cache's entries: user id -> (cache timestamp, the first name the entry was filled with).
static USER_CACHE: Mutex<Option<HashMap<String, (i64, Option<String>)>>> = Mutex::new(None);

fn user_cache<T>(f: impl FnOnce(&mut HashMap<String, (i64, Option<String>)>) -> T) -> T {
    let mut guard = USER_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(HashMap::new))
}

/// `UserMapStorage.allocations` / `closings`.
static ALLOCATIONS: AtomicI64 = AtomicI64::new(0);
static CLOSINGS: AtomicI64 = AtomicI64::new(0);

/// `session.users().getUserByUsername(realm, username)` through the user cache (`UserCacheSession`): the user, whether
/// a `CachedUserModel` answered, and the first name it shows (the entry's when it answered, else the stored one). A
/// local user is always cached.
async fn cached_user(
    realm: &Realm,
    username: &str,
) -> Result<Option<(crate::users::User, bool, Option<String>)>, Stop> {
    let Some(user) = cs::user_by_username(&realm.id, username)
        .await
        .map_err(Stop::Server)?
    else {
        return Ok(None);
    };
    Ok(Some(residency(user).await?))
}

/// The user cache's view of a user a lookup answered: whether a `CachedUserModel` serves it under its provider's cache
/// policy, and the first name it shows (see [`cached_user`]).
async fn residency(
    user: crate::users::User,
) -> Result<(crate::users::User, bool, Option<String>), Stop> {
    let current = user.first_name.clone();
    let Some(link) = user.federation_link.clone() else {
        return Ok((user, true, current));
    };
    let Some(component) = cs::component(&link).await.map_err(Stop::Server)? else {
        return Ok((user, false, current));
    };
    let policy = Policy::of(&component.config);
    let now = crate::clock::current_time_millis();
    let entry = user_cache(|c| c.get(&user.id).cloned());
    Ok(match entry {
        Some((at, snapshot)) if !policy.should_invalidate(at, now) => (user, true, snapshot),
        // An entry the policy evicts is reloaded from the provider and cached again at once
        // (`UserCacheSession.getUserByUsername`: `invalidate`, then `cacheUser` of the fresh model).
        Some(_) if policy.cacheable() => {
            user_cache(|c| c.insert(user.id.clone(), (now, current.clone())));
            (user, true, current)
        }
        Some(_) => {
            user_cache(|c| c.remove(&user.id));
            (user, false, current)
        }
        None if policy.cacheable() => {
            user_cache(|c| c.insert(user.id.clone(), (now, current.clone())));
            (user, true, current)
        }
        None => (user, false, current),
    })
}

/// `UserStorageTest.testCredentialCRUD` (a `@ModelTest`): a federated user's credentials in the
/// federated store, in the order `createStoredCredential` appends them and `moveStoredCredentialTo` /
/// `removeStoredCredentialById` rearrange them (`JpaUserFederatedStorageProvider`).
pub(in crate::providers::testsuite) async fn credential_crud() -> Result<(), Stop> {
    use crate::providers::run_on_server::junit;

    let realm = test_realm()?;
    let user = cs::user_by_username(&realm.id, "thor")
        .await
        .map_err(Stop::Server)?
        .ok_or(Stop::Thrown(Thrown::NullPointer))?;
    let uid = user.id.as_str();
    // `Assert.assertFalse(StorageId.isLocalStorage(user.getId()))`.
    junit::assert_false(!uid.starts_with("f:"), None)?;
    junit::assert_equals(0, fed::stored_credentials(uid).await?.len() as i64, None)?;
    // `PasswordCredentialModel.createFromValues("my-algorithm", "theSalt".getBytes(), 22, "ABC")`.
    let password = create_stored(
        &realm,
        uid,
        fed::Credential {
            id: None,
            kind: "password".into(),
            user_label: None,
            created_date: Some(crate::clock::current_time_millis()),
            secret_data: r#"{"value":"ABC","salt":"dGhlU2FsdA==","additionalParameters":{}}"#
                .into(),
            credential_data:
                r#"{"hashIterations":22,"algorithm":"my-algorithm","additionalParameters":{}}"#
                    .into(),
        },
    )
    .await?;
    let otp1 = create_stored(&realm, uid, otp_credential(&realm, "secret1", "label1")).await?;
    let otp2 = create_stored(&realm, uid, otp_credential(&realm, "secret2", "label2")).await?;

    assert_order(uid, &[&password, &otp1, &otp2]).await?;
    junit::assert_false(
        fed::move_credential_to(uid, &password, Some("not-known")).await?,
        None,
    )?;
    junit::assert_false(
        fed::move_credential_to(uid, "not-known", Some(&otp2)).await?,
        None,
    )?;
    junit::assert_true(
        fed::move_credential_to(uid, &otp2, Some(&password)).await?,
        None,
    )?;
    assert_order(uid, &[&password, &otp2, &otp1]).await?;
    junit::assert_true(fed::move_credential_to(uid, &otp2, None).await?, None)?;
    assert_order(uid, &[&otp2, &password, &otp1]).await?;
    junit::assert_true(
        fed::move_credential_to(uid, &password, Some(&otp1)).await?,
        None,
    )?;
    assert_order(uid, &[&otp2, &otp1, &password]).await?;
    junit::assert_true(
        fed::move_credential_to(uid, &otp2, Some(&password)).await?,
        None,
    )?;
    assert_order(uid, &[&otp1, &password, &otp2]).await?;
    junit::assert_true(fed::remove_credential(uid, &password).await?, None)?;
    assert_order(uid, &[&otp1, &otp2]).await?;
    Ok(())
}

/// `createStoredCredential(model)`: the new credential's id.
async fn create_stored(realm: &Realm, user_id: &str, c: fed::Credential) -> Result<String, Stop> {
    fed::create_credential(realm, user_id, &c)
        .await?
        .map_err(|d| Stop::Server(format!("ModelDuplicateException: {}", d.0)))
}

/// `OTPCredentialModel.createFromPolicy(realm, secret, label)`.
fn otp_credential(realm: &Realm, secret: &str, label: &str) -> fed::Credential {
    fed::Credential {
        id: None,
        kind: "otp".into(),
        user_label: Some(label.into()),
        created_date: Some(crate::clock::current_time_millis()),
        secret_data: format!(r#"{{"value":{}}}"#, crate::json::json_string(secret)),
        credential_data: format!(
            r#"{{"subType":{},"digits":{},"counter":{},"period":{},"algorithm":{}}}"#,
            crate::json::json_string(realm.column_str("otp_policy_type").unwrap_or("totp")),
            realm.column_i64("otp_policy_digits"),
            realm.column_i64("otp_policy_counter"),
            realm.column_i64("otp_policy_period"),
            crate::json::json_string(realm.column_str("otp_policy_alg").unwrap_or("HmacSHA1")),
        ),
    }
}

/// `assertOrder(list, ids...)`: its `assertEquals(list.get(i).getId(), ids[i])` puts the stored id first.
async fn assert_order(user_id: &str, expected: &[&String]) -> Result<(), Stop> {
    use crate::providers::run_on_server::junit;

    let list = fed::stored_credentials(user_id).await?;
    junit::assert_equals(expected.len() as i64, list.len() as i64, None)?;
    for (c, e) in list.iter().zip(expected) {
        junit::assert_equals_str(c.id.as_deref(), Some(e.as_str()), None)?;
    }
    Ok(())
}

fn quoted(v: Option<&str>) -> String {
    v.map_or("null".to_owned(), |v| format!("\"{v}\""))
}

/// Hamcrest `equalTo` failing.
fn not_equal(expected: Option<&str>, actual: Option<&str>) -> Stop {
    Stop::Thrown(Thrown::Assertion(format!(
        "\nExpected: {}\n     but: was {}",
        quoted(expected),
        quoted(actual)
    )))
}

/// JUnit's `assertEquals(long, long)` failing.
fn not_equal_long(expected: i64, actual: i64) -> Stop {
    Stop::Thrown(Thrown::Assertion(format!(
        "expected:<{expected}> but was:<{actual}>"
    )))
}

fn thor_missing() -> Stop {
    Stop::Thrown(Thrown::NullPointer)
}

/// A random alphanumeric string of `len` characters (Keycloak's tests use `RandomStringUtils.random(len, true, true)`).
fn random_alphanumeric(len: usize) -> String {
    let mut out = String::with_capacity(len + 32);
    while out.len() < len {
        out.extend(
            crate::crypto::uuid_v4()
                .chars()
                .filter(char::is_ascii_alphanumeric),
        );
    }
    out.truncate(len);
    out
}

/// The usernames of the federated users whose attribute `name` is exactly `value` (the search is case sensitive).
async fn federated_by_attribute(
    realm: &Realm,
    name: &str,
    value: &str,
) -> Result<Vec<String>, Stop> {
    let rows = crate::store::backend()
        .select(
            "fed_user_attribute",
            &[("realm_id", json!(realm.id)), ("name", json!(name))],
        )
        .await?;
    let mut out = Vec::new();
    for r in rows.iter() {
        let stored = r
            .opt("value")
            .or(r.value("long_value").as_str())
            .unwrap_or_default();
        if stored != value {
            continue;
        }
        if let Some((provider, external)) = cs::storage_id(r.str("user_id"))
            && let Some(user) = cs::user_by_storage_id(provider, external)
                .await
                .map_err(Stop::Server)?
        {
            out.push(user.username);
        }
    }
    Ok(out)
}

/// `session.users().getRoleMembersStream(realm, role)` as usernames: the local members, then the federated ones.
async fn role_members(role_id: &str) -> Result<Vec<String>, Stop> {
    let mut out = Vec::new();
    let backend = crate::store::backend();
    for r in backend
        .select("user_role_mapping", &[("role_id", json!(role_id))])
        .await?
        .iter()
    {
        if let Some(user) = crate::users::by_id(r.str("user_id")).await? {
            out.push(user.username);
        }
    }
    for r in backend
        .select("fed_user_role_mapping", &[("role_id", json!(role_id))])
        .await?
        .iter()
    {
        if let Some((provider, external)) = cs::storage_id(r.str("user_id"))
            && let Some(user) = cs::user_by_storage_id(provider, external)
                .await
                .map_err(Stop::Server)?
        {
            out.push(user.username);
        }
    }
    Ok(out)
}

/// `MatcherAssert.assertThat(users, containsInAnyOrder(expected…))`. Collection order is not contract: compared sorted.
fn any_order(found: &mut Vec<String>, expected: &[&str]) -> Result<(), Stop> {
    found.sort();
    let mut want: Vec<&str> = expected.to_vec();
    want.sort_unstable();
    if found.iter().map(String::as_str).eq(want.iter().copied()) {
        Ok(())
    } else {
        Err(Stop::Thrown(Thrown::Assertion(format!(
            "\nExpected: iterable with items {want:?} in any order\n     but: was {found:?}"
        ))))
    }
}

fn realm_role<'r>(realm: &'r Realm, name: &str) -> Option<&'r crate::realm::model::Role> {
    realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == name)
}

/// `BrokenUserStorageTest`'s two lambdas (they work in `master`, not in `test`).
async fn broken(lambda: Lambda) -> Result<Answer, Stop> {
    // `System.setProperty` / `System.getProperties().remove(COMPONENT_PROVIDER_EXISTS_DISABLED)`.
    cs::set_component_provider_exists_disabled(lambda == Lambda::BrokenImport);
    if lambda == Lambda::BrokenImport {
        // `RealmAdapter.importComponentModel` with the validation switched off by the system property: the row,
        // whatever the provider id.
        let master = crate::realm::realm("master").ok_or(Stop::Thrown(Thrown::NullPointer))?;
        let id = crate::crypto::uuid_v4();
        let writes = vec![
            Write::Insert {
                table: "component",
                values: vec![
                    ("id", json!(id)),
                    ("name", json!("bad-provider-id")),
                    ("parent_id", json!(master.id)),
                    ("provider_id", json!("error")),
                    ("provider_type", json!(cs::USER_STORAGE)),
                    ("realm_id", json!(master.id)),
                    ("sub_type", serde_json::Value::Null),
                ],
            },
            Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!("priority")),
                    ("value", json!("2")),
                ],
            },
        ];
        crate::store::backend().execute(&writes).await?;
        crate::realm::reload().await?;
    }
    Ok(Answer::Nothing)
}

/// `testEntityRemovalHooks`'s four lambdas.
fn hooks(lambda: Lambda) -> Result<(), Stop> {
    match lambda {
        Lambda::HooksReset => {
            for r in [
                crate::users::Removal::Realm,
                crate::users::Removal::Group,
                crate::users::Removal::Role,
            ] {
                crate::users::set_removals(r, 0);
            }
        }
        _ => {
            let (what, expected) = match lambda {
                Lambda::HooksGroups => (crate::users::Removal::Group, 2),
                Lambda::HooksRoles => (crate::users::Removal::Role, 2),
                _ => (crate::users::Removal::Realm, 1),
            };
            let n = crate::users::removals(what);
            if n != expected {
                return Err(not_equal_long(expected, n));
            }
            // The realm counter is reset after the group and role checks, not after its own.
            crate::users::set_removals(crate::users::Removal::Realm, 0);
        }
    }
    Ok(())
}

/// `UserStorageFailureTest.LOCAL_USER`.
const LOCAL_USER: &str = "localUser";

/// `session.users().getUserByUsername(realm, name)` over the local users and the providers (`billb` is imported by its
/// provider), through the user cache.
async fn failure_user(
    realm: &Realm,
    username: &str,
) -> Result<Option<(crate::users::User, bool)>, Stop> {
    let Some(user) = crate::users::by_username(&realm.id, username)
        .await
        .map_err(Stop::Server)?
    else {
        return Ok(None);
    };
    let (user, cached, _) = residency(user).await?;
    Ok(Some((user, cached)))
}

/// How many users `searchForUserStream(realm, params)` lists: the local users matching (`username` as an infix of the
/// username for `exact == false`, the whole name otherwise, case-insensitively; `search` also looks at the email and
/// names); an enabled `failable-hardcoded-storage` component adds its `billb`, which is the local copy again.
async fn failure_search_count(realm: &Realm, value: &str, search: bool) -> Result<usize, Stop> {
    let value = crate::user_profile::java_lower(value);
    let rows = crate::store::backend()
        .select("user_entity", &[("realm_id", json!(realm.id))])
        .await?;
    let mut found = 0;
    for r in rows.iter() {
        if r.opt("service_account_client_link").is_some() {
            continue;
        }
        let mut fields = vec![r.opt("username")];
        if search {
            fields.extend([r.opt("email"), r.opt("first_name"), r.opt("last_name")]);
        }
        if fields
            .into_iter()
            .flatten()
            .any(|f| crate::user_profile::java_lower(f).contains(&value))
        {
            found += 1;
        }
    }
    Ok(found)
}

/// `UserStorageFailureTest`'s lambdas other than the setup.
async fn failure(lambda: Lambda, captured: &[Captured]) -> Result<(), Stop> {
    let realm = test_realm()?;
    let billb = cs::failable_username();
    match lambda {
        Lambda::FailureEvict => {
            let (user, _) = failure_user(&realm, captured[0].str())
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            user_cache(|c| c.remove(&user.id));
        }
        Lambda::FailureToggleFail => {
            update_component(
                captured[0].str(),
                &[("fail", captured[1].bool().to_string())],
            )
            .await?;
        }
        Lambda::FailureToggleEnabled => {
            update_component(
                captured[0].str(),
                &[("enabled", captured[1].bool().to_string())],
            )
            .await?;
        }
        Lambda::FailureRemoveLocal => {
            let rows = crate::store::backend()
                .select(
                    "user_entity",
                    &[
                        ("realm_id", json!(realm.id)),
                        ("username", json!(billb.to_lowercase())),
                    ],
                )
                .await?;
            if let Some(r) = rows.first() {
                let id = r.str("id").to_owned();
                let writes = crate::admin::users::removal_writes(&id)
                    .await
                    .map_err(Stop::Server)?;
                crate::store::backend().execute(&writes).await?;
                user_cache(|c| c.remove(&id));
            }
        }
        Lambda::FailureImported => {
            // `Assert.assertNotNull(user)`.
            if failure_user(&realm, &billb).await?.is_none() {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
        }
        Lambda::FailureDisabled => failure_disabled(&realm, &billb).await?,
        Lambda::FailureNotCached | Lambda::FailureCached => {
            let (user, cached) = failure_user(&realm, &billb)
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            if cached != (lambda == Lambda::FailureCached) {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
            failure_profile(&user, &billb)?;
        }
        _ => {}
    }
    Ok(())
}

/// `assertEquals(FailableHardcodedStorageProvider.username, user.getUsername())` and the same for the email.
fn failure_profile(user: &crate::users::User, username: &str) -> Result<(), Stop> {
    if user.username != username {
        return Err(not_equal(Some(username), Some(&user.username)));
    }
    let email = cs::failable_email();
    if user.email.as_deref() != Some(email.as_str()) {
        return Err(not_equal(Some(&email), user.email.as_deref()));
    }
    Ok(())
}

/// `testKeycloak5926`'s third lambda: the local user and `billb` found by each of the eight searches (a federated
/// provider disabled is not asked, so each is the local copy alone), the unrestricted search and count consumed, and
/// `billb` served uncached, read-only and disabled.
async fn failure_disabled(realm: &Realm, billb: &str) -> Result<(), Stop> {
    if failure_user(realm, LOCAL_USER).await?.is_none() {
        return Err(Stop::Thrown(Thrown::AssertionNoMessage));
    }
    // `UserModel.SEARCH` twice (with and without a page), then the `username` parameter twice.
    for (value, search) in [
        (LOCAL_USER, true),
        (billb, true),
        (LOCAL_USER, true),
        (billb, true),
        (LOCAL_USER, false),
        (billb, false),
        (LOCAL_USER, false),
        (billb, false),
    ] {
        let n = failure_search_count(realm, value, search).await?;
        if n != 1 {
            return Err(not_equal_long(1, n as i64));
        }
    }
    // `searchForUserStream(realm, emptyMap).count()` and `getUsersCount(realm)`: every provider is asked.
    failure_search_count(realm, "", true).await?;
    let (user, cached) = failure_user(realm, billb)
        .await?
        .ok_or(Stop::Thrown(Thrown::NullPointer))?;
    if cached {
        return Err(Stop::Thrown(Thrown::AssertionNoMessage));
    }
    failure_profile(&user, billb)?;
    if user.enabled {
        return Err(Stop::Thrown(Thrown::AssertionNoMessage));
    }
    // `user.setEmail("error@error.com")` must throw: the disabled provider's user is `ReadOnlyUserModelDelegate`.
    let read_only = match user.federation_link.as_deref() {
        Some(link) => cs::component(link)
            .await
            .map_err(Stop::Server)?
            .is_none_or(|c| !c.enabled()),
        None => false,
    };
    if !read_only {
        return Err(Stop::Thrown(Thrown::AssertionNoMessage));
    }
    Ok(())
}

async fn body(lambda: Lambda, captured: &[Captured]) -> Result<Answer, Stop> {
    if lambda == Lambda::BrokenImport || lambda == Lambda::BrokenReset {
        return boxed(|| broken(lambda)).await;
    }
    if lambda == Lambda::FailureSetup {
        return boxed(|| {
            crate::providers::java_setup::user_storage_failure_setup(captured[0].str())
        })
        .await
        .map_err(Stop::Server);
    }
    if matches!(
        lambda,
        Lambda::FailureEvict
            | Lambda::FailureToggleFail
            | Lambda::FailureToggleEnabled
            | Lambda::FailureRemoveLocal
            | Lambda::FailureImported
            | Lambda::FailureDisabled
            | Lambda::FailureNotCached
            | Lambda::FailureCached
    ) {
        return boxed(|| failure(lambda, captured))
            .await
            .map(|()| Answer::Nothing);
    }
    // The removal counters are server-wide statics: the realm may be gone (`testEntityRemovalHooks` removes it).
    if matches!(
        lambda,
        Lambda::HooksReset | Lambda::HooksGroups | Lambda::HooksRoles | Lambda::HooksRealm
    ) {
        return hooks(lambda).map(|()| Answer::Nothing);
    }
    // `getRealmByName("test")`: `afterTestCleanUp` returns on null, the others throw.
    let realm = match test_realm() {
        Ok(realm) => realm,
        Err(_) if lambda == Lambda::UserCleanup => return Ok(Answer::Nothing),
        Err(e) => return Err(e),
    };
    match lambda {
        Lambda::IsCached | Lambda::NotCached => {
            // `Assert.assertNotNull(hardcoded)`, then the `instanceof` assertion: both a bare `AssertionError`.
            match boxed(|| lookup(&realm, "hardcoded-client")).await? {
                Some(cached) if cached == (lambda == Lambda::IsCached) => {}
                _ => return Err(Stop::Thrown(Thrown::AssertionNoMessage)),
            }
        }
        Lambda::SetDefault
        | Lambda::NoCache
        | Lambda::MaxLifespan
        | Lambda::Daily
        | Lambda::Weekly => {
            let component = client_provider(&realm)
                .ok_or(Stop::Thrown(Thrown::NoValuePresent))?
                .id
                .clone();
            let now = crate::clock::system_millis();
            let mut changes: Vec<(&str, String)> = Vec::new();
            match lambda {
                Lambda::SetDefault => changes.push(("cachePolicy", "DEFAULT".into())),
                Lambda::NoCache => changes.push(("cachePolicy", "NO_CACHE".into())),
                Lambda::MaxLifespan => {
                    changes.push(("cachePolicy", "MAX_LIFESPAN".into()));
                    changes.push(("maxLifespan", (HOUR_MS).to_string()));
                }
                Lambda::Daily => {
                    // `Calendar.getInstance()` (the real clock) plus an hour.
                    let at = now + HOUR_MS;
                    changes.push(("cachePolicy", "EVICT_DAILY".into()));
                    changes.push((
                        "evictionHour",
                        (at.rem_euclid(DAY_MS) / HOUR_MS).to_string(),
                    ));
                    changes.push((
                        "evictionMinute",
                        (at.rem_euclid(HOUR_MS) / MINUTE_MS).to_string(),
                    ));
                }
                _ => {
                    let at = now + 4 * DAY_MS;
                    changes.push(("cachePolicy", "EVICT_WEEKLY".into()));
                    changes.push(("evictionDay", day_of_week(at).to_string()));
                    changes.push((
                        "evictionHour",
                        (at.rem_euclid(DAY_MS) / HOUR_MS).to_string(),
                    ));
                    changes.push((
                        "evictionMinute",
                        (at.rem_euclid(HOUR_MS) / MINUTE_MS).to_string(),
                    ));
                }
            }
            boxed(|| update_component(&component, &changes)).await?;
        }
        Lambda::SearchThenDelay => {
            let hardcoded = captured[0].str();
            let provider = captured[1].str();
            let delay_key = captured[2].str();
            let all = boxed(|| search_client_ids(&realm, None, None)).await?;
            expect(&all, &[hardcoded, "root-url-client"], &[])?;
            let first_page = boxed(|| search_client_ids(&realm, Some(0), Some(1))).await?;
            expect(&first_page, &["root-url-client"], &[hardcoded])?;
            let second_page = boxed(|| search_client_ids(&realm, Some(1), Some(1))).await?;
            expect(&second_page, &[hardcoded], &["root-url-client"])?;
            let changes = [(delay_key, "true".into())];
            boxed(|| update_component(provider, &changes)).await?;
        }
        Lambda::UserCleanup => {
            // `getRealmByName("test") == null` returns before anything; `userLocalStorage.removeUser` finds a stored
            // user only (a federated `thor` is no `UserEntity`).
            if let Some(user) = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
            {
                let key = [("id", json!(user.id))];
                let stored = boxed(|| crate::store::backend().select("user_entity", &key)).await?;
                if !stored.is_empty() {
                    let writes = boxed(|| crate::admin::users::removal_writes(&user.id)).await?;
                    boxed(|| crate::store::backend().execute(&writes)).await?;
                }
                user_cache(HashMap::clear);
                crate::admin::cache_residency::clear_users();
            }
            cs::map_clear();
        }
        Lambda::UserClearCache => {
            user_cache(HashMap::clear);
            crate::admin::cache_residency::clear_users();
        }
        Lambda::UserSetFirstName => {
            let user = boxed(|| cs::user_by_username(&realm.id, captured[0].str()))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            boxed(|| {
                fed::set_single_attribute(&realm, &user.id, cs::FIRST_NAME, captured[1].str())
            })
            .await?;
        }
        Lambda::UserValidateFirstName => {
            let (_, _, shown) = boxed(|| cached_user(&realm, captured[0].str()))
                .await?
                .ok_or_else(thor_missing)?;
            if shown.as_deref() != Some(captured[1].str()) {
                return Err(not_equal(Some(captured[1].str()), shown.as_deref()));
            }
        }
        Lambda::UserNotCached | Lambda::UserCached => {
            let (_, cached, _) = boxed(|| cached_user(&realm, "thor"))
                .await?
                .ok_or_else(thor_missing)?;
            if cached != (lambda == Lambda::UserCached) {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
        }
        Lambda::UserGrantTwice => {
            let user = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            let role = realm_role(&realm, "role").ok_or_else(thor_missing)?;
            if !boxed(|| fed::role_mappings(&user.id))
                .await?
                .contains(&role.id)
            {
                boxed(|| fed::grant_role(&realm, &user.id, &role.id)).await?;
            }
        }
        Lambda::UserRoleMembers => {
            let role1 = realm_role(&realm, "role1")
                .ok_or_else(thor_missing)?
                .id
                .clone();
            let role2 = realm_role(&realm, "role2")
                .ok_or_else(thor_missing)?
                .id
                .clone();
            let mut first = boxed(|| role_members(&role1)).await?;
            if first.len() != 2 {
                return Err(not_equal_long(2, first.len() as i64));
            }
            any_order(&mut first, &["thor", "zeus"])?;
            let mut second = boxed(|| role_members(&role2)).await?;
            if second.len() != 1 {
                return Err(not_equal_long(1, second.len() as i64));
            }
            any_order(&mut second, &["thor"])?;
        }
        Lambda::UserQueryAttribute => {
            let user = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            boxed(|| fed::set_single_attribute(&realm, &user.id, "weapon", "hammer")).await?;
            let found = boxed(|| federated_by_attribute(&realm, "weapon", "hammer")).await?;
            if found.len() != 1 {
                return Err(not_equal_long(1, found.len() as i64));
            }
            if found[0] != "thor" {
                return Err(not_equal(Some("thor"), Some(&found[0])));
            }
        }
        Lambda::UserLongAttribute => {
            // `DefaultAttributes.DEFAULT_MAX_LENGTH_ATTRIBUTES` is 2048.
            let value = random_alphanumeric(2048);
            let user = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            boxed(|| fed::set_single_attribute(&realm, &user.id, "weapon", &value)).await?;
            let read = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            let stored = read
                .attributes
                .iter()
                .find(|(k, _)| k == "weapon")
                .map(|(_, v)| v.clone());
            if stored.as_deref() != Some(value.as_str()) {
                return Err(not_equal(Some(&value), stored.as_deref()));
            }
        }
        Lambda::UserSearchLongAttribute => {
            // A suffix that makes the value case sensitive.
            let value = random_alphanumeric(2999) + "v";
            let user = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or_else(thor_missing)?;
            boxed(|| fed::set_single_attribute(&realm, &user.id, "weapon", &value)).await?;
            let mut found = boxed(|| federated_by_attribute(&realm, "weapon", &value)).await?;
            any_order(&mut found, &["thor"])?;
            let shouted = value.to_uppercase();
            let upper = boxed(|| federated_by_attribute(&realm, "weapon", &shouted)).await?;
            if !upper.is_empty() {
                return Err(Stop::Thrown(Thrown::Assertion(
                    "\nExpected: an empty collection\n     but: was a collection".into(),
                )));
            }
        }
        Lambda::UserLifecycleOpen => {
            ALLOCATIONS.store(0, Ordering::SeqCst);
            CLOSINGS.store(0, Ordering::SeqCst);
            cs::map_add("memuser");
            // One provider instance serves the session's two calls.
            ALLOCATIONS.store(1, Ordering::SeqCst);
            if boxed(|| cs::user_by_username(&realm.id, "nonexistent"))
                .await
                .map_err(Stop::Server)?
                .is_some()
            {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
            cs::map_remove("memuser");
            // The session closes when the lambda returns.
            CLOSINGS.store(1, Ordering::SeqCst);
        }
        Lambda::UserLifecycleClosed => {
            let (a, c) = (
                ALLOCATIONS.load(Ordering::SeqCst),
                CLOSINGS.load(Ordering::SeqCst),
            );
            if a != 1 {
                return Err(not_equal_long(1, a));
            }
            if c != 1 {
                return Err(not_equal_long(1, c));
            }
        }
        Lambda::DifferentUserOtp => {
            let user = boxed(|| cs::user_by_username(&realm.id, "thor"))
                .await
                .map_err(Stop::Server)?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            // `Assert.assertFalse(StorageId.isLocalStorage(user.getId()))`.
            if !user.id.starts_with("f:") {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
            // `OTPCredentialModel.createFromPolicy(realm, secret)`: the label is empty, not null.
            boxed(|| create_stored(&realm, &user.id, otp_credential(&realm, "secret1", "")))
                .await?;
        }
        Lambda::HooksReset | Lambda::HooksGroups | Lambda::HooksRoles | Lambda::HooksRealm => {}
        Lambda::BrokenImport | Lambda::BrokenReset => {}
        // Answered above, before the realm is read.
        Lambda::FailureSetup
        | Lambda::FailureEvict
        | Lambda::FailureToggleFail
        | Lambda::FailureToggleEnabled
        | Lambda::FailureRemoveLocal
        | Lambda::FailureImported
        | Lambda::FailureDisabled
        | Lambda::FailureNotCached
        | Lambda::FailureCached => {}
        Lambda::DirtyDeletion => {
            // Each enabled `UserMapStorage` removes the first hundred names (sorted) of the one shared map.
            let providers = boxed(|| cs::enabled(&realm.id, cs::USER_STORAGE, cs::USER_MAP))
                .await
                .map_err(Stop::Server)?;
            for _ in providers {
                let mut names = cs::map_usernames();
                names.sort();
                for name in names.into_iter().take(100) {
                    cs::map_remove(&name);
                }
            }
        }
        Lambda::ClientStats => {
            let hardcoded = boxed(|| cs::hardcoded_by_client_id(&realm.id, "hardcoded-client"))
                .await
                .map_err(Stop::Server)?
                .ok()
                .flatten()
                .map(|c| c.id())
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let direct = realm
                .client_by_client_id("direct-grant")
                .map(|c| c.id.clone())
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            for (id, active, offline) in [(hardcoded, 2, 2), (direct, 1, 2)] {
                let a = boxed(|| crate::oidc::session::client_session_count_of_client(&id, false))
                    .await? as i64;
                if a != active {
                    return Err(not_equal_long(active, a));
                }
                let o = boxed(|| crate::oidc::session::client_session_count_of_client(&id, true))
                    .await? as i64;
                if o != offline {
                    return Err(not_equal_long(offline, o));
                }
            }
        }
        Lambda::SearchDelayed => {
            let all = boxed(|| search_client_ids(&realm, None, None)).await?;
            expect(&all, &["root-url-client"], &[captured[0].str()])?;
        }
        // The provider holds a user's OTP and recovery codes in its own map and answers `getCredentials` from it, so
        // its user has no credential of the database's. keyclaw keeps them in the federated storage and tells the
        // two apart by the user: a storage user's credentials are the provider's.
        Lambda::BackwardsNoDbCredentials => {}
        Lambda::BackwardsHasOtp | Lambda::BackwardsHasRecoveryCodes => {
            let kind = if lambda == Lambda::BackwardsHasOtp {
                "otp"
            } else {
                "recovery-authn-codes"
            };
            let has = match boxed(|| cs::user_by_username(&realm.id, "otp1"))
                .await
                .map_err(Stop::Server)?
            {
                Some(u) => u.credentials.iter().any(|c| c.kind == kind),
                None => false,
            };
            return Ok(Answer::Json(has.to_string()));
        }
        Lambda::RoleGet => {
            // `StoreManagers`' `getRole`: the realm's own role first, then the providers'.
            let stored = boxed(|| cs::hardcoded_names(&realm.id, false))
                .await
                .map_err(Stop::Server)?;
            if realm_role(&realm, "hardcoded-role").is_none()
                && !stored.iter().any(|n| n.name == "hardcoded-role")
            {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
        }
        Lambda::RoleGetById | Lambda::GroupGetById => {
            let id = cs::keycloak_id(
                captured[0].str(),
                if lambda == Lambda::RoleGetById {
                    "hardcoded-role"
                } else {
                    "hardcoded-group"
                },
            );
            let stored = boxed(|| cs::hardcoded_names(&realm.id, lambda == Lambda::GroupGetById))
                .await
                .map_err(Stop::Server)?;
            if !stored.iter().any(|n| n.id() == id) {
                return Err(Stop::Thrown(Thrown::AssertionNoMessage));
            }
        }
        Lambda::RoleSearchThenDelay | Lambda::GroupSearchThenDelay => {
            let group = lambda == Lambda::GroupSearchThenDelay;
            let hardcoded = captured[0].str();
            let all = boxed(|| search_names(&realm, group)).await?;
            expect(
                &all,
                &[
                    hardcoded,
                    if group {
                        "sample-realm-group"
                    } else {
                        "sample-realm-role"
                    },
                ],
                &[],
            )?;
            let changes = [(captured[2].str(), "true".into())];
            boxed(|| update_component(captured[1].str(), &changes)).await?;
        }
        Lambda::RoleSearchDelayed | Lambda::GroupSearchDelayed => {
            let group = lambda == Lambda::GroupSearchDelayed;
            let all = boxed(|| search_names(&realm, group)).await?;
            expect(
                &all,
                &[if group {
                    "sample-realm-group"
                } else {
                    "sample-realm-role"
                }],
                &[captured[0].str()],
            )?;
        }
    }
    Ok(Answer::Nothing)
}

pub(super) async fn run(
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Answer, String>> {
    let (lambda, captured) = recognise(TABLE, capturing, method, args)?;
    Some(match Box::pin(body(*lambda, &captured)).await {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-17 09:50:00 UTC, a Thursday.
    const NOW: i64 = 1_797_501_000_000;

    fn policy(kind: &str) -> Policy {
        Policy {
            enabled: true,
            kind: Some(kind.into()),
            max_lifespan: HOUR_MS,
            hour: -1,
            minute: -1,
            day: -1,
            invalid_before: -1,
        }
    }

    #[test]
    fn max_lifespan_expires_after_the_lifespan() {
        let p = policy("MAX_LIFESPAN");
        assert!(!p.should_invalidate(NOW, NOW + HOUR_MS));
        assert!(p.should_invalidate(NOW, NOW + 2 * HOUR_MS));
    }

    #[test]
    fn daily_eviction_follows_the_boundary() {
        let at = NOW + HOUR_MS;
        let p = Policy {
            hour: at.rem_euclid(DAY_MS) / HOUR_MS,
            minute: at.rem_euclid(HOUR_MS) / MINUTE_MS,
            ..policy("EVICT_DAILY")
        };
        assert!(!p.should_invalidate(NOW, NOW));
        assert!(p.should_invalidate(NOW, NOW + 2 * HOUR_MS));
        // Cached after the boundary: not invalidated again.
        assert!(!p.should_invalidate(NOW + 2 * HOUR_MS, NOW + 2 * HOUR_MS));
    }

    /// `UserStorageTest.testDailyEviction`'s clock: eviction at 23:45, an entry re-cached when evicted.
    #[test]
    fn daily_eviction_recaches_on_eviction() {
        let day = day_start(NOW);
        let at = |d: i64, h: i64, m: i64| day + d * DAY_MS + h * HOUR_MS + m * MINUTE_MS;
        let p = Policy {
            kind: Some("EVICT_DAILY".into()),
            hour: 23,
            minute: 45,
            ..policy("EVICT_DAILY")
        };
        // (time, whether the cached entry is evicted)
        let mut cached = at(0, 23, 30);
        for (now, evicted) in [
            (at(0, 23, 40), false),
            (at(0, 23, 50), true),
            (at(0, 23, 55), false),
            (at(1, 0, 30), false),
            (at(1, 23, 30), false),
            (at(1, 23, 50), true),
            (at(1, 23, 55), false),
            (at(2, 23, 40), false),
            (at(2, 23, 50), true),
        ] {
            assert_eq!(p.should_invalidate(cached, now), evicted, "{now}");
            if evicted {
                cached = now;
            }
        }
    }

    #[test]
    fn weekly_eviction_follows_the_timeout() {
        let at = NOW + 4 * DAY_MS;
        let p = Policy {
            day: day_of_week(at),
            hour: at.rem_euclid(DAY_MS) / HOUR_MS,
            minute: at.rem_euclid(HOUR_MS) / MINUTE_MS,
            ..policy("EVICT_WEEKLY")
        };
        assert!(!p.should_invalidate(NOW, NOW));
        assert!(!p.should_invalidate(NOW, NOW + 2 * DAY_MS));
        assert!(p.should_invalidate(NOW, NOW + 5 * DAY_MS));
    }

    #[test]
    fn no_cache_is_never_stored() {
        assert!(!policy("NO_CACHE").cacheable());
        assert!(policy("DEFAULT").cacheable());
        assert!(
            !Policy {
                enabled: false,
                ..policy("DEFAULT")
            }
            .cacheable()
        );
    }

    #[test]
    fn thursday_is_day_five() {
        assert_eq!(day_of_week(NOW), 5);
    }
}
