//! What a Keycloak session remembers about LDAP users across one request, and what its user cache remembers across
//! requests.
//!
//! - [`scope`]: the request's `LDAPStorageUserManager` (`federation/ldap/.../LDAPStorageUserManager.java`): the
//!   `LDAPObject` a provider loaded for a user (`importUserFromLDAP` → `proxy`, `loadAndValidateUser`), which
//!   `validate` and `validPassword` reuse instead of asking the directory again (`LDAPStorageProvider.java:631`).
//!   Outside a request (no scope) nothing is remembered.
//! - The user cache's part that the directory sees: `UserCacheSession` (`model/infinispan/.../UserCacheSession.java`)
//!   caches a user that `getUserById` / `getUserByUsername` / `getUserByEmail` loaded, and a cached user skips
//!   `UserStorageManager.validateFederatedUser` until it is invalidated. keyclaw reads the user's rows each time and
//!   keeps, per user, the user as validation left it with a fingerprint of the rows it came from: a write that changes
//!   the user's rows (Keycloak invalidates on every write through the cache) makes the next load a miss. The
//!   component's cache policy decides as `CacheableStorageProviderModel.shouldInvalidate` and
//!   `UserCacheSession.getLifespan` do.
//! - A federated user of a component without import (`f:<component>:<username>`, no rows) is cached as
//!   the provider served it: a hit answers it without asking the directory ([`federated`]) until the cache policy
//!   invalidates it, a write through keyclaw evicts it, or the cache is cleared. Its username and email lookups are
//!   remembered as `UserListQuery`s ([`query`]).

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{LazyLock, Mutex};

use super::Provider;
use super::directory::Entry;
use crate::users::User;

#[derive(Default)]
struct Session {
    /// `LDAPStorageUserManager.managedLDAPObjects` / `managedUsers`: (component id, user id) to the entry.
    managed: HashMap<(String, String), Entry>,
    /// `UserCacheSession.invalidations`: users this request evicted, which it neither answers from nor puts in the
    /// cache.
    invalidated: HashSet<String>,
    /// This request reads no user's role or group mappings ([`leave_mappings_unread`]).
    mappings_unread: bool,
}

tokio::task_local! {
    static SESSION: std::cell::RefCell<Session>;
}

/// Runs one request with its own, initially empty LDAP session state.
pub async fn scope<F: std::future::Future>(fut: F) -> F::Output {
    SESSION
        .scope(std::cell::RefCell::new(Session::default()), fut)
        .await
}

/// `LDAPStorageUserManager.getManagedLDAPObject`.
pub(super) fn managed(component: &str, user: &str) -> Option<Entry> {
    SESSION
        .try_with(|s| {
            s.borrow()
                .managed
                .get(&(component.to_owned(), user.to_owned()))
                .cloned()
        })
        .ok()
        .flatten()
}

/// `setManagedLDAPObject` / `setManagedProxiedUser`.
pub(super) fn set_managed(component: &str, user: &str, entry: &Entry) {
    let _ = SESSION.try_with(|s| {
        s.borrow_mut()
            .managed
            .insert((component.to_owned(), user.to_owned()), entry.clone())
    });
}

/// A directory write for `user`: the remembered entry no longer says what the directory holds, so the next use
/// loads it again (Keycloak updates its `LDAPObject` in place instead).
pub(super) fn forget(user: &str) {
    let _ = SESSION.try_with(|s| s.borrow_mut().managed.retain(|(_, u), _| u != user));
}

/// Every entry the request remembers forgotten: the old suite's lambdas write the directory behind the provider's
/// back (`LDAPIdentityStore.update` of an `LDAPObject` they loaded).
pub(crate) fn clear_managed() {
    let _ = SESSION.try_with(|s| s.borrow_mut().managed.clear());
}

/// For the rest of this request, a user's role and group mappings are not read (the admin user search and the user
/// representation): the mappers' lazy `proxy` then creates none of the directory's roles and groups in the database.
pub(crate) fn leave_mappings_unread() {
    let _ = SESSION.try_with(|s| s.borrow_mut().mappings_unread = true);
}

pub(super) fn mappings_unread() -> bool {
    SESSION
        .try_with(|s| s.borrow().mappings_unread)
        .unwrap_or(false)
}

fn invalidated_here(user: &str) -> bool {
    SESSION
        .try_with(|s| s.borrow().invalidated.contains(user))
        .unwrap_or(false)
}

struct Cached {
    realm_id: String,
    link: String,
    /// `CachedObject.getCacheTimestamp`: `Time.currentTimeMillis()` when cached.
    at: i64,
    /// The fingerprint of the rows an imported user was loaded from; `None` for a federated user, which has none.
    stored: Option<u64>,
    user: User,
}

static CACHE: LazyLock<Mutex<HashMap<String, Cached>>> = LazyLock::new(Default::default);

/// `UserListQuery` entries of `getUserByUsername` / `getUserByEmail` (`<realm>.username.<value>`,
/// `<realm>.email.<value>`, the value lower-cased) to the federated user's id they found.
static QUERIES: LazyLock<Mutex<HashMap<(String, Query, String), String>>> =
    LazyLock::new(Default::default);

fn queries() -> std::sync::MutexGuard<'static, HashMap<(String, Query, String), String>> {
    QUERIES.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a cached `UserListQuery` looked the user up by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Query {
    Username,
    Email,
}

fn cache() -> std::sync::MutexGuard<'static, HashMap<String, Cached>> {
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The rows a user was loaded from, as far as they decide what Keycloak's cache holds: everything but the groups'
/// own attributes (the group cache's), attributes in a fixed order.
fn fingerprint(user: &User) -> u64 {
    let mut u = user.clone();
    u.group_attributes.clear();
    u.attributes.sort();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    format!("{u:?}").hash(&mut h);
    h.finish()
}

/// The component's cache policy (`CacheableStorageProviderModel.getCachePolicy`).
fn policy(p: &Provider<'_>) -> Option<String> {
    p.get("cachePolicy").map(str::to_owned)
}

fn number(p: &Provider<'_>, key: &str) -> i64 {
    p.get(key).and_then(|v| v.trim().parse().ok()).unwrap_or(-1)
}

const DAY: i64 = 24 * 60 * 60 * 1000;

/// `dailyEvictionBoundary`: today's `hour:minute` (the server's zone is UTC), yesterday's when that is still ahead.
fn daily_boundary(now: i64, hour: i64, minute: i64) -> i64 {
    let at = now.div_euclid(DAY) * DAY + hour * 3_600_000 + minute * 60_000;
    if at > now { at - DAY } else { at }
}

/// `weeklyTimeout`: this week's `day` (`Calendar.DAY_OF_WEEK`, 1 = Sunday, weeks from Sunday) at `hour:minute`, a
/// week later when that has passed.
fn weekly_timeout(now: i64, day: i64, hour: i64, minute: i64) -> i64 {
    let today = now.div_euclid(DAY);
    // 1970-01-01 was a Thursday.
    let sunday = today - (today + 4).rem_euclid(7);
    let at = (sunday + day - 1) * DAY + hour * 3_600_000 + minute * 60_000;
    if at < now { at + 7 * DAY } else { at }
}

/// `CacheableStorageProviderModel.shouldInvalidate` of an enabled component.
fn should_invalidate(p: &Provider<'_>, at: i64, now: i64) -> bool {
    let Some(policy) = policy(p) else {
        return false;
    };
    let (hour, minute) = (number(p, "evictionHour"), number(p, "evictionMinute"));
    match policy.as_str() {
        "NO_CACHE" => true,
        _ if at < number(p, "cacheInvalidBefore") => true,
        "MAX_LIFESPAN" => at + number(p, "maxLifespan") < now,
        "EVICT_DAILY" => at <= daily_boundary(now, hour, minute),
        "EVICT_WEEKLY" => {
            at <= weekly_timeout(now, number(p, "evictionDay"), hour, minute) - 7 * DAY
        }
        _ => false,
    }
}

/// `UserCacheSession.getLifespan(...) == 0`: a `NO_CACHE` component's users are never cached.
fn cacheable(p: &Provider<'_>) -> bool {
    policy(p).as_deref() != Some("NO_CACHE")
}

/// `UserCacheSession.validateCache` for `loaded` (the user's rows, before any validation): the user as it was cached,
/// or `None` on a miss (not cached, cached from other rows, of another realm or component, or invalidated by the
/// component's cache policy, which evicts it for the rest of the request).
pub(crate) fn cached(p: &Provider<'_>, loaded: &User) -> Option<User> {
    if invalidated_here(&loaded.id) {
        return None;
    }
    let mut cache = cache();
    let c = cache.get(&loaded.id)?;
    if c.realm_id != loaded.realm_id
        || c.link != p.component.id
        || c.stored != Some(fingerprint(loaded))
    {
        cache.remove(&loaded.id);
        return None;
    }
    if should_invalidate(p, c.at, crate::clock::current_time_millis()) {
        cache.remove(&loaded.id);
        drop(cache);
        let _ = SESSION.try_with(|s| s.borrow_mut().invalidated.insert(loaded.id.clone()));
        return None;
    }
    let mut user = c.user.clone();
    user.group_attributes = loaded.group_attributes.clone();
    Some(user)
}

/// Whether the user cache holds nothing for user `id` of `p` whatever was just loaded: the component does not cache, or
/// this request evicted the user. `UserCacheSession` then answers the storage's own user, which
/// `importValidation` validates once more.
pub(crate) fn uncached(p: &Provider<'_>, id: &str) -> bool {
    !cacheable(p) || invalidated_here(id)
}

/// `UserCacheSession.cacheUser`: `validated` (what validation left of the user stored as `stored`) is cached, unless
/// the component does not cache or this request evicted the user.
pub(crate) fn put(p: &Provider<'_>, stored: &User, validated: &User) {
    // A user whose mappings were left unread lacks what they would create: the next read loads it again.
    if validated.mappings_unread || uncached(p, &stored.id) {
        return;
    }
    cache().insert(
        stored.id.clone(),
        Cached {
            realm_id: stored.realm_id.clone(),
            link: p.component.id.clone(),
            at: crate::clock::current_time_millis(),
            stored: Some(fingerprint(stored)),
            user: validated.clone(),
        },
    );
}

/// `UserCacheSession.cacheUser` of a federated user `user` of `p` (no rows): cached unless the
/// component does not cache (`getLifespan` 0) or this request evicted the user.
pub(crate) fn put_federated(p: &Provider<'_>, user: &User) {
    if user.mappings_unread || uncached(p, &user.id) {
        return;
    }
    cache().insert(
        user.id.clone(),
        Cached {
            realm_id: user.realm_id.clone(),
            link: p.component.id.clone(),
            at: crate::clock::current_time_millis(),
            stored: None,
            user: user.clone(),
        },
    );
}

/// `UserCacheSession.validateCache` of the federated user cached under `id`: the user as cached, or
/// `None` when it is not cached (or cached as an imported user), this request evicted it, its component is gone or
/// disabled, or the cache policy invalidates it (`registerUserInvalidation`: evicted for the rest of the request).
pub(crate) fn federated(id: &str) -> Option<User> {
    if invalidated_here(id) {
        return None;
    }
    let (realm_id, link, at) = {
        let cache = cache();
        let c = cache.get(id).filter(|c| c.stored.is_none())?;
        (c.realm_id.clone(), c.link.clone(), c.at)
    };
    let valid = crate::realm::realm_by_id(&realm_id).is_some_and(|realm| {
        super::provider(&realm, &link)
            .is_some_and(|p| !should_invalidate(&p, at, crate::clock::current_time_millis()))
    });
    if !valid {
        evict(id);
        return None;
    }
    cache().get(id).map(|c| c.user.clone())
}

/// The user id a cached `UserListQuery` of `realm_id` found by `kind` = `value` (lower-cased), if any.
pub(crate) fn query(realm_id: &str, kind: Query, value: &str) -> Option<String> {
    queries()
        .get(&(realm_id.to_owned(), kind, value.to_lowercase()))
        .cloned()
}

/// `cache.addRevisioned(new UserListQuery(...))` once the user it found is cached.
pub(crate) fn put_query(realm_id: &str, kind: Query, value: &str, id: &str) {
    if !holds(id) {
        return;
    }
    queries().insert(
        (realm_id.to_owned(), kind, value.to_lowercase()),
        id.to_owned(),
    );
}

/// `registerInvalidation(cacheKey)` of a query whose cached user no longer matches it.
pub(crate) fn drop_query(realm_id: &str, kind: Query, value: &str) {
    queries().remove(&(realm_id.to_owned(), kind, value.to_lowercase()));
}

/// `UserCache.evict(realm, user)`: gone from the cache with the queries that found it (`registerUserInvalidation`
/// invalidates the username and email keys), and not cached again in this request.
pub(crate) fn evict(user: &str) {
    cache().remove(user);
    queries().retain(|_, id| id != user);
    let _ = SESSION.try_with(|s| s.borrow_mut().invalidated.insert(user.to_owned()));
}

/// Every user cached for the component `link` gone from the cache: an updated component's users are validated and
/// proxied again by their next load (`testErrorResponseWhenLdapIsFailing`: a user the unreachable
/// directory fails to validate reads as disabled even though it was cached while the URL was right).
pub(crate) fn evict_link(link: &str) {
    let ids: Vec<String> = {
        let mut cache = cache();
        let ids = cache
            .iter()
            .filter(|(_, c)| c.link == link)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in &ids {
            cache.remove(id);
        }
        ids
    };
    queries().retain(|_, id| !ids.contains(id));
}

static FAILED: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);

/// `UserStorageManager.validateFederatedUser`'s outcome for `user` of the component named `provider`: `Some` when its
/// validation threw (the user is answered through `ReadOnlyUserModelDelegate` whose `ReadOnlyException` carries the
/// provider-unavailable message), `None` after any other outcome.
pub(crate) fn set_failed(user: &str, provider: Option<&str>) {
    let mut failed = FAILED.lock().unwrap_or_else(|e| e.into_inner());
    match provider {
        Some(name) => failed.insert(user.to_owned(), name.to_owned()),
        None => failed.remove(user),
    };
}

/// The provider name when the user's last validation failed ([`set_failed`]).
pub(crate) fn failed(user: &str) -> Option<String> {
    FAILED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(user)
        .cloned()
}

/// `UserCache.clear()`.
pub fn clear() {
    FAILED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    cache().clear();
    queries().clear();
}

/// Whether the user cache holds `user` for this request (the old suite's `instanceof CachedUserModel`):
/// cached and not evicted by this request.
pub(crate) fn holds(user: &str) -> bool {
    !invalidated_here(user) && cache().contains_key(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn managed_entries_live_for_one_request() {
        let entry = Entry {
            dn: "uid=a,dc=x".into(),
            ..Default::default()
        };
        scope(async {
            set_managed("c", "u", &entry);
            assert_eq!(managed("c", "u"), Some(entry.clone()));
            assert_eq!(managed("other", "u"), None);
            forget("u");
            assert_eq!(managed("c", "u"), None);
        })
        .await;
        scope(async { assert_eq!(managed("c", "u"), None) }).await;
        // Outside a request nothing is kept.
        set_managed("c", "u", &entry);
        assert_eq!(managed("c", "u"), None);
    }

    #[test]
    fn fingerprint_ignores_attribute_order_and_group_attributes() {
        let a = User {
            id: "u".into(),
            attributes: vec![("x".into(), "1".into()), ("y".into(), "2".into())],
            ..Default::default()
        };
        let mut b = a.clone();
        b.attributes.reverse();
        b.group_attributes = vec![vec![vec![("g".into(), "v".into())]]];
        assert_eq!(fingerprint(&a), fingerprint(&b));
        b.email = Some("e@x".into());
        assert_ne!(fingerprint(&a), fingerprint(&b));
    }

    #[test]
    fn eviction_boundaries() {
        // 2026-11-04 (a Wednesday) 10:30 UTC.
        let now: i64 = 1_793_788_200_000;
        assert_eq!(
            now.div_euclid(DAY) * DAY + 10 * 3_600_000 + 30 * 60_000,
            now
        );
        // Daily at 09:00: today 09:00; at 11:00: yesterday 11:00.
        assert_eq!(daily_boundary(now, 9, 0), now - 90 * 60_000);
        assert_eq!(daily_boundary(now, 11, 0), now + 30 * 60_000 - DAY);
        // Weekly on Monday (2) 00:00: passed, so next Monday; on Thursday (5) 00:00: tomorrow.
        let midnight = now.div_euclid(DAY) * DAY;
        assert_eq!(weekly_timeout(now, 2, 0, 0), midnight + 5 * DAY);
        assert_eq!(weekly_timeout(now, 5, 0, 0), midnight + DAY);
    }
}
