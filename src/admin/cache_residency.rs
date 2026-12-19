//! Which realms and users the `realms` and `users` caches hold, as far as it is visible from outside: the admin
//! `clear-realm-cache` / `clear-user-cache` resources empty them, and `RealmCacheTest`'s run-on-server lambdas ask
//! `InfinispanConnectionProvider.getCache("realms" | "users").containsKey(id)`.
//!
//! keyclaw keeps every realm in its in-memory read model and reads users from the store, so there is no cache to
//! empty; this module only keeps upstream's residency rules (`RealmCacheSession`, `UserCacheSession`, 26.5.3):
//!
//! - a realm is put in `realms` under its id when it is looked up (`getRealm` / `getRealmByName`); until the first
//!   `clear-realm-cache` every realm counts as resident (the read model holds them all), after it only the realms
//!   looked up since;
//! - a user is put in `users` under its id when it is loaded by id (`UsersResource.user(id)`), not when it is created
//!   (`CacheTest.testAddUserNotAddedToCache`), and leaves it when it is removed;
//! - `clear-realm-cache` (`CacheRealmProvider.clear`) and `clear-user-cache` (`UserCache.clear`) empty the whole cache,
//!   every realm's entries at once.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard};

#[derive(Default)]
struct Residency {
    /// Whether `clear-realm-cache` has run; before that every realm is resident.
    realms_cleared: bool,
    /// The realm ids looked up since the last `clear-realm-cache`.
    realms: HashSet<String>,
    /// The user ids loaded by id since the last `clear-user-cache`.
    users: HashSet<String>,
}

static STATE: Mutex<Option<Residency>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Residency) -> T) -> T {
    let mut guard: MutexGuard<'_, Option<Residency>> = STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(Residency::default))
}

/// A realm looked up by id or name: `RealmCacheSession.getRealm` caches it.
pub fn realm_loaded(id: &str) {
    with(|r| {
        if r.realms_cleared {
            r.realms.insert(id.to_owned());
        }
    });
}

/// `getCache("realms").containsKey(id)`.
pub fn realm_resident(id: &str) -> bool {
    with(|r| !r.realms_cleared || r.realms.contains(id))
}

/// `CacheRealmProvider.clear()`: the `realms` cache emptied.
pub fn clear_realms() {
    with(|r| {
        r.realms_cleared = true;
        r.realms.clear();
    });
}

/// A user loaded by id: `UserCacheSession.getUserById` caches it.
pub fn user_loaded(id: &str) {
    with(|r| {
        r.users.insert(id.to_owned());
    });
}

/// A user removed: its cache entry is invalidated.
pub fn user_removed(id: &str) {
    with(|r| {
        r.users.remove(id);
    });
}

/// `getCache("users").containsKey(id)`.
pub fn user_resident(id: &str) -> bool {
    with(|r| r.users.contains(id))
}

/// `UserCache.clear()`: the `users` cache emptied.
pub fn clear_users() {
    with(|r| r.users.clear());
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test: the state is process-wide.
    #[test]
    fn residency_follows_lookups_and_clears() {
        assert!(realm_resident("r-unit-1"));
        clear_realms();
        assert!(!realm_resident("r-unit-1"));
        realm_loaded("r-unit-1");
        assert!(realm_resident("r-unit-1"));
        assert!(!realm_resident("r-unit-2"));

        assert!(!user_resident("u-unit-1"));
        user_loaded("u-unit-1");
        assert!(user_resident("u-unit-1"));
        clear_users();
        assert!(!user_resident("u-unit-1"));
        user_loaded("u-unit-1");
        user_removed("u-unit-1");
        assert!(!user_resident("u-unit-1"));
    }
}
