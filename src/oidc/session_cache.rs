//! The Infinispan entries of the user session caches (`sessions`, `offlineSessions`) as Keycloak 26.5.3 keeps them with
//! persistent user sessions on: a copy of each session the node wrote or read, beside its persisted row.
//!
//! keyclaw keeps the sessions in one store (`crate::oidc::session`); this module keeps only what makes a cached copy
//! outlive or predecease its row, which the old suite's testing lookups (`crate::providers::testsuite::sessions`)
//! observe:
//!
//! - **Expiry by the caches' clock** ([`crate::clock::cache_time_millis`]: the system clock, or `Time` once
//!   `set-testing-infinispan-time-service` is set). Each write (`InfinispanChangelogBasedTransaction` /
//!   `PersistentSessionsChangelogBasedTransaction` commit, a cache `put`/`replace`) stores the entry with a lifespan
//!   and a max idle computed from `Time` (`SessionTimeouts.getUserSessionLifespanMs`: the expiry timestamp minus
//!   `Time.currentTimeMillis()`), which Infinispan counts on its own clock from the write; a read (`cache.get`)
//!   touches the max idle. So a session written under a `time-offset` lives by the clock it was written against
//!   (26.5.3: written at offset -100000 with the time service off, still found at that offset and after the reset).
//! - **A cache miss loads the row** (`UserSessionPersistentChangelogBasedTransaction.get`): the persister's
//!   `loadUserSession` filters by `Time`, `importUserSession` drops an expired session and puts a valid one back in the
//!   cache, counted from that read.
//! - **`removeExpired` deletes rows only** (`JpaUserSessionPersisterProvider.removeExpired`, run by the testing
//!   `remove-expired` and by the scheduled `LocalExpirationTask`): the cached copy of a session whose row it deleted by
//!   `Time` stays readable until its entry expires ([`Residue`]).
//!
//! An entry is created by every write of a session row through [`crate::store::Backend::execute`] ([`observe`]); a
//! delete by session id drops it (`removeUserSession` removes the entry too). Entries are per node, as the caches of
//! a single `start-dev` node; a restart starts with none, so every first read is a miss.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::Value;

use super::session::StoredSession;
use crate::realm::Realm;
use crate::store::Write;

/// The cached copy of a session whose persisted row `removeExpired` deleted: the session as last read and its client
/// sessions' count.
#[derive(Debug, Clone)]
struct Residue {
    session: StoredSession,
    client_sessions: usize,
}

/// One cache entry's Infinispan metadata.
#[derive(Debug, Clone)]
struct Entry {
    /// The caches' clock at the write (`InternalCacheEntry.created`), milliseconds.
    written_cache_ms: i64,
    /// `Time.currentTimeMillis()` at the write: the lifespan and max idle are the session's expiry timestamps minus it.
    written_time_ms: i64,
    /// The caches' clock at the last write or read (`lastUsed`), milliseconds.
    last_used_cache_ms: i64,
    residue: Option<Residue>,
}

impl Entry {
    fn written_now() -> Self {
        let cache_ms = crate::clock::cache_time_millis();
        Entry {
            written_cache_ms: cache_ms,
            written_time_ms: crate::clock::current_time_millis(),
            last_used_cache_ms: cache_ms,
            residue: None,
        }
    }

    /// Whether Infinispan still holds the entry at the caches' clock `cache_ms`: neither its lifespan (from the
    /// write) nor its max idle (from the last use) has run out. The timestamps are `SessionExpirationUtils`'s for the
    /// session as written.
    fn alive(&self, realm: &Realm, s: &StoredSession, cache_ms: i64) -> bool {
        let lifespan_end = super::password::user_session_max_lifespan(
            realm,
            s.started * 1000,
            s.offline,
            s.remember_me,
        );
        let idle_end = super::password::user_session_idle(
            realm,
            s.last_session_refresh * 1000,
            s.offline,
            s.remember_me,
        );
        let max_idle = idle_end - self.written_time_ms;
        let lifespan_ok = lifespan_end == -1
            || cache_ms < self.written_cache_ms + (lifespan_end - self.written_time_ms);
        lifespan_ok && cache_ms < self.last_used_cache_ms + max_idle
    }
}

type Key = (String, bool);

fn entries() -> &'static Mutex<HashMap<Key, Entry>> {
    static ENTRIES: OnceLock<Mutex<HashMap<Key, Entry>>> = OnceLock::new();
    ENTRIES.get_or_init(Default::default)
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn column(columns: &[(&'static str, Value)], name: &str) -> Option<String> {
    columns
        .iter()
        .find(|(c, _)| *c == name)
        .and_then(|(_, v)| text(v))
}

/// The `(session id, offline)` a write's columns name, when they name both.
fn key_of(columns: &[(&'static str, Value)]) -> Option<Key> {
    let id = column(columns, "user_session_id")?;
    let flag = column(columns, "offline_flag")?;
    Some((id, flag == "1"))
}

/// Follows the session rows a committed transaction wrote: an insert or an update of an `OFFLINE_USER_SESSION` row is
/// a cache write; a delete by session id removes the entry. The `REMEMBER_ME` column fill of `removeExpired` is a
/// database-only update, not a cache write.
pub fn observe(writes: &[Write]) {
    let mut map = None;
    for w in writes {
        // The persistent-session writer's job of an update or removal.
        match w {
            Write::Update {
                table: "offline_user_session" | "offline_client_session",
                set,
                ..
            } if !set.iter().all(|(c, _)| *c == "remember_me") => {
                crate::tracing_provider::trace_session_write(None, true)
            }
            Write::Delete {
                table: "offline_user_session" | "offline_client_session",
                key,
            } => crate::tracing_provider::trace_session_write(
                column(key, "realm_id").as_deref(),
                false,
            ),
            _ => {}
        }
        // The job's inserts: `JpaChangesPerformer.createUserSession` hands the persister a model whose
        // realm is a lazy id-only delegate, so a user session row resolves no realm; `createClientSession`'s
        // `PersistentAuthenticatedClientSessionAdapter` asks `clientSession.getRealm()`, which is
        // `session.realms().getRealm(..)` on the job's session (`JpaChangesPerformer.java:375`,
        // `PersistentAuthenticatedClientSessionAdapter.java:101`). An impersonation session has no client session.
        if let Write::Insert {
            table: "offline_client_session",
            ..
        } = w
        {
            crate::tracing_provider::trace_session_write(None, true);
        }
        match w {
            Write::Insert {
                table: "offline_user_session",
                values,
            } => {
                crate::tracing_provider::trace_session_write(
                    column(values, "realm_id").as_deref(),
                    false,
                );
                if let Some(key) = key_of(values) {
                    map.get_or_insert_with(|| entries().lock().expect("session cache"))
                        .insert(key, Entry::written_now());
                }
            }
            Write::Update {
                table: "offline_user_session",
                key,
                set,
            } => {
                if set.iter().all(|(c, _)| *c == "remember_me") {
                    continue;
                }
                if let Some(key) = key_of(key) {
                    map.get_or_insert_with(|| entries().lock().expect("session cache"))
                        .insert(key, Entry::written_now());
                }
            }
            Write::Delete {
                table: "offline_user_session",
                key,
            } => {
                if let Some(key) = key_of(key) {
                    map.get_or_insert_with(|| entries().lock().expect("session cache"))
                        .remove(&key);
                }
            }
            _ => {}
        }
    }
}

/// A session as the cache serves it: from its persisted row or, once `removeExpired` deleted that, from the cached
/// copy.
pub struct Cached {
    pub session: StoredSession,
    /// The client sessions' count of a cached copy whose row is gone; `None` while the row is there.
    pub residue_client_sessions: Option<usize>,
}

/// `getUserSession` / `getOfflineUserSession` through the cache: the entry while it is alive at the caches' clock
/// (the read touches it), else the row if [`loadable`] by `Time` (imported into the cache from this read), else none.
/// `row` is the session's persisted row, if any; a session of another realm is never served.
pub fn get(realm: &Realm, id: &str, offline: bool, row: Option<StoredSession>) -> Option<Cached> {
    let key = (id.to_owned(), offline);
    let cache_ms = crate::clock::cache_time_millis();
    let mut map = entries().lock().expect("session cache");
    if let Some(entry) = map.get_mut(&key) {
        let served = match (&row, &entry.residue) {
            (Some(r), _) => Some(Cached {
                session: r.clone(),
                residue_client_sessions: None,
            }),
            (None, Some(res)) => Some(Cached {
                session: res.session.clone(),
                residue_client_sessions: Some(res.client_sessions),
            }),
            (None, None) => None,
        };
        match served {
            Some(c) if entry.alive(realm, &c.session, cache_ms) => {
                entry.last_used_cache_ms = cache_ms;
                return (c.session.realm_id == realm.id).then_some(c);
            }
            _ => {
                map.remove(&key);
            }
        }
    }
    let row = row?;
    if row.realm_id != realm.id || !loadable(realm, &row, crate::clock::current_time_millis()) {
        return None;
    }
    map.insert(key, Entry::written_now());
    Some(Cached {
        session: row,
        residue_client_sessions: None,
    })
}

/// Whether a cache miss serves the session's row: the timeouts alone, not `isSessionValid` (a remember-me session is
/// still found after the realm turns remember me off, scenario `testsuite_session_load_remember_me_off`).
/// `JpaUserSessionPersisterProvider.loadUserSession` keeps a row refreshed within the idle timeout
/// `calculateOldestSessionTime` takes by the realm's remember me (`lastSessionRefresh >= :lastSessionRefresh`, in
/// seconds); `importUserSession` then drops a session past its own lifespan or max idle
/// ([`super::verify::session_alive`]).
fn loadable(realm: &Realm, row: &StoredSession, now_ms: i64) -> bool {
    let idle_ms =
        super::password::user_session_idle(realm, 0, row.offline, realm.column_bool("remember_me"));
    row.last_session_refresh >= now_ms / 1000 - idle_ms / 1000
        && super::verify::session_alive(realm, row, now_ms)
}

/// The cached copies of sessions whose rows `removeExpired` is about to delete, taken before the delete; hand them to
/// [`keep`] once it committed.
pub struct Detached(Vec<(Key, Entry)>);

/// Takes the entries of the given sessions that are alive at the caches' clock, each with its session and client
/// sessions' count as last persisted (`sessions` gives them); expired entries are dropped (Infinispan purges them).
pub fn detach(realm: &Realm, sessions: Vec<(StoredSession, usize)>) -> Detached {
    let cache_ms = crate::clock::cache_time_millis();
    let mut map = entries().lock().expect("session cache");
    let mut kept = Vec::new();
    for (session, client_sessions) in sessions {
        let key = (session.id.clone(), session.offline);
        let Some(mut entry) = map.remove(&key) else {
            continue;
        };
        if entry.alive(realm, &session, cache_ms) {
            entry.residue = Some(Residue {
                session,
                client_sessions,
            });
            kept.push((key, entry));
        }
    }
    Detached(kept)
}

/// Puts back the cached copies [`detach`] took, now without rows.
pub fn keep(detached: Detached) {
    let mut map = entries().lock().expect("session cache");
    map.extend(detached.0);
}

/// Whether the cache holds an entry for the session.
pub fn holds(id: &str, offline: bool) -> bool {
    entries()
        .lock()
        .expect("session cache")
        .contains_key(&(id.to_owned(), offline))
}

/// Infinispan's expiration reaper for the cached copies without rows: drops those of `realm` whose entry expired at
/// the caches' clock.
pub fn purge_expired(realm: &Realm) {
    let cache_ms = crate::clock::cache_time_millis();
    entries()
        .lock()
        .expect("session cache")
        .retain(|_, e| match &e.residue {
            Some(r) if r.session.realm_id == realm.id => e.alive(realm, &r.session, cache_ms),
            _ => true,
        });
}

/// `getCache(USER_SESSION_CACHE_NAME)` / `getCache(OFFLINE_USER_SESSION_CACHE_NAME).clear()` (the old suite's
/// run-on-server lambdas): every entry of that cache dropped; the rows stay, so the next read is a miss
/// that loads the row.
pub fn clear(offline: bool) {
    entries()
        .lock()
        .expect("session cache")
        .retain(|(_, o), _| *o != offline);
}

/// The ids of the sessions the cache of the given flag holds an entry for (`cache.keySet()`). Boundary: an entry
/// whose lifespan ran out stays here until a read drops it, where Infinispan's `size()` leaves it out.
pub fn held(offline: bool) -> Vec<String> {
    entries()
        .lock()
        .expect("session cache")
        .keys()
        .filter(|(_, o)| *o == offline)
        .map(|(id, _)| id.clone())
        .collect()
}
