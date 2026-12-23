//! `PublicKeyStorageProvider` (`InfinispanPublicKeyStorageProvider`): public keys cached per model key (a client's
//! `<realm>::client::<uuid>::keyuse::SIG`, an identity provider's `<realm>::idp::<internal id>`), loaded by the caller's
//! `PublicKeyLoader` on the first lookup, reloaded on a key id miss (or a kid-less lookup) at most every
//! `minTimeBetweenRequests` seconds, and dropped when the model changes.
//!
//! The entries live in Infinispan's local `keys` cache (`KEYS_CACHE_MAX_IDLE_SECONDS`: an entry not read for an hour
//! is gone, counted on the caches' clock [`crate::clock::cache_time_millis`]). A client's entry is dropped when the
//! client changes or goes (`ClientUpdatedEvent`, `ClientRemovedEvent`): the entry keeps the client it was loaded for
//! and counts as gone once the realm holds another one. The old suite's `testing/cache/keys` endpoints read the cache
//! through [`contains`], [`model_keys`], [`clear`] and [`remove`].

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

use super::client_jws::{self, PublicKey};

/// `minTimeBetweenRequests` (seconds; `InfinispanPublicKeyStorageProviderFactory.init` default).
const MIN_TIME_BETWEEN_REQUESTS: i64 = 10;

/// `InfinispanConnectionProvider.KEYS_CACHE_MAX_IDLE_SECONDS`, in milliseconds.
const MAX_IDLE_MILLIS: i64 = 3600 * 1000;

/// What a loader produced (`PublicKeysWrapper`).
pub struct Loaded {
    pub keys: Vec<PublicKey>,
    /// `PublicKeysWrapper.getExpirationTime()` (epoch milliseconds).
    pub expiration: Option<i64>,
    /// HMAC secrets of a hardcoded `HS*` key, by kid.
    pub secrets: Vec<(Option<String>, Vec<u8>)>,
}

impl Loaded {
    pub fn keys(keys: Vec<PublicKey>) -> Self {
        Loaded {
            keys,
            expiration: None,
            secrets: Vec::new(),
        }
    }
}

/// A loader: `Err` is the message of the exception `loadKeys` throws (its `toString()`).
pub type Loader<'l> = dyn Fn() -> Result<Loaded, String> + 'l;

/// A key found: the public key, or a hardcoded HMAC secret.
pub enum Found {
    Public(PublicKey),
    Secret(Vec<u8>),
}

/// A cached key set (`PublicKeysEntry`).
#[derive(Clone)]
struct Entry {
    last_request: i64,
    keys: Vec<PublicKey>,
    expiration: Option<i64>,
    secrets: Vec<(Option<String>, Vec<u8>)>,
    /// When the cache last served the entry (the caches' clock, ms).
    used: i64,
    /// The client a client model key's keys were loaded for.
    client: Option<crate::realm::model::Client>,
}

impl Entry {
    /// Expired by max idle, or a client's entry whose client changed or went.
    fn gone(&self, model: &str, now_ms: i64) -> bool {
        if self.used + MAX_IDLE_MILLIS <= now_ms {
            return true;
        }
        client_model(model).is_some_and(|(realm, id)| current_client(realm, id) != self.client)
    }
}

/// `<realm>::client::<uuid>::keyuse::<use>`: the realm id and the client's id.
fn client_model(model: &str) -> Option<(&str, &str)> {
    let (realm, rest) = model.split_once("::client::")?;
    let (id, _) = rest.split_once("::keyuse::")?;
    Some((realm, id))
}

fn current_client(realm_id: &str, id: &str) -> Option<crate::realm::model::Client> {
    crate::realm::realm_by_id(realm_id).and_then(|r| r.client_by_id(id).cloned())
}

static CACHE: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);

/// `Time.currentTime()`.
fn now_seconds() -> i64 {
    crate::clock::current_time()
}

/// `keysCache.get(model)`: a live entry, its last use moved to now.
fn cached(model: &str) -> Option<Entry> {
    touch(model).then(|| {
        CACHE
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|c| c.get(model).cloned())
    })?
}

/// Whether the cache holds a live entry for `model`, moving its last use to now; a gone one is dropped.
fn touch(model: &str) -> bool {
    let now = crate::clock::cache_time_millis();
    let mut guard = CACHE.lock().unwrap();
    let Some(cache) = guard.as_mut() else {
        return false;
    };
    match cache.get_mut(model) {
        Some(e) if !e.gone(model, now) => {
            e.used = now;
            true
        }
        Some(_) => {
            cache.remove(model);
            false
        }
        None => false,
    }
}

/// `runInvalidations`: drops a model's cached keys.
pub fn invalidate(model: &str) {
    remove(model);
}

/// `keysCache.containsKey(key)` (`TestCacheResource.contains`).
pub fn contains(key: &str) -> bool {
    touch(key) | crate::saml::metadata_keys::contains(key)
}

/// `keysCache.keySet()`: the live entries' keys (`TestCacheResource.enumerateKeys`, `size`), gone ones dropped. The
/// order is not contract (a `HashSet` upstream).
pub fn model_keys() -> Vec<String> {
    let now = crate::clock::cache_time_millis();
    let mut guard = CACHE.lock().unwrap();
    let mut keys: Vec<String> = match guard.as_mut() {
        Some(cache) => {
            cache.retain(|model, e| !e.gone(model, now));
            cache.keys().cloned().collect()
        }
        None => Vec::new(),
    };
    // A SAML client's or provider's metadata keys sit in the same `keys` cache.
    keys.extend(crate::saml::metadata_keys::model_keys());
    keys.sort();
    keys
}

/// `keysCache.clear()`.
pub fn clear() {
    *CACHE.lock().unwrap() = None;
    crate::saml::metadata_keys::clear();
}

/// `keysCache.remove(key)`.
pub fn remove(key: &str) {
    if let Some(cache) = CACHE.lock().unwrap().as_mut() {
        cache.remove(key);
    }
    crate::saml::metadata_keys::remove(key);
}

/// `reloadKeys(modelKey, entry, currentTime, loader)`: a new entry when a request is allowed and the loader succeeds;
/// `Ok(None)` (and the WARN) when the last request is too recent; `Err` is the `RuntimeException` the loader's failure
/// becomes. A failed load leaves the entry (and its request time) as it was.
fn reload(
    model: &str,
    entry: Option<&Entry>,
    now: i64,
    loader: &Loader<'_>,
) -> Result<Option<Entry>, String> {
    if let Some(e) = entry
        && now <= e.last_request + MIN_TIME_BETWEEN_REQUESTS
    {
        warn(&format!(
            "Won't load the keys for model '{model}'. Last request time was {}",
            e.last_request
        ));
        return Ok(None);
    }
    let loaded = loader().map_err(|m| format!("Error when loading public keys: {m}"))?;
    let e = Entry {
        last_request: now,
        keys: loaded.keys,
        expiration: loaded.expiration,
        secrets: loaded.secrets,
        used: crate::clock::cache_time_millis(),
        client: client_model(model).and_then(|(realm, id)| current_client(realm, id)),
    };
    CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(model.to_owned(), e.clone());
    Ok(Some(e))
}

fn is_expired(entry: Option<&Entry>, now: i64) -> bool {
    match entry {
        None => true,
        Some(e) => e.expiration.is_some_and(|ms| now > ms / 1000),
    }
}

fn lookup(e: &Entry, kid: Option<&str>, alg: Option<&str>) -> Option<Found> {
    if let Some(k) = client_jws::key_by_kid_and_alg(&e.keys, kid, alg) {
        return Some(Found::Public(k.clone()));
    }
    e.secrets
        .iter()
        .find(|(k, _)| k.as_deref() == kid || kid.is_none())
        .map(|(_, s)| Found::Secret(s.clone()))
}

/// `getPublicKey(modelKey, kid, algorithm, loader)`: `Err` is the loader failure's `RuntimeException` message.
pub fn public_key(
    model: &str,
    kid: Option<&str>,
    alg: Option<&str>,
    loader: &Loader<'_>,
) -> Result<Option<Found>, String> {
    let entry = cached(model);
    let now = now_seconds();
    let allowed = entry
        .as_ref()
        .is_none_or(|e| now > e.last_request + MIN_TIME_BETWEEN_REQUESTS);
    // The cache answers when a kid is given, or when the keys were loaded recently (a partial match by algorithm).
    if !is_expired(entry.as_ref(), now)
        && (kid.is_some() || !allowed)
        && let Some(found) = entry.as_ref().and_then(|e| lookup(e, kid, alg))
    {
        return Ok(Some(found));
    }
    let entry = reload(model, entry.as_ref(), now, loader)?.or(entry);
    let found = entry.as_ref().and_then(|e| lookup(e, kid, alg));
    if found.is_none() {
        let kids: Vec<String> = entry
            .as_ref()
            .map(|e| {
                e.keys
                    .iter()
                    .map(|k| k.kid.clone().unwrap_or_else(|| "null".into()))
                    .collect()
            })
            .unwrap_or_default();
        warn(&format!(
            "PublicKey wasn't found in the storage. Requested kid: '{}' . Available kids: '[{}]'",
            kid.unwrap_or("null"),
            kids.join(", ")
        ));
    }
    Ok(found)
}

/// `reloadKeys(modelKey, loader)`: whether a new entry was loaded.
pub fn reload_keys(model: &str, loader: &Loader<'_>) -> Result<bool, String> {
    let entry = cached(model);
    Ok(reload(model, entry.as_ref(), now_seconds(), loader)?.is_some())
}

pub(super) fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.keys.infinispan.InfinispanPublicKeyStorageProvider",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `JWKSUtils.getKeyWrappersForUse(jwks, use, useRequestedUseWhenNull)`.
pub fn jwks_keys(jwks: &Value, wanted: &str, when_null: bool) -> Vec<PublicKey> {
    jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| match k.get("use").and_then(Value::as_str) {
            None => when_null,
            Some(u) => u == wanted,
        })
        .filter(|k| matches!(k["kty"].as_str(), Some("RSA" | "EC" | "OKP")))
        .filter_map(client_jws::jwk_key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwks_keys_follow_the_requested_use() {
        let jwks = serde_json::json!({"keys": [
            {"kty": "EC", "crv": "P-256", "kid": "a", "use": "sig",
             "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
            {"kty": "EC", "crv": "P-256", "kid": "b",
             "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
            {"kty": "EC", "crv": "P-256", "kid": "c", "use": "enc",
             "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
        ]});
        let kids =
            |keys: Vec<PublicKey>| keys.into_iter().map(|k| k.kid.unwrap()).collect::<Vec<_>>();
        assert_eq!(kids(jwks_keys(&jwks, "sig", true)), ["a", "b"]);
        assert_eq!(kids(jwks_keys(&jwks, "sig", false)), ["a"]);
        assert_eq!(kids(jwks_keys(&jwks, "jwt-svid", true)), ["b"]);
    }

    #[test]
    fn the_cache_reloads_on_a_kid_miss_at_most_every_ten_seconds() {
        let model = format!("test::idp::{}", crate::crypto::uuid_v4());
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let loader = || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Loaded {
                keys: Vec::new(),
                expiration: None,
                secrets: vec![(Some("k".into()), vec![1])],
            })
        };
        assert!(
            public_key(&model, Some("k"), Some("HS256"), &loader)
                .unwrap()
                .is_some()
        );
        assert!(
            public_key(&model, Some("k"), Some("HS256"), &loader)
                .unwrap()
                .is_some()
        );
        assert!(
            public_key(&model, Some("other"), Some("HS256"), &loader)
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        invalidate(&model);
        assert!(
            public_key(&model, Some("other"), Some("HS256"), &loader)
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failed_load_is_retried_and_keeps_no_entry() {
        let model = format!("test::client::{}", crate::crypto::uuid_v4());
        let failing = || Err::<Loaded, _>("java.io.IOException: down".to_owned());
        assert_eq!(
            public_key(&model, Some("k"), None, &failing)
                .err()
                .as_deref(),
            Some("Error when loading public keys: java.io.IOException: down")
        );
        assert!(public_key(&model, Some("k"), None, &failing).is_err());
    }
}
