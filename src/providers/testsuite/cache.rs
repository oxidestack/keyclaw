//! `TestingResourceProvider.getCacheResource` (`testing/cache/{cache}`): `TestCacheResource` over the
//! Infinispan cache the path names (upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/
//! testsuite-providers/src/main/java/org/keycloak/testsuite/rest/resource/TestCacheResource.java):
//!
//! - `GET contains/{id}`, `GET contains-uuid/{id}` (the id read by `UUID.fromString` first), `GET enumerate-keys`,
//!   `GET size` answer JSON; `GET clear`, `POST remove-key/{id}` and `POST process-expiration` are `void` (204).
//!
//! keyclaw serves the public key cache `keys` ([`crate::oidc::key_storage`]) and the authentication sessions' cache
//! `authenticationSessions` ([`crate::oidc::auth_session`]; keys are root session ids, so `contains-uuid`
//! never finds one). A name that is no cache of the server fails in the locator, before any routing, so every method
//! and path below it is the uncaught `CacheConfigurationException` (500). The other caches of
//! `InfinispanConnectionProvider.ALL_CACHES_NAME` are not served: they answer as an unknown path of `testing`
//! (docs/divergences.md, Provider JARs).
//!
//! RESTEasy Reactive routes the sub-resource by method first (`tests/scenarios/testsuite_providers_present_cache`):
//! the class has `GET` and `POST` methods, so `PUT`, `DELETE` and the rest are 405 on every path, `HEAD` is served
//! where a `GET` is (405 elsewhere), `OPTIONS` answers every path with the class's methods, and a `GET` or `POST`
//! that matches no path of its method is 404. A JSON method whose type no `Accept` range admits answers 406 once it
//! ran; one that threw keeps its 500.

use super::{JSON, admits, json, no_content, not_acceptable, uncaught};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::oidc::{auth_session, key_storage};
use crate::realm::Realm;
use crate::realm::http::{percent_decode, security_headers};

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// `InfinispanConnectionProvider.KEYS_CACHE_NAME`.
const KEYS: &str = "keys";
/// `InfinispanConnectionProvider.AUTHENTICATION_SESSIONS_CACHE_NAME`.
const AUTHENTICATION_SESSIONS: &str = "authenticationSessions";

/// A cache keyclaw serves, with the operations `TestCacheResource` calls on it.
#[derive(Clone, Copy)]
enum Cache {
    Keys,
    AuthenticationSessions,
}

impl Cache {
    fn named(name: &str) -> Option<Cache> {
        match name {
            KEYS => Some(Cache::Keys),
            AUTHENTICATION_SESSIONS => Some(Cache::AuthenticationSessions),
            _ => None,
        }
    }

    /// `keySet()`, as strings.
    fn keys(self) -> Vec<String> {
        match self {
            Cache::Keys => key_storage::model_keys(),
            Cache::AuthenticationSessions => auth_session::cache_ids(),
        }
    }

    /// `containsKey(id)` for a string key.
    fn contains(self, id: &str) -> bool {
        match self {
            Cache::Keys => key_storage::contains(id),
            Cache::AuthenticationSessions => auth_session::cache_contains(id),
        }
    }

    fn clear(self) {
        match self {
            Cache::Keys => key_storage::clear(),
            Cache::AuthenticationSessions => auth_session::cache_clear(),
        }
    }

    fn remove(self, id: &str) {
        match self {
            Cache::Keys => key_storage::remove(id),
            Cache::AuthenticationSessions => auth_session::cache_remove(id),
        }
    }

    /// `getExpirationManager().processExpiration()`.
    fn process_expiration(self) {
        match self {
            // Drops the entries past their max idle (the reads skip them already).
            Cache::Keys => {
                key_storage::model_keys();
            }
            Cache::AuthenticationSessions => auth_session::cache_purge_expired(),
        }
    }
}

/// `InfinispanConnectionProvider.ALL_CACHES_NAME`: the caches the server defines.
const ALL_CACHES: &[&str] = &[
    "realms",
    "realmRevisions",
    "users",
    "userRevisions",
    "authorization",
    "authorizationRevisions",
    KEYS,
    "crl",
    "sessions",
    "clientSessions",
    "offlineSessions",
    "offlineClientSessions",
    "loginFailures",
    "authenticationSessions",
    "actionTokens",
    "work",
];

/// `testing/cache/{rest}` (`rest` non-empty, raw): the answer, or `None` for a cache keyclaw does not serve.
pub(super) fn handle(request: &Request, realm: &Realm, rest: &str) -> Option<Response> {
    let (name, tail) = match rest.split_once('/') {
        Some((name, tail)) => (percent_decode(name), Some(tail)),
        None => (percent_decode(rest), None),
    };
    if !ALL_CACHES.contains(&name.as_str()) {
        return Some(uncaught(
            realm,
            &format!(
                "org.infinispan.commons.CacheConfigurationException: ISPN000436: Cache '{name}' has been \
                 requested, but no matching cache configuration exists"
            ),
        ));
    }
    let cache = Cache::named(&name)?;
    let tail = tail.unwrap_or("");
    let method = request.method.as_str();
    let answer = answer(request, realm, cache, method, tail);
    let produces_json = matches!(method, "GET" | "HEAD")
        && (matches!(tail, "size" | "enumerate-keys")
            || one_segment(tail, "contains/").is_some()
            || one_segment(tail, "contains-uuid/").is_some());
    Some(
        if produces_json && answer.status < 300 && !admits(request, JSON) {
            not_acceptable(request, realm)
        } else {
            answer
        },
    )
}

/// The decoded `{id}` of `<prefix>{id}`, a single non-empty path segment.
fn one_segment(tail: &str, prefix: &str) -> Option<String> {
    tail.strip_prefix(prefix)
        .filter(|id| !id.is_empty() && !id.contains('/'))
        .map(percent_decode)
}

/// The method `(method, tail)` routes to, run.
fn answer(request: &Request, realm: &Realm, cache: Cache, method: &str, tail: &str) -> Response {
    match method {
        "OPTIONS" => {
            crate::admin::automatic_options(request, Some(realm), "HEAD, POST, GET, OPTIONS")
        }
        "GET" | "HEAD" => {
            if tail == "size" {
                entity(realm, &cache.keys().len().to_string())
            } else if tail == "enumerate-keys" {
                let keys: Vec<String> = cache.keys().iter().map(|k| json_string(k)).collect();
                entity(realm, &format!("[{}]", keys.join(",")))
            } else if tail == "clear" {
                cache.clear();
                no_content(request, realm)
            } else if let Some(id) = one_segment(tail, "contains/") {
                entity(realm, &cache.contains(&id).to_string())
            } else if let Some(id) = one_segment(tail, "contains-uuid/") {
                // The cache's keys are strings: a `UUID` key is never among them.
                match uuid_from_string(&id) {
                    Ok(()) => entity(realm, "false"),
                    Err(e) => uncaught(realm, &e),
                }
            } else if method == "HEAD" {
                security_headers(
                    Response::new(405).header("Content-Type", "application/json"),
                    Some(realm),
                    true,
                )
            } else {
                json(Some(realm), 404, NOT_FOUND)
            }
        }
        "POST" => {
            if let Some(id) = one_segment(tail, "remove-key/") {
                cache.remove(&id);
                no_content(request, realm)
            } else if tail == "process-expiration" {
                cache.process_expiration();
                no_content(request, realm)
            } else {
                json(Some(realm), 404, NOT_FOUND)
            }
        }
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    }
}

/// A 200 JSON entity (`boolean`, `int`, `Set<String>`).
fn entity(realm: &Realm, body: &str) -> Response {
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body.to_owned())
}

/// `UUID.fromString(name)` (JDK 21): `Err` is the `toString()` of the exception it throws. Five `-`-separated fields
/// of at most 36 characters in all, each read by `Long.parseLong(name, begin, end, 16)`.
fn uuid_from_string(name: &str) -> Result<(), String> {
    if name.encode_utf16().count() > 36 {
        return Err("java.lang.IllegalArgumentException: UUID string too large".into());
    }
    let fields: Vec<&str> = name.split('-').collect();
    if fields.len() != 5 {
        return Err(format!(
            "java.lang.IllegalArgumentException: Invalid UUID string: {name}"
        ));
    }
    fields.iter().try_for_each(|f| parse_long_hex(f))
}

/// `Long.parseLong(s, 16)` over one field: an optional sign, then hex digits, the value within `long`.
fn parse_long_hex(s: &str) -> Result<(), String> {
    let error = |i: usize| {
        Err(format!(
            "java.lang.NumberFormatException: Error at index {i} in: \"{s}\""
        ))
    };
    if s.is_empty() {
        return Err(
            "java.lang.NumberFormatException: For input string: \"\" under radix 16".into(),
        );
    }
    let (negative, digits) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return error(0);
    }
    let start = s.len() - digits.len();
    let mut value: i128 = 0;
    for (i, c) in digits.chars().enumerate() {
        let Some(d) = c.to_digit(16) else {
            return error(start + i);
        };
        value = value * 16 + i128::from(d);
        let limit = if negative {
            1i128 << 63
        } else {
            (1i128 << 63) - 1
        };
        if value > limit {
            return error(start + i);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::uuid_from_string;

    #[test]
    fn uuid_from_string_accepts_what_jdk_accepts() {
        assert!(uuid_from_string("00000001-0000-4000-8000-000000000000").is_ok());
        assert!(uuid_from_string("+1-2-3-4-5").is_ok());
        assert!(uuid_from_string("1-2-3-4-7fffffffffffffff").is_ok());
        for bad in [
            "x",
            "1-2-3-4-5-6",
            "1-2-3-4-zz",
            "1--3-4-5",
            "1-2-3-4-8000000000000000",
        ] {
            assert!(uuid_from_string(bad).is_err(), "{bad}");
        }
        assert_eq!(
            uuid_from_string("00000001-0000-4000-8000-0000000000000").unwrap_err(),
            "java.lang.IllegalArgumentException: UUID string too large"
        );
    }
}
