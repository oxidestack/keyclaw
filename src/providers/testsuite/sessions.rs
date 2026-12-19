//! The session endpoints of `TestingResourceProvider` and the Infinispan time service switch:
//!
//! - `get-last-session-refresh` (`GET`): the online (or, with `offline=true`, offline) session's
//!   `getLastSessionRefresh()`;
//! - `get-client-sessions-count` (`GET`): `getAuthenticatedClientSessions().size()` of the online session;
//! - `remove-expired` (`POST`): `UserSessionPersisterProvider.removeExpired(realm)`, then
//!   `RealmProvider.removeExpiredClientInitialAccess()`;
//! - `set-testing-infinispan-time-service` / `revert-testing-infinispan-time-service` (`POST`): `InfinispanTestUtil`
//!   points the caches' clock at `Time` (with its offset), [`crate::clock::set_cache_follows_time`].
//!
//! The two lookups read the session as Keycloak's cache holds it (`crate::oidc::session_cache`): an entry lives by
//! the lifespan and max idle computed from `Time` at its write, counted on the caches' clock
//! ([`crate::clock::cache_time_millis`]), so with the testing time service off a session stays readable after a
//! `time-offset` move past its expiry, and one written under an offset lives by the clock it was written against
//! (scenarios `testsuite_providers_present_sessions`, `testsuite_providers_present_session_expiry`). `remove-expired`
//! deletes the persisted rows of the sessions expired by `Time`; their cached copies stay readable.

use super::{Params, json_answer, no_content, uncaught};
use crate::http1::{Request, Response};
use crate::realm::Realm;

const SESSION_NOT_FOUND: &str = r#"{"error":"Session not found"}"#;
const REALM_NOT_FOUND: &str = r#"{"error":"Realm not found"}"#;

/// `getRealmByName(@QueryParam("realm"))`: `NotFoundException("Realm not found")` when absent.
fn realm_param(realm: &Realm, params: &Params) -> Result<std::sync::Arc<Realm>, Response> {
    params
        .one("realm")
        .and_then(|name| crate::realm::realm(&name))
        .ok_or_else(|| json_answer(Some(realm), 404, REALM_NOT_FOUND))
}

/// `getUserSession(realm, id)` / `getOfflineUserSession(realm, id)`: a session of that realm the cache serves
/// (`crate::oidc::session_cache::get`); a null id fails in the cache.
async fn session(
    realm: &Realm,
    target: &Realm,
    id: Option<String>,
    offline: bool,
) -> Result<crate::oidc::session_cache::Cached, Response> {
    let Some(id) = id else {
        return Err(uncaught(
            realm,
            "java.lang.NullPointerException: Null keys are not supported!",
        ));
    };
    match crate::oidc::session::load(&id, offline, "").await {
        Ok(row) => crate::oidc::session_cache::get(target, &id, offline, row)
            .ok_or_else(|| json_answer(Some(realm), 404, SESSION_NOT_FOUND)),
        Err(e) => Err(uncaught(realm, &format!("java.lang.RuntimeException: {e}"))),
    }
}

/// An `Integer` entity.
fn integer(realm: &Realm, value: i64) -> Response {
    let body = value.to_string();
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(realm), true).body(body)
}

/// `get-last-session-refresh`: `@QueryParam("offline") boolean` is `Boolean.valueOf`.
pub async fn last_session_refresh(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_param(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let offline = params
        .one("offline")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    match session(realm, &target, params.one("session"), offline).await {
        Ok(c) => integer(realm, c.session.last_session_refresh),
        Err(r) => r,
    }
}

/// `get-client-sessions-count`.
pub async fn client_sessions_count(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_param(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let cached = match session(realm, &target, params.one("session"), false).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Some(n) = cached.residue_client_sessions {
        return integer(realm, n as i64);
    }
    match crate::oidc::session::client_session_count(&cached.session.id, false).await {
        Ok(n) => integer(realm, n as i64),
        Err(e) => uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    }
}

/// `remove-expired`.
pub async fn remove_expired(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_param(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(e) = crate::oidc::session::remove_expired(&target).await {
        return uncaught(realm, &format!("java.lang.RuntimeException: {e}"));
    }
    if let Err(e) = crate::admin::client_initial_access::remove_expired().await {
        return uncaught(realm, &format!("java.lang.RuntimeException: {e}"));
    }
    no_content(request, realm)
}

/// `set-testing-infinispan-time-service`.
pub fn set_time_service(request: &Request, realm: &Realm) -> Response {
    if crate::clock::set_cache_follows_time(true) {
        return uncaught(
            realm,
            "java.lang.IllegalStateException: Calling setTestingTimeService when testing TimeService was already set",
        );
    }
    no_content(request, realm)
}

/// `revert-testing-infinispan-time-service`.
pub fn revert_time_service(request: &Request, realm: &Realm) -> Response {
    if !crate::clock::set_cache_follows_time(false) {
        return uncaught(
            realm,
            "java.lang.IllegalStateException: Calling revertTimeService when testing TimeService was not set",
        );
    }
    no_content(request, realm)
}
