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

/// `get-authentication-session-tabs-count`: the number of tabs of the root authentication session of the signed
/// `authSessionId` (`decodeBase64AndValidateSignature`), 0 when there is none. The provider wraps the entity of that
/// id whatever its realm, so only the realm named by `realm` has to exist.
pub fn authentication_session_tabs_count(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_param(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(cookie) = params.one("authSessionId") else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    let Some(id) = crate::oidc::auth_session::verify_cookie_value(&target, &cookie) else {
        return integer(realm, 0);
    };
    integer(
        realm,
        crate::oidc::auth_session::tab_count_in_any_realm(&id) as i64,
    )
}

/// `pre-authorized-code` (`GET`, `?realm=&userSessionId=&clientId=&expiration=`): `getPreAuthorizedCode` stores a
/// credential offer for the user of the session (`oid4vc_natural_person`, issuer of the request's realm), expiring at
/// `expiration` (epoch seconds), and answers its pre-authorized code. A session the cache does not hold is a
/// `NullPointerException` at `userSession.getUser()`; a non-integer `expiration` does not convert (404).
pub async fn pre_authorized_code(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let expiration = match params.one("expiration") {
        None => 0,
        Some(v) => match v.parse::<i32>() {
            Ok(n) => i64::from(n),
            Err(_) => return json_answer(Some(realm), 404, r#"{"error":"HTTP 404 Not Found"}"#),
        },
    };
    let target = match realm_param(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let cached = match session(realm, &target, params.one("userSessionId"), false).await {
        Ok(c) => c,
        Err(r) if r.status == 404 => {
            return uncaught(
                realm,
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.UserSessionModel.getUser()\" because \"userSession\" is null",
            );
        }
        Err(r) => return r,
    };
    let code = format!(
        "urn:oid4vci:code:{}",
        crate::realm::import::clients::random_string(64)
    );
    crate::oid4vc::offer::put(crate::oid4vc::offer::OfferState {
        realm_id: target.id.clone(),
        nonce: crate::crypto::b64url(&crate::crypto::random_bytes(64)),
        issuer: crate::oidc::verify::realm_url(request, realm),
        credential_configuration_ids: vec!["oid4vc_natural_person".to_owned()],
        pre_authorized_code: Some(code.clone()),
        client_id: params.one("clientId"),
        user_id: Some(cached.session.user_id.clone()),
        expiration,
        authorization_details: None,
    });
    let r = Response::new(200)
        .header("content-length", code.len().to_string())
        .header("Content-Type", "text/plain;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(realm), true).body(code)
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

/// `token-context` (`GET`, `?tokenId=`): `TokenContextEncoderProvider.getTokenContextFromTokenId`, the context a token
/// id encodes (`DefaultTokenContextEncoderProvider`: `<session type><token type><grant type>:<raw id>`, two characters
/// each). An id without a context is `UNKNOWN`/`UNKNOWN`/`na`; a malformed id is an `IllegalArgumentException`.
pub fn token_context(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let Some(id) = params.one("tokenId") else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    let Some((context, raw)) = id.split_once(':') else {
        return json_answer(
            Some(realm),
            200,
            &token_context_json("UNKNOWN", "UNKNOWN", "na", &id),
        );
    };
    let bad = |what: String| {
        uncaught(
            realm,
            &format!("java.lang.IllegalArgumentException: Incorrect token id: {id}. {what}"),
        )
    };
    if context.chars().count() != 6 {
        return bad("Expected length of 6.".to_owned());
    }
    let chars: Vec<char> = context.chars().collect();
    let part = |i: usize| chars[i..i + 2].iter().collect::<String>();
    let (st, tt, gt) = (part(0), part(2), part(4));
    let session_type = match st.as_str() {
        "on" => "ONLINE",
        "of" => "OFFLINE",
        "tr" => "TRANSIENT",
        "nt" => "ONLINE_TRANSIENT_CLIENT",
        "ft" => "OFFLINE_TRANSIENT_CLIENT",
        "un" => "UNKNOWN",
        _ => return bad(format!("Unknown value '{st}' for session type")),
    };
    let token_type = match tt.as_str() {
        "rt" => "REGULAR",
        "lt" => "LIGHTWEIGHT",
        "un" => "UNKNOWN",
        _ => return bad(format!("Unknown value '{tt}' for token type")),
    };
    // The `OAuth2GrantTypeFactory.getShortcut` of every grant type, and `na` for none.
    let grant_type = match gt.as_str() {
        "ac" => "authorization_code",
        "rt" => "refresh_token",
        "ro" => "password",
        "cc" => "client_credentials",
        "te" => "urn:ietf:params:oauth:grant-type:token-exchange",
        "ag" => "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "pg" => "urn:ietf:params:oauth:grant-type:uma-ticket",
        "pc" => "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        "dg" => "urn:ietf:params:oauth:grant-type:device_code",
        "ci" => "urn:openid:params:grant-type:ciba",
        "na" => "na",
        _ => return bad(format!("Unknown value '{gt}' for grant type")),
    };
    json_answer(
        Some(realm),
        200,
        &token_context_json(session_type, token_type, grant_type, raw),
    )
}

fn token_context_json(session_type: &str, token_type: &str, grant_type: &str, raw: &str) -> String {
    serde_json::json!({
        "sessionType": session_type,
        "tokenType": token_type,
        "grantType": grant_type,
        "rawTokenId": raw,
    })
    .to_string()
}
