//! The SSO cookies of a browser login (`AuthenticationManager.createLoginCookie`, `authenticateIdentityCookie`):
//! `KEYCLOAK_IDENTITY`, an internal `HS512` token of type `Serialized-ID` naming the user and the user session, and
//! `KEYCLOAK_SESSION`, the session id's SHA-256 for the session iframe.

use super::cookies::Cookies;
use crate::json::json_string;
use super::session::{self, StoredSession};
use crate::http1::Request;
use crate::realm::Realm;
use crate::users::{self, User};

pub const IDENTITY: &str = "KEYCLOAK_IDENTITY";
pub const SESSION: &str = "KEYCLOAK_SESSION";

/// `createLoginCookie`: the identity token (a new `jti`, the request's `state_checker` or a new one) and the session
/// cookie, which lives as long as the realm's SSO session.
pub fn create_login_cookie(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    user_id: &str,
    sid: &str,
    state_checker: Option<&str>,
) -> Result<(), String> {
    let now = crate::clock::current_time();
    let max_lifespan = realm.column_i64("sso_max_lifespan");
    let mut claims = String::new();
    if max_lifespan > 0 {
        claims.push_str(&format!(r#""exp":{},"#, now + max_lifespan));
    }
    let state_checker = state_checker
        .map(str::to_owned)
        .unwrap_or_else(|| crate::crypto::secure_id_b64(32));
    let payload = format!(
        r#"{{{claims}"iat":{now},"jti":{},"iss":{},"sub":{},"typ":"Serialized-ID","sid":{},"state_checker":{}}}"#,
        json_string(&crate::crypto::secure_uuid()),
        json_string(&super::verify::realm_url(request, realm)),
        json_string(user_id),
        json_string(sid),
        json_string(&state_checker),
    );
    let identity = super::password::sign(realm, "HS512", "JWT", &payload)?;
    cookies.set_with(IDENTITY, &identity, None, super::cookies::Scope::Federation);
    cookies.set_with(
        SESSION,
        &session_cookie_value(sid),
        Some(max_lifespan),
        super::cookies::Scope::FederationJs,
    );
    Ok(())
}

/// `KEYCLOAK_SESSION`'s value: the session id's SHA-256, base64url.
pub fn session_cookie_value(sid: &str) -> String {
    crate::crypto::b64url(&crate::crypto::sha256(sid.as_bytes()))
}

/// An identity cookie that authenticated: the user, the online user session and the token's `state_checker`.
pub struct AuthResult {
    pub user: User,
    pub session: StoredSession,
    pub state_checker: Option<String>,
}

/// `authenticateIdentityCookie(session, realm, true)`: the cookie's token verified (signature by `kid`, active, of
/// the realm's issuer, `Serialized-ID`, issued after the realm's not-before), its online user session valid and its
/// user enabled and not revoked by a not-before. A cookie that does not authenticate is expired.
pub async fn authenticate(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
) -> Result<Option<AuthResult>, String> {
    authenticate_checked(request, realm, cookies, true).await
}

/// `authenticateIdentityCookie(session, realm, false)`, as the logout endpoint reads the cookie ("ignore an access
/// token timeout as we're logging out anyways"): [`authenticate`] without the token's `exp`/`nbf` and the realm's
/// not-before checks, so a cookie past its expiry still names a valid session.
pub async fn authenticate_inactive(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
) -> Result<Option<AuthResult>, String> {
    authenticate_checked(request, realm, cookies, false).await
}

async fn authenticate_checked(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    check_active: bool,
) -> Result<Option<AuthResult>, String> {
    let Some(value) = request_cookie(request, IDENTITY).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let result = verify(request, realm, cookies, &value, check_active).await?;
    if result.is_none() {
        // `expireIdentityCookie`.
        cookies.expire(IDENTITY);
        cookies.expire(SESSION);
    }
    Ok(result)
}

async fn verify(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    value: &str,
    check_active: bool,
) -> Result<Option<AuthResult>, String> {
    let Some(token) = super::verify::decode_by_kid(realm, value) else {
        return Ok(None);
    };
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    if token.text("iss") != Some(super::verify::realm_url(request, realm).as_str())
        || token.typ() != Some("Serialized-ID")
        || (check_active && (!token.is_active(now) || token.iat() < realm.not_before))
    {
        return Ok(None);
    }
    let Some(sid) = token.text("sid") else {
        return Ok(None);
    };
    // `findValidSessionForIdentityCookie`: the online user session, whatever its client sessions.
    let Some(stored) = session::load(sid, false, "").await? else {
        return Ok(None);
    };
    // A session of another realm, or past its timeouts, is one the session provider does not return.
    if stored.realm_id != realm.id || !super::verify::session_alive(realm, &stored, now_ms) {
        return Ok(None);
    }
    // `findValidSession`'s refusals that hand the session to the callback: `isSessionValid` false
    // (`SESSION_EXPIRED`), then a token issued before the session started (`INVALID_TOKEN`).
    if !super::verify::is_session_valid(realm, &stored, now_ms)
        || token.issued_before(stored.started)
    {
        invalid_session(request, realm, cookies, &stored, now).await?;
        return Ok(None);
    }
    // `UserSessionValidationResult.validSession`: the context's user session, before the user is checked.
    stored.set_context();
    let Some(user) = users::by_id(&stored.user_id).await? else {
        return Ok(None);
    };
    // `TokenManager.isUserValid`.
    if !super::verify::user_enabled(realm, &user).await? || token.iat() < user.not_before {
        return Ok(None);
    }
    if token.text("sub") != Some(user.id.as_str()) {
        return Ok(None);
    }
    Ok(Some(AuthResult {
        user,
        session: stored,
        state_checker: token.text("state_checker").map(str::to_owned),
    }))
}

/// `verifyIdentityToken`'s `invalidUserSessionCallback` on the cookie path, for a session the provider returns that
/// `findValidSession` refuses (`isSessionValid` false: a removed broker, remember me turned off; or a token issued
/// before it started): `backchannelLogout(newSession, …, logoutBroker = true)` in a nested session, whose own cookie
/// provider expires the identity cookies naming it (`expireUserSessionCookie`), then the session removed.
async fn invalid_session(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    stored: &StoredSession,
    now: i64,
) -> Result<(), String> {
    let mut nested = Cookies::new(request, realm);
    nested.expire(IDENTITY);
    nested.expire(SESSION);
    cookies.append_nested(nested);
    invalid_user_session_callback(request, realm, stored, now).await
}

/// `verifyIdentityToken`'s `invalidUserSessionCallback` without the nested session's cookies: nothing for an offline
/// session ("Ignored for offline session for now?"), else the back-channel logout of every client (`logoutBroker`
/// true) and the session removed. The bearer paths (account and admin REST) run it for the session
/// [`super::verify::Invalid`] carries.
pub async fn invalid_user_session_callback(
    request: &Request,
    realm: &Realm,
    stored: &StoredSession,
    now: i64,
) -> Result<(), String> {
    if stored.offline {
        return Ok(());
    }
    super::logout::backchannel_logout_all(request, realm, stored, now).await?;
    crate::store::backend()
        .execute(&session::remove_user_session_writes(&stored.id, false))
        .await?;
    Ok(())
}

/// `expireUserSessionCookie`'s check: the request's identity cookie verifies (signature, the realm's issuer, type
/// `Serialized-ID`; no activity check) and its `sid` is session `us`, which the session provider returns (this realm's,
/// within its timeouts). Nothing else about the session or its user is checked, unlike [`authenticate_inactive`].
pub fn cookie_names_session(request: &Request, realm: &Realm, us: &StoredSession) -> bool {
    let Some(value) = request_cookie(request, IDENTITY) else {
        return false;
    };
    let Some(token) = super::verify::decode_by_kid(realm, &value) else {
        return false;
    };
    token.text("iss") == Some(super::verify::realm_url(request, realm).as_str())
        && token.typ() == Some("Serialized-ID")
        && token.text("sid") == Some(us.id.as_str())
        && us.realm_id == realm.id
        && super::verify::session_alive(realm, us, crate::clock::current_time_millis())
}

/// A request cookie's value (`CookieProvider.get`).
pub fn request_cookie(request: &Request, name: &str) -> Option<String> {
    request.cookie_header()?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned())
    })
}
