//! `POST /realms/{realm}/protocol/openid-connect/logout/backchannel-logout` (`LogoutEndpoint.backchannelLogout`): an
//! identity provider's logout token (OpenID Connect Back-Channel Logout 1.0) logs the brokered user sessions out.
//!
//! The token is decoded, matched to the realm's OpenID Connect identity providers by `iss`, and validated against
//! each of them (`TokenManager.verifyLogoutToken`). A `sid` names one user session (`alias.sid` as its broker session
//! id), a `sub` alone every session of the federated user (`alias.sub`). With `revoke_offline_access` the matching
//! offline sessions go too. Each session is logged out the way `AuthenticationManager.backchannelLogout` does it with
//! `logoutBroker = false`: a logout request to every client that has one, then the session goes.

use serde_json::{Value, json};

use super::super::client_jws::Jws;
use super::super::event::{EventBuilder, details};
use super::super::password::now_millis;
use super::super::{CorsMode, Params, broker, reply, session};
use super::{LogoutBody, backchannel_logout_requests};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::security_headers;
use crate::realm::idps::{self, IdentityProvider};
use crate::store;

/// `TokenUtil.TOKEN_BACKCHANNEL_LOGOUT_EVENT`.
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
/// `TokenUtil.TOKEN_BACKCHANNEL_LOGOUT_EVENT_REVOKE_OFFLINE_TOKENS`.
const REVOKE_OFFLINE_TOKENS: &str = "revoke_offline_access";

pub async fn handle(request: &Request, realm: &Realm) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    let answer = crate::stack::debug_boxed(|| backchannel_logout(request, realm, &mut event)).await;
    crate::stack::debug_boxed(|| event.flush()).await;
    answer
}

/// A refused logout token: the 400 of an `ErrorResponseException` with `invalid_request`, and the `LOGOUT_ERROR`
/// event with `invalid_token`.
fn refused(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    description: &str,
) -> Response {
    event.detail(details::REASON, Some(description));
    event.error("invalid_token");
    reply::json_error(
        request,
        realm,
        400,
        "invalid_request",
        description,
        CorsMode::None,
        &[],
    )
}

/// `LogoutEndpoint.backchannelLogout`.
async fn backchannel_logout(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.event("LOGOUT");
    let params = Params(super::super::form(request));
    let Some(encoded) = params.first("logout_token") else {
        return Ok(refused(request, realm, event, "No logout token"));
    };
    let verified = match verify_logout_token(realm, encoded) {
        Ok(v) => v,
        Err(message) => return Ok(refused(request, realm, event, message)),
    };
    let token = &verified.token;
    let sub = token.get("sub").and_then(Value::as_str);
    let revoke_offline = token
        .pointer(&format!("/events/{REVOKE_OFFLINE_TOKENS}"))
        .is_some_and(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => s.eq_ignore_ascii_case("true"),
            _ => false,
        });
    let mut outcome = Outcome {
        local_logout_succeeded: true,
        downstream_failed: false,
        writes: Vec::new(),
    };
    for alias in &verified.aliases {
        match token.get("sid").and_then(Value::as_str) {
            Some(sid) => {
                crate::stack::debug_boxed(|| {
                    logout_with_session_id(
                        request,
                        realm,
                        event,
                        &mut outcome,
                        alias,
                        sid,
                        sub,
                        revoke_offline,
                    )
                })
                .await?
            }
            None => {
                crate::stack::debug_boxed(|| {
                    logout_federated_user(
                        request,
                        realm,
                        event,
                        &mut outcome,
                        alias,
                        sub,
                        revoke_offline,
                    )
                })
                .await?
            }
        }
    }
    if !outcome.local_logout_succeeded {
        // The `ErrorResponseException` rolls the transaction back: no session is removed.
        let message = "There was an error during the local logout";
        event.detail(details::REASON, Some(message));
        event.error("logout_failed");
        return Ok(reply::json_error(
            request,
            realm,
            501,
            "server_error",
            message,
            CorsMode::None,
            &[],
        ));
    }
    crate::stack::debug_boxed(|| store::backend().execute(&outcome.writes)).await?;
    let status = if outcome.downstream_failed { 504 } else { 200 };
    // `Cors.builder().auth().add(Response.ok().type(APPLICATION_JSON))` with `allowEmptyContentType`: the REST
    // security headers and no entity.
    let mut headers = vec![("Content-Type", "application/json".to_owned())];
    headers.extend(security_headers(Response::new(status), Some(realm), true).headers);
    Ok(reply::sorted(Response::new(status), headers).header("content-length", "0"))
}

/// A verified logout token and the aliases of the identity providers that accepted it.
struct Verified {
    token: Value,
    aliases: Vec<String>,
}

/// `TokenManager.verifyLogoutToken`: the `LogoutTokenValidationCode`'s message of the first check that fails.
fn verify_logout_token(realm: &Realm, encoded: &str) -> Result<Verified, &'static str> {
    // `toLogoutToken`: a compact JWS whose content is a JSON object (`events` an object when present).
    let token: Value = Jws::parse(encoded)
        .ok()
        .and_then(|jws| serde_json::from_slice(&jws.content).ok())
        .filter(|t: &Value| {
            t.is_object() && t.get("events").is_none_or(|e| e.is_object() || e.is_null())
        })
        .ok_or("The decode of the logoutToken failed")?;
    // `getOIDCIdentityProviders`: the realm's user-authentication OpenID Connect providers of that issuer.
    let issuer = token.get("iss").and_then(Value::as_str);
    let candidates: Vec<&IdentityProvider> = realm
        .identity_providers
        .iter()
        .filter(|idp| idps::is_oidc_broker(&idp.provider_id))
        .filter(|idp| issuer.is_some() && idp.issuer() == issuer)
        .collect();
    if candidates.is_empty() {
        return Err("No Identity Provider has been found");
    }
    // `validateLogoutTokenAgainstIdpProvider`: `OIDCIdentityProvider.validateToken`, signature, activity, audience,
    // issuer.
    let aliases: Vec<String> = candidates
        .into_iter()
        .filter(|idp| broker::validate_token(realm, idp, Some(encoded)).is_ok())
        .filter_map(|idp| idp.alias.clone())
        .collect();
    if aliases.is_empty() {
        return Err("LogoutToken verification with identity provider failed");
    }
    let has = |claim: &str| token.get(claim).is_some_and(|v| !v.is_null());
    if !has("sub") && !has("sid") {
        return Err("Missing sid or sub claim");
    }
    if !token
        .get("events")
        .and_then(Value::as_object)
        .is_some_and(|e| e.contains_key(LOGOUT_EVENT))
    {
        return Err("The LogoutToken event claim is not as expected");
    }
    if has("nonce") {
        return Err("The LogoutToken contains a nonce claim which is not allowed");
    }
    if !has("jti") {
        return Err("The logoutToken jti is missing");
    }
    if !has("iat") {
        return Err("The LogoutToken doesn't contain an iat claim");
    }
    Ok(Verified { token, aliases })
}

/// The answer's two verdicts: `BackchannelLogoutResponse.localLogoutSucceeded` and
/// `oneOrMoreDownstreamLogoutsFailed`.
struct Outcome {
    local_logout_succeeded: bool,
    downstream_failed: bool,
    /// The session removals, written when the logout answers (a failed local logout rolls them back).
    writes: Vec<store::Write>,
}

/// `backchannelLogoutWithSessionId` for one identity provider: the offline sessions of that broker session first
/// when asked, then the online session (`alias.sid`).
#[allow(clippy::too_many_arguments)]
async fn logout_with_session_id(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    outcome: &mut Outcome,
    alias: &str,
    sid: &str,
    federated_user_id: Option<&str>,
    revoke_offline: bool,
) -> Result<(), String> {
    let broker_session_id = format!("{alias}.{sid}");
    if revoke_offline {
        // `logoutOfflineUserSessionByBrokerUserId`: the federated user's offline sessions of that broker session.
        let broker_user_id = format!("{alias}.{}", federated_user_id.unwrap_or("null"));
        for s in crate::stack::debug_boxed(|| {
            sessions_of_broker_user(realm, alias, &broker_user_id, true)
        })
        .await?
        {
            if s.broker_session_id.as_deref() == Some(broker_session_id.as_str()) {
                outcome
                    .writes
                    .extend(session::remove_user_session_writes(&s.id, true));
            }
        }
    }
    if let Some(s) =
        crate::stack::debug_boxed(|| online_by_broker_session_id(realm, &broker_session_id)).await?
    {
        crate::stack::debug_boxed(|| logout_user_session(request, realm, event, outcome, &s))
            .await?;
    }
    Ok(())
}

/// `backchannelLogoutFederatedUserId` for one identity provider: every session of the federated user.
async fn logout_federated_user(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    outcome: &mut Outcome,
    alias: &str,
    federated_user_id: Option<&str>,
    revoke_offline: bool,
) -> Result<(), String> {
    let broker_user_id = format!("{alias}.{}", federated_user_id.unwrap_or("null"));
    if revoke_offline {
        for s in crate::stack::debug_boxed(|| {
            sessions_of_broker_user(realm, alias, &broker_user_id, true)
        })
        .await?
        {
            outcome
                .writes
                .extend(session::remove_user_session_writes(&s.id, true));
        }
    }
    for s in
        crate::stack::debug_boxed(|| sessions_of_broker_user(realm, alias, &broker_user_id, false))
            .await?
    {
        crate::stack::debug_boxed(|| logout_user_session(request, realm, event, outcome, &s))
            .await?;
    }
    Ok(())
}

/// `getUserSessionByBrokerSessionId`: the online user session of a broker session id.
pub(crate) async fn online_by_broker_session_id(
    realm: &Realm,
    broker_session_id: &str,
) -> Result<Option<session::StoredSession>, String> {
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[
                ("realm_id", json!(realm.id)),
                ("broker_session_id", json!(broker_session_id)),
                ("offline_flag", json!("0")),
            ],
        )
        .await?;
    match rows.first() {
        Some(row) => {
            crate::stack::debug_boxed(|| session::load(row.str("user_session_id"), false, "")).await
        }
        None => Ok(None),
    }
}

/// `getUserSessionByBrokerUserIdStream` / `getOfflineUserSessionByBrokerUserIdStream`: the sessions of the user the
/// provider `alias` links to the federated id of `broker_user_id` (`alias.id`) whose own broker user id it is.
pub(crate) async fn sessions_of_broker_user(
    realm: &Realm,
    alias: &str,
    broker_user_id: &str,
    offline: bool,
) -> Result<Vec<session::StoredSession>, String> {
    let federated = broker_user_id
        .strip_prefix(alias)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or_default();
    let Some(user) =
        crate::stack::debug_boxed(|| broker::user_by_federated_identity(realm, alias, federated))
            .await?
    else {
        return Ok(Vec::new());
    };
    let mut sessions = Vec::new();
    for listed in
        crate::stack::debug_boxed(|| session::user_sessions(&realm.id, &user.id, offline)).await?
    {
        let s = listed.session;
        if s.broker_user_id.as_deref() == Some(broker_user_id)
            && let Some(loaded) =
                crate::stack::debug_boxed(|| session::load(&s.id, offline, "")).await?
        {
            sessions.push(loaded);
        }
    }
    Ok(sessions)
}

/// `LogoutEndpoint.logoutUserSession`: `AuthenticationManager.backchannelLogout(.., logoutBroker = false)` of an
/// online session, and its `LOGOUT` event when the local logout succeeded.
async fn logout_user_session(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    outcome: &mut Outcome,
    stored: &session::StoredSession,
) -> Result<(), String> {
    let now = crate::clock::seconds(now_millis());
    // `backchannelLogoutAll`: one request per client session; a client with a backchannel logout URL that does not
    // answer 200 or 204 fails the downstream logouts (`oneOrMoreDownstreamLogoutsFailed`).
    for out in
        crate::stack::debug_boxed(|| backchannel_logout_requests(request, realm, stored, now))
            .await?
    {
        let with_url = matches!(out.body, LogoutBody::LogoutToken(_));
        let status = out.send();
        if with_url && !matches!(status, Some(200 | 204)) {
            outcome.downstream_failed = true;
        }
    }
    let local = crate::stack::debug_boxed(|| only_logged_out_clients(realm, stored)).await?;
    if local {
        super::super::auth_session::remove_root(&stored.id);
    }
    outcome
        .writes
        .extend(session::remove_user_session_writes(&stored.id, false));
    if local {
        event.user(Some(&stored.user_id)).session(Some(&stored.id));
        event.success();
    }
    outcome.local_logout_succeeded &= local;
    Ok(())
}

/// `checkUserSessionOnlyHasLoggedOutClients`: no client session is left that the logout did not reach, a client with
/// front-channel logout or a disabled one.
async fn only_logged_out_clients(
    realm: &Realm,
    stored: &session::StoredSession,
) -> Result<bool, String> {
    for cs in
        crate::stack::debug_boxed(|| session::client_sessions(&stored.id, stored.offline)).await?
    {
        if cs.action.as_deref() == Some("LOGGED_OUT") {
            continue;
        }
        let Some(client) = realm.any_client_by_id(&cs.client_id) else {
            continue;
        };
        let frontchannel = client
            .columns
            .get("frontchannel_logout")
            .and_then(Value::as_bool)
            == Some(true);
        if frontchannel || !client.enabled {
            return Ok(false);
        }
    }
    Ok(true)
}
