//! `UserSessionLimitsAuthenticator` (`user-session-limits`), shared by the flows that run it: the
//! reset-credentials walker (`reset_credentials.rs`), the browser flow after the login form
//! (`login_actions::authenticate`), the direct grant flow (`password::authenticate`) and the post broker login flow
//! (`first_broker_login::post_broker`). It lives in its own module
//! because none of those walkers owns the others' state: each hands over the request, the user, the client, the
//! execution's configuration and the event builder, and acts on the [`Outcome`].

use std::collections::HashMap;

use crate::http1::Request;
use crate::oidc::event::EventBuilder;
use crate::oidc::session::{self, ListedSession};
use crate::realm::Realm;
use crate::store;

/// The message of the `RuntimeException` a non-numeric limit throws (`Integer.parseInt`).
pub const RUNTIME_EXCEPTION: &str = "RuntimeException";

/// `UserSessionLimitsAuthenticator.authenticate`'s result.
pub enum Outcome {
    /// `context.success()`, or nothing to limit.
    Passed,
    /// `Deny new session`: `context.failure(GENERIC_AUTHENTICATION_ERROR, ...)`; the configured error message (or
    /// `sessionLimitExceeded`) for the 403 error page. The caller sends the `generic_authentication_error` event
    /// error (`context.getEvent().error(...)`).
    Denied(String),
}

/// `authenticate` for `user_id` (without a configuration the caller has already refused), with the number of times
/// `handleLimitExceeded` denied (each one a `context.getEvent().error(GENERIC_AUTHENTICATION_ERROR)`): a realm limit
/// denies twice, because its client sessions' denial removes none and the realm sessions are handled again
/// (`UserSessionLimitsAuthenticator.java:84-92`), a client limit once. `sso_session` is the user session
/// `authenticateIdentityCookie` found, if any: a new session is counted against the realm and client limits.
/// `Terminate oldest session` logs the oldest sessions out (their clients told) and sends a `LOGOUT`
/// event per session (`UserSessionLimitsAuthenticator.java:209-216`).
///
/// The caller sends one error event per denial; the browser, direct grant and reset-credentials flows add none of
/// their own (scenarios `session_limits_flows`, `session_limits_client_deny`), the post broker login flow one more
/// (`broker_post_login_session_limits`).
pub async fn authenticate_counted(
    request: &Request,
    realm: &Realm,
    client_id: &str,
    user_id: &str,
    config: &HashMap<String, String>,
    sso_session: Option<&str>,
    event: &mut EventBuilder,
) -> Result<(Outcome, u8), String> {
    let int = |key: &str| -> Result<i64, String> {
        match config.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
            None => Ok(-1),
            Some(v) => v.parse().map_err(|_| RUNTIME_EXCEPTION.to_owned()),
        }
    };
    let realm_limit = int("userRealmLimit")?;
    let client_limit = int("userClientLimit")?;
    let sessions = session::user_sessions(&realm.id, user_id, false).await?;
    let in_client = |s: &ListedSession| s.clients.iter().any(|c| c.client_id == client_id);
    let new_user_session = sso_session.is_none();
    let new_client_session =
        sso_session.is_none_or(|sso| !sessions.iter().any(|s| s.session.id == sso && in_client(s)));
    let realm_count = sessions.len() as i64;
    let client_sessions: Vec<&ListedSession> = if client_limit <= 0 {
        Vec::new()
    } else {
        sessions.iter().filter(|s| in_client(s)).collect()
    };
    let client_count = client_sessions.len() as i64;
    let exceeds = |count: i64, limit: i64| limit > 0 && count - (limit - 1) > 0;
    if new_user_session && exceeds(realm_count, realm_limit) {
        let removed = match handle_limit_exceeded(
            request,
            realm,
            config,
            &client_sessions,
            client_limit,
            event,
        )
        .await?
        {
            Ok(removed) => removed,
            Err(denied) => return Ok((denied, 2)),
        };
        if exceeds(realm_count - removed.len() as i64, realm_limit) {
            let remaining: Vec<&ListedSession> = sessions
                .iter()
                .filter(|s| !removed.contains(&s.session.id))
                .collect();
            if let Err(denied) =
                handle_limit_exceeded(request, realm, config, &remaining, realm_limit, event)
                    .await?
            {
                return Ok((denied, 1));
            }
        }
    } else if new_client_session && exceeds(client_count, client_limit) {
        if let Err(denied) = handle_limit_exceeded(
            request,
            realm,
            config,
            &client_sessions,
            client_limit,
            event,
        )
        .await?
        {
            return Ok((denied, 1));
        }
    }
    Ok((Outcome::Passed, 0))
}

/// `handleLimitExceeded`: `Err` with the denial, or the ids of the user sessions logged out (the oldest by last
/// refresh, `getNumberOfSessionsThatNeedToBeLoggedOut` of them).
async fn handle_limit_exceeded(
    request: &Request,
    realm: &Realm,
    config: &HashMap<String, String>,
    candidates: &[&ListedSession],
    limit: i64,
    event: &mut EventBuilder,
) -> Result<Result<Vec<String>, Outcome>, String> {
    match config.get("behavior").map(String::as_str) {
        Some("Deny new session") => Ok(Err(Outcome::Denied(
            config
                .get("errorMessage")
                .cloned()
                .unwrap_or_else(|| "sessionLimitExceeded".to_owned()),
        ))),
        Some("Terminate oldest session") => {
            let mut ordered: Vec<_> = candidates.to_vec();
            ordered.sort_by_key(|s| s.session.last_session_refresh);
            let count = (candidates.len() as i64 - (limit - 1)).max(0) as usize;
            let mut removed = Vec::new();
            let mut writes = Vec::new();
            let now = crate::clock::current_time();
            for s in ordered.into_iter().take(count) {
                // `logoutOldestSessions`: `AuthenticationManager.backchannelLogout(session, userSession, true)`,
                // then `eventBuilder.clone().event(LOGOUT).user(...).session(...).success()`.
                crate::oidc::logout::backchannel_logout_all(request, realm, &s.session, now)
                    .await?;
                writes.extend(session::remove_user_session_writes(&s.session.id, false));
                event.send_copy(|c| {
                    c.event("LOGOUT");
                    c.user(Some(&s.session.user_id));
                    c.session(Some(&s.session.id));
                    c.success();
                });
                removed.push(s.session.id.clone());
            }
            store::backend().execute(&writes).await?;
            Ok(Ok(removed))
        }
        _ => Ok(Ok(Vec::new())),
    }
}
