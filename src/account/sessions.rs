//! `/sessions` of the account REST API (`SessionResource`): the user's online sessions, the devices of their online
//! and offline sessions, and logging sessions out.
//!
//! Devices come from the `KC_DEVICE_NOTE` user session note `DeviceActivityManager` attaches from the `User-Agent` at
//! login; a session without one shows `DeviceRepresentation.unknown()`. Logouts remove the sessions as `AuthenticationManager.backchannelLogout` does,
//! with the backchannel logout requests to their clients, and a `LOGOUT` event per removed session

use super::{Auth, MANAGE_ACCOUNT, METHOD_NOT_ALLOWED, NOT_FOUND, VIEW_PROFILE};
use crate::http1::{Request, Response};
use crate::oidc::session::{self, ListedSession, RealmExpiration};
use crate::oidc::verify;
use crate::realm::Realm;
use crate::store::Write;

/// `/sessions/**`: `requireOneOf(manage-account, view-profile)` in the locator, then the resource methods.
pub(super) async fn handle(
    request: &Request,
    auth: &Auth<'_>,
    rest: &str,
) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let get = matches!(request.method.as_str(), "GET" | "HEAD");
    match (rest, request.method.as_str()) {
        ("", _) if get => {
            let items: Vec<String> = valid(auth, false)
                .await?
                .iter()
                .map(|s| session_json(auth, s))
                .collect();
            Ok(auth.entity(request, format!("[{}]", items.join(",")), true))
        }
        ("devices", _) if get => devices(request, auth).await,
        ("", "DELETE") => {
            if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT]) {
                return Ok(r);
            }
            // `@QueryParam("current") boolean`: `Boolean.parseBoolean`.
            let current = crate::admin::realms::query_param(request, "current")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let now = crate::clock::current_time();
            let mut writes = Vec::new();
            let mut event = logout_event(request, auth);
            for offline in [false, true] {
                for s in valid(auth, offline).await? {
                    if current || s.session.id != auth.session_id {
                        // `AuthenticationManager.backchannelLogout(session, s, true)`.
                        crate::oidc::logout::backchannel_logout_all(
                            request, auth.realm, &s.session, now,
                        )
                        .await?;
                        writes.extend(session::remove_user_session_writes(&s.session.id, offline));
                        // `event.clone().event(LOGOUT).user(user).session(s).success()`.
                        event.session(Some(&s.session.id)).success();
                    }
                }
            }
            crate::store::backend().execute(&writes).await?;
            event.flush().await;
            Ok(no_content(request, auth))
        }
        (id, "DELETE") if !id.is_empty() && !id.contains('/') => {
            if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT]) {
                return Ok(r);
            }
            let id = crate::realm::http::percent_decode(id);
            let now = crate::clock::current_time();
            let mut writes: Vec<Write> = Vec::new();
            let mut event = logout_event(request, auth);
            for offline in [false, true] {
                // `getUserSession` / `getOfflineUserSession`, the user's own only.
                if let Some(s) = valid(auth, offline)
                    .await?
                    .iter()
                    .find(|s| s.session.id == id)
                {
                    crate::oidc::logout::backchannel_logout_all(
                        request, auth.realm, &s.session, now,
                    )
                    .await?;
                    writes.extend(session::remove_user_session_writes(&id, offline));
                    // `event.event(LOGOUT).user(user).session(id).success()`, once per removed session.
                    event.session(Some(&id)).success();
                }
            }
            crate::store::backend().execute(&writes).await?;
            event.flush().await;
            Ok(no_content(request, auth))
        }
        // The literal paths with another method are a 405; `{id}` (DELETE only) and deeper paths match nothing.
        ("" | "devices", _) => Ok(auth.error(405, METHOD_NOT_ALLOWED)),
        _ => Ok(auth.error(404, NOT_FOUND)),
    }
}

/// `AccountRestService`'s event builder (`event.client(auth.getClient()).user(auth.getUser())`) typed `LOGOUT`.
fn logout_event(request: &Request, auth: &Auth<'_>) -> crate::oidc::event::EventBuilder {
    let mut event = crate::oidc::event::EventBuilder::new(auth.realm, request);
    event
        .event("LOGOUT")
        .client(Some(super::ACCOUNT_CLIENT))
        .user(Some(&auth.user.id));
    event
}

/// `getUserSessionsStream` / `getOfflineUserSessionsStream`: the user's sessions of the flag within their timeouts.
pub(super) async fn valid(auth: &Auth<'_>, offline: bool) -> Result<Vec<ListedSession>, String> {
    let now_ms = crate::clock::current_time_millis();
    Ok(
        session::user_sessions(&auth.realm.id, &auth.user.id, offline)
            .await?
            .into_iter()
            .filter(|s| verify::session_alive(auth.realm, &s.session, now_ms))
            .collect(),
    )
}

/// `SessionExpirationUtils.calculateUserSessionMaxLifespanTimestamp`, or, without one (offline sessions with no max
/// lifespan), `calculateUserSessionIdleTimestamp` from the start; in seconds.
fn expires(realm: &Realm, s: &ListedSession) -> i64 {
    let e = RealmExpiration::of(realm);
    let started = s.session.started;
    if s.session.offline {
        match e.offline_lifespan {
            Some(lifespan) => started + lifespan,
            None => started + e.offline_max_idle,
        }
    } else if s.session.remember_me {
        started + e.remember_me_lifespan
    } else {
        started + e.lifespan
    }
}

/// `getAttachedDevice`: the note's device, else `DeviceRepresentation.unknown()`: `Other`/`Other`, no browser.
struct DeviceView {
    os: String,
    os_version: String,
    device: String,
    browser: Option<String>,
    mobile: bool,
}

fn attached_device(s: &ListedSession) -> DeviceView {
    let note = s
        .session
        .notes
        .get("KC_DEVICE_NOTE")
        .and_then(serde_json::Value::as_str)
        .and_then(crate::oidc::cookies::device::from_note);
    let text = |note: &serde_json::Value, key: &str| note[key].as_str().map(str::to_owned);
    match note {
        Some(n) => DeviceView {
            os: text(&n, "os").unwrap_or_default(),
            // `getOsVersion()`: `Unknown` for a null.
            os_version: text(&n, "osVersion").unwrap_or_else(|| "Unknown".into()),
            device: text(&n, "device").unwrap_or_default(),
            browser: text(&n, "browser"),
            mobile: n["mobile"].as_bool().unwrap_or(false),
        },
        None => DeviceView {
            os: "Other".into(),
            os_version: "Unknown".into(),
            device: "Other".into(),
            browser: None,
            mobile: false,
        },
    }
}

/// `SessionRepresentation` (`createSessionRepresentation`: the device's `browser` when it has one).
fn session_json(auth: &Auth<'_>, s: &ListedSession) -> String {
    let text = |v: &str| serde_json::Value::String(v.to_owned()).to_string();
    let clients: Vec<String> = s
        .clients
        .iter()
        .filter_map(|c| auth.realm.any_client_by_id(&c.client_id))
        .map(|client| {
            let mut parts = vec![format!("\"clientId\":{}", text(&client.client_id))];
            if let Some(name) = client
                .columns
                .get("name")
                .and_then(serde_json::Value::as_str)
            {
                parts.push(format!("\"clientName\":{}", text(name)));
            }
            parts.push(
                "\"userConsentRequired\":false,\"inUse\":false,\"offlineAccess\":false".into(),
            );
            format!("{{{}}}", parts.join(","))
        })
        .collect();
    let mut out = format!(
        "{{\"id\":{},\"ipAddress\":{},\"started\":{},\"lastAccess\":{},\"expires\":{},\"clients\":[{}]",
        text(&s.session.id),
        text(&s.ip_address),
        s.session.started,
        s.session.last_session_refresh,
        expires(auth.realm, s),
        clients.join(",")
    );
    if let Some(browser) = attached_device(s).browser {
        out.push_str(&format!(",\"browser\":{}", text(&browser)));
    }
    if s.session.id == auth.session_id {
        out.push_str(",\"current\":true");
    }
    out.push('}');
    out
}

/// `GET sessions/devices`: online then offline sessions, grouped by the device's `os` + `osVersion` (one unknown
/// device here), the latest refresh as the device's last access.
async fn devices(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    let mut sessions = valid(auth, false).await?;
    sessions.extend(valid(auth, true).await?);
    if sessions.is_empty() {
        return Ok(auth.entity(request, "[]".into(), true));
    }
    // `reps.computeIfAbsent(os + osVersion)`: the first session of a key sets the device's `os`, `osVersion`,
    // `device` and `mobile`; the order of the groups is a `HashMap`'s, not contract.
    let mut groups: Vec<(String, DeviceView, i64, bool, Vec<String>)> = Vec::new();
    for s in &sessions {
        let device = attached_device(s);
        let key = format!("{}{}", device.os, device.os_version);
        let at = match groups.iter().position(|g| g.0 == key) {
            Some(at) => at,
            None => {
                groups.push((key, device, 0, false, Vec::new()));
                groups.len() - 1
            }
        };
        let group = &mut groups[at];
        if s.session.id == auth.session_id {
            group.3 = true;
        }
        group.2 = group.2.max(s.session.last_session_refresh);
        group.4.push(session_json(auth, s));
    }
    let text = |v: &str| serde_json::Value::String(v.to_owned()).to_string();
    let items: Vec<String> = groups
        .iter()
        .map(|(_, d, last_access, current, items)| {
            format!(
                "{{\"os\":{},\"osVersion\":{},\"device\":{},\"lastAccess\":{last_access}{},\"sessions\":[{}],\"mobile\":{}}}",
                text(&d.os),
                text(&d.os_version),
                text(&d.device),
                if *current { ",\"current\":true" } else { "" },
                items.join(","),
                d.mobile
            )
        })
        .collect();
    Ok(auth.entity(request, format!("[{}]", items.join(",")), true))
}

/// `Response.noContent()` of a `@NoCache` method; the security headers follow the request's media type.
fn no_content(request: &Request, auth: &Auth<'_>) -> Response {
    let r = Response::new(204).header("Cache-Control", "no-cache");
    auth.cors(crate::admin::security_headers_by_media_type(
        r,
        request,
        Some(auth.realm),
    ))
}
