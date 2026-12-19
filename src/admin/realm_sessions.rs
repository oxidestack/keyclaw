//! The realm-wide session operations of `RealmAdminResource` (`RealmAdminResource.java:700-805`): `logout-all`
//! (`ResourceAdminManager.logoutAll`), `sessions/{session}` (`deleteSession`) and `client-session-stats`.
//!
//! Sessions are the persistent ones (`src/oidc/session.rs`). `logout-all` removes them without the per-session
//! backchannel logout (`removeUserSessions(realm)` sends none) and posts a `LogoutAction` to each enabled client's
//! management URLs instead; `DELETE sessions/{session}` goes through `AuthenticationManager.backchannelLogout`, whose
//! requests are the ones `src/oidc/logout.rs` sends (the admin-URL `k_logout` path for clients without a backchannel
//! URL is handled elsewhere).

use serde_json::json;

use super::clients::{commit, event};
use super::events::Operation;
use super::management::{Action, GlobalRequestResult};
use super::{NOT_FOUND, entity, entity_with, error};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::oidc::session;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::{self, Write};

/// The routes of this module: `logout-all`, `sessions/{session}` and `client-session-stats`, `rest` the path below
/// the resource. Other methods and deeper paths answer 404, as the oracle does (the `{extension}` locator takes them).
pub async fn handle(
    request: &Request,
    auth: &super::auth::AdminAuth,
    target: &Realm,
    resource: &str,
    rest: &str,
) -> Response {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    match (resource, rest, request.method.as_str()) {
        // `logoutAll` has no `@Consumes`: the form limits come first.
        ("logout-all", "", "POST") => match crate::oidc::form_refused(request, target) {
            Some(refused) => refused,
            None => logout_all(request, auth, target).await,
        },
        ("client-session-stats", "", "GET" | "HEAD") => client_session_stats(auth, target).await,
        ("sessions", id, "DELETE") if !id.is_empty() && !id.contains('/') => {
            delete_session(
                request,
                auth,
                target,
                &crate::realm::http::percent_decode(id),
            )
            .await
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `resourcePath(session.getContext().getUri())`: the request path below the realm's admin root, a trailing slash
/// kept (oracle: `POST logout-all/` records `logout-all/`).
fn resource_path(request: &Request, target: &Realm) -> String {
    let path = request.path();
    let prefix = format!(
        "/admin/realms/{}/",
        crate::realm::http::path_segment(&target.name)
    );
    path.strip_prefix(&prefix).unwrap_or(path).to_owned()
}

fn server_error(message: &str) -> Response {
    super::uncaught(message)
}

/// `POST logout-all`: `auth.users().requireManage()`, `removeUserSessions(realm)`, then
/// `ResourceAdminManager.logoutAll` (the realm's not-before becomes now, a `LogoutAction` to the management URLs of
/// every enabled client in `clientId` order); the `GlobalRequestResult` is the answer and the `ACTION` event's
/// representation.
async fn logout_all(request: &Request, auth: &super::auth::AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_users()) {
        return r;
    }
    // A realm `frontendUrl` that does not build throws in `getAllManagementUrls` or, at the latest, in the event's
    // `resourcePath(session.getContext().getUri())`: always a 500, nothing pushed, everything rolled back (oracle).
    if let Err(e) =
        crate::hostname::try_base_uri(request, Some(target), crate::hostname::UrlType::Frontend)
    {
        return server_error(&e.exception());
    }
    let mut writes = match session::remove_realm_sessions_writes(&target.id).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    let not_before = crate::clock::current_time();
    writes.push(Write::Update {
        table: "realm",
        key: vec![("id", json!(target.id))],
        set: vec![("not_before", json!(not_before))],
    });
    let mut clients: Vec<&Client> = target.clients.iter().collect();
    clients.sort_by(|a, b| a.client_id.encode_utf16().cmp(b.client_id.encode_utf16()));
    let mut result = GlobalRequestResult::default();
    for client in clients {
        // The client's own registrations, not the whole table.
        let client_nodes: Vec<(String, i64)> = match store::backend()
            .select(
                "client_node_registrations",
                &[("client_id", json!(client.id))],
            )
            .await
        {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    (
                        r.str("name").to_owned(),
                        r.value("value").as_i64().unwrap_or(0),
                    )
                })
                .collect(),
            Err(e) => return server_error(&e),
        };
        match logout_client(request, target, client, &client_nodes, not_before).await {
            Ok((r, w)) => {
                result.add_all(r);
                writes.extend(w);
            }
            Err(e) => return server_error(&e),
        }
    }
    let result = result.to_json();
    let ev = event(
        request,
        auth,
        target,
        "REALM",
        Operation::Action,
        &resource_path(request, target),
    )
    .representation(result.clone());
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    entity_with(Some(target), result, false)
}

/// `ResourceAdminManager.logoutClient(realm, client, notBefore)`: nothing for a disabled client; otherwise each of
/// `getAllManagementUrls` gets a `LogoutAction` (`management::send`, every URL a success whatever its answer, as on
/// the oracle).
async fn logout_client(
    request: &Request,
    target: &Realm,
    client: &Client,
    nodes: &[(String, i64)],
    not_before: i64,
) -> Result<(GlobalRequestResult, Vec<Write>), String> {
    if !client.enabled {
        return Ok((GlobalRequestResult::default(), Vec::new()));
    }
    super::management::send(request, target, client, nodes, &Action::Logout(not_before)).await
}

/// `DELETE sessions/{session}?isOffline=`: `auth.users().requireManage()`; the online (or offline) user session,
/// 404 when there is none; `AuthenticationManager.backchannelLogout` (the backchannel requests of its client
/// sessions, then the session goes; for an offline session the online one of the same id too); a `DELETE`
/// `USER_SESSION` event with `{"offline":...}`.
async fn delete_session(
    request: &Request,
    auth: &super::auth::AdminAuth,
    target: &Realm,
    id: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_users()) {
        return r;
    }
    // `@QueryParam boolean`: `Boolean.valueOf`.
    let offline = super::realms::query_param(request, "isOffline")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let now_ms = crate::clock::current_time_millis();
    let stored = match session::load(id, offline, "").await {
        Ok(s) => s.filter(|s| {
            s.realm_id == target.id && crate::oidc::verify::session_alive(target, s, now_ms)
        }),
        Err(e) => return server_error(&e),
    };
    let Some(stored) = stored else {
        return error(Some(target), 404, r#"{"error":"Sesssion not found"}"#);
    };
    // `backchannelLogout(.., session.getContext().getUri(), ..)`: a realm `frontendUrl` that does not build throws
    // before any client is told (500, nothing removed).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    join_logout_session(auth, &stored.id);
    match crate::oidc::logout::backchannel_logout_requests(request, target, &stored, now_ms / 1000)
        .await
    {
        Ok(requests) => {
            for r in requests {
                r.send();
            }
        }
        Err(e) => return server_error(&e),
    }
    // `backchannelLogoutAll` with `logoutBroker`: the brokered session at its identity provider.
    crate::oidc::broker::backchannel_logout(request, target, &stored);
    // The `finally` of `backchannelLogout`: the logout root session, which is the login's root when it still exists.
    crate::oidc::auth_session::remove_root(&stored.id);
    let mut writes = session::remove_user_session_writes(&stored.id, offline);
    if offline {
        writes.extend(session::remove_user_session_writes(&stored.id, false));
    }
    let ev = event(
        request,
        auth,
        target,
        "USER_SESSION",
        Operation::Delete,
        &resource_path(request, target),
    )
    .representation(format!(r#"{{"offline":{offline}}}"#));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `backchannelLogout`'s `createOrJoinLogoutSession(.., browserCookie = false, initiateLogout = false)`
/// (`AuthenticationManager.java:366-431`) as the request's context sees it: the logout authentication session (the
/// root of the user session's id, a new `LOGGING_OUT` tab, removed again when the logout ends) and then the context's
/// client (the admin token's, already set by `AdminRoot`) are set on the context, so `DefaultKeycloakContext.trace`
/// writes `kc.authenticationSessionId`, `kc.authenticationTabId` and `kc.clientId` to the resource method's span and
/// the MDC gets the same. keyclaw does not store that transient tab.
pub(super) fn join_logout_session(auth: &super::auth::AdminAuth, user_session_id: &str) {
    use crate::tracing_provider::{attributes, trace_attribute};
    let tab_id = crate::oidc::auth_session::new_tab_id();
    trace_attribute(attributes::AUTH_SESSION_ID, user_session_id);
    trace_attribute(attributes::AUTH_TAB_ID, &tab_id);
    crate::logging::mdc_request_put("authenticationSessionId", Some(user_session_id));
    crate::logging::mdc_request_put("authenticationTabId", Some(&tab_id));
    trace_attribute(attributes::CLIENT_ID, &auth.client.client_id);
    crate::logging::mdc_request_put("clientId", Some(&auth.client.client_id));
}

/// `GET client-session-stats`: `auth.realm().requireViewRealm()`; per client with sessions, `id`, `clientId`,
/// `active` and `offline` counts as strings (`getActiveClientSessionStats` over sessions refreshed within the idle
/// timeout); clients that are gone are left out.
async fn client_session_stats(auth: &super::auth::AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    let now = crate::clock::current_time();
    let positive = |v: i64, default: i64| if v <= 0 { default } else { v };
    // `calculateOldestSessionTime`: `RealmExpiration.getMaxIdle(realm.isRememberMe())`.
    let sso_idle = positive(target.column_i64("sso_idle_timeout"), 1800);
    let online_idle = if target.column_bool("remember_me") {
        sso_idle.max(target.column_i64("sso_idle_timeout_remember_me"))
    } else {
        sso_idle
    };
    let offline_idle = positive(target.column_i64("offline_session_idle_timeout"), 2_592_000);
    let (active, offline) = match (
        session::client_session_counts(&target.id, false, now - online_idle).await,
        session::client_session_counts(&target.id, true, now - offline_idle).await,
    ) {
        (Ok(a), Ok(o)) => (a, o),
        (Err(e), _) | (_, Err(e)) => return server_error(&e),
    };
    // (id, clientId, active, offline)
    let mut data: Vec<(String, String, i64, i64)> = Vec::new();
    for (id, n) in &active {
        match session_client(target, id).await {
            Ok(Some((cid, client_id))) => data.push((cid, client_id, *n, 0)),
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
    }
    for (id, n) in &offline {
        if let Some(entry) = data.iter_mut().find(|d| d.0 == *id) {
            entry.3 = *n;
        } else {
            match session_client(target, id).await {
                Ok(Some((cid, client_id))) => data.push((cid, client_id, 0, *n)),
                Ok(None) => {}
                Err(e) => return server_error(&e),
            }
        }
    }
    // The entries come from a Java `HashMap`: order is not contract (user, 2026-10-03), so they are put in a fixed
    // order, by `clientId`.
    data.sort_by(|a, b| a.1.cmp(&b.1));
    let items: Vec<String> = data
        .iter()
        .map(|(id, client_id, a, o)| {
            format!(
                r#"{{"active":"{a}","clientId":{},"id":{},"offline":"{o}"}}"#,
                json_string(client_id),
                json_string(id)
            )
        })
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `ClientStorageManager.getClientById` over a client session's client id: a local client's `(id, clientId)`, or for
/// an `f:` id the client of its storage provider (`getActiveClientSessionStats` resolves each id through the realm).
async fn session_client(target: &Realm, id: &str) -> Result<Option<(String, String)>, String> {
    if let Some(c) = target.client_by_id(id) {
        return Ok(Some((c.id.clone(), c.client_id.clone())));
    }
    Ok(super::users::user_sessions::client_id_of(target, id)
        .await?
        .map(|client_id| (id.to_owned(), client_id)))
}
