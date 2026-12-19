//! `SessionsResource` (`ui-ext/sessions`): the realm's sessions, regular and offline, and one client's
//! (`sessions/client?clientId=`), each session kept only when `auth.users().canView(user)` holds for its user.

use super::super::auth::AdminAuth;
use super::super::realms::query_param;
use super::super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity_with, error};
use super::{int_param, page, server_error};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::oidc::session::{self, ListedSession};
use crate::realm::Realm;
use crate::users::User;

/// The routes: `GET sessions` and `GET sessions/client`; another method on them is a 405, deeper paths a 404.
pub(super) async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rest: &str,
) -> Response {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let client = match rest {
        "" => false,
        "client" => true,
        _ => return error(Some(target), 404, NOT_FOUND),
    };
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    if client {
        client_sessions(request, auth, target).await
    } else {
        realm_sessions(request, auth, target).await
    }
}

/// `SessionType`: `ALL`, `REGULAR` or `OFFLINE` (`@DefaultValue("ALL")`); any other value fails conversion, a 404.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    All,
    Regular,
    Offline,
}

impl Kind {
    fn regular(self) -> bool {
        self != Kind::Offline
    }

    fn offline(self) -> bool {
        self != Kind::Regular
    }
}

/// The query parameters both listings share: `type`, `search`, `first` (0) and `max` (10).
struct Query {
    kind: Kind,
    search: String,
    first: i64,
    max: i64,
}

fn query(request: &Request, target: &Realm) -> Result<Query, Response> {
    let kind = match query_param(request, "type").as_deref() {
        None | Some("ALL") => Kind::All,
        Some("REGULAR") => Kind::Regular,
        Some("OFFLINE") => Kind::Offline,
        Some(_) => return Err(error(Some(target), 404, NOT_FOUND)),
    };
    Ok(Query {
        kind,
        search: query_param(request, "search").unwrap_or_default(),
        first: int_param(request, target, "first", 0)?,
        max: int_param(request, target, "max", 10)?,
    })
}

/// `GET sessions`: `auth.realm().requireViewRealm()`; for each client with client sessions
/// (`getActiveClientSessionStats`, regular then offline), the live user sessions holding one of them, ordered by id;
/// then the user filter, the search, `distinct()` (id and type), `skip(first)`, `limit(max)`.
async fn realm_sessions(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    // Parameters convert before the method runs: a bad one is a 404 even for a caller the method would refuse.
    let q = match query(request, target) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    let mut listed: Vec<(ListedSession, bool)> = Vec::new();
    for offline in [false, true] {
        if (offline && !q.kind.offline()) || (!offline && !q.kind.regular()) {
            continue;
        }
        // The map's keys: clients holding client sessions of that flag (their order is not contract).
        let clients = match session::client_session_counts(&target.id, offline, i64::MIN).await {
            Ok(c) => c,
            Err(e) => return server_error(&e),
        };
        for (client_id, _) in clients {
            if target.client_by_id(&client_id).is_none() {
                continue;
            }
            match valid_client_sessions(target, &client_id, offline).await {
                Ok(l) => listed.extend(l.into_iter().map(|s| (s, offline))),
                Err(e) => return server_error(&e),
            }
        }
    }
    answer(auth, target, &q, listed).await
}

/// `GET sessions/client?clientId=`: `auth.clients().requireView(client)`, then the client's live regular and
/// offline user sessions as [`realm_sessions`] filters and pages them. A missing `clientId` fails the cache lookup
/// and an unknown one the `clientModel.getRealm()` call: 500 either way, as upstream throws.
async fn client_sessions(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let q = match query(request, target) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let Some(client_id) = query_param(request, "clientId") else {
        return server_error("java.lang.NullPointerException: Null keys are not supported!");
    };
    let p = auth.on(target);
    let client = target.client_by_id(&client_id);
    if let Some(client) = client {
        if let Err(r) = p.require(p.can_view_client(&client.id)) {
            return r;
        }
    } else if !p.can_view_clients() {
        return p.require(false).unwrap_err();
    }
    if client.is_none() {
        return server_error(
            "java.lang.NullPointerException: Cannot invoke \
             \"org.keycloak.models.ClientModel.getRealm()\" because \"clientModel\" is null",
        );
    }
    let mut listed: Vec<(ListedSession, bool)> = Vec::new();
    for offline in [false, true] {
        if (offline && !q.kind.offline()) || (!offline && !q.kind.regular()) {
            continue;
        }
        match valid_client_sessions(target, &client_id, offline).await {
            Ok(l) => listed.extend(l.into_iter().map(|s| (s, offline))),
            Err(e) => return server_error(&e),
        }
    }
    answer(auth, target, &q, listed).await
}

/// `getUserSessionsStream(realm, client)` / `getOfflineUserSessionsStream(realm, client, null, null)`: the live
/// user sessions of that flag holding a client session of the client, ordered by id.
async fn valid_client_sessions(
    target: &Realm,
    client_id: &str,
    offline: bool,
) -> Result<Vec<ListedSession>, String> {
    let now_ms = crate::clock::current_time_millis();
    Ok(
        session::client_user_sessions(&target.id, client_id, offline)
            .await?
            .into_iter()
            .filter(|s| crate::oidc::verify::session_alive(target, &s.session, now_ms))
            .collect(),
    )
}

/// `applySearch(search, result).distinct().skip(first).limit(max)` over `toRepresentation` of each session.
async fn answer(
    auth: &AdminAuth,
    target: &Realm,
    q: &Query,
    listed: Vec<(ListedSession, bool)>,
) -> Response {
    let p = auth.on(target);
    let search = q.search.trim();
    let mut users: Vec<User> = Vec::new();
    let mut seen: Vec<(String, bool)> = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    for (s, offline) in &listed {
        let user = match users.iter().find(|u| u.id == s.session.user_id) {
            Some(u) => u.clone(),
            None => match crate::users::by_id(&s.session.user_id).await {
                Ok(Some(u)) => {
                    users.push(u.clone());
                    u
                }
                Ok(None) => continue,
                Err(e) => return server_error(&e),
            },
        };
        if !p.can_view_user(&user) {
            continue;
        }
        let clients: Vec<(&str, &str)> = s
            .clients
            .iter()
            .filter_map(|c| {
                target
                    .any_client_by_id(&c.client_id)
                    .map(|known| (c.client_id.as_str(), known.client_id.as_str()))
            })
            .collect();
        if !search.is_empty()
            && !(user.username.contains(search)
                || s.ip_address.contains(search)
                || clients.iter().any(|(_, c)| c.contains(search)))
        {
            continue;
        }
        let key = (s.session.id.clone(), *offline);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        kept.push(representation(&user, s, *offline, &clients));
    }
    match page(kept.into_iter(), q.first, q.max) {
        Ok(items) => entity_with(Some(target), format!("[{}]", items.join(",")), false),
        Err(r) => r,
    }
}

/// `LightweightUserAdapter.isLightweightUser(id)`: the experimental `transient-users` feature is on (only naming it
/// does that) and the id carries the lightweight prefix.
fn is_lightweight_user(id: &str) -> bool {
    crate::realm::features::enabled("transient-users") && id.starts_with("lightweight-")
}

/// `SessionsResource.toRepresentation`: `SessionRepresentation` in field order, `clients` keyed by client uuid.
fn representation(
    user: &User,
    s: &ListedSession,
    offline: bool,
    clients: &[(&str, &str)],
) -> String {
    let clients: Vec<String> = clients
        .iter()
        .map(|(id, client_id)| format!("{}:{}", json_string(id), json_string(client_id)))
        .collect();
    format!(
        r#"{{"id":{},"username":{},"userId":{},"ipAddress":{},"start":{},"lastAccess":{},"transientUser":{},"type":"{}","clients":{{{}}}}}"#,
        json_string(&s.session.id),
        json_string(&user.username),
        json_string(&user.id),
        json_string(&s.ip_address),
        s.session.started * 1000,
        s.session.last_session_refresh * 1000,
        is_lightweight_user(&user.id),
        if offline { "OFFLINE" } else { "REGULAR" },
        clients.join(","),
    )
}
