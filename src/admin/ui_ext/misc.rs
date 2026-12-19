//! The small read-only resources of the admin UI extension: `UIRealmResource.getInfo` (`ui-ext/info`),
//! `UIRealmsResource.getRealms` (`ui-ext/realms/names`) and `AvailableEventListenersResource`
//! (`ui-ext/available-event-listeners`).

use serde_json::json;

use super::super::auth::AdminAuth;
use super::super::realms::query_param;
use super::super::{FORBIDDEN, entity_with, error};
use super::{int_param, page, server_error};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::store;

/// `GET info`: `auth.requireAnyAdminRole()`, then whether one of the realm's user storage providers is enabled
/// (`UserStorageProviderModel.isEnabled`: the `enabled` config, `true` when absent).
pub(super) async fn info(auth: &AdminAuth, target: &Realm) -> Response {
    if !auth.is_admin_of(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    let enabled = match user_storage_enabled(target).await {
        Ok(e) => e,
        Err(e) => return server_error(&e),
    };
    entity_with(
        Some(target),
        format!(r#"{{"userProfileProvidersEnabled":{enabled}}}"#),
        false,
    )
}

async fn user_storage_enabled(target: &Realm) -> Result<bool, String> {
    let backend = store::backend();
    let rows = backend
        .select(
            "component",
            &[
                ("realm_id", json!(target.id)),
                (
                    "provider_type",
                    json!("org.keycloak.storage.UserStorageProvider"),
                ),
            ],
        )
        .await?;
    for row in rows.iter() {
        let config = backend
            .select(
                "component_config",
                &[
                    ("component_id", json!(row.str("id"))),
                    ("name", json!("enabled")),
                ],
            )
            .await?;
        let enabled = config
            .iter()
            .next()
            .and_then(|c| c.opt("value").map(|v| v.eq_ignore_ascii_case("true")))
            .unwrap_or(true);
        if enabled {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `GET realms/names` (`@NoCache`): the realms whose name matches `search` (`LOWER(name) LIKE %search%`, all of
/// them when blank) that the caller may view or administer, paged by `first` (0) and `max` (10), as
/// `{"name","displayName"}` (a null display name left out).
pub(super) fn realm_names(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let (first, max) = match (
        int_param(request, target, "first", 0),
        int_param(request, target, "max", 10),
    ) {
        (Ok(f), Ok(m)) => (f, m),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let search = query_param(request, "search").unwrap_or_default();
    let pattern = search.to_lowercase();
    let realms = crate::realm::realms();
    let items = realms
        .iter()
        .filter(|r| search.trim().is_empty() || like_contains(&r.name.to_lowercase(), &pattern))
        .filter(|r| auth.can_view_realm(r) || auth.is_admin_of(r))
        .map(|r| match r.display_name() {
            Some(d) => format!(
                r#"{{"name":{},"displayName":{}}}"#,
                json_string(&r.name),
                json_string(d)
            ),
            None => format!(r#"{{"name":{}}}"#, json_string(&r.name)),
        });
    match page(items, first, max) {
        Ok(items) => entity_with(Some(target), format!("[{}]", items.join(",")), true),
        Err(r) => r,
    }
}

/// `value LIKE '%' || pattern || '%'`: `%` matches any run of characters and `_` any one character.
fn like_contains(value: &str, pattern: &str) -> bool {
    let v: Vec<char> = value.chars().collect();
    let mut p: Vec<char> = vec!['%'];
    p.extend(pattern.chars());
    p.push('%');
    like(&v, &p)
}

fn like(v: &[char], p: &[char]) -> bool {
    // Iterative wildcard match with backtracking to the last `%`.
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while i < v.len() {
        if j < p.len() && (p[j] == '_' || (p[j] != '%' && p[j] == v[i])) {
            i += 1;
            j += 1;
        } else if j < p.len() && p[j] == '%' {
            star = Some((j, i));
            j += 1;
        } else if let Some((sj, si)) = star {
            j = sj + 1;
            i = si + 1;
            star = Some((sj, si + 1));
        } else {
            return false;
        }
    }
    p[j..].iter().all(|c| *c == '%')
}

/// The event listener provider factories the server has (`getProviderFactoriesStream(EventListenerProvider.class)`),
/// as the server info lists them (`providers.eventsListener`, in its order); none of them is global.
fn event_listener_ids() -> &'static [String] {
    static IDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    IDS.get_or_init(|| {
        let info = crate::json::parse(include_str!("../golden/serverinfo.json"));
        let member = |j: Option<&crate::json::Json>, name: &str| {
            j.and_then(|j| j.members())
                .and_then(|m| m.iter().find(|(k, _)| k == name))
                .map(|(_, v)| v.clone())
        };
        let providers = member(info.as_ref(), "providers");
        let listeners = member(providers.as_ref(), "eventsListener");
        let factories = member(listeners.as_ref(), "providers");
        factories
            .as_ref()
            .and_then(|f| f.members())
            .map(|m| m.iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default()
    })
}

/// `GET available-event-listeners`: `auth.realm().requireViewEvents()`, then `{"id"}` per non-global listener.
pub(super) fn event_listeners(auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_events()) {
        return r;
    }
    let items: Vec<String> = event_listener_ids()
        .iter()
        .map(|id| format!(r#"{{"id":{}}}"#, json_string(id)))
        .collect();
    entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

#[cfg(test)]
mod tests {
    use super::{event_listener_ids, like_contains};

    #[test]
    fn event_listeners_are_the_servers() {
        assert_eq!(event_listener_ids(), ["jboss-logging", "email"]);
    }

    #[test]
    fn like_matches_as_sql_does() {
        assert!(like_contains("master", "ast"));
        assert!(like_contains("master", ""));
        assert!(like_contains("master", "m_s"));
        assert!(like_contains("master", "m%r"));
        assert!(!like_contains("master", "x"));
        assert!(!like_contains("ab", "a_b"));
    }
}
