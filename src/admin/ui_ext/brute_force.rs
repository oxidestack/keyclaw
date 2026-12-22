//! `BruteForceUsersResource` (`ui-ext/brute-force-user`): the user search of `UsersResource.getUsers`, each user with
//! its `bruteForceStatus` (`BruteUser`).

use super::super::attack_detection;
use super::super::auth::AdminAuth;
use super::super::realms::query_param;
use super::super::users::{self, Kind};
use super::super::{NOT_FOUND, entity_with, error};
use super::server_error;
use crate::http1::{Request, Response};
use crate::realm::Realm;

/// `GET brute-force-user`: `auth.users().requireQuery()`; `search=id:<id>` looks one user up, `search` searches the
/// user fields (`enabled` narrowing it, service accounts left out), the field parameters (`exact`, `q` included)
/// search them with service accounts, no parameter lists everyone but service accounts; `first` (-1) and `max` (100)
/// page the searches. Without admin permissions v2 the listing keeps the users the caller may view (the type-level
/// check); with them the search's partial evaluation filters, and the `id:` lookup is not filtered at all.
pub(super) async fn search(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let (Ok(first), Ok(max)) = (
        users::int_param(request, "first"),
        users::int_param(request, "max"),
    ) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_query_users()) {
        return r;
    }
    let first = first.unwrap_or(-1);
    let max = max.unwrap_or(100);
    let brief = users::bool_param(request, "briefRepresentation").unwrap_or(false);
    let search = query_param(request, "search");
    let ids: Vec<String> = match search.as_deref() {
        Some(s) if s.starts_with("id:") => vec![s["id:".len()..].trim().to_owned()],
        _ => {
            let params = match (&search, users::search_params(request, true)) {
                // The `search` branch takes `enabled` but not `emailVerified` here.
                (Some(_), Some(mut params)) => {
                    params.retain(|(k, _)| k != "emailVerified");
                    params
                }
                (_, Some(params)) => params,
                (_, None) => vec![("includeServiceAccount".into(), "false".into())],
            };
            let found = match users::search(target, &params).await {
                Ok(u) => u,
                Err(e) => return server_error(&e),
            };
            let found = match users::partially_evaluated(&p, found).await {
                Ok(u) => u,
                Err(e) => return server_error(&e),
            };
            // `paginateQuery`: an offset caps a negative `max` at 100.
            let mut max = max;
            let skip = if first >= 0 {
                if max < 0 {
                    max = 100;
                }
                usize::try_from(first).unwrap_or(usize::MAX)
            } else {
                0
            };
            let take = usize::try_from(max).unwrap_or(usize::MAX);
            found
                .into_iter()
                .skip(skip)
                .take(take)
                .map(|c| c.id)
                .collect()
        }
    };
    let fgap = users::admin_permissions_enabled(target);
    let mut items = Vec::new();
    for id in ids {
        let user = match crate::users::by_id_in(&target.id, &id).await {
            Ok(Some(u)) => u,
            Ok(_) => continue,
            Err(e) => return server_error(&e),
        };
        if !fgap && !p.can_view_users() {
            continue;
        }
        let kind = if brief { Kind::Brief } else { Kind::Listed };
        let rep = match users::decorated_representation(target, &p, &user, kind).await {
            Ok(rep) => rep,
            Err(e) => return server_error(&e),
        };
        let status = status(target, &user.id);
        // `BruteUser`: the user's representation, then `bruteForceStatus`.
        items.push(format!(
            "{},\"bruteForceStatus\":{status}}}",
            rep.strip_suffix('}').unwrap_or(&rep)
        ));
    }
    entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

/// `getBruteForceStatus`: zeros without a login failure record (whether or not the realm is protected), otherwise
/// the record's counts with `disabled` from `isTemporarilyDisabled`.
fn status(target: &Realm, user_id: &str) -> String {
    let Some(f) = attack_detection::get(target, user_id) else {
        return r#"{"numFailures":0,"disabled":false,"lastIPFailure":"n/a","lastFailure":0}"#
            .to_owned();
    };
    format!(
        r#"{{"numFailures":{},"disabled":{},"lastIPFailure":{},"lastFailure":{}}}"#,
        f.num_failures,
        attack_detection::temporarily_disabled(target, user_id),
        f.last_ip_failure
            .as_deref()
            .map_or_else(|| "null".to_owned(), crate::json::json_string),
        f.last_failure,
    )
}
