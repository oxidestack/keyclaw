//! The admin UI extension REST (`org.keycloak.admin.ui.rest`, `AdminExtProvider` id `ui-ext`), mounted by
//! `RealmAdminResource.getExtension` at `/admin/realms/{realm}/ui-ext/...` (`AdminExtResource`). These are JSON
//! resources the admin console calls; each sub-resource is one module here.

mod authentication;
mod brute_force;
mod misc;
mod realm;
mod roles;
mod sessions;

use super::auth::AdminAuth;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, error};
use crate::http1::{Request, Response};
use crate::realm::Realm;

/// `AdminExtResource`: `rest` is the path below `ui-ext/`. Paths no locator serves answer 404, as the oracle does.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let (resource, rest) = rest.split_once('/').unwrap_or((rest, ""));
    match resource {
        // `UIRealmResource`'s `PUT /`; it has no other method there.
        "" if request.method == "PUT" => realm::update(request, auth, target).await,
        "" if !matches!(request.method.as_str(), "GET" | "HEAD") => {
            error(Some(target), 405, METHOD_NOT_ALLOWED)
        }
        "sessions" => sessions::handle(request, auth, target, rest).await,
        // `PUT info` is matched against `UIRealmResource`'s `PUT /` and finds no method there: 404, not 405 (oracle).
        "info" if request.method == "PUT" => error(Some(target), 404, NOT_FOUND),
        "info" => {
            get_only(request, target, rest, async || {
                misc::info(auth, target).await
            })
            .await
        }
        "available-event-listeners" => {
            get_only(request, target, rest, async || {
                misc::event_listeners(auth, target)
            })
            .await
        }
        "authentication-management" => authentication::handle(request, auth, target, rest).await,
        "available-roles" => {
            roles::handle(request, auth, target, roles::Kind::Available, rest).await
        }
        "effective-roles" => {
            roles::handle(request, auth, target, roles::Kind::Effective, rest).await
        }
        "brute-force-user" => {
            get_only(request, target, rest, async || {
                brute_force::search(request, auth, target).await
            })
            .await
        }
        "realms" if rest.strip_suffix('/').unwrap_or(rest) == "names" => {
            get_only(request, target, "", async || {
                misc::realm_names(request, auth, target)
            })
            .await
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// A resource method that only answers `GET` at `rest` (empty or `/`): another method is a 405, a deeper path a 404.
async fn get_only(
    request: &Request,
    target: &Realm,
    rest: &str,
    answer: impl AsyncFnOnce() -> Response,
) -> Response {
    if !rest.is_empty() && rest != "/" {
        return error(Some(target), 404, NOT_FOUND);
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    answer().await
}

/// A `@QueryParam @DefaultValue("<default>") int`: absent is the default; a value that does not convert is a 404
/// (`NotFoundException` from the parameter converter).
pub(super) fn int_param(
    request: &Request,
    target: &Realm,
    name: &str,
    default: i64,
) -> Result<i64, Response> {
    match super::users::int_param(request, name) {
        Ok(v) => Ok(v.unwrap_or(default)),
        Err(()) => Err(error(Some(target), 404, NOT_FOUND)),
    }
}

/// `Stream.skip(first).limit(max)`: a negative `first` or `max` throws `IllegalArgumentException`, a 500.
pub(super) fn page<T>(
    items: impl Iterator<Item = T>,
    first: i64,
    max: i64,
) -> Result<Vec<T>, Response> {
    if first < 0 || max < 0 {
        let bad = if first < 0 { first } else { max };
        return Err(server_error(&format!(
            "java.lang.IllegalArgumentException: {bad}"
        )));
    }
    Ok(items
        .skip(usize::try_from(first).unwrap_or(usize::MAX))
        .take(usize::try_from(max).unwrap_or(usize::MAX))
        .collect())
}

pub(super) fn server_error(message: &str) -> Response {
    super::uncaught(message)
}
