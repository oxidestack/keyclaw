//! The clear-cache admin realm resources of `model/storage-services` (`AdminRealmResourceProvider`s at
//! `/admin/realms/{realm}/{id}`): `clear-realm-cache` (`ClearRealmCacheResource`), `clear-user-cache`
//! (`ClearUserCacheResource`), `clear-keys-cache` (`ClearKeysCacheResource`) and `clear-crl-cache`
//! (`ClearCrlCacheResource`).
//!
//! Each is one `@POST` method: `auth.realm().requireManageRealm()`, the cache emptied, then an `ACTION` admin event
//! on `REALM` whose resource path is `session.getContext().getUri()` below the realm (a trailing slash kept), and a
//! `204`. `clear-keys-cache` empties the whole public key cache, every realm's clients and identity providers
//! (`InfinispanCachePublicKeyProvider.clearCache`: `keys.clear()`; [`crate::oidc::key_storage::clear`]); `clear-crl-cache` drops the
//! x509 validator's cached CRLs (`InfinispanCrlStorageProvider.refreshCache`); the realm and user caches are [`super::cache_residency`].

use super::clients::{commit, event};
use super::events::Operation;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, error, no_content};
use crate::http1::{Request, Response};
use crate::realm::Realm;

/// The resource ids this module serves.
pub const RESOURCES: [&str; 4] = [
    "clear-realm-cache",
    "clear-user-cache",
    "clear-keys-cache",
    "clear-crl-cache",
];

/// `resource` one of [`RESOURCES`], `rest` the path below it: deeper paths are unmatched (404), other methods than
/// `POST` 405, as JAX-RS answers before the method runs.
pub async fn handle(
    request: &Request,
    auth: &super::auth::AdminAuth,
    target: &Realm,
    resource: &str,
    rest: &str,
) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    if request.method != "POST" {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    match resource {
        "clear-realm-cache" => {
            super::cache_residency::clear_realms();
            crate::realm::scope_cache::clear();
        }
        "clear-user-cache" => {
            super::cache_residency::clear_users();
            // `UserCache.clear()`: the next load of an imported LDAP user validates it again.
            crate::ldap::session::clear();
        }
        "clear-keys-cache" => crate::oidc::key_storage::clear(),
        _ => crate::oidc::password::x509::clear_crl_cache(),
    }
    let ev = event(
        request,
        auth,
        target,
        "REALM",
        Operation::Action,
        &resource_path(request, target),
    );
    if let Err(r) = commit(target, Vec::new(), Some(&ev)).await {
        return r;
    }
    no_content(request, Some(target))
}

/// `resourcePath(session.getContext().getUri())`: the request path below the realm's admin root, a trailing slash
/// kept (oracle: `POST clear-realm-cache/` records `clear-realm-cache/`).
fn resource_path(request: &Request, target: &Realm) -> String {
    let path = request.path();
    let prefix = format!(
        "/admin/realms/{}/",
        crate::realm::http::path_segment(&target.name)
    );
    path.strip_prefix(&prefix).unwrap_or(path).to_owned()
}
