//! The `Location` of admin create answers. Upstream builds them two ways:
//!
//! - `session.getContext().getUri().getAbsolutePathBuilder().path(id)`: `KeycloakUriInfo.getAbsolutePath` delegates
//!   to the request's own URI, so the hostname options do not apply ([`below`]).
//! - `getBaseUriBuilder()` / `AdminRoot.realmsUrl(...)`: the frontend base of the context realm, which is the target
//!   realm under `/admin/realms/{realm}` (`RealmsAdminResource.getRealmAdmin` sets it) ([`frontend`]).
//!
//! Both start from `session.getContext().getUri()`, whose `KeycloakUriInfo` reads `getBaseUri` of the context realm
//! when it is built: where the realm's `frontendUrl` does not build, that call itself throws ([`context_uri`]), so
//! admin events (`resourcePath(session.getContext().getUri())`) and a few sub-resource locators answer 500 (item 144).

use crate::hostname::{BaseError, UrlType};
use crate::http1::{Request, Response};
use crate::realm::Realm;

/// `KeycloakUriInfo.getAbsolutePath()`: the request's scheme (after proxy headers), its `Host` (proxy-adjusted, the
/// scheme's default port dropped: `Host: localhost:80` gives `http://localhost`, oracle) and path, without the query;
/// trailing slashes dropped, as `UriBuilder.path(..)` absorbs them.
pub(crate) fn absolute_path(request: &Request) -> String {
    format!(
        "{}{}",
        crate::hostname::request_origin(request),
        request.path().trim_end_matches('/')
    )
}

/// `getAbsolutePathBuilder().path(segment)` for an already encoded `segment`.
pub(crate) fn below(request: &Request, segment: &str) -> String {
    format!("{}/{segment}", absolute_path(request))
}

/// `getBaseUriBuilder().path(path)` on the frontend base of `realm` (its `frontendUrl`'s query and fragment follow
/// the path). Where `getBaseUri` throws, the admin event of the same request has already answered 500 (child group,
/// `addExecutionFlow`/`addExecutionToFlow`: oracle), so the global-frontend fallback is not reached from there.
pub(crate) fn frontend(request: &Request, realm: Option<&Realm>, path: &str) -> String {
    match crate::hostname::try_base(request, realm, UrlType::Frontend) {
        Ok(base) => base.join(path),
        Err(_) => format!("{}{path}", crate::hostname::frontend(request, realm)),
    }
}

/// `session.getContext().getUri()` with `realm` as the context realm: `Err` is what `getBaseUri` throws when the
/// realm's `frontendUrl` does not build.
pub(crate) fn context_uri(request: &Request, realm: &Realm) -> Result<(), BaseError> {
    crate::hostname::try_base(request, Some(realm), UrlType::Frontend).map(|_| ())
}

/// The uncaught exception of [`context_uri`]: `KeycloakErrorHandler`'s 500 `unknown_error`, everything rolled back.
pub(crate) fn uncaught(e: &BaseError) -> Response {
    super::log_uncaught(&e.exception());
    super::error(None, 500, super::SERVER_ERROR)
}

/// [`context_uri`] as an answer: `Err` is the 500 to return.
pub(crate) fn require_context_uri(request: &Request, realm: &Realm) -> Result<(), Response> {
    context_uri(request, realm).map_err(|e| uncaught(&e))
}
