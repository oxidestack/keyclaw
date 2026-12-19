//! `ServerMetadataResource` (`@Path("/.well-known")`): the RFC 8414 / RFC 9728 form of a realm's metadata URL,
//! `/.well-known/{provider}/realms/{realm}` (the well-known segment inserted between host and path), which
//! `RFC8414CompliantOAuth2WellKnownProviderTest` reads.
//!
//! - `GET` (and `HEAD`): `isValidProvider` accepts `oauth-authorization-server`, `openid-credential-issuer` and
//!   `jwt-vc-issuer` (any other provider is a `NotFoundException`), then `RealmsResource.getWellKnownResponse`: the answer
//!   of `/realms/{realm}/.well-known/{provider}`, so `oauth-authorization-server` is served by rewriting to that route.
//!   The two OID4VCI providers exist only with `oid4vc-vci`; the OID4VCI handler answers them first when it is on, and
//!   with it off `getWellKnownResponse` finds no provider: the same 404.
//! - `OPTIONS`: `Cors.builder().allowedMethods("GET").preflight().auth()` for a valid provider, whatever the realm;
//!   the 404 otherwise.
//! - Any other method: RESTEasy's 405 (the resource class matched, no method did), with no security headers.
//! - A trailing slash is ignored, as RESTEasy does.

use crate::http1::{Request, Response};

const OAUTH2: &str = "oauth-authorization-server";
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// `ServerMetadataResource.isValidProvider`.
fn valid_provider(provider: &str) -> bool {
    matches!(
        provider,
        OAUTH2 | "openid-credential-issuer" | "jwt-vc-issuer"
    )
}

/// `(provider, realm)` of a `/.well-known/{provider}/realms/{realm}` path, both non-empty single segments.
fn parse(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/.well-known/")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (provider, tail) = rest.split_once('/')?;
    let realm = tail.strip_prefix("realms/")?;
    (!provider.is_empty() && !realm.is_empty() && !realm.contains('/')).then_some((provider, realm))
}

/// The answer for a `/.well-known/{provider}/realms/{realm}` request, or `None` for any other path.
pub fn handle(request: &Request) -> Option<Response> {
    let (provider, realm) = parse(request.path())?;
    let response = match request.method.as_str() {
        "OPTIONS" if valid_provider(provider) => {
            crate::oidc::reply::preflight(request, None, "GET")
        }
        "OPTIONS" => crate::realm::http::json(None, 404, NOT_FOUND),
        "GET" | "HEAD" if provider == OAUTH2 => {
            let query = request
                .target
                .split_once('?')
                .map_or(String::new(), |(_, q)| format!("?{q}"));
            let rewritten = Request {
                method: request.method.clone(),
                target: format!("/realms/{realm}/.well-known/{OAUTH2}{query}"),
                headers: request.headers.clone(),
                body: request.body.clone(),
                peer: request.peer,
                forwarded_for: request.forwarded_for.clone(),
            };
            return crate::realm::http::handle(&rewritten);
        }
        "GET" | "HEAD" => crate::realm::http::json(None, 404, NOT_FOUND),
        _ => Response::new(405)
            .header("content-length", NOT_ALLOWED.len().to_string())
            .header("Content-Type", "application/json")
            .body(NOT_ALLOWED),
    };
    Some(response)
}
