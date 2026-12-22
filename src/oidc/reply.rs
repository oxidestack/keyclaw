//! Answer shapes of the token-consuming endpoints, with the header order the oracle sends: the `Cors` headers first (in
//! the order `DefaultCors.add` sets them), then the entity's `content-length` and the remaining headers sorted by name,
//! or, for answers without an entity, the sorted headers and a final `content-length: 0`.

use super::CorsMode;
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::{html_security_headers, security_headers};

/// `RealmsResource.checkSsl`: the `403 invalid_request` "HTTPS required" (CORS for any origin, exposing
/// `Access-Control-Allow-Methods`) for a plain-HTTP request of a realm that requires TLS, else `None`.
pub fn https_required(request: &Request, realm: &Realm) -> Option<Response> {
    super::ssl_required(realm, request).then(|| {
        json_error(
            request,
            realm,
            403,
            "invalid_request",
            "HTTPS required",
            CorsMode::All,
            &["Access-Control-Allow-Methods"],
        )
    })
}

/// `DefaultCors.add` for a non-preflight answer: `Access-Control-Allow-Origin`, `Access-Control-Expose-Headers` (a
/// `HashSet` of `exposed` upstream, written here in the given order: the collection-order rule), `Access-Control-Allow-Credentials`, when
/// the request's `Origin` is allowed.
pub fn cors(mut r: Response, request: &Request, mode: CorsMode<'_>, exposed: &[&str]) -> Response {
    let Some(origin) = request.header("Origin") else {
        return r;
    };
    let allowed = match mode {
        CorsMode::None => false,
        CorsMode::All => true,
        CorsMode::Client(c) => super::origin_allowed(c, origin),
    };
    if allowed {
        r = r.header("Access-Control-Allow-Origin", origin);
        if !exposed.is_empty() {
            r = r.header("Access-Control-Expose-Headers", exposed.join(", "));
        }
        r = r.header("Access-Control-Allow-Credentials", "true");
    }
    r
}

/// `DefaultCors.add` for a preflight with the given allowed methods (`DEFAULT_ALLOW_METHODS` when none were set). The
/// realm is `None` where the resource never resolves it (`RealmsResource.getVersionPreflight`): the security headers are
/// then the defaults. They are picked by media type as `DefaultSecurityHeadersProvider` does: the request's
/// `Content-Type` here, as the answer has no entity.
pub fn preflight(request: &Request, realm: Option<&Realm>, methods: &str) -> Response {
    let mut r = Response::new(200);
    if let Some(origin) = request.header("Origin") {
        r = r
            .header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Methods", methods)
            .header("Access-Control-Allow-Credentials", "true")
            .header(
                "Access-Control-Allow-Headers",
                format!("{}, Authorization", super::allowed_headers()),
            )
            .header("Access-Control-Max-Age", "3600");
    }
    crate::admin::security_headers_by_media_type(r, request, realm).header("content-length", "0")
}

/// An `OAuth2ErrorRepresentation` JSON answer (`CorsErrorResponseException`, `ErrorResponseException`).
pub fn json_error(
    request: &Request,
    realm: &Realm,
    status: u16,
    error: &str,
    description: &str,
    mode: CorsMode<'_>,
    exposed: &[&str],
) -> Response {
    let body = format!(
        r#"{{"error":{},"error_description":{}}}"#,
        crate::json::json_string(error),
        crate::json::json_string(description)
    );
    json(request, realm, status, body, mode, exposed, &[])
}

/// A JSON entity: CORS, `content-length`, then `Content-Type` and the REST security headers among `extra`, sorted.
pub fn json(
    request: &Request,
    realm: &Realm,
    status: u16,
    body: String,
    mode: CorsMode<'_>,
    exposed: &[&str],
    extra: &[(&'static str, String)],
) -> Response {
    entity(
        request,
        realm,
        status,
        body,
        "application/json",
        mode,
        exposed,
        extra,
    )
}

/// [`json`] with another `Content-Type` (`application/jwt` for a signed or encrypted userinfo).
#[allow(clippy::too_many_arguments)]
pub fn entity(
    request: &Request,
    realm: &Realm,
    status: u16,
    body: String,
    content_type: &str,
    mode: CorsMode<'_>,
    exposed: &[&str],
    extra: &[(&'static str, String)],
) -> Response {
    let r = cors(Response::new(status), request, mode, exposed)
        .header("content-length", body.len().to_string());
    let mut headers: Vec<(&'static str, String)> = extra.to_vec();
    headers.push(("Content-Type", content_type.to_owned()));
    let security = security_headers(Response::new(status), Some(realm), true);
    // `application/jwt` and `text/plain` are not types the REST security filter frames: no `X-Frame-Options`.
    let jwt = content_type == "application/jwt" || content_type == "text/plain";
    headers.extend(
        security
            .headers
            .into_iter()
            .filter(|(n, _)| !(jwt && n.eq_ignore_ascii_case("X-Frame-Options"))),
    );
    sorted(r, headers).body(body)
}

/// An answer without an entity to a form request (`allowEmptyContentType`): CORS, the HTML security set, then
/// `content-length: 0`.
pub fn empty(
    request: &Request,
    realm: &Realm,
    status: u16,
    mode: CorsMode<'_>,
    exposed: &[&str],
    extra: &[(&'static str, String)],
) -> Response {
    let r = cors(Response::new(status), request, mode, exposed);
    let mut headers: Vec<(&'static str, String)> = extra.to_vec();
    headers.extend(html_security_headers(Response::new(status), Some(realm)).headers);
    sorted(r, headers).header("content-length", "0")
}

/// Appends `headers` sorted by name (byte order, as the answers carry them).
pub fn sorted(mut r: Response, mut headers: Vec<(&'static str, String)>) -> Response {
    headers.sort_by(|a, b| a.0.cmp(b.0));
    for (name, value) in headers {
        r = r.header(name, value);
    }
    r
}
