//! The main HTTP interface (port 8080): the realms' public metadata (`realm::http`) and what RESTEasy answers outside
//! every resource.

use crate::http1::{Request, Response};

const NO_RESOURCE: &str = r#"{"error":"Unable to find matching target resource method"}"#;

/// Each resource's future is [`boxed`]: inline, their state machines add up to more than a Tokio worker's 2 MiB stack
/// in debug builds once a TLS connection's layers wrap them (every HTTPS request overflowed at 71c7e4f).
///
/// Each request runs with its own MDC (`ClearMappedDiagnosticContextFilter` clears the worker thread's after it) and
/// its own LDAP session state (`crate::ldap::session`).
///
/// A JSON answer leaves as Jackson's `UTF8JsonGenerator` writes it: characters outside the BMP as surrogate-pair
/// escapes ([`jackson_answer`]).
pub async fn handle(request: &Request) -> Response {
    let (response, raw) = crate::logging::with_request_mdc(
        request.remote_host(),
        crate::ldap::session::scope(boxed(|| in_transaction(request))),
    )
    .await;
    let response = if raw {
        response
    } else {
        jackson_answer(response)
    };
    response
}

/// The future `start` builds, moved to the heap from a frame of its own.
///
/// Debug builds give every temporary of a poll function its own stack slot: awaiting `f(..)` inline keeps two or three
/// copies of `f`'s whole future in the caller's frame for each call site, and `Box::pin(f(..))` still builds the future
/// in the caller's frame before moving it. A request's chain of such frames outgrew a Tokio worker's 2 MiB stack on
/// `login-actions/required-action`; awaited through `boxed`, a call site costs the caller a closure of
/// references and a pointer.
pub fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

/// An `application/json` answer's body as Jackson puts it on the wire ([`crate::oidc::jose::jackson_bytes`]), with
/// its `content-length` (when set) following the new length. Other answers pass unchanged.
fn jackson_answer(mut response: Response) -> Response {
    let json = response.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value
                .split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
    });
    if !json {
        return response;
    }
    let Some(body) = crate::oidc::jose::jackson_bytes(&response.body) else {
        return response;
    };
    let old_len = response.body.len().to_string();
    for (name, value) in &mut response.headers {
        if name.eq_ignore_ascii_case("content-length") && *value == old_len {
            *value = body.len().to_string();
        }
    }
    response.body = body;
    response
}

/// `RealmsResource.init`: a path under `/realms/{realm}` sets the session's realm once it exists, and with it the
/// MDC's `realmName` (`DefaultKeycloakContext.setRealm`).
fn realm_mdc(request: &Request) {
    if !crate::logging::mdc_wants("realmName") {
        return;
    }
    let Some(rest) = request.path().strip_prefix("/realms/") else {
        return;
    };
    let name = rest.split('/').next().unwrap_or(rest);
    if let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(name)) {
        crate::logging::mdc_request_put("realmName", Some(&realm.name));
    }
}

/// [`serve`] in the request's session transaction, as far as its records go (`JtaTransactionWrapper`): it
/// begins before the realm is resolved and commits once the answer is ready, so its commit and end records carry the
/// realm in the MDC (`LoggingDistTest.java:275` reads `{kc.realmName=master} DEBUG [org.keycloak.`).
async fn in_transaction(request: &Request) -> (Response, bool) {
    let transaction = crate::storage::transaction::begin(
        crate::storage::transaction::Context::Http {
            method: &request.method,
            path: request.path(),
        },
        "executor-thread-1",
    );
    let answer = serve(request).await;
    transaction.commit();
    answer
}

/// `KeycloakErrorHandler` without a session realm: an HTML request gets master's error page with the entity headers
/// only; HEAD carries just the content type.
fn realmless_error_page(request: &Request, status: u16) -> Option<Response> {
    error_page_of(request, status, None)
}

/// [`realmless_error_page`] for the realm the session context holds (`realm`), master without one.
fn error_page_of(
    request: &Request,
    status: u16,
    realm: Option<std::sync::Arc<crate::realm::Realm>>,
) -> Option<Response> {
    let realm = match realm {
        Some(r) => r,
        None => crate::realm::realm(crate::realm::seed::ADMIN_REALM)?,
    };
    let mut page = crate::theme::resources::error_handler_page(request, &realm, status)?;
    page.headers
        .retain(|(name, _)| matches!(*name, "content-length" | "Content-Type"));
    if request.method == "HEAD" {
        page.headers.retain(|(name, _)| *name == "Content-Type");
        page.body = Vec::new();
    }
    Some(page)
}

/// `InvalidQueryParameterFilter` (a pre-matching JAX-RS filter): a query parameter value with a NUL character is a
/// `BadRequestException`, before any resource is matched.
fn invalid_query_parameter(request: &Request) -> Option<Response> {
    let (_, query) = request.target.split_once('?')?;
    let blocked = query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter_map(|pair| pair.split_once('=').map(|(_, v)| v))
        .any(|value| crate::realm::http::percent_decode(value).contains('\0'));
    if !blocked {
        return None;
    }
    // The realm of a `/realms/{realm}` path is in the context by then (`RealmsResource.init`), unlike master's default.
    let path_realm = request
        .path()
        .strip_prefix("/realms/")
        .map(|rest| rest.split('/').next().unwrap_or(rest))
        .and_then(|name| crate::realm::realm(&crate::realm::http::percent_decode(name)));
    if let Some(page) = error_page_of(request, 400, path_realm) {
        return Some(page);
    }
    let body = r#"{"error":"Blocking invalid query parameter value"}"#;
    Some(
        Response::new(400)
            .reason("Bad Request")
            .header("content-length", body.len().to_string())
            .header("Content-Type", "application/json")
            .body(body),
    )
}

/// The answer, and whether it is a static resource Vert.x serves byte for byte (not written by Jackson).
async fn serve(request: &Request) -> (Response, bool) {
    realm_mdc(request);
    if let Some(response) = invalid_query_parameter(request) {
        return (response, false);
    }
    // An HTML request under an unknown realm: every `{realm}` resource fails with `Realm does not exist` before it
    // reads anything else, and `KeycloakErrorHandler` renders the admin realm's error page. Only
    // `getVersionPreflight` (`OPTIONS {realm}/.well-known/{provider}`) and `getWellKnown`'s `@Produces` mismatch (406) never resolve the realm.
    if !is_well_known_preflight(request)
        && !crate::realm::http::well_known_unacceptable(request)
        && let Some(response) = crate::realm::http::unknown_realm_page(request)
    {
        return (response, false);
    }
    if let Some(response) = boxed(|| crate::providers::handle(request)).await {
        return (response, false);
    }
    if let Some(response) = boxed(|| crate::admin::handle(request)).await {
        return (response, false);
    }
    // The welcome page at `/` and its resources.
    if let Some(response) = boxed(|| crate::welcome::handle(request)).await {
        return (response, true);
    }
    // Theme resources and the login theme's pages.
    if let Some(response) = crate::theme::resources::handle(request) {
        return (response, true);
    }
    if let Some(response) =
        boxed(|| crate::theme::resources::authorization_without_client_id(request)).await
    {
        return (response, false);
    }
    if let Some(response) = boxed(|| crate::oidc::handle(request)).await {
        return (response, false);
    }
    // The SAML identity provider endpoint, `{realm}/protocol/saml`.
    if let Some(response) = boxed(|| crate::saml::handle(request)).await {
        return (response, false);
    }
    if let Some(response) = boxed(|| crate::account::handle(request)).await {
        return (response, false);
    }
    // The UMA protection API, `{realm}/authz/protection`.
    if let Some(response) = boxed(|| crate::authz_protection::handle(request)).await {
        return (response, false);
    }
    // The OID4VCI issuer endpoints.
    if let Some(response) = crate::oid4vc::http::handle(request).await {
        return (response, false);
    }
    // `ServerMetadataResource`: `/.well-known/{provider}/realms/{realm}`.
    if let Some(response) = crate::oidc::server_metadata::handle(request) {
        return (response, false);
    }
    if let Some(response) = crate::realm::http::handle(request) {
        return (response, false);
    }
    // `LoadBalancerResource`, with the `multi-site` feature.
    if let Some(response) = crate::lb_check::handle(request) {
        return (response, false);
    }
    // `hostname-debug=true`.
    if let Some(response) = crate::hostname::debug::handle(request) {
        return (response, false);
    }
    if let Some(response) = realm_extension(request) {
        return (response, false);
    }
    // `RealmsResource` is a root resource at `/realms` with no method of its own: its path matches, so RESTEasy's
    // default OPTIONS answer does not apply and every method is the 404 below.
    let realms_root = matches!(request.path(), "/realms" | "/realms/");
    // `KeycloakErrorHandler` without a session realm: an HTML request gets master's error page with the entity
    // headers only; HEAD carries just the content type.
    let html = |status| realmless_error_page(request, status);
    let response = match request.method.as_str() {
        // RESTEasy's default OPTIONS answer.
        "OPTIONS" if !realms_root => Response::new(200)
            .header("Allow", "HEAD, POST, GET, OPTIONS")
            .header("content-length", "0"),
        // HEAD carries neither the length nor the body.
        "HEAD" => html(404)
            .unwrap_or_else(|| Response::new(404).header("Content-Type", "application/json")),
        _ => html(404).unwrap_or_else(|| {
            Response::new(404)
                .header("content-length", NO_RESOURCE.len().to_string())
                .header("Content-Type", "application/json")
                .body(NO_RESOURCE)
        }),
    };
    (response, false)
}

/// `RealmsResource.getVersionPreflight`: `OPTIONS /realms/{realm}/.well-known/{provider}`.
fn is_well_known_preflight(request: &Request) -> bool {
    request.method == "OPTIONS"
        && request
            .path()
            .strip_prefix("/realms/")
            .and_then(|rest| rest.split_once("/.well-known/"))
            .is_some_and(|(name, provider)| {
                !name.is_empty()
                    && !name.contains('/')
                    && !provider.is_empty()
                    && !provider.contains('/')
            })
}

/// `RealmsResource.resolveRealmExtension` (`/realms/{realm}/{extension}`), for every path under a realm that no
/// resource above serves: the realm must exist, then a `RealmResourceProvider` with the extension's id; with none
/// (the stock image, or an id no recognised provider JAR declares, `crate::providers`) a `NotFoundException`.
fn realm_extension(request: &Request) -> Option<Response> {
    const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
    const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, extension) = rest.split_once('/')?;
    if extension.is_empty() {
        return None;
    }
    let realm = crate::realm::realm(&crate::realm::http::percent_decode(name));
    // `KeycloakErrorHandler`: an HTML request gets the login theme's error page.
    if request.method != "HEAD"
        && let Some(r) = realm.as_deref()
        && let Some(page) = crate::theme::resources::error_handler_page(request, r, 404)
    {
        return Some(page);
    }
    let body = match &realm {
        None => REALM_NOT_FOUND,
        // `RealmsResource.getProtocol` (`/realms/{realm}/protocol/{protocol}`): a `LoginProtocol` factory by id, and
        // the stock image has only `openid-connect` and `saml`; their own unknown paths are RESTEasy's 404.
        Some(_) => match extension
            .strip_prefix("protocol/")
            .map(|t| t.split('/').next().unwrap_or(""))
        {
            Some(protocol)
                if !protocol.is_empty()
                    && !matches!(
                        crate::realm::http::percent_decode(protocol).as_str(),
                        "openid-connect" | "saml"
                    )
                    // The `oid4vc` login protocol is a factory of the `oid4vc-vci` feature.
                    && !(protocol == "oid4vc" && crate::realm::features::enabled("oid4vc-vci")) =>
            {
                r#"{"error":"Protocol not found"}"#
            }
            _ => NOT_FOUND,
        },
    };
    let mut r = Response::new(404);
    if request.method != "HEAD" {
        r = r.header("content-length", body.len().to_string());
    }
    r = r.header("Content-Type", "application/json");
    Some(crate::realm::http::security_headers(r, realm.as_deref(), true).body(body))
}
