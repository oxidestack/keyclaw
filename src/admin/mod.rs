//! The admin REST API under `/admin/realms` (`AdminRoot.getRealmsAdmin`, `RealmsAdminResource`,
//! `RealmAdminResource`): CORS preflight, bearer authentication, and the realm operations. Sub-resources of a realm
//! that keyclaw does not serve yet answer as unmatched paths do.

pub mod attack_detection;
pub mod auth;
pub mod authentication;
pub mod authz;
pub mod cache_residency;
pub mod clear_caches;
pub mod client_certificates;
pub mod client_description;
pub mod client_initial_access;
pub mod client_policies;
pub mod client_registration_policy;
pub mod client_scopes;
pub mod client_types;
pub mod clients;
pub mod components;
pub mod console;
pub mod consumes;
pub mod event_store;
pub mod events;
pub mod groups;
pub mod identity_providers;
pub mod installation;
pub mod keys;
pub mod ldap_capabilities;
pub mod location;
pub mod management;
pub mod organization_invitations;
pub mod organizations;
pub mod partial_export;
pub mod partial_import;
pub mod protocol_mappers;
pub mod realm_input;
pub mod realm_localization;
pub mod realm_removal;
pub mod realm_sessions;
pub mod realm_shapes;
pub mod realm_update;
pub mod realms;
pub mod redirect_uri;
pub mod role_mappings;
pub mod roles;
pub mod scope_mappings;
pub mod serverinfo;
pub mod smtp_test;
pub mod ui_ext;
pub mod user_storage;
pub mod users;

use crate::http1::{Request, Response};
use crate::json::BindError;
use crate::realm::Realm;
use crate::realm::http::{percent_decode, security_headers};
use auth::Failure;

pub const UNAUTHORIZED: &str = r#"{"error":"HTTP 401 Unauthorized"}"#;
pub const FORBIDDEN: &str = r#"{"error":"HTTP 403 Forbidden"}"#;
pub const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
pub const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
pub const REALM_NOT_FOUND: &str = r#"{"error":"Realm not found."}"#;
pub const SERVER_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;

/// The admin API's 401 for [`Failure::Unauthorized`]: its `Set-Cookie` values ahead of the answer's own headers.
pub fn unauthorized(realm: Option<&Realm>, cookies: Vec<String>) -> Response {
    let mut response = error(realm, 401, UNAUTHORIZED);
    if !cookies.is_empty() {
        response
            .headers
            .splice(0..0, cookies.into_iter().map(|c| ("Set-Cookie", c)));
    }
    response
}

/// An error answer (`KeycloakErrorHandler` or `ErrorResponse`): JSON without charset, no cache header.
pub fn error(realm: Option<&Realm>, status: u16, body: impl Into<String>) -> Response {
    let body = body.into();
    let chunked = body.len() > OUTPUT_BUFFER_SIZE;
    let r = Response::new(status);
    let r = if chunked {
        r.header("transfer-encoding", "chunked")
    } else {
        r.header("content-length", body.len().to_string())
    };
    let r = r.header("Content-Type", "application/json");
    let r = security_headers(r, realm, true);
    if chunked {
        r.body(chunk(&body))
    } else {
        r.body(body)
    }
}

/// `body` as the chunks Quarkus REST writes when the entity does not fit its output buffer: one per
/// [`OUTPUT_BUFFER_SIZE`] bytes, then the last chunk.
pub(crate) fn chunk(body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 32);
    for chunk in body.as_bytes().chunks(OUTPUT_BUFFER_SIZE) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn log(level: crate::logging::Level, category: &str, message: &str) {
    let thread = crate::realm::import::log_thread();
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread_id: if thread == "main" { 1 } else { 0 },
        thread: &thread,
        message,
    });
}

/// A WARN line from the admin resources.
pub fn warn(message: &str) {
    log(
        crate::logging::Level::Warn,
        "org.keycloak.services",
        message,
    );
}

/// An ERROR line under `org.keycloak.services` (`ServicesLogger.LOGGER`, the `KC-SERVICES` messages).
pub fn log_error(message: &str) {
    log(
        crate::logging::Level::Error,
        "org.keycloak.services",
        message,
    );
}

/// `RealmAdminResource`'s logger.
pub const REALM_ADMIN_RESOURCE: &str = "org.keycloak.services.resources.admin.RealmAdminResource";
/// `CertificateInfoHelper`'s logger (`Error loading keystore`).
pub const CERTIFICATE_INFO_HELPER: &str = "org.keycloak.services.util.CertificateInfoHelper";
/// The exception `ProfileHelper.requireFeature` throws for a disabled feature (a 501 `KeycloakErrorHandler` logs).
pub const FEATURE_NOT_ENABLED_EXCEPTION: &str =
    "jakarta.ws.rs.WebApplicationException: Feature not enabled";

/// An ERROR line of a resource's own `Logger.getLogger(<class>.class)`, `category` being the class name.
pub fn log_error_in(category: &str, message: &str) {
    log(crate::logging::Level::Error, category, message);
}

/// The text of a record logged with an exception (`logger.error(message, e)`): the message, then the exception as the
/// log prints it, its `toString()` and `Caused by:` lines.
pub fn with_exception(message: &str, exception: &str) -> String {
    format!("{message}: {exception}")
}

/// `getMessage()` of an exception given as the log prints it (`<class>[: <message>]`, then `Caused by:` lines):
/// `null` for an exception without a message, `None` when the text names no Java class (keycloak-rs's own failure
/// text, such as a storage error).
pub fn java_message(exception: &str) -> Option<&str> {
    let own = exception
        .find("\nCaused by: ")
        .map_or(exception, |i| &exception[..i]);
    let (class, message) = match own.split_once(": ") {
        Some((class, message)) => (class, message),
        None => (own, "null"),
    };
    let segments: Vec<&str> = class.split('.').collect();
    let java = segments.len() > 1
        && segments[0].starts_with(|c: char| c.is_ascii_lowercase())
        && segments.iter().all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        });
    java.then_some(message)
}

/// `logger.error(e.getMessage(), e)`: the exception's message, then the exception; keycloak-rs's own failure text
/// (no Java class) alone.
pub fn message_and_exception(exception: &str) -> String {
    match java_message(exception) {
        Some(message) => with_exception(message, exception),
        None => exception.to_owned(),
    }
}

/// The ERROR line `KeycloakErrorHandler` writes for an exception no resource catches:
/// `Uncaught server error: <exception>`.
pub fn log_uncaught(exception: &str) {
    log_error_in(
        "org.keycloak.services.error.KeycloakErrorHandler",
        &format!("Uncaught server error: {exception}"),
    );
}

/// Whether a failed commit met a unique constraint the in-process checks did not see (a concurrent create): Hibernate's
/// `ConstraintViolationException`, which Keycloak turns into `ModelDuplicateException`. PostgreSQL says
/// `duplicate key value violates unique constraint`; the dev-file store's H2 reports `DUPLICATE_KEY_1`; MariaDB and
/// MySQL refuse with errno 1062 (SQLState 23000, `Duplicate entry '<value>' for key '<index>'`); SQL Server with
/// error 2627 or 2601; Oracle with ORA-00001.
pub fn unique_violation(error: &str) -> bool {
    error.contains("duplicate key")
        || crate::storage::h2::is_unique_violation(error)
        || crate::storage::mysql::is_unique_violation(error)
        || crate::storage::mssql::is_unique_violation(error)
        || crate::storage::oracle::is_unique_violation(error)
}

/// `KeycloakErrorHandler` for an uncaught exception: its ERROR line and the 500 `unknown_error` answer.
pub fn uncaught(exception: &str) -> Response {
    log_uncaught(exception);
    error(None, 500, SERVER_ERROR)
}

/// [`uncaught`] with the security headers of the realm the request addresses.
pub fn uncaught_in(realm: Option<&Realm>, exception: &str) -> Response {
    log_uncaught(exception);
    error(realm, 500, SERVER_ERROR)
}

/// A `NullPointerException` with the JDK's helpful message, `Cannot invoke "<method>" because "<variable>" is null`
/// (most often a JSON `null` body bound to a null representation the resource dereferences).
pub fn null_pointer(method: &str, variable: &str) -> String {
    format!(
        "java.lang.NullPointerException: Cannot invoke \"{method}\" because \"{variable}\" is null"
    )
}

/// `KeycloakErrorHandler` for a [`null_pointer`]: the uncaught ERROR line and the 500.
pub fn uncaught_null(realm: Option<&Realm>, method: &str, variable: &str) -> Response {
    uncaught_in(realm, &null_pointer(method, variable))
}

/// `{"errorMessage":...}` (`ErrorResponse.error`).
pub fn error_message(status: u16, message: &str) -> Response {
    error_message_in(None, status, message)
}

/// [`error_message`] with the security headers of the realm the request addresses.
pub fn error_message_in(realm: Option<&Realm>, status: u16, message: &str) -> Response {
    error(
        realm,
        status,
        format!(
            r#"{{"errorMessage":{}}}"#,
            crate::json::json_string(message)
        ),
    )
}

/// Quarkus REST's `output-buffer-size` default: an entity that does not fit is streamed chunked.
pub(crate) const OUTPUT_BUFFER_SIZE: usize = 8191;

/// A `@NoCache @Produces(APPLICATION_JSON)` entity answer.
pub fn entity(realm: Option<&Realm>, body: String) -> Response {
    entity_with(realm, body, true)
}

/// An entity answer of a `@Produces(APPLICATION_JSON)` method, `@NoCache` or not.
pub fn entity_with(realm: Option<&Realm>, body: String, no_cache: bool) -> Response {
    let chunked = body.len() > OUTPUT_BUFFER_SIZE;
    let r = if chunked {
        Response::new(200).header("transfer-encoding", "chunked")
    } else {
        Response::new(200).header("content-length", body.len().to_string())
    };
    let r = if no_cache {
        r.header("Cache-Control", "no-cache")
    } else {
        r
    };
    let r = r.header("Content-Type", "application/json;charset=UTF-8");
    let r = security_headers(r, realm, true);
    if chunked {
        r.body(chunk(&body))
    } else {
        r.body(body)
    }
}

/// An answer without entity (`201 Created`): security headers chosen by [`security_headers_by_media_type`], with the
/// values of the realm the session's context holds ([`context_realm`]), and an empty body.
pub fn security_headers_only(r: Response, request: &Request) -> Response {
    let realm = context_realm(request);
    security_headers_by_media_type(r, request, realm.as_deref()).header("content-length", "0")
}

/// The realm in `session.getContext()` when an admin answer is filtered, whose `_browser_header.*` values
/// `DefaultSecurityHeadersProvider` reads: the path's realm below `/admin/realms/{realm}`
/// (`RealmsAdminResource.getRealmAdmin`), otherwise the bearer token's realm (`AdminRoot.authenticateRealmAdminRequest`;
/// `RealmManager.importRealm` puts it back after creating a realm).
fn context_realm(request: &Request) -> Option<std::sync::Arc<Realm>> {
    let rest = request.path().strip_prefix("/admin/realms/");
    let name = match rest {
        Some(rest) if !rest.is_empty() && rest != "/" => {
            percent_decode(rest.split('/').next().unwrap_or(rest))
        }
        _ => {
            let header = request.header("Authorization")?;
            let token = header.split_whitespace().nth(1)?;
            let payload = crate::crypto::b64url_decode(token.split('.').nth(1)?)?;
            let payload: serde_json::Value = serde_json::from_slice(&payload).ok()?;
            let issuer = payload["iss"].as_str()?;
            percent_decode(issuer.rsplit('/').next().unwrap_or(""))
        }
    };
    crate::realm::realm(&name)
}

/// `204 No Content` with the realm's security headers, chosen by [`security_headers_by_media_type`] from the
/// request's media type, since the answer has none: the REST set for a JSON or XML request, the HTML set for a form
/// request, the generic one (no `X-Frame-Options`) otherwise.
pub fn no_content(request: &Request, realm: Option<&Realm>) -> Response {
    no_content_with(request, realm, false)
}

/// [`no_content`] for a `@NoCache` method: `Cache-Control: no-cache` first.
pub fn no_content_with(request: &Request, realm: Option<&Realm>, no_cache: bool) -> Response {
    let r = if no_cache {
        Response::new(204).header("Cache-Control", "no-cache")
    } else {
        Response::new(204)
    };
    security_headers_by_media_type(r, request, realm)
}

/// RESTEasy's automatic answer to an `OPTIONS` that matches no `@OPTIONS` resource method: `200` with the path's
/// methods in `Allow` and no entity, so the security headers follow the request's media type
/// ([`security_headers_by_media_type`]).
pub fn automatic_options(request: &Request, realm: Option<&Realm>, allow: &str) -> Response {
    security_headers_by_media_type(Response::new(200).header("Allow", allow), request, realm)
        .header("content-length", "0")
}

/// `DefaultSecurityHeadersProvider.addHeaders`: the header set follows the answer's media type, or the request's when
/// the answer has none (`isRest`), and a form request gets the HTML set unless the answer is JSON or XML (`isHtml`):
///
/// - REST (`X-Frame-Options` included) when that media type is `application/json` or `application/xml`;
/// - HTML (every `BrowserSecurityHeaders` value, CSP included) when the answer is `text/html` or the request is
///   `application/x-www-form-urlencoded`;
/// - generic (no `X-Frame-Options`) otherwise.
///
/// `matches` compares type and subtype only, case-insensitively and without wildcards, so a request of
/// `application/*` gets the generic set. The answer's media type is its `Content-Type` header as built so far.
pub fn security_headers_by_media_type(
    r: Response,
    request: &Request,
    realm: Option<&Realm>,
) -> Response {
    let response_type = r
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
        .map(|(_, value)| media_type(value));
    let request_type = request.header("Content-Type").map(media_type);
    match family(request_type.as_deref(), response_type.as_deref()) {
        HeaderFamily::Rest => security_headers(r, realm, true),
        HeaderFamily::Html => crate::realm::http::html_security_headers(r, realm),
        HeaderFamily::Generic => security_headers(r, realm, false),
    }
}

/// `DefaultSecurityHeadersProvider`'s three header sets.
#[derive(Debug, PartialEq, Eq)]
enum HeaderFamily {
    Rest,
    Html,
    Generic,
}

/// `isRest` / `isHtml` over lowercased `type/subtype` strings.
fn family(request_type: Option<&str>, response_type: Option<&str>) -> HeaderFamily {
    if matches!(
        response_type.or(request_type),
        Some("application/json" | "application/xml")
    ) {
        HeaderFamily::Rest
    } else if response_type == Some("text/html")
        || request_type == Some("application/x-www-form-urlencoded")
    {
        HeaderFamily::Html
    } else {
        HeaderFamily::Generic
    }
}

/// The `type/subtype` of a `Content-Type` value, lowercased, parameters dropped.
fn media_type(value: &str) -> String {
    value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// `RealmsAdminResourcePreflight` / `AdminCorsPreflightService`: CORS for any origin, the methods `GET, PUT, POST,
/// DELETE` (a `HashSet`; the collection-order rule leaves its order out of the contract, but upstream's `AdminPreflightTest` compares
/// the header as the oracle writes it, so the oracle's iteration order is kept). No realm is in the session's context.
fn preflight(request: &Request) -> Response {
    preflight_in(request, None)
}

/// [`preflight`] with `realm` in the session's context (`AdminRoot.getAdminConsole` resolves the path's realm before
/// `whoAmIPreFlight`), whose browser headers the answer carries.
fn preflight_in(request: &Request, realm: Option<&Realm>) -> Response {
    let mut r = Response::new(200);
    if let Some(origin) = request.header("Origin") {
        let methods = "DELETE, POST, GET, PUT";
        r = r
            .header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Methods", methods)
            .header("Access-Control-Allow-Credentials", "true")
            .header(
                "Access-Control-Allow-Headers",
                format!("{}, Authorization", crate::oidc::allowed_headers()),
            )
            .header("Access-Control-Max-Age", "3600");
    }
    security_headers_by_media_type(r, request, realm).header("content-length", "0")
}

/// `Cors.builder().allowedOrigins(auth.getToken()).allowedMethods(...)[.exposedHeaders("Location")].auth().add()`
/// (`AdminRoot.getRealmsAdmin`, `getServerInfo`) on a non-preflight answer: when the request's `Origin` is in the
/// token's `allowed-origins` (or that holds `*`), `Access-Control-Allow-Origin`, `Access-Control-Expose-Headers`
/// (only when `expose_location`) and `Access-Control-Allow-Credentials` go first, as `DefaultCors.add` sets them on
/// the response before the resource writes its own headers. Error answers raised after authentication carry them too.
pub fn cors(
    mut r: Response,
    request: &Request,
    auth: &auth::AdminAuth,
    expose_location: bool,
) -> Response {
    let Some(origin) = request.header("Origin") else {
        return r;
    };
    let admitted = auth.token["allowed-origins"].as_array().is_some_and(|a| {
        a.iter()
            .any(|o| o.as_str().is_some_and(|o| o == origin || o == "*"))
    });
    if !admitted {
        return r;
    }
    let mut headers = vec![("Access-Control-Allow-Origin", origin.to_owned())];
    if expose_location {
        headers.push(("Access-Control-Expose-Headers", "Location".to_owned()));
    }
    headers.push(("Access-Control-Allow-Credentials", "true".to_owned()));
    headers.append(&mut r.headers);
    r.headers = headers;
    r
}

/// The answer for a path under `/admin/realms`, or `None` for other paths.
pub async fn handle(request: &Request) -> Option<Response> {
    let path = request.path();
    if path == "/admin/serverinfo" || path.starts_with("/admin/serverinfo/") {
        return Some(crate::main_plane::boxed(|| serverinfo::handle(request)).await);
    }
    // Each future below is awaited through `boxed`: inline, a debug build gives every one its own slot in this poll
    // frame (67 KB before), under every admin request.
    if let Some(response) = crate::main_plane::boxed(|| console::handle(request)).await {
        return Some(response);
    }
    let rest = if path == "/admin/realms" {
        ""
    } else {
        path.strip_prefix("/admin/realms/")?
    };
    if request.method == "OPTIONS" {
        return Some(preflight(request));
    }
    let auth = match crate::main_plane::boxed(|| auth::authenticate(request)).await {
        Ok(auth) => auth,
        Err(Failure::Unauthorized(cookies)) => return Some(unauthorized(None, cookies)),
        Err(Failure::ServerError) => return Some(error(None, 500, SERVER_ERROR)),
    };
    // The admin event lines wait for the request's commit (`EventListenerTransaction`).
    let response = crate::main_plane::boxed(|| {
        events::within_request(crate::main_plane::boxed(|| {
            realms_admin(request, &auth, rest)
        }))
    })
    .await;
    Some(cors(response, request, &auth, true))
}

/// `RealmsAdminResource` for an authenticated request; `rest` is the path below `/admin/realms`.
async fn realms_admin(request: &Request, auth: &auth::AdminAuth, rest: &str) -> Response {
    // JAX-RS matches a trailing slash.
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return match request.method.as_str() {
            "GET" | "HEAD" => realms::list(request, auth),
            "POST" => match consumes::refused(request, None, consumes::Scope::Realms, &[]) {
                Some(r) => r,
                None => crate::main_plane::boxed(|| realms::create(request, auth)).await,
            },
            _ => error(None, 405, METHOD_NOT_ALLOWED),
        };
    }
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let name = percent_decode(name);
    // `RealmsAdminResource.getRealmAdmin`.
    let Some(target) = crate::realm::realm(&name) else {
        return error(None, 404, REALM_NOT_FOUND);
    };
    cache_residency::realm_loaded(&target.id);
    if !auth.is_master() && auth.realm.id != target.id {
        return error(Some(&target), 403, FORBIDDEN);
    }
    // `session.getContext().setRealm(realm)`: the realm the request is about (`RealmsAdminResource.java:220`).
    crate::logging::mdc_request_put("realmName", Some(&target.name));
    // The methods `RealmAdminResource` and the locators that look nothing up open refuse what they cannot read.
    if let Some(r) = consumes::refused_at(request, Some(&target), consumes::Scope::Realm, tail) {
        return r;
    }
    if !tail.is_empty() {
        return crate::main_plane::boxed(|| sub_resource(request, auth, &target, tail)).await;
    }
    match request.method.as_str() {
        "GET" | "HEAD" => realms::get(auth, &target),
        "PUT" => crate::main_plane::boxed(|| realm_update::update(request, auth, &target)).await,
        "DELETE" => crate::main_plane::boxed(|| realms::delete(request, auth, &target)).await,
        _ => error(Some(&target), 404, NOT_FOUND),
    }
}

/// The sub-resources of `RealmAdminResource` (`users`, `groups`, `roles`, `clients`, `client-scopes`, ...): each
/// ticket that serves one adds its arm here, with `auth.on(target)` for the permission checks and an
/// [`events::AdminEventBuilder`] over `target` for its admin events. Paths no arm serves answer as unmatched paths.
async fn sub_resource(
    request: &Request,
    auth: &auth::AdminAuth,
    target: &Realm,
    tail: &str,
) -> Response {
    let (resource, rest) = tail.split_once('/').unwrap_or((tail, ""));
    // Each resource is awaited through `boxed`: inline, a debug build gives every arm's future its own slot in this poll
    // frame (273 KB), and `execute-actions-email` overflowed the worker's stack in the email template parser.
    match resource {
        "users" => {
            // `UsersResource.user(id)`: `getUserById` puts the user in the user cache; a removal invalidates it.
            let (id, below) = rest.split_once('/').unwrap_or((rest, ""));
            if !id.is_empty() && !matches!(id, "count" | "profile") {
                let id = percent_decode(id);
                if request.method == "DELETE" && below.is_empty() {
                    cache_residency::user_removed(&id);
                } else {
                    cache_residency::user_loaded(&id);
                }
            }
            crate::main_plane::boxed(|| users::handle(request, auth, target, rest)).await
        }
        resource if clear_caches::RESOURCES.contains(&resource) => {
            crate::main_plane::boxed(|| clear_caches::handle(request, auth, target, resource, rest))
                .await
        }
        "clients" => {
            crate::main_plane::boxed(|| clients::handle(request, auth, target, rest)).await
        }
        "clients-initial-access" => {
            crate::main_plane::boxed(|| client_initial_access::handle(request, auth, target, rest))
                .await
        }
        "client-scopes" => {
            crate::main_plane::boxed(|| client_scopes::handle(request, auth, target, rest)).await
        }
        "client-registration-policy" => {
            crate::main_plane::boxed(|| {
                client_registration_policy::handle(request, auth, target, rest)
            })
            .await
        }
        // `getClientPoliciesResource` / `getClientProfilesResource`: `ProfileHelper.requireFeature(CLIENT_POLICIES)`.
        "client-policies"
            if matches!(rest, "policies" | "profiles")
                && !crate::realm::features::default_enabled("client-policies") =>
        {
            log_uncaught(FEATURE_NOT_ENABLED_EXCEPTION);
            error(
                Some(target),
                501,
                crate::authz::admin_permissions_v1::FEATURE_NOT_ENABLED,
            )
            .reason("Not Implemented")
        }
        "client-policies" => {
            crate::main_plane::boxed(|| client_policies::handle(request, auth, target, rest)).await
        }
        // `getClientTypesResource`: `ProfileHelper.requireFeature(CLIENT_TYPES)`.
        "client-types" if !client_types::enabled() => {
            log_uncaught(FEATURE_NOT_ENABLED_EXCEPTION);
            error(
                Some(target),
                501,
                crate::authz::admin_permissions_v1::FEATURE_NOT_ENABLED,
            )
            .reason("Not Implemented")
        }
        "client-types" => {
            crate::main_plane::boxed(|| client_types::handle(request, auth, target, rest)).await
        }
        "components" => {
            crate::main_plane::boxed(|| components::handle(request, auth, target, rest)).await
        }
        "user-storage" => {
            crate::main_plane::boxed(|| user_storage::handle(request, auth, target, rest)).await
        }
        "keys" => keys::handle(request, auth, target, rest),
        "identity-provider" => {
            crate::main_plane::boxed(|| identity_providers::handle(request, auth, target, rest))
                .await
        }
        "authentication" => {
            crate::main_plane::boxed(|| authentication::handle(request, auth, target, rest)).await
        }
        "attack-detection" => {
            crate::main_plane::boxed(|| attack_detection::handle(request, auth, target, rest)).await
        }
        "groups" => crate::main_plane::boxed(|| groups::handle(request, auth, target, rest)).await,
        "group-by-path" => {
            crate::main_plane::boxed(|| groups::by_path(request, auth, target, rest)).await
        }
        "default-groups" => {
            crate::main_plane::boxed(|| groups::default_groups(request, auth, target, rest)).await
        }
        "organizations" => {
            crate::main_plane::boxed(|| organizations::handle(request, auth, target, rest)).await
        }
        "roles" => {
            let segments: Vec<String> = if rest.is_empty() {
                Vec::new()
            } else {
                rest.split('/').map(percent_decode).collect()
            };
            let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
            let method = if request.method == "HEAD" {
                "GET"
            } else {
                request.method.as_str()
            };
            crate::main_plane::boxed(|| {
                roles::container(
                    request,
                    auth,
                    target,
                    roles::Container::Realm,
                    &segs,
                    method,
                )
            })
            .await
        }
        "roles-by-id" => {
            crate::main_plane::boxed(|| roles::by_id_resource(request, auth, target, rest)).await
        }
        "localization" => {
            crate::main_plane::boxed(|| realm_localization::handle(request, auth, target, rest))
                .await
        }
        "partialImport" => {
            crate::main_plane::boxed(|| partial_import::handle(request, auth, target, rest)).await
        }
        "partial-export" => {
            crate::main_plane::boxed(|| partial_export::handle(request, auth, target, rest)).await
        }
        "client-description-converter" => {
            crate::main_plane::boxed(|| client_description::handle(request, auth, target, rest))
                .await
        }
        "workflows" => {
            crate::main_plane::boxed(|| {
                crate::workflows::admin::handle(request, auth, target, rest)
            })
            .await
        }
        "ui-ext" => crate::main_plane::boxed(|| ui_ext::handle(request, auth, target, rest)).await,
        "testSMTPConnection" => {
            crate::main_plane::boxed(|| smtp_test::handle(request, auth, target, rest)).await
        }
        // `TestLdapConnectionRealmAdminProvider` (the `ldap` federation module).
        "testLDAPConnection" => {
            crate::main_plane::boxed(|| {
                crate::ldap::test_connection::handle(request, auth, target, rest)
            })
            .await
        }
        // `LdapServerCapabilitiesRealmAdminProvider`.
        "ldap-server-capabilities" => {
            crate::main_plane::boxed(|| ldap_capabilities::handle(request, auth, target, rest))
                .await
        }
        "users-management-permissions" => {
            crate::main_plane::boxed(|| {
                roles::users_management_permissions(request, auth, target, rest)
            })
            .await
        }
        "push-revocation" if rest.is_empty() && request.method == "POST" => {
            crate::main_plane::boxed(|| clients::push_realm_revocation(request, auth, target)).await
        }
        "logout-all" | "client-session-stats" | "sessions" => {
            crate::main_plane::boxed(|| {
                realm_sessions::handle(request, auth, target, resource, rest)
            })
            .await
        }
        "default-default-client-scopes" | "default-optional-client-scopes" => {
            crate::main_plane::boxed(|| {
                client_scopes::realm_defaults(
                    request,
                    auth,
                    target,
                    resource == "default-default-client-scopes",
                    rest,
                )
            })
            .await
        }
        "events" if rest == "config" => match request.method.as_str() {
            "GET" => event_store::config(auth, target),
            "PUT" => {
                crate::main_plane::boxed(|| realm_update::events_config(request, auth, target))
                    .await
            }
            _ => error(Some(target), 404, NOT_FOUND),
        },
        "events" | "admin-events" if rest.is_empty() => {
            let admin = resource == "admin-events";
            match request.method.as_str() {
                "GET" | "HEAD" => {
                    crate::main_plane::boxed(|| event_store::list(request, auth, target, admin))
                        .await
                }
                "DELETE" => {
                    crate::main_plane::boxed(|| event_store::clear(request, auth, target, admin))
                        .await
                }
                _ => error(Some(target), 405, METHOD_NOT_ALLOWED),
            }
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

// `BindError` lives in `crate::json` (kc-common); its answer is an admin reply, so the inherent impl stays here.
impl BindError {
    /// The answer for a binding failure of a `class` body; `Null` is the caller's to handle.
    pub fn response(&self, class: &str) -> Response {
        let body = match self {
            BindError::Unrecognized {
                field,
                line,
                column,
            } => format!(
                r#"{{"error":{}}}"#,
                crate::json::json_string(&format!(
                    "Invalid json representation for {class}. Unrecognized field \"{field}\" at line {line} column {column}."
                ))
            ),
            BindError::Mapping => {
                r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#
                    .to_owned()
            }
            BindError::Overflow => {
                r#"{"error":"HTTP 400 Bad Request","error_description":"Cannot parse the JSON"}"#
                    .to_owned()
            }
            BindError::Syntax => {
                r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#
                    .to_owned()
            }
            BindError::Null => return error(None, 500, SERVER_ERROR),
        };
        error(None, 400, body)
    }
}

#[cfg(test)]
mod exception_text_tests {
    use super::*;

    #[test]
    fn logger_error_of_get_message_prints_the_message_then_the_exception() {
        // Oracle: `PUT /admin/realms/{realm}` with an unknown blacklist and with an unknown flow alias.
        assert_eq!(
            message_and_exception(
                "java.lang.IllegalArgumentException: Password blacklist nosuch not found!"
            ),
            "Password blacklist nosuch not found!: java.lang.IllegalArgumentException: Password blacklist nosuch not found!"
        );
        assert_eq!(
            message_and_exception(
                "java.lang.RuntimeException: Failed to update client policies\nCaused by: org.keycloak.services.clientpolicy.ClientPolicyException: Policy x contains invalid profile y"
            ),
            "Failed to update client policies: java.lang.RuntimeException: Failed to update client policies\nCaused by: org.keycloak.services.clientpolicy.ClientPolicyException: Policy x contains invalid profile y"
        );
        assert_eq!(
            message_and_exception("java.io.EOFException"),
            "null: java.io.EOFException"
        );
        // keycloak-rs's own failure text names no Java class.
        assert_eq!(
            message_and_exception("connection refused: db"),
            "connection refused: db"
        );
        assert_eq!(java_message("Password policy: x"), None);
    }
}
