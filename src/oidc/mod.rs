//! The OIDC token endpoint, `POST /realms/{realm}/protocol/openid-connect/token` (`TokenEndpoint`): the common
//! request pipeline, client authentication (`client_auth`), the password grant
//! (`ResourceOwnerPasswordCredentialsGrantType`) with the default direct grant flow, the client credentials grant, the
//! refresh grant and the JWT authorization grant; beside it the endpoints that consume tokens: introspection, revocation, userinfo and the
//! refresh-token logout.

pub mod acr;
pub mod action_token;
pub mod auth_session;
pub mod authorize;
pub mod broker;
pub mod broker_link;
pub(crate) mod broker_mappers;
pub mod broker_token;
pub mod browser;
pub mod ciba;
pub mod client_auth;
pub mod client_credentials;
pub mod client_jws;
pub mod client_registration;
pub mod code_details;
pub mod code_grant;
pub mod conditional_otp;
pub mod cookies;
pub mod device;
pub mod discovery;
pub mod dpop;
pub mod evaluate;
pub mod event;
pub mod federated;
pub mod first_broker_login;
pub mod identity;
pub mod iframes;
pub mod introspect;
pub mod jose;
pub mod jwt_grant;
pub mod key_storage;
pub mod login_actions;
pub mod logout;
pub mod mtls;
pub mod organization;
pub mod pairwise;
pub mod par;
pub mod password;
pub mod pre_authorized;
pub mod redirect_params;
pub mod refresh;
pub mod registration;
pub mod reply;
pub mod revoke;
pub mod server_metadata;
pub mod session;
pub mod session_cache;
pub mod token_exchange;
pub mod tokens;
pub mod uma_grant;
pub mod userinfo;
pub mod verify;

use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::realm::http::{json, percent_decode, security_headers};
use crate::realm::model::Client;
use crate::realm::{self, Realm};

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// Which origins a response's CORS headers admit (`Cors.allowAllOrigins` / `allowedOrigins(client)`); none before a
/// client is known.
#[derive(Clone, Copy)]
pub enum CorsMode<'a> {
    None,
    All,
    Client(&'a Client),
}

/// A token endpoint answer: status and JSON body, with the CORS mode it is sent with and the `Set-Cookie` values the
/// request's cookie provider added ([`cookies::Cookies`]).
pub struct Answer<'a> {
    pub status: u16,
    pub body: String,
    pub cors: CorsMode<'a>,
    pub cookies: Vec<String>,
    /// A complete HTML response (an authenticator's error page) sent as is instead of the JSON body.
    pub page: Option<Response>,
}

impl<'a> Answer<'a> {
    /// `OAuth2ErrorRepresentation`: `error`, then `error_description`.
    pub fn error(status: u16, error: &str, description: &str, cors: CorsMode<'a>) -> Answer<'a> {
        Answer {
            status,
            body: format!(
                r#"{{"error":{},"error_description":{}}}"#,
                crate::json::json_string(error),
                crate::json::json_string(description)
            ),
            cors,
            cookies: Vec::new(),
            page: None,
        }
    }

    /// An HTML page as the answer (`user-session-limits`' `Deny new session` in the direct grant flow).
    pub fn page(page: Response) -> Answer<'a> {
        Answer {
            status: page.status,
            body: String::new(),
            cors: CorsMode::None,
            cookies: Vec::new(),
            page: Some(page),
        }
    }
}

/// The answer for the token endpoint, or `None` when the path is not one of its paths.
pub async fn handle(request: &Request) -> Option<Response> {
    // The browser login: the authorization endpoint and the login form's post.
    let (browser, workflow_timed_out) =
        crate::stack::debug_boxed(|| event::within_request(boxed(|| browser(request)))).await;
    if let Some(response) = browser {
        return Some(if workflow_timed_out {
            commit_failure(request, response)
        } else {
            response
        });
    }
    if let Some(response) = boxed(|| par::handle(request)).await {
        return Some(response);
    }
    if let Some(response) = boxed(|| ciba::handle(request)).await {
        return Some(response);
    }
    if let Some(response) = boxed(|| device::handle(request)).await {
        return Some(response);
    }
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if let Some(registrations) = tail.strip_prefix("clients-registrations")
        && (registrations.is_empty() || registrations.starts_with('/'))
    {
        let Some(realm) = realm::realm(&percent_decode(name)) else {
            return Some(client_registration::head(
                request,
                json(None, 404, REALM_NOT_FOUND),
            ));
        };
        return Some(boxed(|| client_registration::handle(request, &realm, registrations)).await);
    }
    let tail = tail.strip_prefix("protocol/openid-connect/")?;
    let endpoint = tail.strip_suffix('/').unwrap_or(tail);
    // The browser logout's confirmation (`LogoutEndpoint.logoutConfirmAction` / `logoutConfirmGet`).
    if endpoint == "logout/logout-confirm" && matches!(request.method.as_str(), "GET" | "POST") {
        let realm = realm::realm(&percent_decode(name))?;
        return boxed(|| logout::browser::confirm(request, &realm)).await;
    }
    // `installedAppUrnCallback`: the installed application's code page.
    if endpoint == "oauth/oob" && request.method == "GET" {
        let realm = realm::realm(&percent_decode(name))?;
        let query = |key: &str| {
            let (_, q) = request.target.split_once('?')?;
            q.split(crate::realm::http::QUERY_SEPARATORS).find_map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (percent_decode(k) == key).then(|| percent_decode(&v.replace('+', " ")))
            })
        };
        return Some(crate::theme::resources::code_page(
            &realm,
            request,
            query("code"),
            query("error"),
        ));
    }
    if !matches!(
        endpoint,
        "token"
            | "token/introspect"
            | "revoke"
            | "userinfo"
            | "logout"
            | "logout/backchannel-logout"
    ) {
        return None;
    }
    // Browser logout (GET, or a POST without `refresh_token`): what it does not port falls through to the 404.
    if endpoint == "logout" && !logout::is_token_logout(request) {
        if !matches!(request.method.as_str(), "GET" | "POST") {
            return None;
        }
        let realm = realm::realm(&percent_decode(name))?;
        return boxed(|| logout::browser::handle(request, &realm)).await;
    }
    let name = percent_decode(name);
    let Some(realm) = realm::realm(&name) else {
        return Some(json(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    if endpoint != "token" {
        return Some(boxed(|| other_endpoint(request, realm, endpoint)).await);
    }
    Some(match request.method.as_str() {
        "POST" => {
            if let Some(refused) = form_refused(request, realm) {
                return Some(refused);
            }
            let mut event = event::EventBuilder::new(realm, request);
            let mut answer = boxed(|| token(request, realm, &mut event)).await;
            crate::stack::debug_boxed(|| event.flush()).await;
            if event.workflow_timed_out() {
                log_uncaught(crate::workflows::engine::TIMEOUT_EXCEPTION);
                answer = Answer::error(
                    500,
                    "unknown_error",
                    "For more on this error consult the server log.",
                    CorsMode::None,
                );
            }
            respond(request, realm, answer)
        }
        "OPTIONS" => preflight(request, realm),
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    })
}

/// The browser endpoints: authorization, login actions, action tokens, registration.
async fn browser(request: &Request) -> Option<Response> {
    if let Some(response) = boxed(|| authorize::handle(request)).await {
        return Some(response);
    }
    if let Some(response) = boxed(|| login_actions::handle(request)).await {
        return Some(response);
    }
    if let Some(response) = boxed(|| action_token::handle(request)).await {
        return Some(response);
    }
    if let Some(response) = boxed(|| registration::handle(request)).await {
        return Some(response);
    }
    // The browser broker login of OIDC identity providers.
    if let Some(response) = boxed(|| broker::handle(request)).await {
        return Some(response);
    }
    login_actions::unmatched(request)
}

/// A browser request whose events started a workflow task that outlived `executor-task-timeout`: on 26.5.3 the
/// `CompletionException` escapes the commit after the endpoint answered, and `KeycloakErrorHandler` answers 500 instead
/// (the login theme's error page for an HTML request, `unknown_error` otherwise), keeping the `Cache-Control` and the
/// cookies the endpoint had set (scenario `workflow_executor_task_timeout_browser`).
fn commit_failure(request: &Request, answered: Response) -> Response {
    log_uncaught(crate::workflows::engine::TIMEOUT_EXCEPTION);
    let realm = request
        .path()
        .strip_prefix("/realms/")
        .and_then(|rest| rest.split('/').next())
        .and_then(|name| realm::realm(&percent_decode(name)));
    let realm = realm.as_deref();
    let mut failure = realm
        .and_then(|r| crate::theme::resources::error_handler_page(request, r, 500))
        .unwrap_or_else(|| crate::admin::error(realm, 500, crate::admin::SERVER_ERROR));
    let mut headers: Vec<(&'static str, String)> = answered
        .headers
        .into_iter()
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case("Cache-Control") || name.eq_ignore_ascii_case("Set-Cookie")
        })
        .collect();
    failure
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("Cache-Control"));
    headers.append(&mut failure.headers);
    failure.headers = headers;
    failure
}

/// `session.getContext().getUri()` once the realm is set (`RealmsResource.resolveRealmAndUpdateSession`): every
/// resource method under `/realms/{realm}` reads it (`checkSsl`, issuers, cookie paths), so a realm `frontendUrl` that
/// does not build fails each one with the exception, logged by [`log_uncaught`] (oracle: the token, introspection,
/// revocation, userinfo, logout, certs, discovery, realm info and client registration endpoints all answer 500;
/// preflights and 405s do not reach it).
pub fn uri_failure(request: &Request, realm: &Realm) -> Option<String> {
    crate::hostname::try_base(request, Some(realm), crate::hostname::UrlType::Frontend)
        .err()
        .map(|e| e.exception())
}

/// RESTEasy Reactive's form limits (`crate::http1::form_limit`), which its form reader meets once the locators have
/// answered (realm lookup, admin or account authentication) and before a `POST`, `PUT` or `PATCH` resource method runs:
/// `413` for a name or value over 131072 bytes, `500` past 1000 pairs. Both are exceptions
/// `KeycloakErrorHandler` answers: the login theme's error page for an HTML request, JSON otherwise. A realm URI that
/// fails to build answers first.
pub(crate) fn form_refused(request: &Request, realm: &Realm) -> Option<Response> {
    use crate::http1::FormLimit;
    if uri_failure(request, realm).is_some() {
        return None;
    }
    let (status, body) = match crate::http1::form_limit(request)? {
        FormLimit::TooLarge => (413, FormLimit::TOO_LARGE_BODY),
        FormLimit::TooManyParams => {
            log_uncaught(FormLimit::PARAM_LIMIT_EXCEPTION);
            (
                500,
                r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
            )
        }
    };
    Some(
        crate::theme::resources::error_handler_page(request, realm, status)
            .unwrap_or_else(|| json(Some(realm), status, body)),
    )
}

/// `KeycloakErrorHandler`'s log line for an exception that reached it.
pub fn log_uncaught(exception: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services.error.KeycloakErrorHandler",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!("Uncaught server error: {exception}"),
    });
}

/// The endpoints beside the token endpoint, with their methods: an unexpected failure is a 500 as
/// `KeycloakErrorHandler` answers it.
async fn other_endpoint(request: &Request, realm: &Realm, endpoint: &str) -> Response {
    let method = request.method.as_str();
    let resource = matches!(
        (endpoint, method),
        (
            "revoke" | "token/introspect" | "logout" | "logout/backchannel-logout",
            "POST"
        ) | ("userinfo", "GET" | "POST")
    );
    if let Some(e) = uri_failure(request, realm).filter(|_| resource) {
        log_uncaught(&e);
        return json(
            Some(realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        );
    }
    if method == "POST"
        && resource
        && let Some(refused) = form_refused(request, realm)
    {
        return refused;
    }
    let result = match (endpoint, method) {
        ("revoke", "POST") => crate::stack::debug_boxed(|| revoke::handle(request, realm)).await,
        ("revoke", "OPTIONS") => Ok(reply::preflight(request, Some(realm), "POST, OPTIONS")),
        ("token/introspect", "POST") => {
            crate::stack::debug_boxed(|| introspect::handle(request, realm)).await
        }
        // No `@OPTIONS` resource: RESTEasy's automatic answer.
        ("token/introspect", "OPTIONS") => Ok(crate::admin::automatic_options(
            request,
            Some(realm),
            "HEAD, POST, OPTIONS",
        )),
        ("userinfo", "GET" | "POST") => {
            crate::stack::debug_boxed(|| userinfo::handle(request, realm)).await
        }
        ("userinfo", "OPTIONS") => Ok(reply::preflight(request, Some(realm), "GET, HEAD, OPTIONS")),
        ("logout", "POST") => crate::stack::debug_boxed(|| logout::handle(request, realm)).await,
        ("logout/backchannel-logout", "POST") => {
            crate::stack::debug_boxed(|| logout::incoming::handle(request, realm)).await
        }
        ("logout", "OPTIONS") => Ok(reply::preflight(request, Some(realm), "GET, HEAD, OPTIONS")),
        _ => Ok(json(Some(realm), 405, METHOD_NOT_ALLOWED)),
    };
    result.unwrap_or_else(|e| {
        log_uncaught(&e);
        json(
            Some(realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        )
    })
}

/// `TokenEndpoint.preflight`: CORS for any origin, `POST, OPTIONS`.
fn preflight(request: &Request, realm: &Realm) -> Response {
    let mut r = Response::new(200);
    if let Some(origin) = request.header("Origin") {
        r = r
            .header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Methods", "POST, OPTIONS")
            .header("Access-Control-Allow-Credentials", "true")
            .header(
                "Access-Control-Allow-Headers",
                format!("{}, Authorization", allowed_headers()),
            )
            .header("Access-Control-Max-Age", "3600");
    }
    security_headers(r, Some(realm), false).header("content-length", "0")
}

/// `Cors.DEFAULT_ALLOW_HEADERS` (server-spi-private/.../services/cors/Cors.java:40), in declaration order.
const DEFAULT_ALLOW_HEADERS: [&str; 7] = [
    "Origin",
    "Accept",
    "X-Requested-With",
    "Content-Type",
    "Access-Control-Request-Method",
    "Access-Control-Request-Headers",
    "DPoP",
];

static ALLOWED_HEADERS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `DefaultCorsFactory.init` (services/.../cors/DefaultCorsFactory.java:46-55): the defaults plus every item of the
/// `allowed-headers` array option of the default CORS provider, kept for every preflight of this run. The option is
/// read by its current and legacy names (`spi-cors--default--allowed-headers`, `spi-cors-default-allowed-headers`)
/// from every config source.
pub fn init_cors(config: &crate::config::Config) {
    let option = config
        .value("spi-cors--default--allowed-headers")
        .or_else(|| config.value("spi-cors-default-allowed-headers"));
    let _ = ALLOWED_HEADERS.set(join_allowed_headers(option.as_deref()));
}

/// `new HashSet<>(Cors.DEFAULT_ALLOW_HEADERS)`, `addAll` of the option's items, joined by `", "`. The set's order is not
/// contract: the defaults keep their declaration order, then the configured items follow in theirs.
/// `Config.Scope.getArray` splits on unescaped commas (`\,` is a literal comma), keeps each item untrimmed and drops
/// empty ones, as the oracle answers ` a ` for ` a ,`; the set is case-sensitive and drops exact duplicates.
fn join_allowed_headers(option: Option<&str>) -> String {
    let mut headers: Vec<String> = DEFAULT_ALLOW_HEADERS
        .iter()
        .map(|h| (*h).to_owned())
        .collect();
    if let Some(value) = option {
        let mut item = String::new();
        let mut chars = value.chars().peekable();
        let mut items = Vec::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&',') => item.push(chars.next().unwrap_or(',')),
                ',' => items.push(std::mem::take(&mut item)),
                _ => item.push(c),
            }
        }
        items.push(item);
        for item in items {
            if !item.is_empty() && !headers.contains(&item) {
                headers.push(item);
            }
        }
    }
    headers.join(", ")
}

/// The `Access-Control-Allow-Headers` value before `DefaultCors` appends `Authorization` (DefaultCors.java:203).
pub(crate) fn allowed_headers() -> &'static str {
    ALLOWED_HEADERS.get_or_init(|| join_allowed_headers(None))
}

/// `WebOriginsUtils.resolveValidWebOrigins` membership for CORS: `*`, the listed origins, `+` for redirect URI origins.
pub(crate) fn origin_allowed(client: &Client, origin: &str) -> bool {
    client.web_origins.iter().any(|o| {
        o == "*"
            || o == origin
            || (o == "+"
                && client.redirect_uris.iter().any(|u| {
                    u.split_once("://")
                        .map(|(s, rest)| {
                            format!("{s}://{}", rest.split(['/', '?', '#']).next().unwrap_or(""))
                        })
                        .is_some_and(|x| x == origin)
                }))
    })
}

fn respond(request: &Request, realm: &Realm, answer: Answer<'_>) -> Response {
    if let Some(mut page) = answer.page {
        // The token endpoint's own headers come first (`Cache-Control`, `Pragma`), as on the JSON answers.
        page.headers.insert(0, ("Pragma", "no-cache".into()));
        page.headers.insert(0, ("Cache-Control", "no-store".into()));
        return page;
    }
    let mut r = Response::new(answer.status)
        .header("Cache-Control", "no-store")
        .header("Pragma", "no-cache");
    for cookie in answer.cookies {
        r = r.header("Set-Cookie", cookie);
    }
    if let Some(origin) = request.header("Origin") {
        let allowed = match answer.cors {
            CorsMode::None => false,
            CorsMode::All => true,
            CorsMode::Client(c) => origin_allowed(c, origin),
        };
        if allowed {
            r = r
                .header("Access-Control-Allow-Origin", origin)
                .header(
                    "Access-Control-Expose-Headers",
                    "Access-Control-Allow-Methods",
                )
                .header("Access-Control-Allow-Credentials", "true");
        }
    }
    r = r
        .header("content-length", answer.body.len().to_string())
        .header("Content-Type", "application/json");
    security_headers(r, Some(realm), true).body(answer.body)
}

/// `application/x-www-form-urlencoded` parameters in order, duplicates kept; empty unless the request is a form.
pub fn form(request: &Request) -> Vec<(String, String)> {
    let is_form = request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    });
    if !is_form {
        return Vec::new();
    }
    let body = String::from_utf8_lossy(&request.body);
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (form_decode(k), form_decode(v))
        })
        .collect()
}

fn form_decode(s: &str) -> String {
    percent_decode(&s.replace('+', " "))
}

/// The request's parameters with `MultivaluedMap.getFirst`.
pub struct Params(pub Vec<(String, String)>);

impl Params {
    pub fn first(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn duplicated(&self) -> bool {
        self.duplicated_except(&[])
    }

    /// A parameter other than `multivalued` ones sent more than once.
    pub fn duplicated_except(&self, multivalued: &[&str]) -> bool {
        self.0.iter().enumerate().any(|(i, (k, _))| {
            !multivalued.contains(&k.as_str()) && self.0[..i].iter().any(|(k2, _)| k2 == k)
        })
    }
}

/// `!getUri().getBaseUri().getScheme().equals("https") && SslRequired.isRequired(clientConnection)`: a request whose
/// FRONTEND base URL is not `https`, in a realm requiring `all`, or `external` for a `getRemoteAddr` that is not
/// local (`SslRequired.isLocal`: loopback, site-local, link-local or IPv6 unique-local; no address is not local).
pub(crate) fn ssl_required(realm: &Realm, request: &Request) -> bool {
    if crate::hostname::frontend(request, Some(realm)).starts_with("https:") {
        return false;
    }
    match realm
        .column_str("ssl_required")
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("ALL") => true,
        Some("EXTERNAL") => !request.peer.is_some_and(is_local),
        _ => false,
    }
}

/// `SslRequired.isLocal` over `InetAddress.getByName(getRemoteAddr())`, which turns an IPv4-mapped IPv6 literal into
/// its IPv4 address.
fn is_local(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let site_local = first & 0xffc0 == 0xfec0;
            let link_local = first & 0xffc0 == 0xfe80;
            let unique_local = first & 0xfe00 == 0xfc00;
            v6.is_loopback() || site_local || link_local || unique_local
        }
    }
}

/// `OAuth2GrantType.getEventType` of the grants keyclaw serves.
fn grant_event_type(grant_type: &str) -> &'static str {
    match grant_type {
        "refresh_token" => "REFRESH_TOKEN",
        "client_credentials" => "CLIENT_LOGIN",
        "authorization_code" => "CODE_TO_TOKEN",
        token_exchange::GRANT_TYPE => "TOKEN_EXCHANGE",
        ciba::GRANT_TYPE => "AUTHREQID_TO_TOKEN",
        device::GRANT_TYPE => "OAUTH2_DEVICE_CODE_TO_TOKEN",
        pre_authorized::GRANT_TYPE => "CODE_TO_TOKEN",
        uma_grant::GRANT_TYPE => "PERMISSION_TOKEN",
        _ => "LOGIN",
    }
}

/// `TokenEndpoint.processGrantRequest`.
async fn token<'a>(
    request: &Request,
    realm: &'a Realm,
    event: &mut event::EventBuilder,
) -> Answer<'a> {
    if let Some(e) = uri_failure(request, realm) {
        log_uncaught(&e);
        return Answer::error(
            500,
            "unknown_error",
            "For more on this error consult the server log.",
            CorsMode::None,
        );
    }
    let params = Params(form(request));
    if ssl_required(realm, request) {
        return Answer::error(403, "invalid_request", "HTTPS required", CorsMode::All);
    }
    if !realm.column_bool("enabled") {
        return Answer::error(403, "access_denied", "Realm not enabled", CorsMode::All);
    }
    let Some(grant_type) = params.first("grant_type").map(str::to_owned) else {
        return Answer::error(
            400,
            "invalid_request",
            "Missing form parameter: grant_type",
            CorsMode::None,
        );
    };
    let served = matches!(
        grant_type.as_str(),
        "password" | "refresh_token" | "client_credentials" | "authorization_code"
    ) || grant_type == jwt_grant::GRANT_TYPE && jwt_grant::supported()
        || grant_type == token_exchange::GRANT_TYPE && token_exchange::supported()
        || grant_type == ciba::GRANT_TYPE && ciba::supported()
        || grant_type == device::GRANT_TYPE && device::supported()
        || grant_type == uma_grant::GRANT_TYPE && crate::authz::enabled()
        || grant_type == pre_authorized::GRANT_TYPE && pre_authorized::supported();
    if !served {
        return Answer::error(
            400,
            "unsupported_grant_type",
            "Unsupported grant_type",
            CorsMode::None,
        );
    }
    // `checkGrantType`.
    event
        .event(grant_event_type(&grant_type))
        .detail(event::details::GRANT_TYPE, Some(&grant_type));
    // `processGrantRequest` authenticates no client and checks no duplicate for the UMA grant.
    if grant_type == uma_grant::GRANT_TYPE {
        return crate::stack::debug_boxed(|| uma_grant::grant(request, realm, &params, event))
            .await;
    }
    // Nor is a client authenticated, or a parameter checked for duplicates, for the pre-authorized code grant.
    if grant_type == pre_authorized::GRANT_TYPE {
        return crate::stack::debug_boxed(|| pre_authorized::grant(request, realm, &params, event))
            .await;
    }
    let client = match client_auth::authenticate_client(request, realm, &params, event) {
        Ok(c) => c,
        Err(answer) => return answer,
    };
    if client.bearer_only {
        return Answer::error(
            400,
            "invalid_client",
            "Bearer-only not allowed",
            CorsMode::Client(client),
        );
    }
    // `checkParameterDuplicated`: the grant's multivalued parameters aside.
    let multivalued: &[&str] = if grant_type == token_exchange::GRANT_TYPE {
        &token_exchange::MULTIVALUED
    } else {
        &[]
    };
    if params.duplicated_except(multivalued) {
        return Answer::error(
            400,
            "invalid_request",
            "duplicated parameter",
            CorsMode::Client(client),
        );
    }
    // `DPoPUtil.handleDPoPHeader`: a proof the client sends (or must send) is validated for every grant.
    let proof = match dpop::handle_header(request, realm, Some(client)) {
        Ok(proof) => proof,
        Err(refusal) => return dpop::token_endpoint_answer(&refusal, event, client),
    };
    // The proof is the request's `DPOP_SESSION_ATTRIBUTE` for the grant: it binds the tokens (`DpopProtocolMapper`)
    // and is checked against a DPoP-bound refresh token.
    crate::stack::debug_boxed(|| {
        dpop::with_proof(
            proof.clone(),
            crate::main_plane::boxed(|| async {
                match grant_type.as_str() {
                    "refresh_token" => refresh::grant(request, realm, client, &params, event).await,
                    "client_credentials" => {
                        client_credentials::grant(request, realm, client, &params, event).await
                    }
                    "authorization_code" => {
                        code_grant::grant(request, realm, client, &params, event, proof.as_ref())
                            .await
                    }
                    jwt_grant::GRANT_TYPE => {
                        jwt_grant::grant(request, realm, client, &params, event).await
                    }
                    token_exchange::GRANT_TYPE => {
                        token_exchange::grant(request, realm, client, &params, event).await
                    }
                    ciba::GRANT_TYPE => ciba::grant(request, realm, client, &params, event).await,
                    device::GRANT_TYPE => {
                        device::grant(request, realm, client, &params, event).await
                    }
                    _ => password::grant(request, realm, client, &params, event).await,
                }
            }),
        )
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(body: &str, content_type: Option<&str>) -> Request {
        let mut headers = Vec::new();
        if let Some(c) = content_type {
            headers.push(("Content-Type".to_owned(), c.to_owned()));
        }
        Request {
            method: "POST".into(),
            target: "/".into(),
            headers,
            body: body.as_bytes().to_vec(),
            peer: None,
            forwarded_for: None,
        }
    }

    /// `Cors.DEFAULT_ALLOW_HEADERS`' members (server-spi-private/.../services/cors/Cors.java:40); their order is not
    /// contract.
    /// The `allowed-headers` option as the oracle answers it: items untrimmed, empty items dropped, exact duplicates
    /// of defaults merged, case kept.
    #[test]
    fn allowed_headers_add_the_configured_items() {
        let mut h: Vec<String> =
            join_allowed_headers(Some(" a , Origin,origin,,b ,Content-Type,x\\,y"))
                .split(", ")
                .map(str::to_owned)
                .collect();
        h.sort_unstable();
        assert_eq!(
            h,
            [
                " Origin",
                " a ",
                "Accept",
                "Access-Control-Request-Headers",
                "Access-Control-Request-Method",
                "Content-Type",
                "DPoP",
                "Origin",
                "X-Requested-With",
                "b ",
                "origin",
                "x,y"
            ]
        );
        assert_eq!(join_allowed_headers(Some("")), join_allowed_headers(None));
    }

    #[test]
    fn allowed_headers_are_the_default_set() {
        let mut h: Vec<&str> = allowed_headers().split(", ").collect();
        h.sort_unstable();
        assert_eq!(
            h,
            [
                "Accept",
                "Access-Control-Request-Headers",
                "Access-Control-Request-Method",
                "Content-Type",
                "DPoP",
                "Origin",
                "X-Requested-With"
            ]
        );
    }

    #[test]
    fn form_parameters_decode_as_resteasy_does() {
        let r = post(
            "grant_type=password&username=a+b%40c&scope=openid%20email&&x",
            Some("application/x-www-form-urlencoded; charset=UTF-8"),
        );
        let p = Params(form(&r));
        assert_eq!(p.first("username"), Some("a b@c"));
        assert_eq!(p.first("scope"), Some("openid email"));
        assert_eq!(p.first("x"), Some(""));
        assert!(!p.duplicated());
        assert!(form(&post("grant_type=password", Some("application/json"))).is_empty());
        assert!(form(&post("grant_type=password", None)).is_empty());
        assert!(
            Params(form(&post(
                "a=1&a=2",
                Some("application/x-www-form-urlencoded")
            )))
            .duplicated()
        );
    }
}
