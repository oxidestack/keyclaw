//! The account REST API, `/realms/{realm}/account/**` with JSON (`AccountLoader`, `AccountRestService` and the
//! resources beside it in `services/.../resources/account/`).
//!
//! `AccountLoader.getAccountService` resolves the `account` client (404 "account management not enabled" when it is
//! missing or disabled), answers `OPTIONS` with `CorsPreflightService`, and hands a request that accepts
//! `application/json` (or sends it) to `AccountRestService`; anything else is the account theme's page,
//! which keyclaw does not serve yet (`None` here). A first segment matching `v\d[0-9a-zA-Z_\-]*` is the versioned
//! API, JSON whatever the request says, and only `v1alpha1` exists.
//!
//! Authentication is `AppAuthManager.BearerTokenAuthenticator` (any failure: 401), then the `account` audience, read
//! from the token or, when the token carries no audience or no `account` roles (lightweight tokens), from the
//! introspection transform of it; then `Cors.allowedOrigins(token)` for every answer that follows, and service
//! accounts refused.
//!
//! Served: the profile `GET /` and `POST /`, `supportedLocales`, `groups`, `linked-accounts` (`GET`), `sessions`,
//! `applications` with the consents, `organizations`, `resources` and `credentials`.

mod applications;
mod console;
mod credentials;
mod linked;
mod organizations;
mod profile;
mod sessions;

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::http1::{Request, Response};

use crate::oidc::tokens::{self, Claims, Context, Target};
use crate::oidc::verify;
use crate::realm::Realm;
use crate::realm::http::{json as json_error, percent_decode, security_headers};
use crate::realm::model::Client;
use crate::store;
use crate::users::{self, User};

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_ENABLED: &str = r#"{"error":"account management not enabled"}"#;
const UNAUTHORIZED: &str = r#"{"error":"HTTP 401 Unauthorized"}"#;
const FORBIDDEN: &str = r#"{"error":"HTTP 403 Forbidden"}"#;
pub(crate) const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
pub(crate) const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const VERSION_NOT_FOUND: &str = r#"{"error":"API version not found"}"#;
const SERVER_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;

/// `Constants.ACCOUNT_MANAGEMENT_CLIENT_ID`.
const ACCOUNT_CLIENT: &str = "account";

/// `AccountRoles`.
pub const MANAGE_ACCOUNT: &str = "manage-account";
pub const VIEW_PROFILE: &str = "view-profile";
pub const VIEW_GROUPS: &str = "view-groups";

/// `CorsPreflightService`: `allowedMethods("GET", "POST", "DELETE", "PUT", "HEAD", "OPTIONS")`, a `HashSet` written
/// in the oracle's order.
const PREFLIGHT_METHODS: &str = "HEAD, DELETE, POST, GET, OPTIONS, PUT";

/// The answer for a path under `/realms/{realm}/account`, or `None` when keyclaw does not serve it here.
pub async fn handle(request: &Request) -> Option<Response> {
    let response = crate::stack::debug_boxed(|| handle_json_or_page(request)).await?;
    Some(html_error(request, response))
}

/// `KeycloakErrorHandler` renders an exception of an HTML request (`Accept` compatible with `text/html`, not `*/*`)
/// as the login theme's error page of the realm (the admin realm's for an unknown one) instead of JSON, the account
/// REST API's 401, 403, 404 and 405 included.
fn html_error(request: &Request, response: Response) -> Response {
    if response.status < 400 {
        return response;
    }
    let name = request
        .path()
        .strip_prefix("/realms/")
        .and_then(|r| r.split('/').next())
        .map(percent_decode)
        .unwrap_or_default();
    let page = match crate::realm::realm(&name) {
        Some(realm) => {
            crate::theme::resources::error_handler_page(request, &realm, response.status).map(
                |mut p| {
                    if request.method == "HEAD" {
                        p.headers.retain(|(k, _)| *k != "content-length");
                        p.body.clear();
                    }
                    p
                },
            )
        }
        None => crate::realm::http::unknown_realm_page(request),
    };
    page.unwrap_or(response)
}

async fn handle_json_or_page(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let sub = tail.strip_prefix("account")?;
    if !(sub.is_empty() || sub.starts_with('/')) {
        return None;
    }
    let sub = sub.strip_prefix('/').unwrap_or(sub);
    let (first, after) = sub.split_once('/').unwrap_or((sub, ""));
    let version = is_version(first).then_some(first);
    let path = if version.is_some() { after } else { sub };
    let Some(realm) = crate::realm::realm(&percent_decode(name)) else {
        return Some(json_error(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let Some(account) = realm
        .client_by_client_id(ACCOUNT_CLIENT)
        .filter(|c| c.enabled)
    else {
        return Some(json_error(Some(realm), 404, NOT_ENABLED));
    };
    // `getAccountService` reads `session.getContext().getUri()` before choosing, the versioned service before it
    // authenticates: a realm `frontendUrl` that does not build fails every request but the versioned preflight
    // (`KeycloakErrorHandler`'s 500).
    if (version.is_none() || request.method != "OPTIONS")
        && let Some(e) = crate::oidc::uri_failure(request, realm)
    {
        crate::oidc::log_uncaught(&e);
        return Some(json_error(Some(realm), 500, SERVER_ERROR));
    }
    if version.is_none()
        && request.method != "OPTIONS"
        && (!wants_json(request) || request.path().ends_with("keycloak.json"))
    {
        // The account theme's `AccountResourceProvider`: one its `theme.properties` names, else the default
        // `AccountConsole`.
        if let Some(r) = console::named_resource_provider(request, realm, path) {
            return Some(r);
        }
        return Some(crate::stack::debug_boxed(|| console::page(request, realm, path)).await);
    }
    // The unversioned service builds the theme's `AccountResourceProvider` before it chooses: the default
    // `AccountConsole`'s `init` authenticates the identity cookie, for the preflight and the REST API too.
    let console_cookies = if version.is_none() {
        match crate::stack::debug_boxed(|| console_init(request, realm)).await {
            Ok(c) => c,
            Err(e) => {
                crate::oidc::log_uncaught(&e);
                return Some(json_error(Some(realm), 500, SERVER_ERROR));
            }
        }
    } else {
        Vec::new()
    };
    let mut response = if request.method == "OPTIONS" {
        crate::oidc::reply::preflight(request, Some(realm), PREFLIGHT_METHODS)
    } else {
        match crate::stack::debug_boxed(|| serve(request, realm, account, version, path)).await {
            Ok(r) => r,
            Err(e) => {
                crate::oidc::log_uncaught(&e);
                json_error(Some(realm), 500, SERVER_ERROR)
            }
        }
    };
    prepend_cookies(&mut response, console_cookies);
    Some(response)
}

/// `Set-Cookie` values ahead of an answer's other headers, in the order they were added; cookies an answer already
/// carries were added later.
fn prepend_cookies(response: &mut Response, cookies: Vec<String>) {
    if cookies.is_empty() {
        return;
    }
    response
        .headers
        .splice(0..0, cookies.into_iter().map(|c| ("Set-Cookie", c)));
}

/// `AccountConsole.init` as `getAccountService` runs it outside the page: `AppAuthManager.authenticateIdentityCookie`.
/// A cookie that authenticates gets its cookies written again ("refresh the cookies!", the remember-me cookie too for
/// a remember-me session); one that does not is expired, and a session it names that `findValidSession` refuses is
/// logged out and removed (scenario `bearer_invalid_session_identity_cookie`). Nothing when the account theme names
/// another `AccountResourceProvider`, or when the request carries no identity cookie (the account REST API's usual
/// request: no theme lookup).
async fn console_init(request: &Request, realm: &Realm) -> Result<Vec<String>, String> {
    let carries_identity = request
        .cookie_header()
        .is_some_and(|c| c.contains(crate::oidc::identity::IDENTITY));
    if !carries_identity || account_theme_names_provider(realm) {
        return Ok(Vec::new());
    }
    let mut cookies = crate::oidc::cookies::Cookies::new(request, realm);
    if let Some(auth) = crate::stack::debug_boxed(|| {
        crate::oidc::identity::authenticate(request, realm, &mut cookies)
    })
    .await?
    {
        console::refresh_cookies(request, realm, &mut cookies, &auth)?;
    }
    Ok(cookies.into_headers())
}

/// Whether the realm's account theme names its own `AccountResourceProvider` (`Theme.ACCOUNT_RESOURCE_PROVIDER_KEY`),
/// so `getAccountResourceProvider` does not build `AccountConsole` (`console::named_resource_provider` answers it).
fn account_theme_names_provider(realm: &Realm) -> bool {
    console::account_theme(realm)
        .property(console::ACCOUNT_RESOURCE_PROVIDER_KEY)
        .is_some()
}

/// `{version : v\d[0-9a-zA-Z_\-]*}`.
fn is_version(segment: &str) -> bool {
    let b = segment.as_bytes();
    b.len() >= 2
        && b[0] == b'v'
        && b[1].is_ascii_digit()
        && b[2..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// `accepts.contains(APPLICATION_JSON_TYPE) || APPLICATION_JSON_TYPE.equals(content)`: a media type equal to
/// `application/json` without parameters (a `q` value is a parameter).
fn wants_json(request: &Request) -> bool {
    let is_json = |m: &str| m.trim().eq_ignore_ascii_case("application/json");
    request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Accept"))
        .any(|(_, v)| v.split(',').any(is_json))
        || request.header("Content-Type").is_some_and(is_json)
}

/// The authenticated caller of `AccountRestService` (`Auth`): the user, the `account` client roles of the token,
/// and the origin the answers admit.
pub(crate) struct Auth<'a> {
    pub realm: &'a Realm,
    pub user: User,
    pub roles: BTreeSet<String>,
    /// The token's user session (`Auth.getSession`).
    pub session_id: String,
    /// The names of the token's requested client scopes (`AuthenticationManager.getRequestedScopes` of the bearer
    /// token), what `required.scopes` of the account profile is matched against.
    pub scopes: Vec<String>,
    /// The token's `acr` claim and the `acr.loa.map` of the client it was issued for (`AcrUtils.getAcrLoaMap`), what
    /// removing a credential checks the authenticated level against.
    pub acr: Option<String>,
    pub loa_map: crate::oidc::acr::LoaMap,
    origin: Option<String>,
}

impl Auth<'_> {
    /// `Cors.add` with the token's allowed origins: the request's origin and credentials, first.
    pub fn cors(&self, mut r: Response) -> Response {
        if let Some(origin) = &self.origin {
            r.headers
                .insert(0, ("Access-Control-Allow-Credentials", "true".into()));
            r.headers
                .insert(0, ("Access-Control-Allow-Origin", origin.clone()));
        }
        r
    }

    /// An error answer of the resource, with CORS.
    pub fn error(&self, status: u16, body: &'static str) -> Response {
        self.cors(json_error(Some(self.realm), status, body))
    }

    /// A JSON entity, `@NoCache` adding `Cache-Control: no-cache`; `HEAD` keeps the headers but not the length.
    pub fn entity(&self, request: &Request, body: String, no_cache: bool) -> Response {
        let mut r = Response::new(200);
        if request.method != "HEAD" {
            r = r.header("content-length", body.len().to_string());
        }
        if no_cache {
            r = r.header("Cache-Control", "no-cache");
        }
        r = r.header("Content-Type", "application/json;charset=UTF-8");
        let r = security_headers(r, Some(self.realm), true);
        let r = if request.method == "HEAD" {
            r
        } else {
            r.body(body)
        };
        self.cors(r)
    }

    /// `Auth.requireOneOf`: 403 unless the token holds one of the `account` roles.
    pub fn require_one_of(&self, roles: &[&str]) -> Result<(), Response> {
        if roles.iter().any(|r| self.roles.contains(*r)) {
            Ok(())
        } else {
            Err(self.error(403, FORBIDDEN))
        }
    }
}

async fn serve(
    request: &Request,
    realm: &Realm,
    account: &Client,
    version: Option<&str>,
    path: &str,
) -> Result<Response, String> {
    let auth = match crate::stack::debug_boxed(|| authenticate(request, realm, account)).await? {
        Ok(auth) => auth,
        Err(r) => return Ok(r),
    };
    if version.is_some_and(|v| v != "v1alpha1") {
        return Ok(auth.error(404, VERSION_NOT_FOUND));
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    let get = matches!(request.method.as_str(), "GET" | "HEAD");
    if account_api_gated(path, request.method.as_str())
        && !crate::realm::features::enabled("account-api")
    {
        // `checkAccountApiEnabled()`: a plain `NotFoundException`, before the role checks.
        return Ok(auth.error(404, NOT_FOUND));
    }
    match path {
        "" if get => crate::stack::debug_boxed(|| profile::get(request, &auth)).await,
        "" if request.method == "POST" => {
            crate::stack::debug_boxed(|| profile::update(request, &auth)).await
        }
        "supportedLocales" if get => {
            let locales: Vec<Value> = realm
                .supported_locales()
                .into_iter()
                .map(Value::String)
                .collect();
            Ok(auth.entity(request, Value::Array(locales).to_string(), false))
        }
        "groups" if get => {
            if !auth.roles.contains(VIEW_GROUPS) {
                return Ok(auth.error(403, FORBIDDEN));
            }
            crate::stack::debug_boxed(|| groups(request, &auth)).await
        }
        "linked-accounts" => {
            // `@QueryParam` conversions come before the method: `Boolean.valueOf`, and an `Integer` that does not
            // parse is the 404 of the failed conversion.
            let (Ok(first), Ok(max)) = (
                linked::integer_param(request, "first"),
                linked::integer_param(request, "max"),
            ) else {
                return Ok(auth.error(404, NOT_FOUND));
            };
            if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
                return Ok(r);
            }
            // A sub-resource locator's class: a matched path with another method is a 405.
            if !get {
                return Ok(auth.error(405, METHOD_NOT_ALLOWED));
            }
            match crate::admin::realms::query_param(request, "linked").filter(|v| !v.is_empty()) {
                None => crate::stack::debug_boxed(|| linked_accounts(request, &auth)).await,
                Some(v) => {
                    crate::stack::debug_boxed(|| {
                        linked::list(request, &auth, v.eq_ignore_ascii_case("true"), first, max)
                    })
                    .await
                }
            }
        }
        _ if path.starts_with("linked-accounts/")
            && !path["linked-accounts/".len()..].is_empty() =>
        {
            let alias = &path["linked-accounts/".len()..];
            if alias.contains('/') {
                return Ok(auth.error(404, NOT_FOUND));
            }
            crate::stack::debug_boxed(|| linked::alias(request, &auth, alias)).await
        }
        "credentials" => {
            crate::stack::debug_boxed(|| credentials::handle(request, &auth, "")).await
        }
        _ if path.starts_with("credentials/") => {
            crate::stack::debug_boxed(|| {
                credentials::handle(request, &auth, &path["credentials/".len()..])
            })
            .await
        }
        "applications" => {
            crate::stack::debug_boxed(|| applications::handle(request, &auth, "")).await
        }
        _ if path.starts_with("applications/") => {
            crate::stack::debug_boxed(|| {
                applications::handle(request, &auth, &path["applications/".len()..])
            })
            .await
        }
        "organizations" => {
            crate::stack::debug_boxed(|| organizations::organizations(request, &auth, "")).await
        }
        _ if path.starts_with("organizations/") => {
            crate::stack::debug_boxed(|| {
                organizations::organizations(request, &auth, &path["organizations/".len()..])
            })
            .await
        }
        "resources" => {
            crate::stack::debug_boxed(|| organizations::resources(request, &auth, "")).await
        }
        _ if path.starts_with("resources/") => {
            crate::stack::debug_boxed(|| {
                organizations::resources(request, &auth, &path["resources/".len()..])
            })
            .await
        }
        "sessions" => crate::stack::debug_boxed(|| sessions::handle(request, &auth, "")).await,
        _ if path.starts_with("sessions/") => {
            crate::stack::debug_boxed(|| {
                sessions::handle(request, &auth, &path["sessions/".len()..])
            })
            .await
        }
        _ => Ok(auth.error(404, NOT_FOUND)),
    }
}

/// Whether `AccountRestService` reaches `checkAccountApiEnabled()` for `(path, method)`: the `sessions`,
/// `credentials`, `resources` and `organizations` locators whatever follows them, and the resource methods `GET
/// applications` and `GET`/`DELETE`/`POST`/`PUT applications/{clientId}/consent` (another method on those paths is
/// JAX-RS's 405 before any method runs). The profile, `supportedLocales`, `groups` and `linked-accounts` are never
/// gated (`AccountRestService.java:211-457`).
fn account_api_gated(path: &str, method: &str) -> bool {
    let first = path.split('/').next().unwrap_or("");
    match first {
        "sessions" | "credentials" | "resources" | "organizations" => true,
        "applications" => {
            if path == "applications" {
                return matches!(method, "GET" | "HEAD");
            }
            path.strip_prefix("applications/")
                .and_then(|r| r.strip_suffix("/consent"))
                .is_some_and(|c| !c.is_empty() && !c.contains('/'))
                && matches!(method, "GET" | "HEAD" | "DELETE" | "POST" | "PUT")
        }
        _ => false,
    }
}

/// `AppAuthManager.extractAuthorizationHeaderTokenOrReturnNull`: a `Bearer` (any case) or `DPoP` scheme and a token;
/// the scheme is `DPoP` as the `bool`.
fn bearer(request: &Request) -> Option<(bool, &str)> {
    let header = request.header("Authorization")?;
    let mut parts = header.split_whitespace();
    let (Some(scheme), Some(token), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    if scheme.eq_ignore_ascii_case("bearer") {
        Some((false, token))
    } else {
        (scheme == "DPoP").then_some((true, token))
    }
}

/// `AccountLoader.getAccountRestService` up to the `AccountRestService`: the bearer token (`verifyIdentityToken`: the
/// signature, issuer, type, activity, client, revocation, user session and user), the audience, CORS, and the
/// service-account refusal. `Ok(Err)` is the answer for a refused request.
async fn authenticate<'a>(
    request: &Request,
    realm: &'a Realm,
    account: &Client,
) -> Result<Result<Auth<'a>, Response>, String> {
    let unauthorized = || json_error(Some(realm), 401, UNAUTHORIZED);
    let Some((dpop_scheme, encoded)) = bearer(request) else {
        return Ok(Err(unauthorized()));
    };
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    let Some(token) = verify::decode_by_kid(realm, encoded) else {
        return Ok(Err(unauthorized()));
    };
    let typ_ok = token
        .typ()
        .is_some_and(|t| t.eq_ignore_ascii_case("Bearer") || t.eq_ignore_ascii_case("DPoP"));
    if token.text("iss") != Some(verify::realm_url(request, realm).as_str())
        || !typ_ok
        || !token.is_active(now)
        || verify::is_revoked(token.jti(), now)
    {
        return Ok(Err(unauthorized()));
    }
    match crate::oidc::dpop::check_scheme(request, realm, dpop_scheme, encoded, &token.claims) {
        Ok(()) => {}
        Err(crate::oidc::dpop::Refusal::Invalid(_)) => return Ok(Err(unauthorized())),
        Err(crate::oidc::dpop::Refusal::Uncaught(e)) => return Err(e),
    }
    let Some(client) = token
        .text("azp")
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        return Ok(Err(unauthorized()));
    };
    let stored = match crate::stack::debug_boxed(|| {
        verify::find_valid_session_or_invalid(
            realm,
            &token,
            client,
            verify::access_lookup(&token),
            now_ms,
        )
    })
    .await?
    {
        Ok(s) => s,
        Err(invalid) => {
            let mut response = unauthorized();
            // `invalidUserSessionCallback`: the nested session's `backchannelLogout` first expires the identity
            // cookies when the request's identity cookie names this session (`expireUserSessionCookie`; scenario
            // `bearer_invalid_session_identity_cookie`).
            if let Some(s) = &invalid.session {
                if crate::oidc::identity::cookie_names_session(request, realm, s) {
                    let mut nested = crate::oidc::cookies::Cookies::new(request, realm);
                    nested.expire(crate::oidc::identity::IDENTITY);
                    nested.expire(crate::oidc::identity::SESSION);
                    prepend_cookies(&mut response, nested.into_headers());
                }
                crate::stack::debug_boxed(|| {
                    crate::oidc::identity::invalid_user_session_callback(request, realm, s, now)
                })
                .await?;
            }
            return Ok(Err(response));
        }
    };
    // `isClientValid`, after the session (`verifyIdentityToken`).
    if !client.enabled || token.iat() < verify::client_not_before(realm, client) {
        return Ok(Err(unauthorized()));
    }
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&stored.user_id)).await? else {
        return Ok(Err(unauthorized()));
    };
    if !crate::stack::debug_boxed(|| verify::user_enabled(realm, &user)).await?
        || token.iat() < user.not_before
    {
        return Ok(Err(unauthorized()));
    }
    // `verifyIdentityToken` set the context's user session and client: `DefaultKeycloakContext.trace` on
    // `AccountLoader.getAccountService`'s span.
    crate::tracing_provider::trace_attribute_at(
        "AccountLoader",
        crate::tracing_provider::attributes::SESSION_ID,
        &stored.id,
    );
    crate::tracing_provider::trace_attribute_at(
        "AccountLoader",
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );

    let strings = |v: Option<&Value>| -> Vec<String> {
        match v {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|a| a.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut aud = strings(token.claims.get("aud"));
    let account_roles = |claims: &Value| -> Option<BTreeSet<String>> {
        claims
            .get("resource_access")?
            .get(ACCOUNT_CLIENT)
            .map(|access| strings(access.get("roles")).into_iter().collect())
    };
    let mut roles = account_roles(&token.claims);
    let mut origins = strings(token.claims.get("allowed-origins"));
    // `Auth.getToken()` is the transformed token when there is one: its `acr` is the level a credential removal checks.
    let mut acr = token.text("acr").map(str::to_owned);
    if aud.is_empty() || roles.is_none() {
        // `AccessTokenIntrospectionProvider.transformAccessToken`: the basic claims, then the introspection mappers
        // of the token's client session (the token unchanged without one).
        if stored.client.is_some() {
            let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user)).await?;
            let mut ctx = Context::new(realm, client, &user, &role_ids, token.text("scope"), "rt");
            ctx.user_session_notes = stored.note_strings();
            if let Some(c) = &stored.client {
                ctx.client_session_notes = c.note_strings();
            }
            let mut claims = Claims {
                aud: aud.clone(),
                ..Claims::default()
            };
            if let Err(failure) = tokens::apply_mappers(&ctx, &mut claims, Target::Introspection) {
                return Err(failure.text().into());
            }
            aud = claims.aud;
            roles = claims
                .resource_access
                .as_ref()
                .and_then(|ra| ra.get(ACCOUNT_CLIENT).cloned());
            origins = claims.allowed_origins.unwrap_or_default();
            acr = claims.acr;
        }
    }
    if !aud.iter().any(|a| *a == account.client_id) {
        return Ok(Err(unauthorized()));
    }
    let origin = request
        .header("Origin")
        .filter(|o| origins.iter().any(|a| a == "*" || a == o))
        .map(str::to_owned);
    let scopes =
        crate::user_profile::form::requested_scope_names(realm, client, token.text("scope"));
    let auth = Auth {
        realm,
        user,
        roles: roles.unwrap_or_default(),
        session_id: stored.id.clone(),
        scopes,
        acr,
        loa_map: crate::oidc::acr::loa_map(client, realm),
        origin,
    };
    if auth.user.service_account_client_link.is_some() {
        return Ok(Err(auth.error(401, UNAUTHORIZED)));
    }
    Ok(Ok(auth))
}

/// `GET groups` (`briefRepresentation`, default `true`): the user's groups, as `ModelToRepresentation` writes them.
async fn groups(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    let brief = crate::admin::realms::query_param(request, "briefRepresentation")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let mut items = Vec::new();
    for g in &auth.user.groups {
        let Some(data) =
            crate::stack::debug_boxed(|| crate::admin::groups::load_group(auth.realm, &g.id))
                .await?
        else {
            continue;
        };
        items.push(
            crate::stack::debug_boxed(|| {
                crate::admin::groups::representation(auth.realm, &data, !brief)
            })
            .await?,
        );
    }
    Ok(auth.entity(request, format!("[{}]", items.join(",")), true))
}

/// The display names of the social identity provider factories (`SocialIdentityProviderFactory.getName`).
fn social_name(provider_id: &str) -> Option<&'static str> {
    Some(match provider_id {
        "google" => "Google",
        "github" => "GitHub",
        "facebook" => "Facebook",
        "microsoft" => "Microsoft",
        "linkedin-openid-connect" => "LinkedIn",
        "twitter" => "Twitter",
        "stackoverflow" => "StackOverflow",
        "gitlab" => "GitLab",
        "bitbucket" => "BitBucket",
        "paypal" => "PayPal",
        "openshift-v4" => "Openshift v4",
        "instagram" => "Instagram",
        _ => return None,
    })
}

/// `LinkedAccountRepresentation`, in Jackson's order, nulls left out.
struct LinkedAccount {
    connected: bool,
    social: bool,
    alias: String,
    display_name: String,
    linked_username: Option<String>,
    gui_order: Option<String>,
}

impl LinkedAccount {
    fn json(&self) -> String {
        let text = |s: &str| Value::String(s.to_owned()).to_string();
        // `guiOrder` has no getter Jackson writes; `isSocial` comes last.
        let mut parts = vec![
            format!("\"connected\":{}", self.connected),
            format!("\"providerAlias\":{}", text(&self.alias)),
            format!("\"providerName\":{}", text(&self.alias)),
            format!("\"displayName\":{}", text(&self.display_name)),
        ];
        if let Some(u) = &self.linked_username {
            parts.push(format!("\"linkedUsername\":{}", text(u)));
        }
        parts.push(format!("\"social\":{}", self.social));
        format!("{{{}}}", parts.join(","))
    }
}

/// `GET linked-accounts` without `linked` (`getLinkedAccounts`, the deprecated listing the account console and
/// upstream's `SpiffeConfigTest` read): every enabled user-authentication identity provider, hidden by its
/// `showInAccountConsole` and, unlinked, when it belongs to an organization; sorted by `guiOrder`.
/// `linked=true|false` is `linked::list`.
async fn linked_accounts(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    let rows = store::backend()
        .select("federated_identity", &[("user_id", json!(auth.user.id))])
        .await?;
    let linked = |alias: &str| -> Option<Option<String>> {
        rows.iter()
            .find(|r| r.str("identity_provider") == alias)
            .map(|r| r.opt("federated_username").map(str::to_owned))
    };
    let mut accounts = Vec::new();
    for idp in auth.realm.identity_providers.iter().filter(|i| i.enabled) {
        let types = crate::realm::idps::types(&idp.provider_id);
        let social = social_name(&idp.provider_id).is_some()
            && crate::realm::idps::known_provider(&idp.provider_id);
        if !(social || types.contains(&"USER_AUTHENTICATION")) {
            continue;
        }
        let Some(alias) = idp.alias.clone() else {
            continue;
        };
        let identity = linked(&alias);
        if identity.is_none() && idp.organization_id.is_some() {
            continue;
        }
        let hide = match idp.config("showInAccountConsole").unwrap_or("ALWAYS") {
            "ALWAYS" => false,
            "WHEN_LINKED" => identity.is_none(),
            "NEVER" => true,
            // `IdentityProviderShowInAccountConsole.valueOf` throws.
            other => {
                return Err(format!(
                    "java.lang.IllegalArgumentException: No enum constant org.keycloak.models.IdentityProviderShowInAccountConsole.{other}"
                ));
            }
        };
        if hide {
            continue;
        }
        let display_name = idp
            .display_name
            .clone()
            .filter(|d| !d.is_empty())
            .or_else(|| social_name(&idp.provider_id).map(str::to_owned))
            .unwrap_or_else(|| alias.clone());
        accounts.push(LinkedAccount {
            connected: identity.is_some(),
            social,
            alias,
            display_name,
            linked_username: identity.flatten(),
            gui_order: idp.config("guiOrder").map(str::to_owned),
        });
    }
    // `LinkedAccountRepresentation.compareTo`: by `guiOrder` as an integer, those without one last.
    let mut keyed = Vec::with_capacity(accounts.len());
    for a in accounts {
        let key = match &a.gui_order {
            None => None,
            Some(g) => Some(g.trim().parse::<i32>().map_err(|_| {
                format!("java.lang.NumberFormatException: For input string: \"{g}\"")
            })?),
        };
        keyed.push((key, a));
    }
    keyed.sort_by(|(a, _), (b, _)| match (a, b) {
        (None, _) => std::cmp::Ordering::Greater,
        (_, None) => std::cmp::Ordering::Less,
        (Some(a), Some(b)) => a.cmp(b),
    });
    let items: Vec<String> = keyed.iter().map(|(_, a)| a.json()).collect();
    Ok(auth.entity(request, format!("[{}]", items.join(",")), false))
}
