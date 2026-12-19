//! `AdminRoot` entry points and `AdminRoot.getAdminConsole` (`/admin/{realm}/console`):
//!
//! - `masterRealmAdminConsoleRedirect` (`/admin`, `/admin/index.html`): 302 to the master console at the ADMIN URL
//!   when `shouldRedirect` allows it, 404 otherwise;
//! - `AdminConsole.getMainPage`: the console landing page, the admin theme's `index.ftl` (the `keycloak.v2` theme of
//!   the admin-ui JAR, `crate::theme`) with the Vite manifest's entry chunk, its trailing-slash and `index.html`
//!   redirects;
//! - `whoami` (`AdminConsole.whoAmI`, `whoAmIPreFlight`) with the locale of `DefaultLocaleSelectorProvider`;
//! - `messages.json` (`AdminConsole.getMessages`, [`messages`]).

use std::collections::{HashSet, VecDeque};

use super::auth::{self, AdminAuth, Failure};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, UNAUTHORIZED, error};
use crate::hostname::{self, UrlType};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::http::{html_security_headers, percent_decode};
use crate::realm::model::Client;
use crate::realm::{self, Realm};
use crate::users::User;

/// `AdminConsole.getMessages`.
#[path = "console_messages.rs"]
mod messages;

/// `Constants.ADMIN_CONSOLE_CLIENT_ID`.
const ADMIN_CONSOLE_CLIENT_ID: &str = "security-admin-console";
/// `Constants.SECURITY_ADMIN_CONSOLE_ATTR`.
const SECURITY_ADMIN_CONSOLE_ATTR: &str = "security.admin.console";

/// The answer for `/admin`, `/admin/index.html` and `/admin/{realm}/console[/...]` paths keyclaw serves, or
/// `None` for other paths (`/admin/realms`, `/admin/serverinfo` and the console's other paths stay with their own
/// resources).
pub async fn handle(request: &Request) -> Option<Response> {
    let path = request.path();
    if matches!(path, "/admin" | "/admin/" | "/admin/index.html") {
        return Some(admin_root(request));
    }
    let rest = path.strip_prefix("/admin/")?;
    let (name, tail) = rest.split_once('/')?;
    if matches!(name, "realms" | "serverinfo") {
        return None;
    }
    // JAX-RS matches a trailing slash.
    let trimmed = tail.strip_suffix('/').unwrap_or(tail);
    if !matches!(
        trimmed,
        "console/whoami" | "console" | "console/index.html" | "console/messages.json"
    ) {
        return None;
    }
    // `AdminRoot.resolveRealmAndUpdateSession`, before any method of the console resource is chosen.
    let Some(target) = realm::realm(&percent_decode(name)) else {
        return Some(error(
            None,
            404,
            r#"{"error":"Realm not found.  Did you type in a bad URL?"}"#,
        ));
    };
    // `session.getContext().setRealm(realm)` (`AdminRoot.java:149`).
    crate::logging::mdc_request_put("realmName", Some(&target.name));
    let head = request.method == "HEAD";
    Some(match (trimmed, request.method.as_str()) {
        // `whoAmIPreFlight`: `AdminCorsPreflightService.preflight()`.
        ("console/whoami", "OPTIONS") => super::preflight_in(request, Some(&target)),
        ("console/whoami", "GET" | "HEAD") => {
            let r = who_am_i(request, &target).await;
            if head { without_length(r) } else { r }
        }
        ("console", "GET" | "HEAD") => {
            let r = main_page(request, &target);
            if head { without_length(r) } else { r }
        }
        ("console/messages.json", "GET" | "HEAD") => {
            let lang = super::realms::query_param(request, "lang");
            let body = messages::messages_json(&admin_theme(&target), &target, lang.as_deref());
            let r = super::entity_with(Some(&target), body, false);
            if head { without_length(r) } else { r }
        }
        // No `OPTIONS` resource method and no CORS preflight resource match it.
        ("console/messages.json", "OPTIONS") => error(Some(&target), 404, NOT_FOUND),
        // `getIndexHtmlRedirect`: the request URI with `../` appended to its path.
        ("console/index.html", "GET" | "HEAD") => {
            let location = request_uri_with_path(request, "../");
            bare(
                request,
                302,
                Some(&target),
                vec![("Location", location)],
                head,
            )
        }
        _ => error(Some(&target), 405, METHOD_NOT_ALLOWED),
    })
}

/// `AdminRoot.masterRealmAdminConsoleRedirect` (and `masterRealmAdminConsoleRedirectHtml`, the same with the
/// console enabled).
fn admin_root(request: &Request) -> Response {
    let head = match request.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        // RESTEasy's preflight handling of the resource fails on it.
        "OPTIONS" => return bare(request, 500, None, Vec::new(), false),
        _ => {
            return Response::new(405)
                .header("content-length", METHOD_NOT_ALLOWED.len().to_string())
                .header("Content-Type", "application/json")
                .body(METHOD_NOT_ALLOWED);
        }
    };
    if !should_redirect(request) {
        return bare(request, 404, None, Vec::new(), head);
    }
    let location = format!(
        "{}/admin/{}/console/",
        hostname::base_url(request, None, UrlType::Admin),
        crate::realm::http::path_segment(realm::seed::ADMIN_REALM)
    );
    bare(request, 302, None, vec![("Location", location)], head)
}

/// `AdminRoot.shouldRedirect`: the admin URL is the frontend URL, or the request is made at the admin URL or from
/// the local host (`WelcomeResource.isLocal`).
fn should_redirect(request: &Request) -> bool {
    let base = |ty| {
        hostname::try_base_uri(request, None, ty)
            .unwrap_or_else(|_| format!("{}/", hostname::base_url(request, None, ty)))
    };
    let admin = base(UrlType::Admin);
    if admin == base(UrlType::Frontend) {
        return true;
    }
    let request_url = format!("{}{}", hostname::request_origin(request), request.target);
    request_url.starts_with(&admin) || crate::welcome::is_local(request)
}

/// The request URI (`getRequestUriBuilder()`) with `path` appended to its path (`UriBuilder.path`), query kept.
fn request_uri_with_path(request: &Request, path: &str) -> String {
    let (p, query) = match request.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (request.target.as_str(), None),
    };
    let joined = if p.ends_with('/') && path.starts_with('/') {
        format!("{p}{}", &path[1..])
    } else if p.ends_with('/') || path.starts_with('/') {
        format!("{p}{path}")
    } else {
        format!("{p}/{path}")
    };
    let mut url = format!("{}{joined}", hostname::request_origin(request));
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    url
}

/// An answer without entity: `extra` and the security headers the request's media type chooses
/// ([`super::security_headers_by_media_type`]) sorted by name, then `content-length: 0` (left off for HEAD).
fn bare(
    request: &Request,
    status: u16,
    realm: Option<&Realm>,
    extra: Vec<(&'static str, String)>,
    head: bool,
) -> Response {
    let mut headers =
        super::security_headers_by_media_type(Response::new(status), request, realm).headers;
    headers.extend(extra);
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(status);
    r.headers = headers;
    if head {
        r
    } else {
        r.header("content-length", "0")
    }
}

/// `session.theme().getTheme(Theme.Type.ADMIN)` with the console's realm in the context: the realm's admin theme or
/// the default one.
fn admin_theme(target: &Realm) -> crate::theme::Theme {
    let theme_name = target
        .column_str("admin_theme")
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| crate::theme::default_theme_name(crate::theme::ThemeType::Admin));
    crate::theme::theme(&theme_name, crate::theme::ThemeType::Admin)
}

/// `AdminConsole.getMainPage`.
fn main_page(request: &Request, target: &Realm) -> Response {
    // Redirect to a URL with a trailing slash (`@NoCache`).
    if !request.path().ends_with('/') {
        let location = request_uri_with_path(request, "/");
        return bare(
            request,
            302,
            Some(target),
            vec![
                ("Cache-Control", "no-cache".to_owned()),
                ("Location", location),
            ],
            false,
        );
    }
    let bases = hostname::try_base_uri(request, Some(target), UrlType::Frontend).and_then(|s| {
        hostname::try_base_uri(request, Some(target), UrlType::Admin).map(|a| (s, a))
    });
    let (server_base_uri, admin_base_uri) = match bases {
        Ok(b) => b,
        Err(e) => {
            super::log_uncaught(&e.exception());
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let server_base_url = server_base_uri.trim_end_matches('/').to_owned();
    let admin_base_url = admin_base_uri.trim_end_matches('/').to_owned();
    let admin_path = percent_decode(uri_path(&admin_base_url));
    let theme = admin_theme(target);
    let theme_root = format!(
        "{admin_path}/resources/{}",
        crate::theme::resources_version()
    );
    let origin = hostname::request_origin(request);
    let secure_context = crate::java::uri::parse(&origin).is_ok_and(|u| {
        crate::oidc::cookies::secure_context(
            request,
            u.scheme.as_deref().unwrap_or(""),
            u.host.as_deref(),
        )
    });
    let dark_mode = theme.property("darkMode") == Some("true")
        && target
            .attribute("darkMode")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));

    use freemarker::model::{BooleanValue, SimpleHash, SimpleScalar, SimpleSequence};
    let str_model = |s: &str| SimpleScalar::model(s.to_owned());
    let data = SimpleHash::new();
    data.put("isSecureContext", BooleanValue::model(secure_context));
    data.put("serverBaseUrl", str_model(&server_base_url));
    data.put("adminBaseUrl", str_model(&admin_base_url));
    data.put("authServerUrl", str_model(&server_base_url));
    data.put("authUrl", str_model(&admin_base_url));
    data.put(
        "consoleBaseUrl",
        str_model(&format!("{admin_path}/admin/{}/console/", target.name)),
    );
    data.put(
        "resourceUrl",
        str_model(&format!("{theme_root}/admin/{}", theme.name())),
    );
    data.put(
        "resourceCommonUrl",
        str_model(&format!("{theme_root}/common/keycloak")),
    );
    data.put("masterRealm", str_model(realm::seed::ADMIN_REALM));
    data.put(
        "resourceVersion",
        str_model(&crate::theme::resources_version()),
    );
    data.put("loginRealm", str_model(&target.name));
    data.put("clientId", str_model(ADMIN_CONSOLE_CLIENT_ID));
    data.put("properties", crate::theme::properties_model(&theme));
    data.put("darkMode", BooleanValue::model(dark_mode));
    // `ViteManifest.getEntryChunk()`: the first chunk marked `isEntry`.
    if let Some(manifest) = theme
        .resource(".vite/manifest.json")
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        && let Some(entry) = manifest
            .as_object()
            .and_then(|m| m.values().find(|c| c["isEntry"].as_bool() == Some(true)))
    {
        let list = |key: &str| {
            SimpleSequence::model(
                entry[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str())
                    .map(|v| Some(str_model(v)))
                    .collect(),
            )
        };
        data.put("entryStyles", list("css"));
        if let Some(file) = entry["file"].as_str() {
            data.put("entryScript", str_model(file));
        }
        data.put("entryImports", list("imports"));
    }
    let html = match crate::theme::process_template(&theme, "index.ftl", data) {
        Ok(html) => html,
        Err(e) => {
            super::log_uncaught(&format!(
                "org.keycloak.theme.FreeMarkerException: Failed to process template index.ftl <- {}: {}",
                e.class, e.message
            ));
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let mut headers = html_security_headers(Response::new(200), Some(target)).headers;
    // Allow iframes from the server when the console runs at another URL.
    if admin_base_uri != server_base_uri {
        let origin = uri_origin(&server_base_uri);
        for (name, value) in headers.iter_mut() {
            if *name == "Content-Security-Policy" {
                *value = add_frame_src(value, &origin);
            }
        }
    }
    headers.push(("Cache-Control", "no-cache".to_owned()));
    headers.push(("Content-Language", "en".to_owned()));
    headers.push(("Content-Type", "text/html; charset=utf-8".to_owned()));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(200).header("content-length", html.len().to_string());
    r.headers.extend(headers);
    // A template page goes through RESTEasy's output stream: Vert.x computes the length.
    r.body(html).length_by_vertx()
}

/// The path of an absolute URL (`scheme://authority/path`), raw.
fn uri_path(url: &str) -> &str {
    let after = url.split_once("://").map_or(url, |(_, a)| a);
    let path = after.find('/').map_or("", |i| &after[i..]);
    path.split(['?', '#']).next().unwrap_or("")
}

/// `UriUtils.getOrigin(uri)`: `scheme://host[:port]`.
fn uri_origin(url: &str) -> String {
    let Some((scheme, after)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}://{host_port}")
}

/// `ContentSecurityPolicyBuilder.create(value).addFrameSrc(source).build()`.
fn add_frame_src(value: &str, source: &str) -> String {
    let mut directives: Vec<(String, String)> = Vec::new();
    let mut add = |name: &str, v: &str| {
        if let Some(d) = directives.iter_mut().find(|(n, _)| n == name) {
            d.1 = if d.1.is_empty() {
                v.to_owned()
            } else {
                format!("{} {v}", d.1)
            };
        } else {
            directives.push((name.to_owned(), v.to_owned()));
        }
    };
    for directive in value.split(';') {
        let directive = directive.trim();
        match directive.find(' ') {
            Some(i) if i > 0 => add(&directive[..i], directive[i + 1..].trim()),
            _ if !directive.is_empty() => add(directive, ""),
            _ => {}
        }
    }
    add("frame-src", source);
    let mut out = String::new();
    for (name, v) in &directives {
        out.push_str(name);
        if !v.is_empty() {
            out.push(' ');
            out.push_str(v);
        }
        out.push_str("; ");
    }
    out.pop();
    out
}

/// A HEAD answer: Vert.x leaves the length off.
fn without_length(mut r: Response) -> Response {
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    r
}

fn forbidden(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        403,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// `AppAuthManager.BearerTokenAuthenticator` with `setRealm(realm)`: `verifyIdentityToken` against the console's realm,
/// so a token of any other realm (or none) is not authenticated.
async fn authenticate(request: &Request, target: &Realm) -> Result<AdminAuth, Response> {
    let unauthorized = || error(Some(target), 401, UNAUTHORIZED);
    // The realm URL check refuses a token without issuer (the admin API's `authenticateRealmAdminRequest` trips over it
    // instead), so look before handing it on.
    let has_issuer = request
        .header("Authorization")
        .and_then(|h| h.split_whitespace().nth(1))
        .and_then(|t| t.split('.').nth(1))
        .and_then(crate::crypto::b64url_decode)
        .and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok())
        .is_some_and(|p| p["iss"].is_string());
    if !has_issuer {
        return Err(unauthorized());
    }
    match auth::authenticate(request).await {
        Ok(auth) if auth.realm.id == target.id => Ok(auth),
        Ok(_) => Err(unauthorized()),
        Err(Failure::Unauthorized(cookies)) => Err(super::unauthorized(Some(target), cookies)),
        Err(Failure::ServerError) => Err(error(Some(target), 500, SERVER_ERROR)),
    }
}

/// `AdminConsole.whoAmI`.
async fn who_am_i(request: &Request, target: &Realm) -> Response {
    let auth = match authenticate(request, target).await {
        Ok(auth) => auth,
        Err(r) => return r,
    };
    let issued_for = auth.token["azp"].as_str();
    if issued_for != Some(ADMIN_CONSOLE_CLIENT_ID) {
        let Some(issued_for) = issued_for else {
            return forbidden(target, "No azp claim in the token");
        };
        let console = target.client_by_client_id(issued_for).is_some_and(|c| {
            c.attribute(SECURITY_ADMIN_CONSOLE_ATTR)
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        });
        if !console {
            return forbidden(
                target,
                &format!(
                    "Token issued for an application that is not the admin console: {issued_for}"
                ),
            );
        }
    }
    let user = &auth.user;
    let held = match held_role_ids(target, user).await {
        Ok(held) => held,
        Err(e) => {
            super::log_uncaught(&e);
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let mut create_realm = false;
    let (access_realm, roles) = if target.name == realm::seed::ADMIN_REALM {
        if let Some(role) = target
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == "create-realm")
        {
            create_realm = held.contains(role.id.as_str());
        }
        // `addMasterRealmAccess`: the current realm's master admin client, a client of this (master) realm.
        let current = super::realms::query_param(request, "currentRealm")
            .unwrap_or_else(|| target.name.clone());
        let Some(current) = realm::realm(&current) else {
            return error(Some(target), 404, r#"{"error":"Realm not found"}"#);
        };
        let client = current
            .column_str("master_admin_client")
            .and_then(|id| target.client_by_id(id));
        (
            current.name.clone(),
            client_roles_held(target, client, &held),
        )
    } else {
        // `addRealmAccess`: the realm's own `realm-management` client.
        let client = target.client_by_client_id("realm-management");
        (
            target.name.clone(),
            client_roles_held(target, client, &held),
        )
    };
    if roles.is_empty() {
        return forbidden(target, "No realm access");
    }
    let locale = resolve_locale(target, user, request);
    let temporary = user
        .first_attribute("is_temporary_admin")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let roles: Vec<String> = roles.iter().map(|r| json_string(r)).collect();
    let body = format!(
        r#"{{"userId":{},"realm":{},"displayName":{},"locale":{},"temporary":{temporary},"createRealm":{create_realm},"realm_access":{{{}:[{}]}}}}"#,
        json_string(&user.id),
        json_string(&target.name),
        json_string(&display_name(user)),
        json_string(&locale),
        json_string(&access_realm),
        roles.join(","),
    );
    super::cors(super::entity(Some(target), body), request, &auth, false)
}

/// The ids of every role `user.hasRole` answers true for: the user's role mappings and its groups' (with their
/// parents'), composites expanded.
async fn held_role_ids(realm: &Realm, user: &User) -> Result<HashSet<String>, String> {
    let mut direct = user.role_ids.clone();
    for g in &user.groups {
        direct.extend(crate::users::group_role_ids_with_parents(g).await?);
    }
    let mut held: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = direct.into_iter().collect();
    while let Some(id) = queue.pop_front() {
        if !held.insert(id.clone()) {
            continue;
        }
        if let Some(role) = realm.roles.get(&id) {
            queue.extend(role.composites.iter().cloned());
        }
    }
    Ok(held)
}

/// `getRealmAdminAccess`: the names of the client's roles the user holds (a `HashSet`; the collection-order rule leaves its order out of
/// the contract, so they are written by name).
fn client_roles_held(
    realm: &Realm,
    client: Option<&Client>,
    held: &HashSet<String>,
) -> Vec<String> {
    let Some(client) = client else {
        return Vec::new();
    };
    let mut names: Vec<String> = realm
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()) && held.contains(&r.id))
        .map(|r| r.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The first and last name when either is not blank (`firstName` as is, then ` lastName` when there is one), the
/// username otherwise.
fn display_name(user: &User) -> String {
    let blank = |s: &Option<String>| s.as_deref().is_none_or(|v| v.trim().is_empty());
    if blank(&user.first_name) && blank(&user.last_name) {
        return user.username.clone();
    }
    match (&user.first_name, &user.last_name) {
        (Some(first), Some(last)) => format!("{first} {last}"),
        (Some(first), None) => first.clone(),
        (None, Some(last)) => last.clone(),
        (None, None) => user.username.clone(),
    }
}

/// `DefaultLocaleSelectorProvider.resolveLocale(realm, user)` without an authentication session, as a language tag:
/// `en` when internationalization is off; else the user's `locale` attribute, the `KEYCLOAK_LOCALE` cookie, then
/// `Accept-Language`, each only when it matches a supported locale; then the realm's default locale; `en`.
pub fn resolve_locale(realm: &Realm, user: &User, request: &Request) -> String {
    if !realm.column_bool("internationalization_enabled") {
        return "en".to_owned();
    }
    let supported: Vec<Locale> = realm
        .supported_locales()
        .iter()
        .map(|l| Locale::parse(l))
        .collect();
    let found = user
        .first_attribute("locale")
        .and_then(|l| best_match(&supported, &l))
        .or_else(|| cookie(request, "KEYCLOAK_LOCALE").and_then(|l| best_match(&supported, &l)))
        .or_else(|| {
            acceptable_languages(request.header("Accept-Language")?)
                .iter()
                .find_map(|l| best_match(&supported, &Locale::parse(l).tag()))
        });
    if let Some(locale) = found {
        return locale.tag();
    }
    match realm.default_locale() {
        Some(default) => Locale::parse(default).tag(),
        None => "en".to_owned(),
    }
}

/// The first `name` cookie of the request's `Cookie` header.
fn cookie(request: &Request, name: &str) -> Option<String> {
    request.cookie_header()?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned())
    })
}

/// `HttpHeaders.getAcceptableLanguages`: the ranges by descending quality (stable), quality 0 left out.
fn acceptable_languages(header: &str) -> Vec<String> {
    let mut ranges: Vec<(f32, String)> = header
        .split(',')
        .filter_map(|item| {
            let mut parts = item.split(';');
            let tag = parts.next()?.trim();
            if tag.is_empty() {
                return None;
            }
            let q = parts
                .filter_map(|p| {
                    p.trim()
                        .strip_prefix("q=")
                        .or_else(|| p.trim().strip_prefix("Q="))
                })
                .find_map(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            (q > 0.0).then(|| (q, tag.to_owned()))
        })
        .collect();
    ranges.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    ranges.into_iter().map(|(_, t)| t).collect()
}

/// The parts of a `java.util.Locale` the locale selector compares.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Locale {
    language: String,
    script: String,
    country: String,
    variant: String,
}

impl Locale {
    /// `Locale.forLanguageTag`: well-formed subtags up to the first ill-formed one (language, script, region,
    /// variants); an ill-formed language leaves the empty locale.
    pub fn parse(tag: &str) -> Locale {
        let mut locale = Locale::default();
        let alpha = |s: &str| s.bytes().all(|b| b.is_ascii_alphabetic());
        let mut subtags = tag.split('-').peekable();
        match subtags.next() {
            Some(l) if (2..=8).contains(&l.len()) && alpha(l) => {
                locale.language = l.to_ascii_lowercase()
            }
            _ => return locale,
        }
        if let Some(s) = subtags.peek()
            && s.len() == 4
            && alpha(s)
        {
            let s = s.to_ascii_lowercase();
            locale.script = s[..1].to_ascii_uppercase() + &s[1..];
            subtags.next();
        }
        if let Some(r) = subtags.peek()
            && ((r.len() == 2 && alpha(r))
                || (r.len() == 3 && r.bytes().all(|b| b.is_ascii_digit())))
        {
            locale.country = r.to_ascii_uppercase();
            subtags.next();
        }
        let mut variants = Vec::new();
        for v in subtags {
            let alnum = v.bytes().all(|b| b.is_ascii_alphanumeric());
            let ok = alnum
                && ((5..=8).contains(&v.len())
                    || (v.len() == 4 && v.as_bytes()[0].is_ascii_digit()));
            if !ok {
                break;
            }
            variants.push(v.to_owned());
        }
        locale.variant = variants.join("_");
        locale
    }

    /// `Locale.toLanguageTag`.
    pub fn tag(&self) -> String {
        let mut parts = vec![if self.language.is_empty() {
            "und".to_owned()
        } else {
            self.language.clone()
        }];
        for p in [&self.script, &self.country] {
            if !p.is_empty() {
                parts.push(p.clone());
            }
        }
        if !self.variant.is_empty() {
            parts.extend(self.variant.split('_').map(str::to_owned));
        }
        parts.join("-")
    }
}

/// `DefaultLocaleSelectorProvider.findBestMatchingLocale`: for the first of `tags` any supported locale matches, the
/// best matching one.
pub fn find_best_matching(supported: &[Locale], tags: &[&str]) -> Option<Locale> {
    tags.iter().find_map(|tag| {
        let search = Locale::parse(tag);
        let mut result: Option<&Locale> = None;
        for candidate in supported {
            if matches(&search, candidate) && result.is_none_or(|r| better(candidate, r, &search)) {
                result = Some(candidate);
            }
        }
        result.cloned()
    })
}

/// `findLocale(realm, locale)`.
fn best_match(supported: &[Locale], tag: &str) -> Option<Locale> {
    find_best_matching(supported, &[tag])
}

/// `doesLocaleMatch`.
fn matches(candidate: &Locale, supported: &Locale) -> bool {
    candidate.language == supported.language
        && ((candidate.country.is_empty() ^ supported.country.is_empty())
            || candidate.country == supported.country)
}

/// `doesFirstLocaleBetterMatchThanSecondLocale`.
fn better(first: &Locale, second: &Locale, search: &Locale) -> bool {
    if first.language == search.language && second.language != search.language {
        return true;
    }
    if first.country == search.country && second.country != search.country {
        return true;
    }
    first.variant == search.variant && second.variant != search.variant
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supported(tags: &[&str]) -> Vec<Locale> {
        tags.iter().map(|t| Locale::parse(t)).collect()
    }

    #[test]
    fn language_tags_round_trip_as_java_writes_them() {
        assert_eq!(Locale::parse("zh-CN").tag(), "zh-CN");
        assert_eq!(Locale::parse("ZH-cn").tag(), "zh-CN");
        assert_eq!(Locale::parse("sr-latn-rs").tag(), "sr-Latn-RS");
        assert_eq!(Locale::parse("en_US").tag(), "und");
        assert_eq!(Locale::parse("de-x-foo").tag(), "de");
        assert_eq!(Locale::parse("*").tag(), "und");
    }

    // A port of `DefaultLocaleSelectorProviderTest`
    // (upstream/keycloak/services/src/test/java/org/keycloak/locale/DefaultLocaleSelectorProviderTest.java).
    fn find(supported_tags: &[&str], tags: &[&str]) -> Option<String> {
        find_best_matching(&supported(supported_tags), tags).map(|l| l.tag())
    }

    #[test]
    fn find_best_matching_locale_returns_exact_locale_in_case_of_exact_match() {
        let all = ["de-CH-1996", "de-CH", "de"];
        assert_eq!(find(&["fr", "de"], &all).as_deref(), Some("de"));
        assert_eq!(find(&["fr", "de-CH"], &all).as_deref(), Some("de-CH"));
        assert_eq!(
            find(&["fr", "de-CH-1996"], &all).as_deref(),
            Some("de-CH-1996")
        );
        let four = ["fr", "de-CH-1996", "de-CH", "de"];
        assert_eq!(find(&four, &["de"]).as_deref(), Some("de"));
        assert_eq!(find(&four, &["de-CH"]).as_deref(), Some("de-CH"));
        assert_eq!(find(&four, &["de-CH-1996"]).as_deref(), Some("de-CH-1996"));
    }

    #[test]
    fn find_best_matching_locale_for_region_returns_language_when_no_locale_for_region_defined() {
        assert_eq!(find(&["fr", "de"], &["de-CH"]).as_deref(), Some("de"));
    }

    #[test]
    fn find_best_matching_locale_for_language_returns_language_when_locales_for_both_language_and_region_defined()
     {
        assert_eq!(find(&["fr", "de-CH", "de"], &["de"]).as_deref(), Some("de"));
    }

    #[test]
    fn find_best_matching_locale_for_language_returns_region_when_no_locale_for_language_defined() {
        assert_eq!(find(&["fr", "de-CH"], &["de"]).as_deref(), Some("de-CH"));
    }

    #[test]
    fn find_best_matching_locale_returns_null_when_no_matching_language_is_found() {
        assert_eq!(find(&["fr", "de"], &["cs"]), None);
    }

    #[test]
    fn find_best_matching_locale_for_region_returns_null_in_case_of_different_regions_for_same_language()
     {
        assert_eq!(find(&["fr", "de-AT"], &["de-CH"]), None);
    }

    #[test]
    fn accept_language_is_ordered_by_quality() {
        assert_eq!(acceptable_languages("fr, de;q=0.5"), ["fr", "de"]);
        assert_eq!(
            acceptable_languages("fr;q=0.2, de;q=0.5, en"),
            ["en", "de", "fr"]
        );
        assert_eq!(acceptable_languages("fr;q=0, de"), ["de"]);
    }
}
