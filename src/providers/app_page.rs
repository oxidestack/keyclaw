//! The old suite JAR's realm resource `app` (`org.keycloak.testsuite.rest.TestApplicationResourceProvider`): the page every old-suite OAuth test is redirected to (`OAuthClient.APP_AUTH_ROOT`,
//! `/auth/realms/master/app/auth`), whose `<title>` `AppPage.getRequestType` reads.
//!
//! `GET /{action}` (`@Produces(TEXT_HTML_UTF_8)`) answers a page titled `AUTH_RESPONSE` for `auth`, `LOGOUT_REQUEST`
//! for `logout` and `APP_REQUEST` otherwise, with a link to realm `test`'s account console; `POST /{action}` adds the
//! decoded form parameters (first value of each, `HtmlUtils.escapeAttribute`d). Upstream lists them in a `HashMap`'s
//! key order; keyclaw keeps their first appearance (collection order is not contract). The oracle reads no form from
//! a request of another content type and answers the page all the same (scenario `testsuite_providers_app_pages`).
//!
//! The adapter callbacks `admin/*`, the `poll-*` readers, `POST clear-admin-actions` and `get-account-profile` are
//! [`super::app_callbacks`], `oidc-client-endpoints/*` [`super::app_oidc`].

use super::app_callbacks;
use super::app_oidc;
use super::testsuite::{admits, not_acceptable};
use super::timeoffset::json;
use crate::http1::{Request, Response};
use crate::realm::Realm;

pub const ID: &str = "app";

const REALM_DOES_NOT_EXIST: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const HTML: &str = "text/html";

/// `/realms/{realm}/app[/{sub}]` (always `Some`). A browser (`Accept: text/html`) that RESTEasy answers with a 404 or
/// 405 gets `KeycloakErrorHandler`'s login theme error page instead of the JSON, as the oracle's testsuite JAR does
/// (the old suite's `OidcClaimToUserSessionNoteMapperTest` is redirected to `/realms/{realm}/app?code=...`, a path
/// the resource does not serve, and reads that page). A `HEAD` keeps the JSON answer: the oracle's is not recorded.
pub async fn handle(request: &Request, realm: &str, sub: &str) -> Option<Response> {
    let answer = answer(request, realm, sub).await?;
    if request.method == "HEAD" || !matches!(answer.status, 404 | 405) {
        return Some(answer);
    }
    let is_json_error = answer.body.starts_with(br#"{"error":"HTTP 40"#);
    let page = is_json_error
        .then(|| crate::realm::realm(&crate::realm::http::percent_decode(realm)))
        .flatten()
        .and_then(|r| crate::theme::resources::error_handler_page(request, &r, answer.status));
    Some(page.unwrap_or(answer))
}

async fn answer(request: &Request, realm: &str, sub: &str) -> Option<Response> {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        return Some(
            crate::realm::http::unknown_realm_page(request)
                .unwrap_or_else(|| json(None, 404, REALM_DOES_NOT_EXIST)),
        );
    };
    let realm = &*realm;
    let sub = sub.strip_suffix('/').unwrap_or(sub);
    let (first, rest) = sub.split_once('/').unwrap_or((sub, ""));
    if first == "oidc-client-endpoints" {
        return Some(app_oidc::handle(request, realm, rest));
    }
    if first == "admin" && !rest.is_empty() {
        return Some(app_callbacks::admin(request, realm, rest));
    }
    if first.is_empty() || !rest.is_empty() {
        return Some(json(Some(realm), 404, NOT_FOUND));
    }
    match (request.method.as_str(), first) {
        ("GET" | "HEAD", poll) if app_callbacks::POLLS.contains(&poll) => {
            return Some(app_callbacks::poll_answer(request, realm, poll).await);
        }
        ("GET" | "HEAD", "get-account-profile") => {
            return Some(app_callbacks::account_profile(request, realm));
        }
        ("POST", "clear-admin-actions") => return Some(app_callbacks::clear(request, realm)),
        _ => {}
    }
    let action = crate::realm::http::percent_decode(first);
    Some(match request.method.as_str() {
        "OPTIONS" => {
            crate::admin::automatic_options(request, Some(realm), "HEAD, POST, GET, OPTIONS")
        }
        "GET" | "HEAD" | "POST" if !admits(request, HTML) => not_acceptable(request, realm),
        "GET" => page(request, realm, title(&action), None),
        "HEAD" => page(request, realm, title(&action), None).body(Vec::new()),
        "POST" => page(
            request,
            realm,
            title(&action),
            Some(&crate::oidc::form(request)),
        ),
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    })
}

fn title(action: &str) -> &'static str {
    match action {
        "auth" => "AUTH_RESPONSE",
        "logout" => "LOGOUT_REQUEST",
        _ => "APP_REQUEST",
    }
}

/// The page, with the form parameters' section for `POST`.
fn page(
    request: &Request,
    realm: &Realm,
    title: &str,
    form: Option<&[(String, String)]>,
) -> Response {
    let mut html = format!("<html><head><title>{title}</title></head><body>");
    if let Some(form) = form {
        html.push_str("<b>Form parameters: </b><br>");
        let mut seen: Vec<&str> = Vec::new();
        for (name, value) in form {
            if seen.contains(&name.as_str()) {
                continue;
            }
            seen.push(name);
            html.push_str(&format!(
                "{name}: <span id=\"{name}\">{}</span><br>",
                crate::oidc::authorize::escape_attribute(value)
            ));
        }
        html.push_str("<br>");
    }
    html.push_str("<a href=\"/auth/realms/test/account\" id=\"account\">account</a></body></html>");
    let r = Response::new(200)
        .header("content-length", html.len().to_string())
        .header("Content-Type", "text/html;charset=utf-8");
    let mut r = crate::admin::security_headers_by_media_type(r, request, Some(realm)).body(html);
    // The oracle's answer carries its headers sorted by name.
    r.headers.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    r
}
