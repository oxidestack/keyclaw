//! The OIDC session iframes: `ThirdPartyCookiesIframeEndpoint` (`GET {realm}/protocol/openid-connect/
//! 3p-cookies/step1.html` and `step2.html`) and `LoginStatusIframeEndpoint` (`GET {realm}/protocol/openid-connect/
//! login-status-iframe.html` and its `init` check), which keycloak-js loads before it logs in. The pages are upstream's
//! verbatim (`services/src/main/resources/org/keycloak/protocol/oidc/endpoints/`), served as
//! `IframeUtil.returnIframe` does: a `version` other than `Version.RESOURCES_VERSION` is a 404, any frame ancestor is
//! allowed.

use freemarker::model::{BooleanValue, SimpleHash, SimpleScalar};

use crate::http1::{Request, Response};
use crate::realm::Realm;

const STEP1: &str = include_str!("iframes/3p-cookies-step1.html");
const STEP2: &str = include_str!("iframes/3p-cookies-step2.html");
const LOGIN_STATUS_IFRAME: &str = include_str!("iframes/login-status-iframe.ftl");

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Step1,
    Step2,
    LoginStatus,
    Init,
}

/// The answer for `tail` (the path after `/realms/{realm}/`, `name` still percent-encoded), or `None` when it names
/// none of these resources. JAX-RS matches each path with a trailing `/` too.
pub fn handle(request: &Request, name: &str, tail: &str) -> Option<Response> {
    let rest = tail.strip_prefix("protocol/openid-connect/")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let page = match rest {
        "3p-cookies/step1.html" => Page::Step1,
        "3p-cookies/step2.html" => Page::Step2,
        "login-status-iframe.html" => Page::LoginStatus,
        "login-status-iframe.html/init" => Page::Init,
        _ => return None,
    };
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(name)) else {
        return Some(crate::realm::http::json(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let head = match request.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        // RESTEasy's default OPTIONS answer for a resource with one `@GET` method.
        "OPTIONS" => {
            let r = Response::new(200).header("Allow", "HEAD, GET, OPTIONS");
            return Some(
                crate::realm::http::security_headers(r, Some(realm), false)
                    .header("content-length", "0"),
            );
        }
        _ => {
            return Some(crate::realm::http::json(
                Some(realm),
                405,
                METHOD_NOT_ALLOWED,
            ));
        }
    };
    let r = match page {
        Page::Step1 => iframe(request, realm, || Some(STEP1.to_owned())),
        Page::Step2 => iframe(request, realm, || Some(STEP2.to_owned())),
        // A template page: Vert.x computes the length.
        Page::LoginStatus => {
            iframe(request, realm, || login_status_iframe(request, realm)).length_by_vertx()
        }
        Page::Init => init(request, realm),
    };
    Some(if head { without_body(r) } else { r })
}

/// `IframeUtil.returnIframe`: a `version` (RESTEasy reads an empty one as absent) must be the resources version and
/// gets the static cache control, none gets `noCache`; a page that does not render is a 404.
fn iframe(request: &Request, realm: &Realm, page: impl FnOnce() -> Option<String>) -> Response {
    let version = query(request, "version");
    let cache_control = match version {
        Some(v) if v != crate::theme::resources_version() => return empty(realm, 404),
        // `CacheControlUtil.getDefaultCacheControl`.
        Some(_) => match crate::theme::static_max_age() {
            Some(age) => format!("max-age={age}"),
            None => "no-cache".to_owned(),
        },
        // `CacheControlUtil.noCache`.
        None => "no-cache, must-revalidate, no-transform, no-store".to_owned(),
    };
    let Some(body) = page() else {
        return empty(realm, 404);
    };
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", cache_control);
    let html = crate::realm::http::html_security_headers(Response::new(200), Some(realm));
    let mut r = r;
    let mut content_type = false;
    for (name, value) in html.headers {
        if !content_type && name.to_ascii_lowercase().as_str() > "content-type" {
            r = r.header("Content-Type", "text/html;charset=utf-8");
            content_type = true;
        }
        match name {
            // `allowAnyFrameAncestor`.
            "X-Frame-Options" => {}
            "Content-Security-Policy" => r = r.header(name, allow_any_frame_ancestor(&value)),
            _ => r = r.header(name, value),
        }
    }
    if !content_type {
        r = r.header("Content-Type", "text/html;charset=utf-8");
    }
    r.body(body)
}

/// `LoginStatusIframeEndpoint.getLoginStatusIframe`'s `login-status-iframe.ftl` (`FreemarkerUtils`), `None` when it
/// fails to render (logged, as upstream does).
fn login_status_iframe(request: &Request, realm: &Realm) -> Option<String> {
    let frontend = crate::hostname::frontend(request, Some(realm));
    let data = SimpleHash::new();
    data.put(
        "isSecureContext",
        BooleanValue::model(is_secure_context(request)),
    );
    // `Urls.themeRoot(serverBaseUri).getPath() + "/common/keycloak"`.
    data.put(
        "resourceCommonUrl",
        SimpleScalar::model(&format!(
            "{}/resources/{}/common/keycloak",
            uri_path(&frontend),
            crate::theme::resources_version()
        )),
    );
    let mut cfg = freemarker::engine::Configuration::keycloak(Box::new(Loader));
    cfg.incompatible_improvements = 2_003_032;
    match cfg.process("login-status-iframe.ftl", std::rc::Rc::new(data)) {
        Ok(html) => Some(html),
        Err(e) => {
            crate::logging::request_record(
                crate::logging::Level::Error,
                "org.keycloak.protocol.oidc.endpoints.LoginStatusIframeEndpoint",
                &format!("Failure when loading login-status-iframe.ftl: {e}"),
            );
            None
        }
    }
}

struct Loader;

impl freemarker::engine::TemplateLoader for Loader {
    fn find(&self, name: &str) -> bool {
        name == "login-status-iframe.ftl"
    }

    fn load(&self, name: &str) -> Option<String> {
        (name == "login-status-iframe.ftl").then(|| LOGIN_STATUS_IFRAME.to_owned())
    }
}

/// `LoginStatusIframeEndpoint.preCheck`: 204 when the enabled client's valid web origins, with the request's own
/// origin added, contain `*` or `origin`; 403 otherwise.
fn init(request: &Request, realm: &Realm) -> Response {
    let client_id = query(request, "client_id");
    let origin = query(request, "origin");
    let client = client_id
        .as_deref()
        .and_then(|id| realm.any_client_by_client_id(id))
        .filter(|c| c.enabled);
    if let Some(client) = client {
        let mut origins = valid_web_origins(request, realm, client);
        origins.push(crate::hostname::origin_of(request));
        if origins
            .iter()
            .any(|o| o == "*" || Some(o.as_str()) == origin.as_deref())
        {
            let r = Response::new(204);
            return crate::realm::http::security_headers(r, Some(realm), false);
        }
    }
    empty(realm, 403)
}

/// `WebOriginsUtils.resolveValidWebOrigins`: the client's web origins, `+` replaced by the origins of its valid
/// redirect URIs (relative ones resolved against the root URL) that are `http` or `https`.
fn valid_web_origins(
    request: &Request,
    realm: &Realm,
    client: &crate::realm::model::Client,
) -> Vec<String> {
    let mut origins: Vec<String> = client
        .web_origins
        .iter()
        .filter(|o| *o != "+")
        .cloned()
        .collect();
    if client.web_origins.iter().any(|o| o == "+") {
        let frontend = crate::hostname::frontend(request, Some(realm));
        let admin =
            crate::hostname::base_url(request, Some(realm), crate::hostname::UrlType::Admin);
        let root = client
            .columns
            .get("root_url")
            .and_then(serde_json::Value::as_str);
        for uri in crate::admin::redirect_uri::resolve_valid_redirects(
            &frontend,
            &admin,
            root,
            &client.redirect_uris,
        ) {
            if uri.starts_with("http://") || uri.starts_with("https://") {
                origins.push(uri_origin(&uri).to_owned());
            }
        }
    }
    origins
}

/// `SecureContextResolver.isSecureContext(session)`: the request URI and the request's browser.
fn is_secure_context(request: &Request) -> bool {
    secure_context(&crate::hostname::origin_of(request), || {
        crate::oidc::cookies::device::browser(request)
    })
}

/// `SecureContextResolver.isSecureContext(uri, device)`: an `https` URI, else not for a Safari browser, else a
/// `localhost` host (or a subdomain of it) or a loopback address.
fn secure_context(uri: &str, browser: impl FnOnce() -> Option<String>) -> bool {
    let (scheme, rest) = uri.split_once("://").unwrap_or(("", uri));
    if scheme == "https" {
        return true;
    }
    if browser().is_some_and(|b| b.to_lowercase().contains("safari")) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // `URI.getHost()`: an IPv6 literal keeps its brackets (Netty's `NetUtil` accepts them), a bare one is no host.
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None if authority.matches(':').count() > 1 => return false,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    is_local(host)
}

/// `SecureContextResolver.isLocal`.
fn is_local(host: &str) -> bool {
    if matches!(host, "localhost" | "localhost.")
        || host.ends_with(".localhost")
        || host.ends_with(".localhost.")
    {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_loopback(),
        // `InetAddress.getByName` turns an IPv4-mapped address into an `Inet4Address`.
        Ok(std::net::IpAddr::V6(a)) => a
            .to_ipv4_mapped()
            .map_or_else(|| a.is_loopback(), |v4| v4.is_loopback()),
        Err(_) => false,
    }
}

/// `UriUtils.getOrigin`: up to the first `/` from index 8.
fn uri_origin(uri: &str) -> &str {
    match uri.get(8..).and_then(|rest| rest.find('/')) {
        Some(i) => &uri[..8 + i],
        None => uri,
    }
}

/// `URI.getPath()` of an absolute base URL without query or fragment.
fn uri_path(url: &str) -> &str {
    let after = url.split_once("://").map_or(url, |(_, a)| a);
    after.find('/').map_or("", |i| &after[i..])
}

/// `ContentSecurityPolicyBuilder.create(value)`, `frameAncestors(null)` when they are the default `'self'`, `build()`.
fn allow_any_frame_ancestor(value: &str) -> String {
    let mut directives: Vec<(String, String)> = Vec::new();
    for directive in value.split(';') {
        let directive = directive.trim();
        let (name, v) = match directive.find(' ') {
            Some(i) if i > 0 => (&directive[..i], directive[i + 1..].trim()),
            _ if !directive.is_empty() => (directive, ""),
            _ => continue,
        };
        if let Some(d) = directives.iter_mut().find(|(n, _)| n == name) {
            if !d.1.is_empty() {
                d.1 = format!("{} {v}", d.1);
            } else {
                d.1 = v.to_owned();
            }
        } else {
            directives.push((name.to_owned(), v.to_owned()));
        }
    }
    if directives
        .iter()
        .any(|(n, v)| n == "frame-ancestors" && v == "'self'")
    {
        directives.retain(|(n, _)| n != "frame-ancestors");
    }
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

/// A bodiless status (`Response.status(..).build()`): the generic security headers, then Vert.x's zero length.
fn empty(realm: &Realm, status: u16) -> Response {
    crate::realm::http::security_headers(Response::new(status), Some(realm), false)
        .header("content-length", "0")
}

/// A HEAD answer: Vert.x leaves the length and the body off.
fn without_body(mut r: Response) -> Response {
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    r.body.clear();
    r
}

/// A query parameter's first value, decoded; RESTEasy reads an empty one as absent.
fn query(request: &Request, name: &str) -> Option<String> {
    crate::admin::realms::query_param(request, name).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{is_local, secure_context};

    const SAFARI: &str = "Safari/18.0.1";
    const UNKNOWN: &str = "Other/Unknown";

    /// `SecureContextResolverTest.assertSecureContext`.
    fn assert_secure_context(url: &str, browser: Option<&str>, expected: bool) {
        assert_eq!(
            secure_context(url, || browser.map(str::to_owned)),
            expected,
            "{url} {browser:?}"
        );
    }

    /// `SecureContextResolverTest`: testHttps, testIp4, testIp6, testLocalhost.
    #[test]
    fn secure_contexts() {
        for (url, expected) in [
            ("https://127.0.0.1", true),
            ("https://something", true),
            ("http://127.0.0.1", true),
            ("http://127.0.0.128", true),
            ("http://127.0.0.255", true),
            ("http://127.0.0.256", false),
            ("http://127.0.1.1", true),
            ("http://127.254.232.123", true),
            ("http://127.256.232.123", false),
            ("http://10.0.0.10", false),
            ("http://127.0.0.1.nip.io", false),
            ("http://[::1]", true),
            ("http://[0000:0000:0000:0000:0000:0000:0000:0001]", true),
            ("http://[0:0:0:0:0:0:0:1]", true),
            ("http://[0:0:0::1]", true),
            ("http://[::2]", false),
            ("http://[2001:0000:130F:0000:0000:09C0:876A:130B]", false),
            ("http://::1", false),
            ("http://[FE80:0000:130F:0000:0000:09C0:876A:130B]", false),
            ("http://localhost", true),
            ("http://localhost.", true),
            ("http://localhostn", false),
            ("http://test.localhost", true),
            ("http://test.localhost.", true),
            ("http://test.localhostn", false),
            ("http://test.localhost.not", false),
        ] {
            assert_secure_context(url, Some(UNKNOWN), expected);
        }
    }

    /// `SecureContextResolverTest.testIsLocalhost` (`isLocalAddress`).
    #[test]
    fn local_addresses() {
        assert!(is_local("127.0.0.1"));
        assert!(!is_local("not.an.ip"));
        assert!(!is_local(""));
        assert!(is_local("::1"));
        assert!(is_local("0:0:0:0:0:0:0:1"));
    }

    /// `SecureContextResolverTest.testQuirksSafari` and `testNoDeviceRepresentation`.
    #[test]
    fn safari_quirks() {
        for (url, expected) in [
            ("https://127.0.0.1", true),
            ("https://something", true),
            ("http://[::1]", false),
            ("http://[0000:0000:0000:0000:0000:0000:0000:0001]", false),
            ("http://localhost", false),
            ("http://localhost.", false),
            ("http://test.localhost", false),
            ("http://test.localhost.", false),
        ] {
            assert_secure_context(url, Some(SAFARI), expected);
        }
        assert_secure_context("http://localhost", None, true);
    }
}
