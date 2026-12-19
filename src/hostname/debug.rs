//! The hostname debug page (`hostname-debug=true`): Keycloak's `DebugHostnameSettingsResource`
//! (`quarkus/runtime/.../services/resources/DebugHostnameSettingsResource.java`), `GET /realms/{realm}/hostname-debug`
//! (the `debug-hostname-settings.ftl` page, copied verbatim from `quarkus/runtime/src/main/resources/theme-resources/
//! templates/`) and `GET /realms/{realm}/hostname-debug/test` (the page's per-URL probe).
//!
//! The resource is a separate `@Path("/realms")` provider, so no realm is set on the session: the URLs and the
//! security headers are the realm-less ones.

use freemarker::model::{Model, SimpleHash, SimpleScalar, SimpleSequence};

use super::UrlType;
use crate::config::Config;
use crate::http1::{Request, Response};
use crate::realm::http::{html_security_headers, path_segment, percent_decode, security_headers};

const TEMPLATE: &str = include_str!("debug-hostname-settings.ftl");

/// `ConstantsDebugHostname.RELEVANT_OPTIONS_V2`.
const RELEVANT_OPTIONS: [&str; 9] = [
    "hostname",
    "hostname-admin",
    "hostname-backchannel-dynamic",
    "hostname-strict",
    "proxy-headers",
    "http-enabled",
    "http-relative-path",
    "http-port",
    "https-port",
];

/// `ConstantsDebugHostname.X_FORWARDED_PROXY_HEADERS`.
const X_FORWARDED: [&str; 4] = [
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Port",
    "X-Forwarded-For",
];

/// `HostnameV2PropertyMappers.REMOVED_OPTIONS`.
const REMOVED_OPTIONS: [&str; 7] = [
    "hostname-admin-url",
    "hostname-path",
    "hostname-port",
    "hostname-strict-backchannel",
    "hostname-url",
    "proxy",
    "hostname-strict-https",
];

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;

/// `@EndpointDisabled(name = "kc.hostname-debug", stringValue = "false", disableIfMissing = true)`.
pub(crate) fn enabled(config: &Config) -> bool {
    config.value("hostname-debug").is_some_and(|v| v != "false")
}

/// The two endpoints, when enabled and the request is theirs; anything else falls through.
pub fn handle(request: &Request) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    // A resource method's path matches with one trailing slash too.
    let test = match tail.strip_suffix('/').unwrap_or(tail) {
        "hostname-debug" => false,
        "hostname-debug/test" => true,
        _ => return None,
    };
    let config = crate::providers::server_options::get();
    if !enabled(config) {
        return None;
    }
    let name = percent_decode(name);
    let head = request.method == "HEAD";
    Some(if test {
        test_answer(request, head)
    } else {
        page(request, config, &name, head)
    })
}

fn page(request: &Request, config: &Config, name: &str, head: bool) -> Response {
    let Some(realm) = crate::realm::realm(name) else {
        let mut r = Response::new(404);
        if !head {
            r = r.header("content-length", NOT_FOUND.len().to_string());
        }
        r = r.header("Content-Type", "application/json");
        return security_headers(r, None, true).body(if head { "" } else { NOT_FOUND });
    };
    let base = |ty| {
        super::try_base_uri(request, None, ty)
            .unwrap_or_else(|_| format!("{}/", super::base_url(request, None, ty)))
    };
    let test_url = |ty, front: bool| {
        format!(
            "{}/realms/{}/hostname-debug/test?frontEnd={front}",
            super::base_url(request, None, ty),
            path_segment(&realm.name)
        )
    };
    let data = SimpleHash::new();
    let warnings = config_warnings(config)
        .into_iter()
        .map(|w| Some(SimpleScalar::model(w)))
        .collect();
    data.put("configWarnings", SimpleSequence::model(warnings));
    data.put("frontendUrl", SimpleScalar::model(base(UrlType::Frontend)));
    data.put("backendUrl", SimpleScalar::model(base(UrlType::Backend)));
    data.put("adminUrl", SimpleScalar::model(base(UrlType::Admin)));
    data.put("realm", SimpleScalar::model(realm.name.clone()));
    match realm.attribute("frontendUrl") {
        Some(url) => data.put("realmUrl", SimpleScalar::model(url)),
        None => data.put_null("realmUrl"),
    }
    data.put("implVersion", SimpleScalar::model("V2"));
    data.put(
        "frontendTestUrl",
        SimpleScalar::model(test_url(UrlType::Frontend, true)),
    );
    data.put(
        "backendTestUrl",
        SimpleScalar::model(test_url(UrlType::Backend, false)),
    );
    data.put(
        "adminTestUrl",
        SimpleScalar::model(test_url(UrlType::Admin, false)),
    );
    let mode = if config.profile == "dev" {
        "dev [start-dev]"
    } else {
        "production [start]"
    };
    data.put("serverMode", SimpleScalar::model(mode));
    data.put(
        "config",
        map_model(
            RELEVANT_OPTIONS
                .iter()
                .filter_map(|k| config.value(k).map(|v| ((*k).to_owned(), v))),
        ),
    );
    data.put("headers", map_model(relevant_headers(request)));
    let cfg = freemarker::engine::Configuration::keycloak(Box::new(Loader));
    let html = match cfg.process("debug-hostname-settings.ftl", std::rc::Rc::new(data)) {
        Ok(html) => html,
        // The template is fixed; a failure here is a bug in the engine.
        Err(e) => return Response::new(500).body(e.to_string()),
    };
    let mut r = Response::new(200);
    if !head {
        r = r.header("content-length", html.len().to_string());
    }
    let r = html_security_headers(r, None);
    let r = insert_after_csp(r, "Content-Type", "text/html;charset=UTF-8");
    if head { r } else { r.body(html) }
}

/// The oracle sorts the answer's headers by name: `Content-Type` sits between the CSP and `Referrer-Policy`.
fn insert_after_csp(mut r: Response, name: &'static str, value: &str) -> Response {
    let at = r
        .headers
        .iter()
        .position(|(k, _)| {
            k.to_ascii_lowercase().as_str() > name.to_ascii_lowercase().as_str()
                && *k != "content-length"
        })
        .unwrap_or(r.headers.len());
    r.headers.insert(at, (name, value.to_owned()));
    r
}

fn map_model(entries: impl IntoIterator<Item = (String, String)>) -> Model {
    std::rc::Rc::new(SimpleHash::from_entries(
        entries
            .into_iter()
            .map(|(k, v)| (k, SimpleScalar::model(v))),
    ))
}

/// `getHeaders()`: `Host`, `Forwarded` and the `X-Forwarded-*` headers that are set and non-empty
/// (`getHeaderString` joins repeated headers with `,`), in a `TreeMap`.
fn relevant_headers(request: &Request) -> Vec<(String, String)> {
    let mut names: Vec<&str> = ["Host", "Forwarded"]
        .into_iter()
        .chain(X_FORWARDED)
        .collect();
    names.sort_unstable();
    names
        .into_iter()
        .filter_map(|name| header_string(request, name).map(|v| (name.to_owned(), v)))
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

/// `HttpHeaders.getHeaderString`: every value of the header joined with `,`, or `None` when absent.
fn header_string(request: &Request, name: &str) -> Option<String> {
    let values: Vec<&str> = request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect();
    (!values.is_empty()).then(|| values.join(","))
}

/// `test(realmName, frontEnd)`: `OK`, or the origin / proxy / secure-context hints for the frontend probe. The realm
/// is not looked up.
fn test_answer(request: &Request, head: bool) -> Response {
    let front = query_param(request, "frontEnd").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut text = String::from("OK");
    if front {
        let request_origin = super::origin_of(request);
        let frontend = super::try_base_uri(request, None, UrlType::Frontend)
            .unwrap_or_else(|_| super::base_url(request, None, UrlType::Frontend));
        if request_origin != origin(&frontend) {
            text = "Default origin check failing, request hostname does not match frontend hostname. Please check you proxy settings.".into();
            if !proxy_trusted(request) {
                text.push_str(" Note the proxy is not trusted.");
            }
            let forwarded = request.header("Forwarded").is_some();
            let xforwarded = X_FORWARDED.iter().any(|h| request.header(h).is_some());
            if !forwarded && !xforwarded {
                text.push_str(" No proxy headers are set on the request.");
            }
        }
        let (scheme, host) = scheme_and_host(&request_origin);
        if scheme != "https" && !crate::oidc::cookies::secure_context(request, scheme, Some(host)) {
            text.push_str(" Non-secure context detected - Keycloak will not function properly when accessed over http at a non-localhost host.");
        }
    }
    let mut r = Response::new(200);
    if !head {
        r = r.header("content-length", text.len().to_string());
    }
    r = r.header("Access-Control-Allow-Methods", "GET");
    if let Some(origin) = request.header("Origin") {
        r = r.header("Access-Control-Allow-Origin", origin);
    }
    r = r.header("Content-Type", "text/plain;charset=UTF-8");
    let r = security_headers(r, None, false);
    if head { r } else { r.body(text) }
}

/// `UriUtils.getOrigin`: everything before the first `/` after the scheme's `//`.
fn origin(uri: &str) -> &str {
    match uri.get(8..).and_then(|s| s.find('/')) {
        Some(i) => &uri[..8 + i],
        None => uri,
    }
}

/// The scheme and `getHost()` of an origin `scheme://host[:port]`.
fn scheme_and_host(origin: &str) -> (&str, &str) {
    let (scheme, authority) = origin.split_once("://").unwrap_or(("http", origin));
    let host = if authority.starts_with('[') {
        authority.find(']').map_or(authority, |i| &authority[..=i])
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    (scheme, host)
}

/// `QuarkusHttpRequest.isProxyTrusted`: no `proxy-trusted-addresses`, or the header the proxy layer sets.
fn proxy_trusted(request: &Request) -> bool {
    crate::providers::server_options::get()
        .value("proxy-trusted-addresses")
        .is_none_or(|v| v.is_empty())
        || request
            .header(super::TRUSTED_PROXY_HEADER)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn query_param(request: &Request, name: &str) -> Option<String> {
    let query = request.target.split_once('?')?.1;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k) == name).then(|| percent_decode(v))
        })
}

/// `HttpPropertyMappers.isHttpsEnabled`: a certificate file or a key store (the auto-detected `conf/server.keystore`
/// included).
fn https_enabled(config: &Config) -> bool {
    config.value("https-certificate-file").is_some()
        || config.value("https-key-store-file").is_some()
        || std::path::Path::new(&format!("{}/conf/server.keystore", config.home())).exists()
}

/// `HostnameV2PropertyMappers.validateConfig(warn)`: the warnings the page lists (the same ones the server logs at
/// start).
pub fn config_warnings(config: &Config) -> Vec<String> {
    const CONTEXT: &str = "the server is running in an insecure context. Secure contexts are required for full functionality, including cross-origin cookies.";
    let mut warnings = Vec::new();
    let in_use: Vec<&str> = REMOVED_OPTIONS
        .into_iter()
        .filter(|o| config.value(o).is_some())
        .collect();
    if !in_use.is_empty() {
        warnings.push(format!(
            "Hostname v1 options [{}] are still in use, please review your configuration",
            in_use.join(", ")
        ));
    }
    let prod = config.profile == "prod";
    let https = https_enabled(config);
    let host = config.value("hostname");
    let proxy = config.value("proxy-headers");
    if let Some(url) = host.as_deref().and_then(super::parse_url) {
        if !url.scheme.eq_ignore_ascii_case("https") {
            if prod && !is_local(&url.host) {
                warnings.push(format!(
                    "Likely misconfiguration detected. `hostname` is configured to use HTTP instead of HTTPS, {CONTEXT}"
                ));
            }
            if prod && https {
                warnings.push(
                    "Likely misconfiguration detected. HTTPS is enabled on the server, but `hostname` specifies HTTP."
                        .into(),
                );
            }
        } else if proxy.is_none() && !https {
            warnings.push(
                "Likely misconfiguration detected. When using an edge proxy, you must use `proxy-headers`.".into(),
            );
        }
        let relative = config.value("http-relative-path");
        if proxy.is_none()
            && !url.path.is_empty()
            && normalize_path(&url.path) != normalize_path(relative.as_deref().unwrap_or(""))
        {
            warnings.push(
                "Likely misconfiguration detected. When using a `hostname` that includes a path that does not match the `http-relative-path` you must use `proxy-headers`"
                    .into(),
            );
        }
        return warnings;
    }
    if https || proxy.is_some() || !prod {
        return warnings;
    }
    let tail = format!(
        "{CONTEXT} Also if you are using a proxy, requests from the proxy to the server will fail CORS checks with 403s because the wrong origin will be determined. Make sure `proxy-headers` are configured properly."
    );
    match &host {
        None => warnings.push(format!(
            "With HTTPS not enabled, `proxy-headers` unset, and `hostname-strict=false`, {tail}"
        )),
        Some(h) if !is_local(h) => warnings.push(format!(
            "Likely misconfiguration detected. With HTTPS not enabled, `proxy-headers` unset, and a non-URL `hostname`, {tail}"
        )),
        Some(_) => {}
    }
    warnings
}

/// `SecureContextResolver.isLocal`.
fn is_local(host: &str) -> bool {
    if matches!(host, "localhost" | "localhost.")
        || host.ends_with(".localhost")
        || host.ends_with(".localhost.")
    {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// `HostnameV2PropertyMappers.normalizePath`.
fn normalize_path(path: &str) -> String {
    let mut p = path.to_owned();
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    if p.ends_with('/') {
        p.pop();
    }
    p
}

struct Loader;

impl freemarker::engine::TemplateLoader for Loader {
    fn find(&self, name: &str) -> bool {
        name == "debug-hostname-settings.ftl"
    }

    fn load(&self, name: &str) -> Option<String> {
        (name == "debug-hostname-settings.ftl").then(|| TEMPLATE.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{origin, scheme_and_host};

    #[test]
    fn origins_as_uri_utils_cuts_them() {
        assert_eq!(
            origin("http://kc.example:8080/realms/x"),
            "http://kc.example:8080"
        );
        assert_eq!(origin("https://kc.example"), "https://kc.example");
        assert_eq!(scheme_and_host("http://[::1]:8080"), ("http", "[::1]"));
        assert_eq!(
            scheme_and_host("http://kc.example:9"),
            ("http", "kc.example")
        );
    }
}
