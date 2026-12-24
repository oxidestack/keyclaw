//! A realm's public metadata on the main interface: `GET /realms/{realm}` (`PublicRealmResource`), the
//! `/.well-known/{alias}` documents (`RealmsResource.getWellKnown`: `openid-configuration` and
//! `oauth-authorization-server` from `OIDCWellKnownProvider`, `uma2-configuration` from `UmaWellKnownProvider`) and
//! `/protocol/openid-connect/certs` (`OIDCLoginProtocolService.certs`, `JWKSServerUtils`), with the headers Keycloak's
//! filters add.

use super::{Key, Material, Realm};
use crate::crypto;
use crate::http1::{Request, Response};

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNKNOWN_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
/// RESTEasy's `NotAcceptableException` message as `KeycloakErrorHandler` answers it.
const NOT_ACCEPTABLE: &str =
    r#"{"error":"The accept header value did not match the value in @Produces"}"#;
/// `getWellKnown`'s `@Produces`; `getVersionPreflight` produces `application/json` only (the first entry).
const WELL_KNOWN_PRODUCES: [(&str, &str); 2] = [("application", "json"), ("application", "jwt")];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Info,
    Discovery,
    /// `OAuth2WellKnownProviderFactory` (`oauth-authorization-server`): the default factory's OIDC document.
    OAuth2,
    /// `UmaWellKnownProviderFactory` (`uma2-configuration`).
    Uma,
    Certs,
}

/// `BrowserSecurityHeaders`: realm attribute key, header name, default value. Sorted by header name, the order the
/// answers carry them in.
const SECURITY_HEADERS: [(&str, &str, &str); 5] = [
    ("referrerPolicy", "Referrer-Policy", "no-referrer"),
    (
        "strictTransportSecurity",
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    ),
    ("xContentTypeOptions", "X-Content-Type-Options", "nosniff"),
    ("xFrameOptions", "X-Frame-Options", "SAMEORIGIN"),
    ("xRobotsTag", "X-Robots-Tag", "none"),
];

/// The answer for a path under `/realms/`, or `None` when no realm resource matches it.
pub fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    // `RealmsResource`'s `{realm}` templates need a non-empty segment: `/realms/` matches no resource method.
    if name.is_empty() {
        return None;
    }
    if well_known_unacceptable(request) {
        return Some(well_known_not_acceptable(request, name));
    }
    // `RealmsResource.getVersionPreflight` (`OPTIONS {realm}/.well-known/{provider}`) never resolves the realm: any
    // realm name and any provider get the `GET` preflight, with the default security headers.
    if request.method == "OPTIONS"
        && tail
            .strip_prefix(".well-known/")
            .is_some_and(|provider| !provider.is_empty() && !provider.contains('/'))
    {
        return Some(crate::oidc::reply::preflight(request, None, "GET"));
    }
    if matches!(
        tail,
        "protocol/saml/descriptor" | "protocol/saml/descriptor/"
    ) {
        return saml_descriptor(request, name);
    }
    // The OIDC session iframes.
    if let Some(response) = crate::oidc::iframes::handle(request, name, tail) {
        return Some(response);
    }
    if let Some(client_id) = redirect_client_id(tail)
        && matches!(request.method.as_str(), "GET" | "HEAD")
    {
        return client_redirect(request, name, client_id);
    }
    let endpoint = match tail {
        "" => Endpoint::Info,
        ".well-known/openid-configuration" => Endpoint::Discovery,
        ".well-known/oauth-authorization-server" => Endpoint::OAuth2,
        ".well-known/uma2-configuration" => Endpoint::Uma,
        "protocol/openid-connect/certs" => Endpoint::Certs,
        _ => return None,
    };
    let name = percent_decode(name);
    let Some(realm) = super::realm(&name) else {
        return Some(json(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    match request.method.as_str() {
        "GET" | "HEAD" => {}
        // `PublicRealmResource.accountPreflight` (default methods) and `OIDCLoginProtocolService.getVersionPreflight`
        // (`GET`), both after the realm is resolved.
        "OPTIONS" => {
            let methods = match endpoint {
                Endpoint::Info => "GET, HEAD, OPTIONS",
                _ => "GET",
            };
            return Some(crate::oidc::reply::preflight(request, Some(realm), methods));
        }
        // `{realm}/.well-known/{alias}` has resource methods for `GET` and `OPTIONS` only, so any other method falls to
        // the `{realm}/{extension}` locator (`resolveRealmExtension`): no `RealmResourceProvider` has the id
        // `.well-known`, a `NotFoundException` (`main_plane::realm_extension`), not 405.
        _ if matches!(
            endpoint,
            Endpoint::Discovery | Endpoint::OAuth2 | Endpoint::Uma
        ) =>
        {
            return None;
        }
        _ => return Some(json(Some(realm), 405, METHOD_NOT_ALLOWED)),
    }
    // `getBaseUri` may throw (a realm `frontendUrl` that does not build, a hostless `hostname` URL under
    // `hostname-backchannel-dynamic`): `KeycloakErrorHandler`'s 500.
    let uri_error = |e: crate::hostname::BaseError| {
        crate::oidc::log_uncaught(&e.exception());
        json(Some(realm), 500, UNKNOWN_ERROR)
    };
    // Every resource method reads the realm's URI (`checkSsl` and friends): certs fails too.
    if let Err(e) =
        crate::hostname::try_base(request, Some(realm), crate::hostname::UrlType::Frontend)
    {
        return Some(uri_error(e));
    }
    // `RealmsResource.getWellKnownResponse`'s and `OIDCLoginProtocolService.certs`' `checkSsl` (the realm's own info
    // is not checked).
    if !matches!(endpoint, Endpoint::Info)
        && let Some(refusal) = crate::oidc::reply::https_required(request, realm)
    {
        return Some(refusal);
    }
    let (body, cache_control, content_type) = match endpoint {
        Endpoint::Info => {
            let realm_url = match crate::hostname::try_realm_issuer(request, realm) {
                Ok(url) => url,
                Err(e) => return Some(uri_error(e)),
            };
            (
                realm_info(realm, &realm_url),
                "no-cache",
                "application/json;charset=UTF-8",
            )
        }
        Endpoint::Discovery | Endpoint::OAuth2 | Endpoint::Uma => {
            let urls = crate::hostname::try_realm_issuer(request, realm).and_then(|realm_url| {
                let backend = crate::hostname::try_base(
                    request,
                    Some(realm),
                    crate::hostname::UrlType::Backend,
                )?;
                Ok((realm_url, backend))
            });
            let (realm_url, backend) = match urls {
                Ok(urls) => urls,
                Err(e) => return Some(uri_error(e)),
            };
            // An opaque base keeps the path as its scheme-specific part, where `resolveTemplate("extension", ..)` (the
            // PAR endpoint's `ext/{extension}`) does not reach: `build` misses the parameter.
            if realm_url.is_opaque() || backend.is_opaque() {
                crate::oidc::log_uncaught(
                    "java.lang.IllegalArgumentException: Path parameter not provided extension",
                );
                return Some(json(Some(realm), 500, UNKNOWN_ERROR));
            }
            let backend_url = crate::hostname::Base {
                prefix: format!("{}/realms/{}", backend.prefix, path_segment(&realm.name)),
                suffix: backend.suffix,
            };
            // `UmaConfiguration.create` reads the provider with the id `openid-configuration`, the default factory
            // (never the custom one), with that factory's settings. The old suite JAR's
            // `CustomOIDCWellKnownProviderFactory`, which wins the `openid-configuration` alias, reads
            // none of the `spi-well-known` options.
            const CUSTOM: WellKnownSettings = WellKnownSettings {
                include_client_scopes: true,
                config_override: None,
            };
            let settings = match endpoint {
                Endpoint::OAuth2 => well_known_settings(WellKnownAlias::OAuth2),
                Endpoint::Discovery if crate::providers::well_known::active() => &CUSTOM,
                _ => well_known_settings(WellKnownAlias::OpenIdConfiguration),
            };
            let document = match settings.apply(crate::oidc::discovery::document(
                realm,
                &realm_url,
                &backend_url,
                settings.include_client_scopes,
            )) {
                Ok(document) => document,
                // `convertValue`'s `IllegalArgumentException` around a Jackson binding failure: `KeycloakErrorHandler`
                // answers it as a JSON it cannot parse.
                Err(message) => {
                    crate::oidc::log_uncaught(&format!(
                        "java.lang.IllegalArgumentException: {message}"
                    ));
                    return Some(json(
                        Some(realm),
                        500,
                        r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
                    ));
                }
            };
            (
                match endpoint {
                    // The old suite JAR's `CustomOIDCWellKnownProviderFactory` wins the alias.
                    Endpoint::Discovery => crate::providers::well_known::customize(document),
                    Endpoint::Uma => uma_configuration(&document, &backend_url),
                    _ => document,
                },
                "no-cache, must-revalidate, no-transform, no-store",
                "application/json",
            )
        }
        Endpoint::Certs => {
            let jwks = request.header("Accept") == Some("application/jwk-set+json");
            (
                jwks_body(realm),
                "no-cache",
                if jwks {
                    "application/jwk-set+json"
                } else {
                    "application/json"
                },
            )
        }
    };
    let mut r = Response::new(200);
    // `Cors.builder().allowAllOrigins().auth()`: the request's origin, with credentials.
    if let Some(origin) = request.header("Origin") {
        r = r
            .header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Credentials", "true");
    }
    if request.method != "HEAD" {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header("Cache-Control", cache_control)
        .header("Content-Type", content_type);
    let rest = content_type.starts_with("application/json");
    Some(security_headers(r, Some(realm), rest).body(body))
}

/// `SamlService.getDescriptor` (`GET {realm}/protocol/saml/descriptor`, `@NoCache`, `application/xml`): the realm's
/// IdP descriptor, or an empty body when building it throws (logged, as `getIDPMetadataDescriptor` does). `POST` matches
/// no resource method there (`None`: `RealmsResource`'s 404), `OPTIONS` is RESTEasy's default answer.
fn saml_descriptor(request: &Request, name: &str) -> Option<Response> {
    let name = percent_decode(name);
    let Some(realm) = super::realm(&name) else {
        return Some(json(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    match request.method.as_str() {
        "GET" | "HEAD" => {}
        "POST" => return None,
        "OPTIONS" => {
            return Some(crate::admin::automatic_options(
                request,
                Some(realm),
                "HEAD, POST, GET, OPTIONS",
            ));
        }
        _ => return Some(json(Some(realm), 405, METHOD_NOT_ALLOWED)),
    }
    let base =
        match crate::hostname::try_base(request, Some(realm), crate::hostname::UrlType::Frontend) {
            Ok(base) => base,
            Err(e) => {
                crate::oidc::log_uncaught(&e.exception());
                return Some(json(Some(realm), 500, UNKNOWN_ERROR));
            }
        };
    let body = super::saml_metadata::idp_metadata_descriptor(realm, &base);
    let mut r = Response::new(200);
    if request.method != "HEAD" {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/xml;charset=UTF-8")
        .length_by_vertx();
    Some(security_headers(r, Some(realm), true).body(body))
}

/// RESTEasy matches `@Produces` before the method runs: a `GET`/`HEAD` of `{realm}/.well-known/{alias}` whose `Accept`
/// has no JSON or JWT range, or an `OPTIONS` of it (`getVersionPreflight`, JSON only) with no JSON range, is a 406 for
/// any realm name and any alias, with no realm resolved.
pub fn well_known_unacceptable(request: &Request) -> bool {
    matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS")
        && request
            .path()
            .strip_prefix("/realms/")
            .and_then(|rest| rest.split_once("/.well-known/"))
            .is_some_and(|(name, alias)| {
                !name.is_empty() && !name.contains('/') && !alias.is_empty() && !alias.contains('/')
            })
        && !well_known_acceptable(
            request.header("Accept"),
            if request.method == "OPTIONS" { 1 } else { 2 },
        )
}

/// Whether an `Accept` header matches `getWellKnown`'s `@Produces` (RESTEasy ignores the ranges' parameters, `q=0`
/// included): no header, or one range compatible with `application/json` or `application/jwt`.
fn well_known_acceptable(accept: Option<&str>, produces: usize) -> bool {
    let Some(accept) = accept.filter(|a| !a.trim().is_empty()) else {
        return true;
    };
    accept.split(',').any(|range| {
        let range = range
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (ty, sub) = range.split_once('/').unwrap_or((range.as_str(), "*"));
        WELL_KNOWN_PRODUCES[..produces]
            .iter()
            .any(|(t, s)| (ty == "*" || ty == *t) && (sub == "*" || sub == *s))
    })
}

/// `KeycloakErrorHandler` on the `@Produces` mismatch: no realm in the session, so no security headers; an HTML
/// request gets the error page of the path's realm (`resolveRealm`, the admin realm `master` when that does not exist).
fn well_known_not_acceptable(request: &Request, name: &str) -> Response {
    let realm = super::realm(&percent_decode(name)).or_else(|| super::realm("master"));
    if let Some(mut page) = realm
        .as_deref()
        .and_then(|realm| crate::theme::resources::error_handler_page(request, realm, 406))
    {
        page.headers
            .retain(|(k, _)| matches!(*k, "content-length" | "Content-Type"));
        if request.method == "HEAD" {
            page.headers.retain(|(k, _)| *k != "content-length");
            page.body.clear();
        }
        return page.reason("Not Acceptable");
    }
    let mut r = Response::new(406);
    if request.method != "HEAD" {
        r = r.header("content-length", NOT_ACCEPTABLE.len().to_string());
    }
    r.header("Content-Type", "application/json")
        .reason("Not Acceptable")
        .body(if request.method == "HEAD" {
            ""
        } else {
            NOT_ACCEPTABLE
        })
}

/// `UmaConfiguration.create`: the OIDC document's fields it copies, in `OIDCConfigurationRepresentation`'s order
/// (unset ones left out), then the protection API's endpoints on the backend URL.
fn uma_configuration(oidc: &str, backend_url: &crate::hostname::Base) -> String {
    const COPIED: [&str; 15] = [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "introspection_endpoint",
        "end_session_endpoint",
        "frontchannel_logout_session_supported",
        "frontchannel_logout_supported",
        "jwks_uri",
        "grant_types_supported",
        "response_types_supported",
        "response_modes_supported",
        "registration_endpoint",
        "token_endpoint_auth_methods_supported",
        "token_endpoint_auth_signing_alg_values_supported",
        "scopes_supported",
    ];
    let document: serde_json::Value = serde_json::from_str(oidc).unwrap_or_default();
    let mut fields: Vec<String> = COPIED
        .iter()
        .filter_map(|key| {
            // `UmaConfiguration`'s own field defaults: `create` does not copy them.
            if key.starts_with("frontchannel_logout_") {
                return Some(format!("{}:true", json_string(key)));
            }
            let value = document.get(key)?;
            Some(format!("{}:{value}", json_string(key)))
        })
        .collect();
    for (key, path) in [
        (
            "resource_registration_endpoint",
            "/authz/protection/resource_set",
        ),
        ("permission_endpoint", "/authz/protection/permission"),
        ("policy_endpoint", "/authz/protection/uma-policy"),
    ] {
        fields.push(format!(
            "{}:{}",
            json_string(key),
            json_string(&backend_url.join(path))
        ));
    }
    format!("{{{}}}", fields.join(","))
}

/// A JSON error answer with the REST security headers.
pub(crate) fn json(realm: Option<&Realm>, status: u16, body: &'static str) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    security_headers(r, realm, true).body(body)
}

/// `DefaultSecurityHeadersProvider`: the REST set (JSON and XML answers) includes `X-Frame-Options`, the generic set
/// does not; values come from the realm's `_browser_header.*` attributes, empty ones are left out.
pub(crate) fn security_headers(mut r: Response, realm: Option<&Realm>, rest: bool) -> Response {
    for (key, name, default) in SECURITY_HEADERS {
        if name == "X-Frame-Options" && !rest {
            continue;
        }
        let value = realm
            .and_then(|realm| realm.attribute(&format!("_browser_header.{key}")))
            .unwrap_or(default);
        if !value.is_empty() {
            r = r.header(name, value);
        }
    }
    r
}

/// `DefaultSecurityHeadersProvider.addHtmlHeaders`: every `BrowserSecurityHeaders` value, for HTML answers and for
/// any answer to a form request that is not JSON or XML (`isHtml` looks at the request's media type too), sorted by
/// header name as the answers carry them.
pub(crate) fn html_security_headers(mut r: Response, realm: Option<&Realm>) -> Response {
    const CSP: [(&str, &str, &str); 2] = [
        (
            "contentSecurityPolicy",
            "Content-Security-Policy",
            "frame-src 'self'; frame-ancestors 'self'; object-src 'none';",
        ),
        (
            "contentSecurityPolicyReportOnly",
            "Content-Security-Policy-Report-Only",
            "",
        ),
    ];
    for (key, name, default) in CSP.into_iter().chain(SECURITY_HEADERS) {
        let value = realm
            .and_then(|realm| realm.attribute(&format!("_browser_header.{key}")))
            .unwrap_or(default);
        if !value.is_empty() {
            r = r.header(name, value);
        }
    }
    r
}

/// `ContentSecurityPolicyBuilder.create(value).addFrameSrc(source).build()`
/// (`server-spi-private/.../ContentSecurityPolicyBuilder.java`): the directives split at `;`, name and value trimmed
/// (`parse`), a repeated name joins its values with a space (`add`), the source appended to `frame-src` (added when
/// absent), rebuilt as `name value; ` with the last space dropped (`build`).
pub(crate) fn add_frame_src(value: &str, source: &str) -> String {
    let mut directives: Vec<(String, String)> = Vec::new();
    let mut add = |name: &str, v: &str| match directives.iter_mut().find(|(n, _)| n == name) {
        Some(d) if !d.1.is_empty() => d.1 = format!("{} {v}", d.1),
        Some(d) => d.1 = v.to_owned(),
        None => directives.push((name.to_owned(), v.to_owned())),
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

/// `NotFoundException("Realm does not exist")` (`RealmsResource.init` and every `{realm}` locator) as
/// `KeycloakErrorHandler` renders it for an HTML request: `resolveRealm` finds no realm by the path's name and falls
/// back to the admin realm, whose login theme's `error.ftl` answers 404. A `HEAD` carries the page's headers without
/// its length or body. `None` for a request that is not HTML (the JSON `Realm does not exist`), or when the path names
/// no realm segment, or names a realm that exists.
pub(crate) fn unknown_realm_page(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let name = rest.split('/').next().unwrap_or(rest);
    if name.is_empty() || super::realm(&percent_decode(name)).is_some() {
        return None;
    }
    let master = super::realm(super::seed::ADMIN_REALM)?;
    let mut page = crate::theme::resources::error_handler_page(request, &master, 404)?;
    if request.method == "HEAD" {
        page.headers.retain(|(k, _)| *k != "content-length");
        page.body.clear();
    }
    Some(page)
}

/// The `{client_id}` of `clients/{client_id}/redirect` (a trailing `/` matches too), still percent-encoded.
fn redirect_client_id(tail: &str) -> Option<&str> {
    let rest = tail.strip_prefix("clients/")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let client_id = rest.strip_suffix("/redirect")?;
    (!client_id.is_empty() && !client_id.contains('/')).then_some(client_id)
}

/// `RealmsResource.getRedirect` (`GET {realm}/clients/{client_id}/redirect`): a 303 to the client's base URL resolved
/// against its root URL, or a `null` answer (RESTEasy's 204) for an unknown client and for one with neither URL. An
/// unknown realm is `NotFoundException("Realm does not exist")`, as JSON or the login theme's error page.
fn client_redirect(request: &Request, name: &str, client_id: &str) -> Option<Response> {
    let Some(realm) = super::realm(&percent_decode(name)) else {
        return Some(
            unknown_realm_page(request).unwrap_or_else(|| json(None, 404, REALM_NOT_FOUND)),
        );
    };
    let realm = &*realm;
    let client = realm.any_client_by_client_id(&percent_decode(client_id));
    let column = |c: &super::model::Client, name: &str| {
        c.columns
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let urls = client.map(|c| (column(c, "root_url"), column(c, "base_url")));
    let target = match urls {
        None | Some((None, None)) => None,
        Some((Some(root), base)) if base.as_deref().is_none_or(str::is_empty) => Some(root),
        Some((root, base)) => resolve_relative_uri(request, realm, root.as_deref(), base),
    };
    let Some(target) = target else {
        return Some(crate::admin::security_headers_by_media_type(
            Response::new(204),
            request,
            Some(realm),
        ));
    };
    // `KeycloakUriBuilder.fromUri(..).build()` with no values: a `{..}` template left in the URL (an unresolved
    // `${authBaseUrl}` root URL) throws, `KeycloakErrorHandler`'s 500.
    if target.find('{').is_some_and(|i| target[i..].contains('}')) {
        crate::oidc::log_uncaught(
            "java.lang.IllegalArgumentException: You did not supply enough values to fill path parameters",
        );
        return Some(json(Some(realm), 500, UNKNOWN_ERROR));
    }
    // The security headers and `Location` sorted by name, as the oracle writes them.
    let mut headers =
        crate::admin::security_headers_by_media_type(Response::new(303), request, Some(realm))
            .headers;
    headers.push(("Location", target));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(303).reason("See Other");
    r.headers = headers;
    if request.method != "HEAD" {
        r = r.header("content-length", "0");
    }
    Some(r)
}

/// `ResolveRelative.resolveRelativeUri(session, rootUrl, url)`: a URL that does not start with `/` as it is, else after
/// the root URL (`${authBaseUrl}` and `${authAdminUrl}` the request's frontend and admin base URLs), else on the
/// frontend URL's origin (`UriBuilder.fromUri(frontendUrl).replacePath(url)`); then `StringPropertyReplacer`.
fn resolve_relative_uri(
    request: &Request,
    realm: &Realm,
    root: Option<&str>,
    url: Option<String>,
) -> Option<String> {
    use crate::hostname::UrlType;
    let url = url?;
    let resolved = if !url.starts_with('/') {
        url
    } else {
        match root.filter(|r| !r.is_empty()) {
            Some("${authBaseUrl}") => {
                format!("{}{url}", crate::hostname::frontend(request, Some(realm)))
            }
            Some("${authAdminUrl}") => format!(
                "{}{url}",
                crate::hostname::base_url(request, Some(realm), UrlType::Admin)
            ),
            Some(r) => format!("{r}{url}"),
            None => {
                let frontend = crate::hostname::frontend(request, Some(realm));
                let authority = frontend.find("://").map_or(0, |i| i + 3);
                let end = frontend[authority..]
                    .find('/')
                    .map_or(frontend.len(), |i| authority + i);
                format!("{}{url}", &frontend[..end])
            }
        }
    };
    Some(crate::validation::replace_properties(&resolved))
}

/// The FRONTEND base URL before a realm is known (`hostname::frontend`).
pub(crate) fn base_url(request: &Request) -> String {
    crate::hostname::frontend(request, None)
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).expect("string")
}

/// `PublishedRealmRepresentation`: the public key is `getActiveRsaKey(realm)`'s, which creates the `fallback-RS256`
/// component when the realm has no active RS256 key.
fn realm_info(realm: &Realm, realm_url: &crate::hostname::Base) -> String {
    let key = crate::realm::keys::active_or_fallback_blocking(realm, "SIG", "RS256");
    let public_key = match key.as_ref().map(|k| &k.material) {
        Ok(Material::Rsa { key, .. }) => json_string(&crypto::b64(&key.spki_der())),
        _ => "null".into(),
    };
    format!(
        r#"{{"realm":{},"public_key":{public_key},"token-service":{},"account-service":{},"tokens-not-before":{}}}"#,
        json_string(&realm.name),
        json_string(&realm_url.join("/protocol/openid-connect")),
        json_string(&realm_url.join("/account")),
        realm.not_before
    )
}

/// The `well-known` factories built on `OIDCWellKnownProviderFactory`, each with its own `spi-well-known--<id>--*`
/// options.
#[derive(Clone, Copy)]
enum WellKnownAlias {
    OpenIdConfiguration,
    OAuth2,
}

impl WellKnownAlias {
    const ALL: [WellKnownAlias; 2] = [WellKnownAlias::OpenIdConfiguration, WellKnownAlias::OAuth2];

    fn id(self) -> &'static str {
        match self {
            WellKnownAlias::OpenIdConfiguration => "openid-configuration",
            WellKnownAlias::OAuth2 => "oauth-authorization-server",
        }
    }
}

/// What `OIDCWellKnownProviderFactory.init` reads: `include-client-scopes` and the parsed
/// `openid-configuration-override` file, its members in file order (a repeated member keeps its first place and its
/// last value, as a `LinkedHashMap` does).
struct WellKnownSettings {
    include_client_scopes: bool,
    config_override: Option<Vec<(String, Untyped)>>,
}

use crate::admin::components::up_config::Untyped;

/// The Java type of an `OIDCConfigurationRepresentation` property, which decides how Jackson binds a value to it.
#[derive(Clone, Copy)]
enum Property {
    /// `String`.
    Str,
    /// `Boolean`.
    Bool,
    /// `List<String>` (an `ArrayList`).
    List,
    /// `MTLSEndpointAliases`.
    Aliases,
}

/// `OIDCConfigurationRepresentation`'s `@JsonProperty` names in declaration order, the order Jackson writes them in;
/// any other member is an `otherClaims` entry (`@JsonAnyGetter`), written after them.
const OIDC_CONFIGURATION_PROPERTIES: [(&str, Property); 57] = [
    ("issuer", Property::Str),
    ("authorization_endpoint", Property::Str),
    ("token_endpoint", Property::Str),
    ("introspection_endpoint", Property::Str),
    ("userinfo_endpoint", Property::Str),
    ("end_session_endpoint", Property::Str),
    ("frontchannel_logout_session_supported", Property::Bool),
    ("frontchannel_logout_supported", Property::Bool),
    ("jwks_uri", Property::Str),
    ("check_session_iframe", Property::Str),
    ("grant_types_supported", Property::List),
    ("acr_values_supported", Property::List),
    ("response_types_supported", Property::List),
    ("subject_types_supported", Property::List),
    ("prompt_values_supported", Property::List),
    ("id_token_signing_alg_values_supported", Property::List),
    ("id_token_encryption_alg_values_supported", Property::List),
    ("id_token_encryption_enc_values_supported", Property::List),
    ("userinfo_signing_alg_values_supported", Property::List),
    ("userinfo_encryption_alg_values_supported", Property::List),
    ("userinfo_encryption_enc_values_supported", Property::List),
    (
        "request_object_signing_alg_values_supported",
        Property::List,
    ),
    (
        "request_object_encryption_alg_values_supported",
        Property::List,
    ),
    (
        "request_object_encryption_enc_values_supported",
        Property::List,
    ),
    ("response_modes_supported", Property::List),
    ("registration_endpoint", Property::Str),
    ("token_endpoint_auth_methods_supported", Property::List),
    (
        "token_endpoint_auth_signing_alg_values_supported",
        Property::List,
    ),
    (
        "introspection_endpoint_auth_methods_supported",
        Property::List,
    ),
    (
        "introspection_endpoint_auth_signing_alg_values_supported",
        Property::List,
    ),
    ("authorization_signing_alg_values_supported", Property::List),
    (
        "authorization_encryption_alg_values_supported",
        Property::List,
    ),
    (
        "authorization_encryption_enc_values_supported",
        Property::List,
    ),
    ("claims_supported", Property::List),
    ("claim_types_supported", Property::List),
    ("claims_parameter_supported", Property::Bool),
    ("scopes_supported", Property::List),
    ("request_parameter_supported", Property::Bool),
    ("request_uri_parameter_supported", Property::Bool),
    ("require_request_uri_registration", Property::Bool),
    ("code_challenge_methods_supported", Property::List),
    ("tls_client_certificate_bound_access_tokens", Property::Bool),
    ("dpop_signing_alg_values_supported", Property::List),
    ("revocation_endpoint", Property::Str),
    ("revocation_endpoint_auth_methods_supported", Property::List),
    (
        "revocation_endpoint_auth_signing_alg_values_supported",
        Property::List,
    ),
    ("backchannel_logout_supported", Property::Bool),
    ("backchannel_logout_session_supported", Property::Bool),
    ("device_authorization_endpoint", Property::Str),
    ("backchannel_token_delivery_modes_supported", Property::List),
    ("backchannel_authentication_endpoint", Property::Str),
    (
        "backchannel_authentication_request_signing_alg_values_supported",
        Property::List,
    ),
    ("require_pushed_authorization_requests", Property::Bool),
    ("pushed_authorization_request_endpoint", Property::Str),
    ("mtls_endpoint_aliases", Property::Aliases),
    (
        "authorization_response_iss_parameter_supported",
        Property::Bool,
    ),
    ("authorization_details_types_supported", Property::List),
];

/// `MTLSEndpointAliases`' `@JsonProperty` names (all `String`) in declaration order; any other member is one of its
/// `otherClaims`.
const MTLS_ENDPOINT_ALIASES_PROPERTIES: [&str; 8] = [
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "device_authorization_endpoint",
    "registration_endpoint",
    "userinfo_endpoint",
    "pushed_authorization_request_endpoint",
    "backchannel_authentication_endpoint",
];

impl WellKnownSettings {
    /// `OIDCWellKnownProviderFactory.init` (:54-61) on `spi-well-known--<id>--*`, with its records when `log`.
    fn read(config: &crate::config::Config, alias: WellKnownAlias, log: bool) -> WellKnownSettings {
        const CATEGORY: &str = "org.keycloak.protocol.oidc.OIDCWellKnownProviderFactory";
        let get = |property: &str| {
            crate::providers::server_options::scope_get(config, "well-known", alias.id(), property)
        };
        let include_client_scopes =
            get("include-client-scopes").map_or(true, |v| crate::storage::smallrye_bool(&v));
        let record = |level: crate::logging::Level, message: String| {
            if log {
                crate::logging::log_lazy(level, CATEGORY, "main", 1, || message);
            }
        };
        record(
            crate::logging::Level::Debug,
            format!("Include Client Scopes in OIDC Well-known endpoint: {include_client_scopes}"),
        );
        let config_override = get("openid-configuration-override")
            .filter(|file| !file.is_empty())
            .and_then(|file| {
                let (value, message) = match read_config_override(&file) {
                    Ok(value) => (
                        value,
                        (
                            crate::logging::Level::Info,
                            format!(
                                "Overriding default OIDC well-known endpoint configuration with the options from file '{file}'"
                            ),
                        ),
                    ),
                    Err(OverrideError::NotFound(exception)) => (
                        None,
                        (
                            crate::logging::Level::Warn,
                            format!(
                                "Unable to find file specified for openid-configuration-override on custom location '{file}'. Will stick to the default configuration for OIDC WellKnown endpoint: {exception}"
                            ),
                        ),
                    ),
                    Err(OverrideError::Malformed(exception)) => (
                        None,
                        (
                            crate::logging::Level::Warn,
                            format!(
                                "Error when trying to deserialize JSON from the file '{file}'. Check the JSON format. Will stick to the default configuration for OIDC WellKnown endpoint: {exception}"
                            ),
                        ),
                    ),
                };
                record(message.0, message.1);
                value
            });
        WellKnownSettings {
            include_client_scopes,
            config_override,
        }
    }

    /// `OIDCWellKnownProvider.checkConfigOverride`: the document as a map, the override's members put over it, then
    /// `convertValue` into an `OIDCConfigurationRepresentation` and written with `NON_NULL`. The map goes through
    /// `NON_NULL` too, so a `null` member is absent: a known property keeps its field default (`true` for the two
    /// `frontchannel_logout_*` ones, else none), an unknown one drops out. The other values bind as Jackson binds them
    /// ([`bind_property`]); the first one it refuses, in map order, fails the request with that message.
    fn apply(&self, document: String) -> Result<String, String> {
        let Some(config_override) = &self.config_override else {
            return Ok(document);
        };
        let Ok(serde_json::Value::Object(mut map)) =
            serde_json::from_str::<serde_json::Value>(&document)
        else {
            return Ok(document);
        };
        // `convertValue(config, Map.class)`: the document's members in declaration order, `otherClaims` after them.
        let mut members: Vec<(String, Untyped)> = Vec::with_capacity(map.len());
        for (key, _) in OIDC_CONFIGURATION_PROPERTIES {
            if let Some(value) = map.remove(key) {
                members.push((key.to_owned(), untyped(value)));
            }
        }
        members.extend(map.into_iter().map(|(key, value)| (key, untyped(value))));
        for (key, value) in config_override {
            match members.iter_mut().find(|(k, _)| k == key) {
                Some(member) => member.1 = value.clone(),
                None => members.push((key.clone(), value.clone())),
            }
        }
        let mut known: [Option<Option<String>>; 57] = [const { None }; 57];
        let mut others = Vec::new();
        for (key, value) in members.iter().filter(|(_, value)| *value != Untyped::Null) {
            match OIDC_CONFIGURATION_PROPERTIES
                .iter()
                .position(|(name, _)| name == key)
            {
                Some(i) => {
                    known[i] = Some(
                        bind_property(OIDC_CONFIGURATION_PROPERTIES[i].1, value).map_err(|e| {
                            e.message(&format!(
                                "org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"{key}\"]"
                            ))
                        })?,
                    );
                }
                None => others.push((key, value)),
            }
        }
        let mut fields = Vec::new();
        for (i, (key, _)) in OIDC_CONFIGURATION_PROPERTIES.iter().enumerate() {
            let value = match &known[i] {
                Some(value) => value.clone(),
                None if key.starts_with("frontchannel_logout_") => Some("true".to_owned()),
                None => None,
            };
            if let Some(value) = value {
                fields.push(format!("{}:{value}", json_string(key)));
            }
        }
        for (key, value) in others {
            fields.push(format!("{}:{}", json_string(key), untyped_json(value)));
        }
        Ok(format!("{{{}}}", fields.join(",")))
    }
}

/// A Jackson binding failure: the exception's message without its location and reference chain, and the chain's
/// links below the property that failed.
struct BindError {
    message: String,
    chain: String,
}

impl BindError {
    fn new(message: String) -> BindError {
        BindError {
            message,
            chain: String::new(),
        }
    }

    fn below(mut self, link: &str) -> BindError {
        self.chain = format!("->{link}{}", self.chain);
        self
    }

    /// The `IllegalArgumentException` message `convertValue` throws: the cause's message, located nowhere (a
    /// `TokenBuffer` has no source), with the reference chain from `property` down.
    fn message(self, property: &str) -> String {
        format!(
            "{}\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: {property}{})",
            self.message, self.chain
        )
    }
}

/// `JsonToken.valueDescFor` and the token's name, for a value Jackson cannot take.
fn token(value: &Untyped) -> (&'static str, &'static str) {
    match value {
        Untyped::Array(_) => ("Array", "START_ARRAY"),
        Untyped::Object(_) => ("Object", "START_OBJECT"),
        Untyped::Str(_) => ("String", "VALUE_STRING"),
        Untyped::Bool(true) => ("Boolean", "VALUE_TRUE"),
        Untyped::Bool(false) => ("Boolean", "VALUE_FALSE"),
        Untyped::Double(_) => ("Floating-point", "VALUE_NUMBER_FLOAT"),
        Untyped::Int(_) => ("Integer", "VALUE_NUMBER_INT"),
        Untyped::Null => ("Null", "VALUE_NULL"),
    }
}

/// `handleUnexpectedToken`'s message.
fn mismatch(type_desc: &str, value: &Untyped) -> BindError {
    let (shape, name) = token(value);
    BindError::new(format!(
        "Cannot deserialize value of type `{type_desc}` from {shape} value (token `JsonToken.{name}`)"
    ))
}

/// A document value (keyclaw's own, so its numbers are plain) as the untyped map holds it.
fn untyped(value: serde_json::Value) -> Untyped {
    use serde_json::Value;
    match value {
        Value::Null => Untyped::Null,
        Value::Bool(b) => Untyped::Bool(b),
        Value::Number(n) if n.is_f64() => Untyped::Double(n.as_f64().unwrap_or(f64::NAN)),
        Value::Number(n) => Untyped::Int(n.to_string()),
        Value::String(s) => Untyped::Str(s),
        Value::Array(items) => Untyped::Array(items.into_iter().map(untyped).collect()),
        Value::Object(members) => Untyped::Object(
            members
                .into_iter()
                .map(|(key, value)| (key, untyped(value)))
                .collect(),
        ),
    }
}

/// `Double.toString`.
fn double_text(v: f64) -> String {
    if v.is_nan() {
        "NaN".to_owned()
    } else if v.is_infinite() {
        if v > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else {
        crate::admin::components::up_config::java_double(&v.to_string())
            .unwrap_or_else(|| v.to_string())
    }
}

/// A value bound to an `OIDCConfigurationRepresentation` property, as JSON text (`None`: Java `null`, left out).
fn bind_property(property: Property, value: &Untyped) -> Result<Option<String>, BindError> {
    const ALIASES: &str = "org.keycloak.protocol.oidc.representations.MTLSEndpointAliases";
    match property {
        Property::Str => bind_string(value).map(|s| Some(json_string(&s))),
        // `NumberDeserializers.BooleanDeserializer`: a string is trimmed; `""` and `"null"` are `null`.
        Property::Bool => match value {
            Untyped::Bool(b) => Ok(Some(b.to_string())),
            // `_coerceBooleanFromInt`: any integer but zero is `true`.
            Untyped::Int(text) => Ok(Some((text != "0").to_string())),
            Untyped::Str(s) => match java_trim(s) {
                "true" | "True" | "TRUE" => Ok(Some("true".into())),
                "false" | "False" | "FALSE" => Ok(Some("false".into())),
                "" | "null" => Ok(None),
                s => Err(BindError::new(format!(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"{s}\": only \"true\" or \"false\" recognized"
                ))),
            },
            _ => Err(mismatch("java.lang.Boolean", value)),
        },
        // `StringCollectionDeserializer` into an `ArrayList`: no single value is taken for a list.
        Property::List => match value {
            Untyped::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    out.push(match item {
                        Untyped::Null => "null".to_owned(),
                        item => json_string(
                            &bind_string(item)
                                .map_err(|e| e.below(&format!("java.util.ArrayList[{i}]")))?,
                        ),
                    });
                }
                Ok(Some(format!("[{}]", out.join(","))))
            }
            Untyped::Str(s) => Err(from_string(
                s,
                "element of `java.util.ArrayList`",
                "java.util.ArrayList",
            )),
            _ => Err(mismatch("java.util.ArrayList<java.lang.String>", value)),
        },
        // `BeanDeserializer` for `MTLSEndpointAliases`: its `String` properties, the other members kept as they are.
        Property::Aliases => {
            match value {
                Untyped::Object(members) => {
                    let mut known: [Option<String>; 8] = [const { None }; 8];
                    let mut others = Vec::new();
                    for (key, value) in members.iter().filter(|(_, value)| *value != Untyped::Null)
                    {
                        match MTLS_ENDPOINT_ALIASES_PROPERTIES
                            .iter()
                            .position(|name| name == key)
                        {
                            Some(i) => {
                                known[i] = Some(
                                    bind_string(value)
                                        .map_err(|e| e.below(&format!("{ALIASES}[\"{key}\"]")))?,
                                );
                            }
                            None => others.push((key, value)),
                        }
                    }
                    let mut fields: Vec<String> = MTLS_ENDPOINT_ALIASES_PROPERTIES
                        .iter()
                        .zip(known)
                        .filter_map(|(key, value)| {
                            Some(format!("{}:{}", json_string(key), json_string(&value?)))
                        })
                        .collect();
                    fields.extend(others.into_iter().map(|(key, value)| {
                        format!("{}:{}", json_string(key), untyped_json(value))
                    }));
                    Ok(Some(format!("{{{}}}", fields.join(","))))
                }
                Untyped::Str(s) => Err(from_string(s, &format!("`{ALIASES}` value"), ALIASES)),
                // `ValueInstantiator`'s refusals of a scalar without a matching creator.
                Untyped::Bool(b) => Err(no_creator(
                    ALIASES,
                    &format!(
                        "no boolean/Boolean-argument constructor/factory method to deserialize from boolean value ({b})"
                    ),
                )),
                Untyped::Int(text) => {
                    let kind = match value.int_kind() {
                        Some("int") => "int/Int",
                        Some("long") => "long/Long",
                        _ => "BigInteger",
                    };
                    Err(no_creator(
                        ALIASES,
                        &format!(
                            "no {kind}-argument constructor/factory method to deserialize from Number value ({text})"
                        ),
                    ))
                }
                Untyped::Double(v) => Err(no_creator(
                    ALIASES,
                    &format!(
                        "no double/Double-argument constructor/factory method to deserialize from Number value ({})",
                        double_text(*v)
                    ),
                )),
                _ => Err(mismatch(ALIASES, value)),
            }
        }
    }
}

/// `StringDeserializer`: any scalar as its text.
fn bind_string(value: &Untyped) -> Result<String, BindError> {
    match value {
        Untyped::Str(s) => Ok(s.clone()),
        Untyped::Bool(b) => Ok(b.to_string()),
        Untyped::Int(text) => Ok(text.clone()),
        Untyped::Double(v) => Ok(double_text(*v)),
        _ => Err(mismatch("java.lang.String", value)),
    }
}

fn no_creator(class: &str, what: &str) -> BindError {
    BindError::new(format!(
        "Cannot construct instance of `{class}` (although at least one Creator exists): {what}"
    ))
}

/// A string where a container or bean is expected: a blank one is an empty string Jackson does not coerce, any other
/// (trimmed) finds no `String` creator.
fn from_string(s: &str, empty_target: &str, class: &str) -> BindError {
    let s = java_trim(s);
    if s.is_empty() {
        return BindError::new(format!(
            "Cannot coerce empty String (\"\") to {empty_target} (but could if coercion was enabled using `CoercionConfig`)"
        ));
    }
    no_creator(
        class,
        &format!(
            "no String-argument constructor/factory method to deserialize from String value ('{s}')"
        ),
    )
}

/// `String.trim`: every character up to U+0020 at either end.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// An untyped (`Object`) value as `NON_NULL` writes it: `null` map entries left out at every depth, array elements
/// kept, doubles as `Double.toString` (a non-finite one as a string: `WRITE_NAN_AS_STRINGS`).
fn untyped_json(value: &Untyped) -> String {
    match value {
        Untyped::Object(members) => format!(
            "{{{}}}",
            members
                .iter()
                .filter(|(_, value)| *value != Untyped::Null)
                .map(|(key, value)| format!("{}:{}", json_string(key), untyped_json(value)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Untyped::Array(items) => format!(
            "[{}]",
            items.iter().map(untyped_json).collect::<Vec<_>>().join(",")
        ),
        Untyped::Double(v) if !v.is_finite() => json_string(&double_text(*v)),
        Untyped::Double(v) => double_text(*v),
        Untyped::Int(text) => text.clone(),
        Untyped::Str(s) => json_string(s),
        Untyped::Bool(b) => b.to_string(),
        Untyped::Null => "null".to_owned(),
    }
}

/// Why `initConfigOverrideFromFile` keeps the default document, with the exception's `toString()` (and its cause's
/// line) as the WARN prints it after the message.
enum OverrideError {
    /// `FindFile.findFile`'s `RuntimeException`.
    NotFound(String),
    /// `JsonSerialization.readValue(is, Map.class)`'s `IOException`.
    Malformed(String),
}

const JACKSON_SOURCE: &str =
    "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)";

/// `initConfigOverrideFromFile`: the file (relative to the working directory, as `FileInputStream` opens it) read as a
/// JSON object; a `null` document is no override.
fn read_config_override(file: &str) -> Result<Option<Vec<(String, Untyped)>>, OverrideError> {
    // keyclaw's class path holds no such resource.
    if file.starts_with("classpath:") {
        return Err(OverrideError::NotFound(format!(
            "java.lang.RuntimeException: Unable to find config from classpath: {file}"
        )));
    }
    let bytes = std::fs::read(file).map_err(|e| {
        // `FileInputStream`'s `FileNotFoundException`: `path (reason)`, wrapped in a `RuntimeException`.
        let reason = e.to_string();
        let reason = reason.split(" (os error").next().unwrap_or(&reason);
        let cause = format!("java.io.FileNotFoundException: {file} ({reason})");
        OverrideError::NotFound(format!(
            "java.lang.RuntimeException: {cause}\nCaused by: {cause}"
        ))
    })?;
    // `ByteSourceJsonBootstrapper` skips a UTF-8 byte order mark.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let text = String::from_utf8_lossy(bytes);
    // The location of an empty input is line 1, whatever whitespace it holds.
    if text.trim_start_matches([' ', '\t', '\n', '\r']).is_empty() {
        return Err(OverrideError::Malformed(format!(
            "com.fasterxml.jackson.databind.exc.MismatchedInputException: No content to map due to end-of-input\n at {JACKSON_SOURCE}; line: 1]"
        )));
    }
    use crate::admin::components::up_config::{Read, read_untyped_map};
    let (read, names, members) = read_untyped_map(bytes);
    match read {
        Read::NullEntry => return Ok(None),
        // The members as Jackson's `LinkedHashMap` holds them.
        Read::Bound { .. } => return Ok(Some(members)),
        Read::Refused(message) => {
            let class = if message.starts_with("Unexpected end-of-input") {
                "com.fasterxml.jackson.core.io.JsonEOFException"
            } else if message.starts_with("Cannot coerce") {
                "com.fasterxml.jackson.databind.exc.InvalidFormatException"
            } else if message.starts_with("Cannot ") {
                "com.fasterxml.jackson.databind.exc.MismatchedInputException"
            } else {
                "com.fasterxml.jackson.core.JsonParseException"
            };
            return Err(OverrideError::Malformed(format!("{class}: {message}")));
        }
        Read::Unknown(_) => {}
    }
    // What the parser port cannot tell (`Read::Unknown`: a lone surrogate escape, extreme nesting or lengths): serde
    // reads it. Jackson reads the first value and ignores what follows it (`FAIL_ON_TRAILING_TOKENS` is off).
    let mut values = serde_json::Deserializer::from_str(&text).into_iter::<serde_json::Value>();
    match values.next() {
        // The members in the order the parser met them (a `LinkedHashMap`'s), any it could not name after them.
        Some(Ok(serde_json::Value::Object(mut map))) => {
            let mut members: Vec<(String, serde_json::Value)> = names
                .into_iter()
                .filter_map(|name| map.remove(&name).map(|value| (name, value)))
                .collect();
            members.extend(map);
            Ok(Some(
                members
                    .into_iter()
                    .map(|(key, value)| (key, untyped(value)))
                    .collect(),
            ))
        }
        Some(Ok(serde_json::Value::Null)) | None => Ok(None),
        // serde's description stands in.
        Some(Ok(_)) => Err(OverrideError::Malformed(
            "com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type `java.util.LinkedHashMap<java.lang.Object,java.lang.Object>`".into(),
        )),
        Some(Err(e)) => Err(OverrideError::Malformed(format!(
            "com.fasterxml.jackson.core.JsonParseException: {e}\n at {JACKSON_SOURCE}; line: {}, column: {}]",
            e.line(),
            e.column()
        ))),
    }
}

static WELL_KNOWN_SETTINGS: std::sync::OnceLock<[WellKnownSettings; 2]> =
    std::sync::OnceLock::new();

/// `OIDCWellKnownProviderFactory.init` and `OAuth2WellKnownProviderFactory.init` at server start, with their records.
pub fn well_known_init(config: &crate::config::Config) {
    let _ = WELL_KNOWN_SETTINGS
        .set(WellKnownAlias::ALL.map(|alias| WellKnownSettings::read(config, alias, true)));
}

/// An alias' settings: what [`well_known_init`] read, else read now from the server options without records.
fn well_known_settings(alias: WellKnownAlias) -> &'static WellKnownSettings {
    let all = WELL_KNOWN_SETTINGS.get_or_init(|| {
        let config = crate::providers::server_options::get();
        WellKnownAlias::ALL.map(|alias| WellKnownSettings::read(config, alias, false))
    });
    &all[alias as usize]
}

/// `JWKBuilder.rsa` / `JWKBuilder.ec` / `JWKBuilder.okp`: `kid`, `kty`, `alg`, `use`, then the certificate chain and its
/// thumbprints, then `n`, `e` (RSA) or `crv`, `x`, `y` (EC); `crv`, `x` (OKP).
fn jwk(key: &Key) -> Option<String> {
    jwk_with(key, JwkShape::default())
}

/// How a testsuite realm resource differs from the standard `JWKBuilder` call: the `use` it clears
/// (`setPublicKeyUse(null)`) and whether an EC key carries its certificate (`ec(key, use)` adds none).
#[derive(Clone, Copy)]
pub(crate) struct JwkShape {
    pub(crate) with_use: bool,
    pub(crate) ec_certificate: bool,
}

impl Default for JwkShape {
    fn default() -> Self {
        Self {
            with_use: true,
            ec_certificate: true,
        }
    }
}

pub(crate) fn jwk_with(key: &Key, shape: JwkShape) -> Option<String> {
    let mut fields = vec![
        format!(r#""kid":{}"#, json_string(&key.kid)),
        format!(r#""kty":{}"#, json_string(key.key_type)),
        format!(r#""alg":{}"#, json_string(&key.algorithm)),
    ];
    if shape.with_use {
        fields.push(format!(
            r#""use":{}"#,
            json_string(&key.key_use.to_ascii_lowercase())
        ));
    }
    // `EdECUtilsImpl.okp`: `crv` and `x`, no certificate.
    if let Some(okp) = crate::realm::keys::okp_public(key) {
        fields.push(format!(r#""crv":{}"#, json_string(okp.curve)));
        fields.push(format!(
            r#""x":{}"#,
            json_string(&crypto::b64url(&okp.raw()?))
        ));
        return Some(format!("{{{}}}", fields.join(",")));
    }
    let certificate = match &key.material {
        Material::Rsa { certificate, .. } | Material::Ec { certificate, .. } => certificate,
        Material::Okp { .. } | Material::Secret(_) => return None,
    };
    let ec = matches!(key.material, Material::Ec { .. });
    if let Some(cert) = certificate.as_ref().filter(|_| !ec || shape.ec_certificate) {
        fields.push(format!(r#""x5c":[{}]"#, json_string(&cert.stored())));
        fields.push(format!(r#""x5t":{}"#, json_string(&cert.x5t())));
        fields.push(format!(r#""x5t#S256":{}"#, json_string(&cert.x5t_s256())));
    }
    match &key.material {
        Material::Rsa { key: rsa, .. } => {
            fields.push(format!(
                r#""n":{}"#,
                json_string(&crypto::b64url(&rsa.modulus()))
            ));
            fields.push(format!(
                r#""e":{}"#,
                json_string(&crypto::b64url(&rsa.exponent()))
            ));
        }
        Material::Ec { key: ec, .. } => {
            let (crv, x, y) = crate::realm::keys::ec_jwk_point(ec);
            fields.push(format!(r#""crv":{}"#, json_string(&crv)));
            fields.push(format!(r#""x":{}"#, json_string(&x)));
            fields.push(format!(r#""y":{}"#, json_string(&y)));
        }
        // Edwards-curve keys returned above through `okp_public`.
        Material::Okp { .. } | Material::Secret(_) => return None,
    }
    Some(format!("{{{}}}", fields.join(",")))
}

/// The realm's enabled keys as the testsuite's `MissingUseJwksRestResource` / `UnsupportedKeyJwksRestResource` list them
/// (`session.keys().getKeysStream(realm)`, `ec(key, use)` without a certificate), with the `use` of RSA and EC keys
/// cleared when `with_use` is false (OKP keys keep theirs), and `extra` entries appended.
pub(crate) fn jwks_body_shaped(realm: &Realm, with_use: bool, extra: &[&str]) -> String {
    let mut keys: Vec<String> = realm
        .keys
        .iter()
        .filter(|k| k.status().enabled())
        .filter_map(|k| {
            let okp = matches!(k.material, Material::Okp { .. });
            jwk_with(
                k,
                JwkShape {
                    with_use: with_use || okp,
                    ec_certificate: false,
                },
            )
        })
        .collect();
    keys.extend(extra.iter().map(|e| e.to_string()));
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

/// `JWKSServerUtils.getRealmJwks`: every enabled key with a public key, in key manager order.
pub(crate) fn jwks_body(realm: &Realm) -> String {
    let keys: Vec<String> = realm
        .keys
        .iter()
        .filter(|k| k.status().enabled())
        .filter_map(jwk)
        .collect();
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

/// The characters that separate request query parameters. Vert.x decodes `HttpServerRequest.params()` with Netty's
/// `QueryStringDecoder` and `semicolonIsNormalChar` false, so `;` separates parameters as `&` does (an escaped
/// `&amp;` link yields an empty `amp` parameter and the next one). A `%3B` stays a character; form bodies and
/// `UriBuilder.replaceQueryParam` split on `&` only.
pub(crate) const QUERY_SEPARATORS: [char; 2] = ['&', ';'];

pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("x"), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A path segment as `UriBuilder` encodes a template value.
pub(crate) fn path_segment(s: &str) -> String {
    s.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&c) {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `checkConfigOverride` on Jackson 2.19.2 and keycloak-core 26.5.3: each override over a small
    /// document, with the document Jackson writes or the `IllegalArgumentException` message it throws. Member order is
    /// not compared (`otherClaims` is a `HashMap`); the text of every value is.
    #[test]
    fn override_values_bind_as_jackson_binds_them() {
        const DOCUMENT: &str = r#"{"issuer":"http://x/realms/m","frontchannel_logout_session_supported":true,"frontchannel_logout_supported":true,"grant_types_supported":["authorization_code"],"claims_parameter_supported":true}"#;
        let cases: &[(&str, Result<&str, &str>)] = &[
            (
                "{\"issuer\": 1}",
                Ok(
                    "{\"issuer\":\"1\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 1.5}",
                Ok(
                    "{\"issuer\":\"1.5\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 1e7}",
                Ok(
                    "{\"issuer\":\"1.0E7\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 12345678901234567890}",
                Ok(
                    "{\"issuer\":\"12345678901234567890\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": true}",
                Ok(
                    "{\"issuer\":\"true\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": []}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"issuer\": [\"a\"]}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"issuer\": {}}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Object value (token `JsonToken.START_OBJECT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"issuer\": \"\"}",
                Ok(
                    "{\"issuer\":\"\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"false\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":false}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"TRUE\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"True\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \" true \"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"yes\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"yes\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"]}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"null\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"]}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 0}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":false}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 2}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 1.0}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from Floating-point value (token `JsonToken.VALUE_NUMBER_FLOAT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": []}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": [true]}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": {}}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from Object value (token `JsonToken.START_OBJECT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": \"a\"}",
                Err(
                    "Cannot construct instance of `java.util.ArrayList` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('a')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": \"\"}",
                Err(
                    "Cannot coerce empty String (\"\") to element of `java.util.ArrayList` (but could if coercion was enabled using `CoercionConfig`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": 1}",
                Err(
                    "Cannot deserialize value of type `java.util.ArrayList<java.lang.String>` from Integer value (token `JsonToken.VALUE_NUMBER_INT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": true}",
                Err(
                    "Cannot deserialize value of type `java.util.ArrayList<java.lang.String>` from Boolean value (token `JsonToken.VALUE_TRUE`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": {}}",
                Err(
                    "Cannot deserialize value of type `java.util.ArrayList<java.lang.String>` from Object value (token `JsonToken.START_OBJECT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": [1, 2.5, true, null, \"x\"]}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"1\",\"2.5\",\"true\",null,\"x\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"grant_types_supported\": [[1]]}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"]->java.util.ArrayList[0])",
                ),
            ),
            (
                "{\"grant_types_supported\": [{}]}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Object value (token `JsonToken.START_OBJECT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"]->java.util.ArrayList[0])",
                ),
            ),
            (
                "{\"grant_types_supported\": []}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": 1, \"other\": [1], \"userinfo_endpoint\": null}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"mtls_endpoint_aliases\":{\"token_endpoint\":\"1\",\"other\":[1]}}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"mtls_endpoint_aliases\":{}}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": \"x\"}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('x')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": \"\"}",
                Err(
                    "Cannot coerce empty String (\"\") to `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` value (but could if coercion was enabled using `CoercionConfig`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": 1}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no int/Int-argument constructor/factory method to deserialize from Number value (1)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": []}",
                Err(
                    "Cannot deserialize value of type `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": [{\"token_endpoint\": \"a\"}]}",
                Err(
                    "Cannot deserialize value of type `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": [1]}}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"]->org.keycloak.protocol.oidc.representations.MTLSEndpointAliases[\"token_endpoint\"])",
                ),
            ),
            (
                "{\"frontchannel_logout_supported\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"custom\": 1e7, \"c2\": 1.0, \"c3\": 12345678901234567890, \"c4\": -0.0, \"c5\": 1.5e-10}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"c3\":12345678901234567890,\"c4\":-0.0,\"c5\":1.5E-10,\"custom\":1.0E7,\"c2\":1.0}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": null, \"issuer\": null, \"grant_types_supported\": null}",
                Ok(
                    "{\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true}",
                ),
            ),
            (
                "{\"frontchannel_logout_session_supported\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"frontchannel_logout_session_supported\": false, \"frontchannel_logout_supported\": \"false\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":false,\"frontchannel_logout_supported\":false,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"0\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"0\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"1\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"1\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": -1}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 12345678901234567890}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"FALSE\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":false}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"fAlse\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"fAlse\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"issuer\": -0.0}",
                Ok(
                    "{\"issuer\":\"-0.0\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 0.001}",
                Ok(
                    "{\"issuer\":\"0.001\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 0.0001}",
                Ok(
                    "{\"issuer\":\"1.0E-4\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 1234567.0}",
                Ok(
                    "{\"issuer\":\"1234567.0\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 100}",
                Ok(
                    "{\"issuer\":\"100\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 1E2}",
                Ok(
                    "{\"issuer\":\"100.0\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"grant_types_supported\": [\"a\", \"\"]}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"a\",\"\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"grant_types_supported\": [1e7]}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"1.0E7\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": true, \"revocation_endpoint\": 1.5, \"a\": null, \"introspection_endpoint\": \"\"}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"mtls_endpoint_aliases\":{\"token_endpoint\":\"true\",\"revocation_endpoint\":\"1.5\",\"introspection_endpoint\":\"\"}}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": {}}}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Object value (token `JsonToken.START_OBJECT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"]->org.keycloak.protocol.oidc.representations.MTLSEndpointAliases[\"token_endpoint\"])",
                ),
            ),
            (
                "{\"issuer\": [], \"claims_parameter_supported\": \"yes\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"yes\", \"issuer\": []}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"zzz\": 1, \"issuer\": []}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"b\": 1, \"a\": 2, \"token_endpoint\": \"x\", \"c\": {\"x\": 2, \"y\": 1}}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"mtls_endpoint_aliases\":{\"token_endpoint\":\"x\",\"a\":2,\"b\":1,\"c\":{\"x\":2,\"y\":1}}}",
                ),
            ),
            (
                "{\"frontchannel_logout_session_supported\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"frontchannel_logout_supported\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"frontchannel_logout_supported\": null, \"frontchannel_logout_session_supported\": null}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \" \"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"]}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \" null \"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"]}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \"NULL\"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"NULL\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"frontchannel_logout_supported\": \"\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"frontchannel_logout_supported\": \"null\"}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"grant_types_supported\": \" \"}",
                Err(
                    "Cannot coerce empty String (\"\") to element of `java.util.ArrayList` (but could if coercion was enabled using `CoercionConfig`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": \"null\"}",
                Err(
                    "Cannot construct instance of `java.util.ArrayList` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('null')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": false}",
                Err(
                    "Cannot deserialize value of type `java.util.ArrayList<java.lang.String>` from Boolean value (token `JsonToken.VALUE_FALSE`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": 1.5}",
                Err(
                    "Cannot deserialize value of type `java.util.ArrayList<java.lang.String>` from Floating-point value (token `JsonToken.VALUE_NUMBER_FLOAT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": \" \"}",
                Err(
                    "Cannot coerce empty String (\"\") to `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` value (but could if coercion was enabled using `CoercionConfig`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": \"null\"}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('null')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": true}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no boolean/Boolean-argument constructor/factory method to deserialize from boolean value (true)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": false}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no boolean/Boolean-argument constructor/factory method to deserialize from boolean value (false)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": 1.5}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no double/Double-argument constructor/factory method to deserialize from Number value (1.5)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": 12345678901}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no long/Long-argument constructor/factory method to deserialize from Number value (12345678901)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": -3}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no int/Int-argument constructor/factory method to deserialize from Number value (-3)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"issuer\": \"null\"}",
                Ok(
                    "{\"issuer\":\"null\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"custom\": {\"a\": null, \"b\": [null, {\"c\": null, \"d\": 1}]}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"custom\":{\"b\":[null,{\"d\":1}]}}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": []}, \"issuer\": []}",
                Err(
                    "Cannot deserialize value of type `java.lang.String` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"issuer\"])",
                ),
            ),
            (
                "{\"claims_parameter_supported\": \" yes \"}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from String \"yes\": only \"true\" or \"false\" recognized\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": \" a \"}",
                Err(
                    "Cannot construct instance of `java.util.ArrayList` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('a')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"grant_types_supported\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": \" a \"}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no String-argument constructor/factory method to deserialize from String value ('a')\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            // Numbers as the untyped map keeps them: `-0` is the int `0`, a wider integer a `BigInteger`,
            // a double beyond `Double.MAX_VALUE` infinite (written as a string).
            (
                "{\"issuer\": -0}",
                Ok(
                    "{\"issuer\":\"0\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 123456789012345678901234567890}",
                Ok(
                    "{\"issuer\":\"123456789012345678901234567890\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": -1e400}",
                Ok(
                    "{\"issuer\":\"-Infinity\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"issuer\": 1e400, \"custom\": [1e309, -0, -0.0, 99999999999999999999], \"nested\": {\"x\": -1e999}}",
                Ok(
                    "{\"issuer\":\"Infinity\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"custom\":[\"Infinity\",0,-0.0,99999999999999999999],\"nested\":{\"x\":\"-Infinity\"}}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": -0}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":false}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 123456789012345678901234567890}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"claims_parameter_supported\": 1e400}",
                Err(
                    "Cannot deserialize value of type `java.lang.Boolean` from Floating-point value (token `JsonToken.VALUE_NUMBER_FLOAT`)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"claims_parameter_supported\"])",
                ),
            ),
            (
                "{\"grant_types_supported\": [-0, 1e400, 123456789012345678901234567890]}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"0\",\"Infinity\",\"123456789012345678901234567890\"],\"claims_parameter_supported\":true}",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": -0}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no int/Int-argument constructor/factory method to deserialize from Number value (0)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": 123456789012345678901234567890}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no BigInteger-argument constructor/factory method to deserialize from Number value (123456789012345678901234567890)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": 1e400}",
                Err(
                    "Cannot construct instance of `org.keycloak.protocol.oidc.representations.MTLSEndpointAliases` (although at least one Creator exists): no double/Double-argument constructor/factory method to deserialize from Number value (Infinity)\n at [Source: UNKNOWN; byte offset: #UNKNOWN] (through reference chain: org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation[\"mtls_endpoint_aliases\"])",
                ),
            ),
            (
                "{\"mtls_endpoint_aliases\": {\"token_endpoint\": -1e400, \"custom\": -0}}",
                Ok(
                    "{\"issuer\":\"http://x/realms/m\",\"frontchannel_logout_session_supported\":true,\"frontchannel_logout_supported\":true,\"grant_types_supported\":[\"authorization_code\"],\"claims_parameter_supported\":true,\"mtls_endpoint_aliases\":{\"token_endpoint\":\"-Infinity\",\"custom\":0}}",
                ),
            ),
        ];
        // Each member's value as written, its objects' members sorted (the order of a `HashMap` is no contract).
        fn sorted(value: Untyped) -> Untyped {
            match value {
                Untyped::Object(members) => {
                    let mut members: Vec<(String, Untyped)> = members
                        .into_iter()
                        .map(|(key, value)| (key, sorted(value)))
                        .collect();
                    members.sort_by(|a, b| a.0.cmp(&b.0));
                    Untyped::Object(members)
                }
                Untyped::Array(items) => Untyped::Array(items.into_iter().map(sorted).collect()),
                other => other,
            }
        }
        let members = |text: &str| -> Vec<(String, String)> {
            let (_, _, members) =
                crate::admin::components::up_config::read_untyped_map(text.as_bytes());
            let mut members: Vec<(String, String)> = members
                .into_iter()
                .map(|(key, value)| (key, untyped_json(&sorted(value))))
                .collect();
            members.sort();
            members
        };
        for (text, expected) in cases {
            let (read, _, config_override) =
                crate::admin::components::up_config::read_untyped_map(text.as_bytes());
            assert!(
                matches!(
                    read,
                    crate::admin::components::up_config::Read::Bound { .. }
                ),
                "{text}"
            );
            let settings = WellKnownSettings {
                include_client_scopes: true,
                config_override: Some(config_override),
            };
            match (settings.apply(DOCUMENT.to_owned()), expected) {
                (Ok(actual), Ok(expected)) => {
                    assert_eq!(members(&actual), members(expected), "{text}")
                }
                (Err(actual), Err(expected)) => assert_eq!(&actual, expected, "{text}"),
                (actual, _) => panic!("{text}: {actual:?}"),
            }
        }
    }
}
