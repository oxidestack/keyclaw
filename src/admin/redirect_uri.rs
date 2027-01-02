//! `RedirectUtils.verifyRedirectUri` (`services/.../protocol/oidc/utils/RedirectUtils.java`): a redirect URI checked
//! against a client's valid redirect URIs, `null` (here `None`) when it does not match. The admin action emails
//!  call it with `requireRedirectUri = true`; the parse is `URI.create`, ported in
//! [`crate::java::uri`].

use crate::http1::Request;
use crate::java::uri::{self as java_uri, JavaUri};
use crate::oidc::redirect_params::Parts;
use crate::realm::Realm;
use crate::realm::model::Client;

/// `RedirectUtils.LOOPBACK_INTERFACES`.
const LOOPBACK_INTERFACES: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// `Constants.INSTALLED_APP_URN`.
const INSTALLED_APP_URN: &str = "urn:ietf:wg:oauth:2.0:oob";

/// `verifyRedirectUri(session, redirectUri, client)` (`requireRedirectUri = true`) for a given redirect URI. One that
/// carries a parameter of an OpenID Connect answer is refused, except for a SAML client, whose answers have none of them
/// (keycloak/keycloak#53823).
pub fn verify(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect_uri: &str,
) -> Option<String> {
    let root = client
        .columns
        .get("root_url")
        .and_then(serde_json::Value::as_str);
    let frontend = crate::hostname::frontend(request, Some(realm));
    let admin = crate::hostname::base_url(request, Some(realm), crate::hostname::UrlType::Admin);
    let response_params = client.protocol.as_deref() == Some("saml");
    let verified = verify_with(
        &frontend,
        &admin,
        root,
        redirect_uri,
        &client.redirect_uris,
        response_params,
    )?;
    if verified == INSTALLED_APP_URN {
        // `Urls.realmInstalledAppUrnCallback(baseUri, realm)`.
        return Some(format!(
            "{}/realms/{}/protocol/openid-connect/oauth/oob",
            frontend.trim_end_matches('/'),
            crate::realm::http::path_segment(&realm.name)
        ));
    }
    Some(verified)
}

/// The check with the request's frontend and admin base URIs given; `response_params`: whether the redirect URI may
/// carry parameters named as those of an OpenID Connect answer.
fn verify_with(
    frontend: &str,
    admin: &str,
    root_url: Option<&str>,
    redirect_uri: &str,
    valid_redirects: &[String],
    response_params: bool,
) -> Option<String> {
    if valid_redirects.is_empty() {
        return None;
    }
    // `URI.create`: an invalid URI is no match.
    let original = java_uri::parse(redirect_uri).ok()?;
    if !response_params && has_response_param(redirect_uri, &original) {
        return None;
    }
    let allow_wildcards = wildcards_allowed(&original);
    let resolved = resolve_valid_redirects(frontend, admin, root_url, valid_redirects);
    let mut valid = matches_redirects(&resolved, redirect_uri, allow_wildcards);
    if valid.is_none()
        && original.scheme.as_deref() == Some("http")
        && original
            .host
            .as_deref()
            .is_some_and(|h| LOOPBACK_INTERFACES.contains(&h))
    {
        let with_default_port = with_port_80(&original);
        valid = matches_redirects(&resolved, &with_default_port, allow_wildcards);
    }
    let mut redirect = redirect_uri.to_owned();
    if valid.is_some() && original.scheme.is_none() {
        // `!isAbsolute()`: the relative URI made absolute against the root URL.
        if !redirect.starts_with('/') {
            redirect.insert(0, '/');
        }
        redirect = relative_to_absolute(frontend, admin, root_url, &redirect);
    }
    if let (Some(v), Some(scheme)) = (valid.as_deref(), original.scheme.as_deref())
        && !v.starts_with(&format!("{scheme}:"))
        && !scheme.eq_ignore_ascii_case("http")
        && !scheme.eq_ignore_ascii_case("https")
    {
        valid = None;
    }
    valid.map(|_| redirect)
}

/// `containsForbiddenOidcParameters`, with its WARN. The path is written as it was sent, escapes kept, so that the record
/// stays on one line.
fn has_response_param(redirect_uri: &str, uri: &JavaUri) -> bool {
    let Some((name, part)) = Parts::of(redirect_uri).response_param() else {
        return false;
    };
    let text = |s: &Option<String>| s.clone().unwrap_or_else(|| "null".to_owned());
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.oidc.utils.RedirectUtils",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!(
            "Redirect URI rejected: contains forbidden OIDC parameter '{name}' in {part}: scheme={}, host={}, path={}",
            text(&uri.scheme),
            text(&uri.host),
            text(&uri.path)
        ),
    });
    true
}

/// `areWildcardsAllowed`: an authority that reads one way only and no `..` segment (raw or escaped) in the raw path.
fn wildcards_allowed(uri: &JavaUri) -> bool {
    authority_safe_for_wildcards(uri) && !uri.path.as_deref().is_some_and(unsafe_path)
}

/// `UriUtils.isAuthoritySafeForWildcards` of Keycloak's main branch after 26.8: no `@`, and, in an authority
/// `java.net.URI` takes no host from (a registry-based name such as `my_app.example.com`), a host and a port that is
/// absent, empty or a port number. 26.8.4 refuses every registry-based authority here.
fn authority_safe_for_wildcards(uri: &JavaUri) -> bool {
    let Some(authority) = uri.authority.as_deref() else {
        return true;
    };
    if authority.contains('@') {
        return false;
    }
    if uri.host.is_some() {
        return true;
    }
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
    !host.is_empty() && (port.is_empty() || port.parse::<u16>().is_ok())
}

/// `UNSAFE_PATH_PATTERN.matcher(rawPath).find()` of Keycloak 26.8.4: two dots, plain or escaped once or twice, after a
/// separator and before another one, a path parameter (`;`), an escaped control character or the end.
fn unsafe_path(path: &str) -> bool {
    static PATTERN: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        fancy_regex::Regex::new(
            r"(/|%2[fF]|%5[cC]|\\)(%2[eE]|%252[eE]|\.){2}(/|%2[fF]|%5[cC]|\\|;|%3[bB]|%09|%0[aAdD]|%00|$)",
        )
        .unwrap()
    });
    PATTERN.is_match(path).unwrap_or(false)
}

/// `KeycloakUriBuilder.fromUri(uri).port(80).buildAsString()`: the default port is left out.
fn with_port_80(uri: &JavaUri) -> String {
    let mut out = String::new();
    if let Some(s) = &uri.scheme {
        out.push_str(s);
        out.push(':');
    }
    out.push_str("//");
    if let Some(u) = &uri.user_info {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(uri.host.as_deref().unwrap_or_default());
    if let Some(p) = uri.path.as_deref() {
        if !p.is_empty() && !p.starts_with('/') {
            out.push('/');
        }
        out.push_str(p);
    }
    if let Some(q) = &uri.query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = &uri.fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// `resolveValidRedirects`: relative ones made absolute, ordered longest first, then by `String.compareTo`.
pub(crate) fn resolve_valid_redirects(
    frontend: &str,
    admin: &str,
    root_url: Option<&str>,
    valid: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = valid
        .iter()
        .map(|v| {
            if v.starts_with('/') {
                relative_to_absolute(frontend, admin, root_url, v)
            } else {
                v.clone()
            }
        })
        .collect();
    out.sort_by(|a, b| {
        let (la, lb) = (utf16_len(a), utf16_len(b));
        lb.cmp(&la).then_with(|| java_compare(a, b))
    });
    out.dedup();
    out
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `String.compareTo`: UTF-16 code unit order.
fn java_compare(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `relativeToAbsoluteURI`: the root URL (`${authBaseUrl}`/`${authAdminUrl}` resolved), else the origin of the
/// request's base URI, followed by the relative URI.
fn relative_to_absolute(
    frontend: &str,
    admin: &str,
    root_url: Option<&str>,
    relative: &str,
) -> String {
    let root = root_url
        .map(|r| resolve_root_url(frontend, admin, r))
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| origin(frontend).to_owned());
    format!("{root}{relative}")
}

/// `ResolveRelative.resolveRootUrl(frontendUrl, adminUrl, rootUrl)`.
fn resolve_root_url(frontend: &str, admin: &str, root: &str) -> String {
    let strip = |u: &str| u.strip_suffix('/').unwrap_or(u).to_owned();
    match root {
        "${authBaseUrl}" => strip(frontend),
        "${authAdminUrl}" => strip(admin),
        r => r.to_owned(),
    }
}

/// `UriUtils.getOrigin`: up to the first `/` from index 8.
fn origin(uri: &str) -> &str {
    match uri.get(8..).and_then(|rest| rest.find('/')) {
        Some(i) => &uri[..8 + i],
        None => uri,
    }
}

/// `matchesRedirects`: the matching valid redirect, if any.
fn matches_redirects(valid: &[String], redirect: &str, allow_wildcards: bool) -> Option<String> {
    for v in valid {
        if v == "*" {
            return Some(v.clone());
        } else if v.ends_with('*') && !v.contains('?') && allow_wildcards {
            let cut = redirect.find('?').or_else(|| redirect.find('#'));
            let r = cut.map_or(redirect, |i| &redirect[..i]);
            let stripped = &v[..v.len() - 1];
            if r.starts_with(stripped) {
                return Some(stripped.to_owned());
            }
            let without_slash = match stripped.strip_suffix('/') {
                Some(s) if !s.is_empty() => s,
                _ => stripped,
            };
            if without_slash == r {
                return Some(without_slash.to_owned());
            }
        } else if v == redirect {
            return Some(v.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: &str = "http://localhost:8080/";
    const A: &str = "http://localhost:8080/";

    fn check(root: Option<&str>, uri: &str, valid: &[&str]) -> Option<String> {
        let valid: Vec<String> = valid.iter().map(|s| s.to_string()).collect();
        verify_with(F, A, root, uri, &valid, false)
    }

    /// `RedirectUtilsTest.testVerifyRedirectUriWithPollutedParameters` of Keycloak 26.8.4: what the last argument
    /// changes, and what it does not.
    #[test]
    fn response_parameters_are_refused_unless_the_caller_takes_them() {
        let valid = ["https://example.com/callback*".to_owned()];
        for uri in [
            "https://example.com/callback?state=val",
            "https://example.com/callback#state=val",
        ] {
            let verify = |taken| verify_with(F, A, None, uri, &valid, taken);
            assert_eq!(verify(false), None, "{uri}");
            assert_eq!(verify(true).as_deref(), Some(uri), "{uri}");
        }
        let other = "https://example.org/callback?state=val";
        assert_eq!(verify_with(F, A, None, other, &valid, true), None);
    }

    /// Redirect URIs at the edges of the syntax, each with Keycloak 26.8.4's answer, asked of its image (for a control
    /// character `java.net.URI`'s, since the endpoint drops those before the check). A comment names the rows where
    /// keyclaw answers otherwise: a registry-based host name, taken as on Keycloak's main branch; a `?` or `#` before a
    /// parameter's name, and the query of an opaque URI, which are read through.
    #[test]
    fn redirect_uris_at_the_edges_of_the_syntax() {
        let valid = [
            "https://app.example.com/cb/*",
            "https://exact.example.com/cb?tenant=a",
            "https://port.example.com:8443/*",
            "https://any.example.com:*",
            "https://my_app.example.com/*",
            "https://[2001:db8::1]/*",
            "http://127.0.0.1/native/*",
            "http://[::1]/native",
            "com.example.app:/cb/*",
            "com.example.opaque:*",
        ];
        let rows = [
            // The registered wildcard.
            ("https://app.example.com/cb/x", true),
            ("https://app.example.com/cb/", true),
            ("https://app.example.com/cb", true),
            ("https://app.example.com/cbx", false),
            ("https://app.example.com/", false),
            ("https://app.example.com", false),
            ("http://app.example.com/cb/x", false),
            ("HTTPS://app.example.com/cb/x", false),
            ("https://APP.example.com/cb/x", false),
            ("//app.example.com/cb/x", false),
            ("/cb/x", false),
            ("https://app.example.com.example.org/cb/x", false),
            ("https://app.example.com/cb/x?tenant=a", true),
            ("https://app.example.com/cb/x#part", true),
            ("https://exact.example.com/cb?tenant=a", true),
            ("https://exact.example.com/cb?tenant=b", false),
            ("https://exact.example.com/cb", false),
            // Dot segments and what may end them.
            ("https://app.example.com/cb/../x", false),
            ("https://app.example.com/cb/..", false),
            ("https://app.example.com/cb/x/../y", false),
            ("https://app.example.com/cb/%2e%2e/x", false),
            ("https://app.example.com/cb/%2E%2E", false),
            ("https://app.example.com/cb/%2e./x", false),
            ("https://app.example.com/cb/.%2E/x", false),
            ("https://app.example.com/cb/%252e%252E/x", false),
            ("https://app.example.com/cb/..;/x", false),
            ("https://app.example.com/cb/..;a=b/x", false),
            ("https://app.example.com/cb/..;", false),
            ("https://app.example.com/cb/..%3B/x", false),
            ("https://app.example.com/cb/..%3b", false),
            ("https://app.example.com/cb/..%09/x", false),
            ("https://app.example.com/cb/..%0A/x", false),
            ("https://app.example.com/cb/..%0d/x", false),
            ("https://app.example.com/cb/..%00/x", false),
            ("https://app.example.com/cb/x%2F..%2Fy", false),
            ("https://app.example.com/cb/x%5C..%5Cy", false),
            ("https://app.example.com/cb/x%5c%2e%2e", false),
            ("https://app.example.com/cb/.../x", true),
            ("https://app.example.com/cb/..x/y", true),
            ("https://app.example.com/cb/x../y", true),
            ("https://app.example.com/cb/./x", true),
            ("https://app.example.com/cb/%2e/x", true),
            ("https://app.example.com/cb/%25252e%25252e/x", true),
            ("https://app.example.com/cb/a%3Bb", true),
            ("https://app.example.com/cb/a;b=c", true),
            ("https://app.example.com/cb/..%20/x", true),
            ("https://app.example.com/cb/x?next=/../y", true),
            ("https://app.example.com/cb/x#/../y", true),
            // User info.
            ("https://u@app.example.com/cb/x", false),
            ("https://u:p@app.example.com/cb/x", false),
            ("https://@app.example.com/cb/x", false),
            ("https://app.example.com@other.example/cb/x", false),
            ("https://a@b@app.example.com/cb/x", false),
            ("https://app.example.com%40other.example/cb/x", false),
            ("https://any.example.com:80@other.example/x", false),
            ("https://any.example.com:a@b@other.example/x", false),
            ("https://u@my_app.example.com/x", false),
            ("https://app.example.com/cb/x@y", true),
            // Ports.
            ("https://app.example.com:443/cb/x", false),
            ("https://app.example.com:/cb/x", false),
            ("https://port.example.com:8443/x", true),
            ("https://port.example.com:8444/x", false),
            ("https://port.example.com/x", false),
            ("https://any.example.com:1/x", true),
            ("https://any.example.com:65535/x", true),
            ("https://any.example.com:-2/x", false),
            ("https://any.example.com:99999999999/x", false),
            ("https://any.example.com:80a/x", false),
            ("https://any.example.com.example.org:80/x", false),
            // Hosts.
            ("https://my_app.example.com/x", true), // 26.8.4: refused
            ("https://my_app.example.com:8443/x", false),
            ("https://[2001:db8::1]/x", true),
            ("https://[2001:db8::2]/x", false),
            ("https://[2001:db8::1/x", false),
            ("https://app%2Eexample.com/cb/x", false),
            ("https://app.example.com%2Fcb/x", false),
            // Characters a URI does not have.
            ("https://app.example.com\\cb/x", false),
            ("https://app.example.com/cb/\\x", false),
            ("https://app.example.com/cb/..\\x", false),
            ("https://app.example.com/cb/a b", false),
            ("https://app.example.com/cb/\tx", false),
            ("https://app.example.com/cb/x\n", false),
            ("\u{1}https://app.example.com/cb/x", false),
            ("https://app.example.com/cb/%zz", false),
            ("https://app.example.com/cb/{x}", false),
            ("", false),
            // Loopback addresses, any port.
            ("http://127.0.0.1/native/x", true),
            ("http://127.0.0.1:49152/native/x", true),
            ("http://127.0.0.1:80/native/x", true),
            ("http://[::1]:49152/native", true),
            ("http://127.0.0.1:49152/native", true),
            ("http://localhost:49152/native/x", false),
            ("http://127.0.0.2:49152/native/x", false),
            ("https://127.0.0.1:49152/native/x", false),
            ("http://127.0.0.1:49152/other", false),
            ("http://127.0.0.1:49152/native/../x", false),
            ("http://127.0.0.1:49152@other.example/native/x", false),
            ("http://127.0.0.1:49152/native/x?code=1", false),
            // Schemes of native apps.
            ("com.example.app:/cb/x", true),
            ("com.example.app:/cb", true),
            ("com.example.app:/cb/../x", false),
            ("com.example.app://cb/x", false),
            ("com.example.other:/cb/x", false),
            ("com.example.app:/cb/x?code=1", false),
            ("com.example.opaque:cb", true),
            ("com.example.opaque:cb?tenant=a", true),
            ("com.example.opaque:cb?code=1", false), // 26.8.4: accepted
            ("com.example.opaque:cb#code=1", false),
            // Response parameters.
            ("https://app.example.com/cb/x?code=1", false),
            ("https://app.example.com/cb/x?code", false),
            ("https://app.example.com/cb/x?tenant=a&state=1", false),
            ("https://app.example.com/cb/x?CODE=1", false),
            ("https://app.example.com/cb/x?c%6Fde=1", false),
            ("https://app.example.com/cb/x?session%5Fstate=1", false),
            ("https://app.example.com/cb/x?iss=1", false),
            ("https://app.example.com/cb/x?response=1", false),
            ("https://app.example.com/cb/x?error=1", false),
            ("https://app.example.com/cb/x?kc_action=1", false),
            ("https://app.example.com/cb/x?kc_action_status=1", false),
            ("https://app.example.com/cb/x#state=1", false),
            ("https://app.example.com/cb/x#tenant=a&code=1", false),
            ("https://app.example.com/cb/x#st%61te=1", false),
            (
                "https://app.example.com/cb/x?tenant=a#access_token=1",
                false,
            ),
            ("https://app.example.com/cb/?id_token=1", false),
            ("https://app.example.com/cb/x??code=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x???code=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x?%3Fcode=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x#?code=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x#%23state=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x#%3F%23state=1", false), // 26.8.4: accepted
            ("https://app.example.com/cb/x??STATE=1", false), // 26.8.4: accepted
            ("https://exact.example.com/cb?tenant=a&state=1", false),
            ("https://app.example.com/cb/x?codes=1", true),
            ("https://app.example.com/cb/x?next=code", true),
            ("https://app.example.com/cb/x?next=%3Fcode%3D1", true),
            ("https://app.example.com/cb/x?code%20=1", true),
            ("https://app.example.com/cb/x?my.state=1", true),
            ("https://app.example.com/cb/x#/code", true),
            ("https://app.example.com/cb/x?", true),
            ("https://app.example.com/cb/x#", true),
            ("https://app.example.com/cb/code=1/state=2", true),
        ];
        let wrong: Vec<_> = rows
            .iter()
            .filter(|(uri, accepted)| check(None, uri, &valid).is_some() != *accepted)
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn exact_and_wildcard_matches() {
        assert_eq!(
            check(
                None,
                "http://myclient.com/home.html",
                &["http://myclient.com/*"]
            )
            .as_deref(),
            Some("http://myclient.com/home.html")
        );
        assert_eq!(
            check(
                None,
                "http://unregistered-uri.com/",
                &["http://myclient.com/*"]
            ),
            None
        );
        assert_eq!(check(None, "http://a/x", &[]), None);
        assert_eq!(
            check(None, "http://a/x", &["*"]).as_deref(),
            Some("http://a/x")
        );
        assert_eq!(
            check(None, "http://a", &["http://a/*"]).as_deref(),
            Some("http://a")
        );
        assert_eq!(check(None, "http://a/../b", &["http://a/*"]), None);
        assert_eq!(check(None, "http://u@a/b", &["http://a/*"]), None);
        assert_eq!(
            check(None, "http://a/b?q", &["http://a/b?q"]).as_deref(),
            Some("http://a/b?q")
        );
        assert_eq!(check(None, "not a uri", &["*"]), None);
    }

    /// `RedirectUtilsTest.testEncodedRedirectUri` of Keycloak 26.8.4.
    #[test]
    fn a_wildcard_takes_no_path_with_a_parent_segment() {
        let valid = [
            "https://keycloak.org/test/*",
            "https://keycloak.org/exact/%5C%2F/..",
        ];
        for uri in [
            "https://keycloak.org/test/index.html",
            "https://keycloak.org/test?encodeTest=a%3Cb",
            "https://keycloak.org/test?encodeTest=a%3Cb#encode2=a%3Cb",
            "https://keycloak.org/test/#encode2=a%3Cb",
            "https://keycloak.org/test/.../",
            "https://keycloak.org/test/%2E../",
            "https://keycloak.org/test/some%2Fthing/",
            "https://keycloak.org/test/./",
            "https://keycloak.org/test/%25252E%25252E/",
            "https://keycloak.org/test/file%3Bname/",
            "https://keycloak.org/exact/%5C%2F/..",
        ] {
            assert_eq!(check(None, uri, &valid).as_deref(), Some(uri), "{uri}");
        }
        for uri in [
            "https://keycloak.org/test/../",
            "https://keycloak.org/test/..;/",
            "https://keycloak.org/test\\..\\",
            "https://keycloak.org/test\\..;param=value\\",
            "https://keycloak.org/test/%2E%2E/",
            "https://keycloak.org/test/%2e%2e/",
            "https://keycloak.org/test/%2e%2e;param=value",
            "https://keycloak.org/test/%2E./",
            "https://keycloak.org/test/%2E.",
            "https://keycloak.org/test%2f%2E%2e%2F",
            "https://keycloak.org/test%5C%2E.%5c",
            "https://keycloak.org/test%5C..",
            "https://keycloak.org/test%5C..;/",
            "https://keycloak.org/test/%2F%2E%2E%2Fdocumentation",
            "https://keycloak.org/test/..%3B/",
            "https://keycloak.org/test/..%3b/",
            "https://keycloak.org/test/..%09/",
            "https://keycloak.org/test/..%0A/",
            "https://keycloak.org/test/..%0D/",
            "https://keycloak.org/test/..%00/",
            "https://keycloak.org/test/..%3Bsomething/",
            "https://keycloak.org/test/%252E%252E/",
            "https://keycloak.org/test/%252E%252E/#encodeTest=a%3Cb",
            "https://keycloak%2Eorg/test/",
            "https://keycloak.org%2Ftest%2F%40sample.com",
            "https://keycloak.org/test%2Fanother/../any/path/",
            "https://keycloak.org/test%2Fanother/%2E%2E/any/path/",
        ] {
            assert_eq!(check(None, uri, &valid), None, "{uri}");
        }
    }

    /// `RedirectUtilsTest.testUserInfo` of Keycloak 26.8.4, and a registry-based name as its main branch takes it.
    #[test]
    fn a_wildcard_takes_no_authority_with_user_info_or_a_bad_port() {
        let valid = [
            "https://keycloak.org/*",
            "https://test:*",
            "https://my_app.org:*",
            "https://something@keycloak.com/exact",
        ];
        for uri in [
            "https://keycloak.org/index.html",
            "https://test:8443/index.html",
            "https://my_app.org:8443/index.html",
            "https://something@keycloak.com/exact",
        ] {
            assert_eq!(check(None, uri, &valid).as_deref(), Some(uri), "{uri}");
        }
        for uri in [
            "https://something@other.com/",
            "https://keycloak.org@other.com",
            "https://keycloak.org%2F@other.com",
            "https://something@keycloak.org/path",
            "https://test:1@other.com",
            "https://test:some%20thing@test.com/path",
            "https://test:1@something@test.com/path",
            "https://test:1@test.com:-2/path",
            "https://test:-2/path",
            "https://test:99999999999/path",
            "https://my_app.org:70000/path",
            "https://my_app.org:1@other.com/path",
        ] {
            assert_eq!(check(None, uri, &valid), None, "{uri}");
        }
    }

    #[test]
    fn relative_redirects_resolve_against_the_root_url() {
        assert_eq!(
            check(
                Some("${authBaseUrl}"),
                "http://localhost:8080/realms/r/account/x",
                &["/realms/r/account/*"]
            )
            .as_deref(),
            Some("http://localhost:8080/realms/r/account/x")
        );
        // The raw redirect is what is matched: a relative one only matches `*`.
        assert_eq!(check(None, "/x", &["/*"]), None);
        assert_eq!(
            check(None, "/x", &["*"]).as_deref(),
            Some("http://localhost:8080/x")
        );
        assert_eq!(
            check(Some("http://app"), "x", &["*"]).as_deref(),
            Some("http://app/x")
        );
    }

    #[test]
    fn loopback_any_port_and_custom_schemes() {
        assert_eq!(
            check(None, "http://localhost:3000/cb", &["http://localhost/cb"]).as_deref(),
            Some("http://localhost:3000/cb")
        );
        assert_eq!(check(None, "myapp:/cb", &["*"]), None);
        assert_eq!(
            check(None, "myapp:/cb", &["myapp:/*"]).as_deref(),
            Some("myapp:/cb")
        );
    }
}
