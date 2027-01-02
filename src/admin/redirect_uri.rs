//! `RedirectUtils.verifyRedirectUri` (`services/.../protocol/oidc/utils/RedirectUtils.java`): a redirect URI checked
//! against a client's valid redirect URIs, `null` (here `None`) when it does not match. The admin action emails
//!  call it with `requireRedirectUri = true`; the parse is `URI.create`, ported in
//! [`crate::java::uri`].

use crate::http1::Request;
use crate::java::uri::{self as java_uri, JavaUri};
use crate::realm::Realm;
use crate::realm::model::Client;

/// `RedirectUtils.LOOPBACK_INTERFACES`.
const LOOPBACK_INTERFACES: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// `Constants.INSTALLED_APP_URN`.
const INSTALLED_APP_URN: &str = "urn:ietf:wg:oauth:2.0:oob";

/// `verifyRedirectUri(session, redirectUri, client)` (`requireRedirectUri = true`) for a given redirect URI.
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
    let verified = verify_with(&frontend, &admin, root, redirect_uri, &client.redirect_uris)?;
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

/// The check with the request's frontend and admin base URIs given.
fn verify_with(
    frontend: &str,
    admin: &str,
    root_url: Option<&str>,
    redirect_uri: &str,
    valid_redirects: &[String],
) -> Option<String> {
    if valid_redirects.is_empty() {
        return None;
    }
    // `URI.create`: an invalid URI is no match.
    let original = java_uri::parse(redirect_uri).ok()?;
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
        verify_with(F, A, root, uri, &valid)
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
