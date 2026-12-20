//! `DefaultCookieProvider` as the token endpoint uses it: the `Set-Cookie` values a request's answer carries, in the
//! order `HttpResponse.setCookieIfAbsent` adds them. Every cookie here has the realm's base path
//! (`CookiePathResolver`); its [`Scope`] gives its `SameSite` and `HttpOnly`.

use std::net::IpAddr;

use crate::http1::Request;
use crate::realm::Realm;

pub mod device;

/// `CookieType.OLD_UNUSED_COOKIES`, which the provider expires when it is created.
const OLD_UNUSED: [&str; 3] = [
    "AUTH_SESSION_ID_LEGACY",
    "KEYCLOAK_IDENTITY_LEGACY",
    "KEYCLOAK_SESSION_LEGACY",
];

/// `CookieType.LOCALE`.
pub const LOCALE: &str = "KEYCLOAK_LOCALE";
/// `CookieType.AUTH_RESTART`.
pub const AUTH_RESTART: &str = "KC_RESTART";

/// `CookieScope`: a cookie type's `SameSite` and `HttpOnly`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// `INTERNAL`: only direct requests to Keycloak (`SameSite=Strict`, `HttpOnly`).
    Internal,
    /// `INTERNAL_JS`: `INTERNAL` that JavaScript can read.
    InternalJs,
    /// `FEDERATION`: also after a redirect from an application (`SameSite=None`, `HttpOnly`).
    Federation,
    /// `FEDERATION_JS`: `FEDERATION` that JavaScript can read.
    FederationJs,
}

impl Scope {
    /// `getSameSite()`, after `DefaultCookieProvider.setCookie`'s `NONE` to `LAX` outside a secure context.
    fn same_site(self, secure: bool) -> &'static str {
        match self {
            Scope::Internal | Scope::InternalJs => "Strict",
            Scope::Federation | Scope::FederationJs if secure => "None",
            Scope::Federation | Scope::FederationJs => "Lax",
        }
    }

    /// `isHttpOnly()`.
    fn http_only(self) -> bool {
        matches!(self, Scope::Internal | Scope::Federation)
    }
}

/// The cookie provider of one request: created on first use (`session.getProvider(CookieProvider.class)`).
pub struct Cookies<'r> {
    request: &'r Request,
    /// `None`: the cookie has no `Path` attribute.
    path: Option<String>,
    secure: bool,
    created: bool,
    /// The `Set-Cookie` values with their cookie's name; `None` names one added by a nested session's provider
    /// ([`Cookies::append_nested`]), which `setCookieIfAbsent` of this provider does not see.
    set: Vec<(Option<String>, String)>,
    /// How many of `set` [`Cookies::drain`] has handed out.
    drained: usize,
}

impl<'r> Cookies<'r> {
    pub fn new(request: &'r Request, realm: &Realm) -> Self {
        // `CookiePathResolver`: `realmBaseUrl(uri).path("/").build(realm).getRawPath()`, none for an opaque base.
        let url = super::verify::realm_base(request, realm).join("/");
        let path = crate::java::uri::parse(&url)
            .ok()
            .and_then(|u| u.path.clone());
        // `SecureContextResolver.isSecureContext(session)` reads `getUri().getRequestUri()`: the request's own scheme
        // and host, not the realm `frontendUrl`'s.
        let secure = crate::java::uri::parse(&crate::hostname::origin_of(request)).is_ok_and(|u| {
            secure_context(
                request,
                u.scheme.as_deref().unwrap_or(""),
                u.host.as_deref(),
            )
        });
        Cookies {
            request,
            path,
            secure,
            created: false,
            set: Vec::new(),
            drained: 0,
        }
    }

    /// The provider's constructor: `expireOldUnusedCookies`.
    fn provider(&mut self) -> &mut Self {
        if !self.created {
            self.created = true;
            for name in OLD_UNUSED {
                self.expire(name);
            }
        }
        self
    }

    /// `set(cookieType, value)` for a session-lived cookie of the `FEDERATION` scope (`CookieMaxAge.SESSION`: no
    /// `Max-Age`).
    pub fn set(&mut self, name: &str, value: &str) {
        self.set_with(name, value, None, Scope::Federation);
    }

    /// `set(cookieType, value, maxAge)` for a cookie type of `max_age` (`None`: session-lived) and `scope`. Its
    /// `SameSite=None` becomes `Lax` outside a secure context ([`secure_context`]).
    pub fn set_with(&mut self, name: &str, value: &str, max_age: Option<i64>, scope: Scope) {
        let path = self.path_attribute();
        self.set_with_path(name, value, max_age, scope, path);
    }

    /// [`Cookies::set_with`] for a cookie type whose path is `CookiePath.REQUEST`: the request URI's raw path.
    pub fn set_at_request_path(
        &mut self,
        name: &str,
        value: &str,
        max_age: Option<i64>,
        scope: Scope,
    ) {
        // `getRequestUri().getRawPath()`: the request path under `http-relative-path`.
        let path = format!(
            "Path={}{};",
            crate::hostname::root_path(),
            self.request.path()
        );
        self.set_with_path(name, value, max_age, scope, path);
    }

    fn set_with_path(
        &mut self,
        name: &str,
        value: &str,
        max_age: Option<i64>,
        scope: Scope,
        path: String,
    ) {
        let secure = self.provider().secure;
        let mut cookie = format!("{name}={};Version=1;{path}", quote(value));
        if let Some(max_age) = max_age {
            cookie.push_str(&format!("Max-Age={max_age};"));
        }
        if secure {
            cookie.push_str("Secure;");
        }
        if scope.http_only() {
            cookie.push_str("HttpOnly;");
        }
        cookie.push_str("SameSite=");
        cookie.push_str(scope.same_site(secure));
        self.add(name, cookie);
    }

    /// A `NewCookie` a lambda builds itself (`new NewCookie.Builder(name).maxAge(..).value(..).path(..).build()`, version
    /// 1, neither `Secure` nor `HttpOnly` nor `SameSite`) added with `setCookieIfAbsent`.
    pub fn set_plain(&mut self, name: &str, value: &str, path: &str, max_age: i64) {
        let cookie = format!(
            "{name}={};Version=1;Path={path};Max-Age={max_age}",
            quote(value)
        );
        self.add(name, cookie);
    }

    /// `get(cookieType)`: the request's cookie of that name, the last one when it carries several (`HttpHeaders
    /// .getCookies()` is a map filled in header order), quotes removed.
    pub fn get(&mut self, name: &str) -> Option<String> {
        self.provider();
        let header = self.request.cookie_header()?;
        header
            .split(';')
            .filter_map(|c| {
                let (k, v) = c.trim().split_once('=')?;
                (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned())
            })
            .last()
    }

    /// `expire(cookieType)`: only a cookie the request carries.
    pub fn expire(&mut self, name: &str) {
        self.provider();
        if request_cookie(self.request, name).is_some() {
            let cookie = format!("{name}=;Version=1;{}Max-Age=0", self.path_attribute());
            self.add(name, cookie);
        }
    }

    fn path_attribute(&self) -> String {
        self.path
            .as_ref()
            .map(|p| format!("Path={p};"))
            .unwrap_or_default()
    }

    /// `setCookieIfAbsent`: a cookie equal to one already added (`NewCookie.equals`: name, value and every attribute)
    /// is not added again; the same name with another value or attributes is (an expiry, then the new cookie).
    fn add(&mut self, name: &str, cookie: String) {
        if !self.set.iter().any(|(n, c)| n.is_some() && *c == cookie) {
            self.set.push((Some(name.to_owned()), cookie));
        }
    }

    /// The `Set-Cookie` values a nested `KeycloakSession` (`KeycloakModelUtils.runJobInTransaction`) added through its
    /// own cookie provider: they go on the same response, in order, and this provider's `setCookieIfAbsent` does not
    /// compare against them (so an expiry both add appears twice, as on the oracle).
    pub fn append_nested(&mut self, nested: Cookies<'_>) {
        for cookie in nested.into_headers() {
            self.set.push((None, cookie));
        }
    }

    /// The `Set-Cookie` values, in order (those [`Cookies::drain`] handed out left out).
    pub fn into_headers(self) -> Vec<String> {
        self.set
            .into_iter()
            .skip(self.drained)
            .map(|(_, c)| c)
            .collect()
    }

    /// The `Set-Cookie` values added since the last drain, for an answer that interleaves them with other headers;
    /// the provider keeps them for `setCookieIfAbsent`.
    pub fn drain(&mut self) -> Vec<String> {
        let out = self.set[self.drained..]
            .iter()
            .map(|(_, c)| c.clone())
            .collect();
        self.drained = self.set.len();
        out
    }
}

/// A cookie value as `NewCookieHeaderDelegate.quote` (resteasy-reactive, which renders Keycloak's `NewCookie`s) writes
/// it: wrapped in `"`, unescaped, when it holds one of `MediaTypeHeaderDelegate`'s quoted characters.
pub fn quote(value: &str) -> String {
    if value
        .chars()
        .any(|c| "()<>@,;:\\\"/[]?= \t\r\n".contains(c))
    {
        format!("\"{value}\"")
    } else {
        value.to_owned()
    }
}

/// A request cookie's value (`HttpHeaders.getCookies`).
fn request_cookie(request: &Request, name: &str) -> Option<String> {
    request.cookie_header()?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned())
    })
}

/// `SecureContextResolver.isSecureContext`: whether cookies written for a request URI of `scheme` and `getHost()`
/// `host` (as the hostname provider resolves it) get `Secure` and `SameSite=None`. https is; otherwise a Safari browser (the ua-parser family,
/// [`device::browser`], containing "safari") is not, before a local host is.
pub fn secure_context(request: &Request, scheme: &str, host: Option<&str>) -> bool {
    if scheme == "https" {
        return true;
    }
    if device::browser(request).is_some_and(|b| b.to_lowercase().contains("safari")) {
        return false;
    }
    host.is_some_and(is_local)
}

/// `SecureContextResolver.isLocal`: a localhost name or a loopback address.
fn is_local(host: &str) -> bool {
    if matches!(host, "localhost" | "localhost.")
        || host.ends_with(".localhost")
        || host.ends_with(".localhost.")
    {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::{Scope, is_local, quote};

    #[test]
    fn scopes_render_same_site_and_http_only() {
        // `CookieScope`, with `DefaultCookieProvider`'s `NONE` to `LAX` outside a secure context.
        for (scope, secure, same_site, http_only) in [
            (Scope::Internal, true, "Strict", true),
            (Scope::Internal, false, "Strict", true),
            (Scope::InternalJs, false, "Strict", false),
            (Scope::Federation, true, "None", true),
            (Scope::Federation, false, "Lax", true),
            (Scope::FederationJs, true, "None", false),
            (Scope::FederationJs, false, "Lax", false),
        ] {
            assert_eq!(scope.same_site(secure), same_site, "{scope:?} {secure}");
            assert_eq!(scope.http_only(), http_only, "{scope:?}");
        }
    }

    #[test]
    fn values_with_quoted_characters_are_quoted() {
        // `KC_AUTH_SESSION_HASH` of a root session whose hash holds a `/`, and one whose hash does not.
        let hash = |id: &str| crate::oidc::auth_session::id_hash(id);
        assert_eq!(
            quote(&hash("root-4")),
            "\"U+jGLS5+3e3YmjfQ/UpjEM95W4QMnuvIZlWPQPS/yNE\""
        );
        assert_eq!(
            quote(&hash("WXYinmmh5xXgrlCcmpOP-t6R")),
            "UVIQUZmFHDF6BTF5Pmr2gcAV12NIjCKWfx+uSAV9Wo8"
        );
        assert_eq!(quote("username:alice"), "\"username:alice\"");
        assert_eq!(quote("a{b}c"), "a{b}c");
        assert_eq!(quote(""), "");
    }

    #[test]
    fn local_hosts() {
        for h in [
            "localhost",
            "a.localhost",
            "127.0.0.1",
            "127.1.2.3",
            "[::1]",
            "::1",
        ] {
            assert!(is_local(h), "{h}");
        }
        for h in ["kc.example", "10.0.0.1", "localhost.example", "[::2]"] {
            assert!(!is_local(h), "{h}");
        }
    }
}
