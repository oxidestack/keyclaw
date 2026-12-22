//! Hostname v2 and proxy headers: the base URL of every URL the server hands out, derived per request.
//!
//! Two layers, as in Keycloak:
//! - the request as Vert.x's `ForwardedParser` leaves it once `proxy-headers` is applied (`quarkus.http.proxy.*`):
//!   scheme, `Host` (rewritten on the request, as Vert.x does) and the remote address, honoured only from trusted
//!   proxies;
//! - `HostnameV2Provider.getBaseUri(uriInfo, type)`: the `FRONTEND`, `BACKEND`, `ADMIN` and `LOCAL_ADMIN` base URLs from
//!   that request, the `hostname*` options and the realm's `frontendUrl` attribute, ports 80/443 dropped per scheme.
//!
//! The options are installed once at start ([`install`]); without them (unit tests) the request is taken as it is.

use std::net::IpAddr;
use std::sync::OnceLock;

use crate::config::Config;
use crate::http1::Request;
use crate::java::uri as java_uri;
use crate::realm::Realm;

pub mod debug;
pub mod proxy_protocol;

/// Quarkus `ForwardedParser.X_FORWARDED_TRUSTED_PROXY`: set on every request while `proxy-headers` is configured
/// (`quarkus.http.proxy.enable-trusted-proxy-header`), `true` when the peer is a trusted proxy.
pub const TRUSTED_PROXY_HEADER: &str = "X-Forwarded-Trusted-Proxy";

/// `UrlType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlType {
    Frontend,
    Backend,
    Admin,
    LocalAdmin,
}

/// `proxy-headers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyHeaders {
    Forwarded,
    XForwarded,
}

/// An absolute `http(s)` URL as a RESTEasy Reactive `UriBuilder` holds it: from `java.net.URI` for the `hostname*`
/// options (`UriBuilder.fromUri(URI)`), from the template parser for a realm's `frontendUrl`
/// (`UriBuilder.fromUri(String)`), or from the request. `port` is `None` for `-1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    /// The host of a server-based authority; a registry-based authority (`kc_x:8080`, no `getHost()`) whole and
    /// verbatim, as the builder keeps it.
    pub host: String,
    pub port: Option<i32>,
    /// The raw path, possibly empty; for an opaque URI the scheme-specific part.
    pub path: String,
    /// `false` for a URI without an authority (`http:///auth`, `http:foo`): it builds as `scheme:path`.
    pub authority: bool,
    /// The built URI's `getHost()` is non-null: `false` for a registry-based authority, none, or an opaque URI.
    pub server_host: bool,
    /// The raw user info (only a realm `frontendUrl` carries one; `validateAndCreateUri` rejects it).
    pub user_info: Option<String>,
    /// The encoded query and fragment (realm `frontendUrl` only): `UriBuilder.path(..)` appends before them.
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl Url {
    /// A server-based `scheme://host[:port]path`.
    fn server(scheme: &str, host: String, port: Option<i32>, path: String) -> Url {
        Url {
            scheme: scheme.to_owned(),
            host,
            port,
            path,
            authority: true,
            server_host: true,
            user_info: None,
            query: None,
            fragment: None,
        }
    }

    /// `HostnameV2Provider.getBaseUri`'s `URI` up to its path, ports 80/443 dropped per scheme (`normalizedPort`), one
    /// trailing slash taken off: what a path is appended to (`UriBuilder.path` absorbs one `/`, `resolveRootUrl`
    /// strips one).
    fn base(&self) -> String {
        let path = self.path.strip_suffix('/').unwrap_or(&self.path);
        if !self.authority {
            return format!("{}:{path}", self.scheme);
        }
        let port = normalized_port(&self.scheme, self.port)
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let user_info = self
            .user_info
            .as_ref()
            .map(|u| format!("{u}@"))
            .unwrap_or_default();
        format!("{}://{user_info}{}{port}{path}", self.scheme, self.host)
    }

    /// `?query#fragment`, what follows the path of every URL built from this base.
    fn suffix(&self) -> String {
        let mut s = String::new();
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        s
    }
}

/// A base URI as `getBaseUri(uriInfo, type)` returns it, split where `UriBuilder.path(..)` inserts: `prefix` has no
/// trailing slash, `suffix` is the realm `frontendUrl`'s `?query#fragment` (usually empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Base {
    pub prefix: String,
    pub suffix: String,
}

impl Base {
    /// `UriBuilder.fromUri(base).path(path).build()` for a `path` starting with `/` (`/realms/x/protocol/...`).
    pub fn join(&self, path: &str) -> String {
        format!("{}{path}{}", self.prefix, self.suffix)
    }
}

impl Base {
    /// The base is an opaque URI (`https:kc.example/x`, a realm `frontendUrl` without `//`): RESTEasy's builder keeps
    /// it as a scheme-specific part, so `path(..)` appends to it, `resolveTemplate` does not reach it (discovery's
    /// `{extension}` stays unresolved) and the built URI has no raw path.
    pub fn is_opaque(&self) -> bool {
        self.prefix
            .split_once(':')
            .is_some_and(|(_, ssp)| !ssp.starts_with('/'))
    }
}

impl std::fmt::Display for Base {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.prefix, self.suffix)
    }
}

/// Why `getBaseUri` throws (Keycloak answers 500 `unknown_error` and logs `Uncaught server error: <exception>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseError {
    /// The realm `frontendUrl` does not build (`UriBuilder.build()`): the exception as Keycloak prints it.
    FrontendUrl(String),
    /// `isFrontendRequest` on a hostless frontend URI with the request's scheme.
    NullHost,
}

impl BaseError {
    /// `getMessage()` when the exception is an `IllegalArgumentException` (callers that catch it, such as
    /// `IdentityProvidersResource.create`, answer 400 with it).
    pub fn illegal_argument(&self) -> Option<String> {
        match self {
            BaseError::FrontendUrl(e) => e
                .strip_prefix("java.lang.IllegalArgumentException: ")
                .map(str::to_owned),
            BaseError::NullHost => None,
        }
    }

    /// The exception's `toString()`.
    pub fn exception(&self) -> String {
        match self {
            BaseError::FrontendUrl(e) => e.clone(),
            BaseError::NullHost => {
                "java.lang.NullPointerException: Cannot invoke \"String.equals(Object)\" because \
                 the return value of \"java.net.URI.getHost()\" is null"
                    .into()
            }
        }
    }
}

fn normalized_port(scheme: &str, port: Option<i32>) -> Option<i32> {
    match (scheme, port) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        _ => port,
    }
}

/// The `hostname*` and `proxy*` options as the server uses them.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// `hostname` given as a plain hostname.
    pub hostname: Option<String>,
    /// `hostname` given as a URL.
    pub hostname_url: Option<Url>,
    pub admin_url: Option<Url>,
    pub backchannel_dynamic: bool,
    /// `http-relative-path`: the request's base path.
    pub relative_path: String,
    pub proxy: Option<ProxyHeaders>,
    /// `proxy-trusted-addresses`; empty trusts every peer.
    pub trusted: Vec<Cidr>,
}

const INVALID_HOSTNAME: &str = "Provided hostname is neither a plain hostname nor a valid URL";

impl Settings {
    /// `HostnameV2ProviderFactory.init` (strict mode is checked by the caller, which knows the profile default) and the
    /// proxy mappers. The error is the factory's exception message.
    pub fn from_config(config: &Config) -> Result<Settings, String> {
        let flag = |key: &str| {
            config
                .value(key)
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        };
        let mut settings = Settings {
            relative_path: config
                .value("http-relative-path")
                .unwrap_or_else(|| "/".into()),
            proxy: match config.value("proxy-headers").as_deref() {
                Some("forwarded") => Some(ProxyHeaders::Forwarded),
                Some("xforwarded") => Some(ProxyHeaders::XForwarded),
                _ => None,
            },
            trusted: config
                .value("proxy-trusted-addresses")
                .map(|list| {
                    list.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .filter_map(Cidr::parse)
                        .collect()
                })
                .unwrap_or_default(),
            ..Settings::default()
        };
        if let Some(raw) = config.mapped_value("hostname") {
            if raw.starts_with("http://") || raw.starts_with("https://") {
                settings.hostname_url = Some(parse_url(&raw).ok_or(INVALID_HOSTNAME)?);
            } else {
                if !is_plain_hostname(&raw) {
                    return Err(INVALID_HOSTNAME.into());
                }
                settings.hostname = Some(raw);
            }
        }
        if let Some(admin) = config.mapped_value("hostname-admin") {
            settings.admin_url =
                Some(parse_url(&admin).ok_or("Provided hostname-admin is not a valid URL")?);
        }
        if settings.admin_url.is_some() && settings.hostname_url.is_none() {
            return Err("hostname must be set to a URL when hostname-admin is set".into());
        }
        settings.backchannel_dynamic = flag("hostname-backchannel-dynamic");
        if settings.backchannel_dynamic {
            if settings.hostname.is_none() && settings.hostname_url.is_none() {
                return Err(
                    "hostname-backchannel-dynamic must be set to false when no hostname is provided".into(),
                );
            }
            if settings.hostname_url.is_none() {
                return Err(
                    "hostname-backchannel-dynamic must be set to false if hostname is not provided as full URL"
                        .into(),
                );
            }
        }
        Ok(settings)
    }
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Installs the options for every later request; the first call wins.
pub fn install(settings: Settings) {
    let _ = SETTINGS.set(settings);
}

fn settings() -> &'static Settings {
    static DEFAULT: OnceLock<Settings> = OnceLock::new();
    SETTINGS
        .get()
        .unwrap_or_else(|| DEFAULT.get_or_init(Settings::default))
}

tokio::task_local! {
    /// The scheme of the connection the current request arrived on, after proxy headers.
    static SCHEME: &'static str;
}

/// Runs `f` with `scheme` as the current request's scheme.
pub async fn with_scheme<F: std::future::Future>(scheme: &'static str, f: F) -> F::Output {
    SCHEME.scope(scheme, f).await
}

/// The current request's scheme after proxy headers (Vert.x `HttpServerRequest.scheme`); `http` outside a request.
pub fn current_scheme() -> &'static str {
    SCHEME.try_with(|s| *s).unwrap_or("http")
}

/// Vert.x `ForwardedParser` over one request on a connection with `scheme`: rewrites `Host` and the peer when the
/// options and the peer allow it, and returns the request's scheme.
pub fn adjust(request: &mut Request, scheme: &'static str) -> &'static str {
    adjust_with(settings(), request, scheme)
}

fn adjust_with(settings: &Settings, request: &mut Request, scheme: &'static str) -> &'static str {
    let Some(mode) = settings.proxy else {
        return scheme;
    };
    // `TrustedProxyCheck`: with trusted proxies configured, an untrusted peer's headers are not applied.
    let trusted = settings.trusted.is_empty()
        || request
            .peer
            .is_some_and(|ip| settings.trusted.iter().any(|c| c.contains(ip)));
    request
        .headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case(TRUSTED_PROXY_HEADER));
    request
        .headers
        .push((TRUSTED_PROXY_HEADER.into(), trusted.to_string()));
    if !trusted {
        return scheme;
    }
    let mut scheme = scheme;
    let (mut host, mut port) = split_host_port(request.header("Host").unwrap_or(""));
    let mut port = parse_port(&port.take().unwrap_or_default(), None);
    let mut forwarded_for = None;
    match mode {
        ProxyHeaders::Forwarded => {
            if let Some(forwarded) = request.header("Forwarded").map(str::to_owned) {
                if let Some(proto) = forwarded_param(&forwarded, "proto") {
                    scheme = scheme_of(&proto);
                    port = None;
                }
                if let Some(h) = forwarded_param(&forwarded, "host") {
                    let (h, p) = split_host_port(&h);
                    host = h;
                    port = parse_port(&p.unwrap_or_default(), port);
                }
                if let Some(f) = forwarded_param(&forwarded, "for") {
                    forwarded_for = Some(parse_for(&f));
                }
            }
        }
        ProxyHeaders::XForwarded => {
            if let Some(proto) = request.header("X-Forwarded-Proto") {
                scheme = scheme_of(&first_element(proto));
                port = None;
            }
            if request
                .header("X-Forwarded-Ssl")
                .is_some_and(|v| v.eq_ignore_ascii_case("on"))
            {
                scheme = "https";
                port = None;
            }
            if let Some(h) = request.header("X-Forwarded-Host") {
                let (h, p) = split_host_port(&first_element(h));
                host = h;
                port = parse_port(&p.unwrap_or_default(), None);
            }
            if let Some(p) = request.header("X-Forwarded-Port") {
                port = parse_port(&first_element(p), port);
            }
            if let Some(f) = request.header("X-Forwarded-For") {
                forwarded_for = Some(parse_for(&first_element(f)));
            }
        }
    }
    let port = normalized_port(scheme, port.map(i32::from));
    let authority = match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    match request
        .headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("Host"))
    {
        Some((_, v)) => *v = authority,
        None => request.headers.push(("Host".into(), authority)),
    }
    if let Some(host) = forwarded_for {
        request.peer = host_address(&host);
        request.forwarded_for = Some(host);
    }
    scheme
}

/// Vert.x keeps whatever scheme the header names; Keycloak only builds URLs from `http` and `https`.
fn scheme_of(value: &str) -> &'static str {
    if value.eq_ignore_ascii_case("https") {
        "https"
    } else {
        "http"
    }
}

fn first_element(value: &str) -> String {
    value.split(',').next().unwrap_or("").trim().to_owned()
}

/// `(?i)<name>="?([^;,"]+)"?`: the first match anywhere in the header.
fn forwarded_param(header: &str, name: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let needle = format!("{name}=");
    let mut from = 0;
    while let Some(i) = lower[from..].find(&needle) {
        let start = from + i + needle.len();
        let rest = &header[start..];
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let value: String = rest
            .chars()
            .take_while(|c| !matches!(c, ';' | ',' | '"'))
            .collect();
        if !value.is_empty() {
            return Some(value.trim().to_owned());
        }
        from = start;
    }
    None
}

/// `ForwardedParser.parseHostAndPort`.
fn split_host_port(value: &str) -> (String, Option<String>) {
    let colon = value.rfind(':');
    let bracket = value.rfind(']');
    match (colon, bracket) {
        (Some(c), Some(b)) if c > b => (value[..c].to_owned(), Some(value[c + 1..].to_owned())),
        (Some(c), None) if value.matches(':').count() == 1 && !value.ends_with(':') => {
            (value[..c].to_owned(), Some(value[c + 1..].to_owned()))
        }
        _ => (value.to_owned(), None),
    }
}

/// `ForwardedParser.parsePort`: a number, or the default for an empty or unparsable value.
fn parse_port(value: &str, default: Option<u16>) -> Option<u16> {
    if value.is_empty() {
        return default;
    }
    value
        .parse::<i32>()
        .map_or(default, |p| u16::try_from(p).ok())
}

/// `ForwardedParser.parseFor`: the host part of `host[:port]`, as written (Vert.x `SocketAddress.host()`).
fn parse_for(value: &str) -> String {
    split_host_port(value).0
}

/// Vert.x `SocketAddressImpl(port, host).hostAddress()`: an address only for what Netty takes for an IP literal --
/// a dotted quad of 1-3 decimal digits per part (leading zeros allowed) or an IPv6 literal without brackets or zone.
fn host_address(host: &str) -> Option<IpAddr> {
    let parts: Vec<&str> = host.split('.').collect();
    let word = |p: &&str| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
    if parts.len() == 4 && parts.iter().all(word) {
        let mut octets = [0u8; 4];
        for (octet, part) in octets.iter_mut().zip(&parts) {
            *octet = part
                .parse::<u16>()
                .ok()
                .and_then(|n| u8::try_from(n).ok())?;
        }
        return Some(IpAddr::from(octets));
    }
    host.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
}

/// `HostnameV2Provider.getBaseUri(uriInfo, type)`, or the exception it throws.
pub fn try_base(request: &Request, realm: Option<&Realm>, ty: UrlType) -> Result<Base, BaseError> {
    resolve(settings(), current_scheme(), request, realm, ty).map(|url| Base {
        prefix: url.base(),
        suffix: url.suffix(),
    })
}

/// `Urls.realmIssuer(frontend base, realm)` with the realm `frontendUrl`'s query and fragment, or the exception
/// `getBaseUri` throws.
pub fn try_realm_issuer(request: &Request, realm: &Realm) -> Result<Base, BaseError> {
    let base = try_base(request, Some(realm), UrlType::Frontend)?;
    Ok(Base {
        prefix: format!(
            "{}/realms/{}",
            base.prefix,
            crate::realm::http::path_segment(&realm.name)
        ),
        suffix: base.suffix,
    })
}

/// `getBaseUri(uriInfo, type).toString()` whole: the path as the base URI has it (trailing slash included), then the
/// realm `frontendUrl`'s query and fragment, or the exception `getBaseUri` throws.
pub fn try_base_uri(
    request: &Request,
    realm: Option<&Realm>,
    ty: UrlType,
) -> Result<String, BaseError> {
    resolve(settings(), current_scheme(), request, realm, ty).map(|url| {
        let base = url.base();
        let slash = if url.path.ends_with('/') { "/" } else { "" };
        format!("{base}{slash}{}", url.suffix())
    })
}

/// [`try_base`]'s prefix (no trailing slash, no realm `frontendUrl` query or fragment), for callers that append a path
/// and cannot answer 500: where `getBaseUri` throws, the realm `frontendUrl` is ignored, then a hostless frontend counts
/// as not the request's (divergences until those callers move to [`try_base`]).
pub fn base_url(request: &Request, realm: Option<&Realm>, ty: UrlType) -> String {
    base_url_with(settings(), current_scheme(), request, realm, ty)
}

/// What `UriInfo.getAbsolutePath()` starts with: the request's own `scheme://host[:port]` (see [`origin_of`]) and the
/// `http-relative-path` without its trailing `/`, which the listener strips from `Request::target` before routing
/// (`crate::server`), so `request_origin(r) + r.target` is the request URI.
pub fn request_origin(request: &Request) -> String {
    format!("{}{}", origin_of(request), root_path())
}

/// `http-relative-path` without its trailing `/` (empty for `/`): what the listener strips from each request target,
/// and what a raw request path (`getRequestUri().getRawPath()`) starts with.
pub fn root_path() -> &'static str {
    settings().relative_path.trim_end_matches('/')
}

/// The request's own `scheme://host[:port]`: the scheme after proxy headers, the proxy-adjusted `Host` as given (case
/// kept), its port dropped when it is the scheme's default (`Host: localhost:80` gives `http://localhost`,
/// `localhost:080` too).
pub fn origin_of(request: &Request) -> String {
    let url = request_url(settings(), current_scheme(), request);
    let port = normalized_port(&url.scheme, url.port)
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    format!("{}://{}{port}", url.scheme, url.host)
}

/// The FRONTEND base URL (`KeycloakContext.getUri()`), as [`base_url`].
pub fn frontend(request: &Request, realm: Option<&Realm>) -> String {
    base_url(request, realm, UrlType::Frontend)
}

/// `Urls.realmIssuer(frontend base, realm)` without the realm `frontendUrl`'s query and fragment, as [`base_url`].
pub fn realm_issuer(request: &Request, realm: &Realm) -> String {
    format!(
        "{}/realms/{}",
        frontend(request, Some(realm)),
        crate::realm::http::path_segment(&realm.name)
    )
}

fn base_url_with(
    settings: &Settings,
    scheme: &str,
    request: &Request,
    realm: Option<&Realm>,
    ty: UrlType,
) -> String {
    resolve(settings, scheme, request, realm, ty)
        .or_else(|_| resolve(settings, scheme, request, None, ty))
        .unwrap_or_else(|_| request_url(settings, scheme, request))
        .base()
}

/// `getBaseUri` before the port is dropped (that is [`Url::base`]'s).
fn resolve(
    settings: &Settings,
    scheme: &str,
    request: &Request,
    realm: Option<&Realm>,
    ty: UrlType,
) -> Result<Url, BaseError> {
    let original = request_url(settings, scheme, request);
    Ok(match ty {
        UrlType::Admin => match &settings.admin_url {
            Some(url) => url.clone(),
            None => front(settings, &original, realm)?,
        },
        UrlType::LocalAdmin => Url {
            host: "localhost".into(),
            ..original
        },
        UrlType::Backend => {
            if settings.backchannel_dynamic && !is_frontend_request(settings, &original, realm)? {
                original
            } else {
                front(settings, &original, realm)?
            }
        }
        UrlType::Frontend => front(settings, &original, realm)?,
    })
}

/// The request's base URI: scheme, `Host` (already proxy-adjusted) and the relative path.
fn request_url(settings: &Settings, scheme: &str, request: &Request) -> Url {
    crate::http1::note_missing_host(request);
    let (host, port) = split_host_port(request.header("Host").unwrap_or("localhost"));
    Url::server(
        scheme,
        host,
        parse_port(&port.unwrap_or_default(), None).map(i32::from),
        // The context path with its closing slash: `getBaseUri` ends `/auth/` for `http-relative-path=/auth`.
        if settings.relative_path.ends_with('/') {
            settings.relative_path.clone()
        } else {
            format!("{}/", settings.relative_path)
        },
    )
}

/// `isFrontendRequest`: scheme, `getHost()` and port of the (unnormalised) frontend URI against the request's; a
/// hostless frontend URI with the request's scheme is the `NullPointerException`.
fn is_frontend_request(
    settings: &Settings,
    original: &Url,
    realm: Option<&Realm>,
) -> Result<bool, BaseError> {
    let frontend = front(settings, original, realm)?;
    if frontend.scheme != original.scheme {
        return Ok(false);
    }
    if !frontend.server_host {
        return Err(BaseError::NullHost);
    }
    Ok(frontend.host == original.host
        && frontend.port == normalized_port(&original.scheme, original.port))
}

/// `getFrontUriBuilder`: the realm's valid `frontendUrl`, else the `hostname` URL, else the request with the plain
/// `hostname` as host.
fn front(settings: &Settings, original: &Url, realm: Option<&Realm>) -> Result<Url, BaseError> {
    if let Some(url) = realm.and_then(realm_frontend_url) {
        return url;
    }
    if let Some(url) = &settings.hostname_url {
        return Ok(url.clone());
    }
    Ok(match &settings.hostname {
        Some(h) => Url {
            host: h.clone(),
            ..original.clone()
        },
        None => original.clone(),
    })
}

/// `getRealmFrontUriBuilder`: the realm attribute `frontendUrl` when non-blank and `UriUtils.checkUrl(NONE, ...)`
/// accepts it (`new URL` makes it and its protocol is `http` or `https`; otherwise logged and skipped), parsed by the
/// template `UriBuilder.fromUri(String)` and built ([`template_url`]).
fn realm_frontend_url(realm: &Realm) -> Option<Result<Url, BaseError>> {
    let raw = realm.attribute("frontendUrl")?;
    if raw.trim().is_empty() {
        return None;
    }
    let checked = java_uri::parse_url(raw)
        .ok()
        .is_some_and(|u| u.protocol == "http" || u.protocol == "https");
    if !checked {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: "org.keycloak.url.HostnameV2Provider",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: &format!(
                "Failed to parse realm frontendUrl '{raw}'. Falling back to global value."
            ),
        });
        return None;
    }
    Some(template_url(raw))
}

/// `validateAndCreateUri`: `URI.create(raw)` with the scheme `http` or `https` and no user info, query or fragment. The
/// URI need not have a host: a registry-based authority or none at all is accepted, as Keycloak does.
pub fn parse_url(raw: &str) -> Option<Url> {
    let uri = java_uri::parse(raw).ok()?;
    if !matches!(uri.scheme.as_deref(), Some("http" | "https"))
        || uri.user_info.is_some()
        || uri.query.is_some()
        || uri.fragment.is_some()
    {
        return None;
    }
    Some(url_of(raw, uri))
}

/// `UriBuilder.fromUri(uri)`'s parts of a parsed `raw`: `getHost()`/`getPort()` of a server-based authority, a
/// registry-based one verbatim, raw user info, path, query (when not empty) and fragment.
fn url_of(raw: &str, uri: java_uri::JavaUri) -> Url {
    let scheme = uri.scheme.unwrap_or_default();
    let after_scheme = &raw[scheme.len() + 1..];
    let path = match uri.path {
        Some(path) => path,
        // Opaque: the scheme-specific part (no fragment reaches here from `parse_url`).
        None => after_scheme.split('#').next().unwrap_or("").to_owned(),
    };
    // The raw authority sits between `//` and the path (or query/fragment).
    let authority = after_scheme
        .strip_prefix("//")
        .map(|rest| &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())])
        .filter(|a| !a.is_empty());
    let url = match (uri.host, authority) {
        (Some(host), _) => Url {
            user_info: uri.user_info,
            ..Url::server(&scheme, host, (uri.port != -1).then_some(uri.port), path)
        },
        (None, Some(registry)) => Url {
            server_host: false,
            ..Url::server(&scheme, registry.to_owned(), None, path)
        },
        (None, None) => Url {
            authority: false,
            server_host: false,
            ..Url::server(&scheme, String::new(), None, path)
        },
    };
    Url {
        query: uri.query.filter(|q| !q.is_empty()),
        fragment: uri.fragment,
        ..url
    }
}

/// RESTEasy Reactive's `UriBuilderImpl` as `getBaseUri` drives it for a realm `frontendUrl`: `uriTemplate` (regex
/// split, path, query and fragment through `Encode`) and `build()` (`new URI` of the joined parts), taken apart again as
/// `UriBuilder.fromUri(URI)` does for every URL built from the base (`kc.example:` loses its colon there). The port is
/// dropped later, by [`Url::base`], as `getBaseUri` does after `isFrontendRequest` has seen it. Every failure is the
/// exception Keycloak's error handler logs.
fn template_url(raw: &str) -> Result<Url, BaseError> {
    use std::sync::LazyLock;
    static OPAQUE: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"^([^:/?#{]+):([^/][^\n\r\x{85}\x{2028}\x{2029}]*)$").unwrap()
    });
    static HIERARCHICAL: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"^(([^:/?#{]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#([^\n\r\x{85}\x{2028}\x{2029}]*))?$").unwrap()
    });
    static HOST_PORT: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"^([^/:]+):([0-9]+)$").unwrap());
    static BRACKETS: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(
            r"^(\[(([0-9A-Fa-f]{0,4}:){2,7})([0-9A-Fa-f]{0,4})%?.*\]):([0-9]+)$",
        )
        .unwrap()
    });
    let illegal = || {
        BaseError::FrontendUrl(format!(
            "java.lang.IllegalArgumentException: Illegal URI template{raw}"
        ))
    };
    let int = |digits: &str| digits.parse::<i32>().map_err(|_| illegal());

    let mut b = TemplateBuilder {
        port: -1,
        ..TemplateBuilder::default()
    };
    if let Ok(Some(c)) = OPAQUE.captures(raw) {
        b.scheme = Some(c[1].to_owned());
        b.ssp = Some(c[2].to_owned());
    } else {
        let c = HIERARCHICAL
            .captures(raw)
            .ok()
            .flatten()
            .ok_or_else(illegal)?;
        b.scheme = c.get(2).map(|m| m.as_str().to_owned());
        if let Some(authority) = c.get(4) {
            let mut host = authority.as_str();
            if let Some(at) = host.find('@') {
                b.user_info = Some(host[..at].to_owned());
                host = &host[at + 1..];
            }
            if let Ok(Some(hp)) = HOST_PORT.captures(host) {
                b.host = Some(hp[1].to_owned());
                b.port = int(&hp[2])?;
            } else {
                if host.starts_with('[')
                    && let Ok(Some(br)) = BRACKETS.captures(host)
                {
                    b.port = int(&br[5])?;
                    host = br.get(1).unwrap().as_str();
                }
                b.host = Some(host.to_owned());
            }
        }
        let path = c.get(5).map_or("", |m| m.as_str());
        if !path.is_empty() {
            b.path = Some(encode_value(path, PATH_KEEP)?);
        }
        if let Some(q) = c.get(7).map(|m| m.as_str()).filter(|q| !q.is_empty()) {
            b.query = Some(encode_value(q, QUERY_KEEP)?);
        }
        if let Some(f) = c.get(9) {
            b.fragment = Some(encode_value(f.as_str(), QUERY_KEEP)?);
        }
    }
    let (built, uri) = b.build()?;
    Ok(url_of(&built, uri))
}

/// The `UriBuilderImpl` fields a template parse sets.
#[derive(Default)]
struct TemplateBuilder {
    scheme: Option<String>,
    ssp: Option<String>,
    user_info: Option<String>,
    host: Option<String>,
    port: i32,
    path: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
}

impl TemplateBuilder {
    /// `buildFromValues` without values: `buildCharSequence` and `new URI`. A part still holding a `{` is either an
    /// unprovided template parameter (`IllegalArgumentException`) or a character `new URI` rejects
    /// (`UriBuilderException`); both end in a 500.
    fn build(&self) -> Result<(String, java_uri::JavaUri), BaseError> {
        let mut s = String::new();
        if let Some(scheme) = &self.scheme {
            s.push_str(scheme);
            s.push(':');
        }
        if let Some(ssp) = &self.ssp {
            s.push_str(ssp);
        } else if self.user_info.is_some() || self.host.is_some() || self.port != -1 {
            s.push_str("//");
            if let Some(u) = &self.user_info {
                s.push_str(u);
                s.push('@');
            }
            if let Some(h) = &self.host {
                if h.is_empty() {
                    return Err(BaseError::FrontendUrl(
                        "jakarta.ws.rs.core.UriBuilderException: failed to create URI".into(),
                    ));
                }
                s.push_str(h);
            }
            if self.port != -1 {
                s.push_str(&format!(":{}", self.port));
            }
        }
        if let Some(p) = &self.path {
            if (self.user_info.is_some() || self.host.is_some())
                && !p.is_empty()
                && !p.starts_with('/')
            {
                s.push('/');
            }
            s.push_str(p);
        }
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        if let Some(param) = template_param(&s) {
            return Err(BaseError::FrontendUrl(format!(
                "java.lang.IllegalArgumentException: Path parameter not provided {param}"
            )));
        }
        match java_uri::parse(&s) {
            Ok(uri) => Ok((s, uri)),
            Err(_) => Err(BaseError::FrontendUrl(
                "jakarta.ws.rs.core.UriBuilderException: failed to create URI".into(),
            )),
        }
    }
}

/// `PathHelper.URI_PARAM_PATTERN`'s first parameter name in `s` (`{name}` or `{name: regex}`).
fn template_param(s: &str) -> Option<String> {
    use std::sync::LazyLock;
    static PARAM: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"\{[ \t\n\x0B\f\r]*([A-Za-z0-9_][A-Za-z0-9_.-]*)[ \t\n\x0B\f\r]*(:[ \t\n\x0B\f\r]*([^{}][^{}]*))?\}").unwrap()
    });
    PARAM.captures(s).ok().flatten().map(|c| c[1].to_owned())
}

/// `Encode` tables: the ASCII characters `encodePath` and `encodeQueryString`/`encodeFragment` keep besides letters,
/// digits and `%`.
const PATH_KEEP: &[u8] = b"-._~!$&'()*+,/;=:@";
const QUERY_KEEP: &[u8] = b"-._~!$&'()*+,;=:@?/";

/// `Encode.encodeValue`: `{...}` template parameters kept, every other character outside `keep` percent-encoded from
/// its UTF-8 form (`%20` for a space), then `encodeNonCodes` (a `%` not followed by two hex digits becomes `%25`). A
/// kept template parameter fails the build, so it is reported here.
fn encode_value(segment: &str, keep: &[u8]) -> Result<String, BaseError> {
    use std::sync::LazyLock;
    static TEMPLATE: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"\{[^}]+\}").unwrap());
    if let Ok(Some(m)) = TEMPLATE.find(segment) {
        return Err(match template_param(m.as_str()) {
            Some(param) => BaseError::FrontendUrl(format!(
                "java.lang.IllegalArgumentException: Path parameter not provided {param}"
            )),
            None => BaseError::FrontendUrl(
                "jakarta.ws.rs.core.UriBuilderException: failed to create URI".into(),
            ),
        });
    }
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    for (i, c) in segment.char_indices() {
        if c == '%' {
            let hex = |j: usize| bytes.get(j).is_some_and(u8::is_ascii_hexdigit);
            out.push_str(if hex(i + 1) && hex(i + 2) { "%" } else { "%25" });
        } else if c.is_ascii_alphanumeric() || (c.is_ascii() && keep.contains(&(c as u8))) {
            out.push(c);
        } else {
            let mut buf = [0; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Ok(out)
}

/// `validateAndSetHostname`: `URI.create("http://" + h).getHost()` equals `h`.
fn is_plain_hostname(h: &str) -> bool {
    java_uri::parse(&format!("http://{h}")).is_ok_and(|uri| uri.host.as_deref() == Some(h))
}

/// One `proxy-trusted-addresses` entry: an address, or `address/prefix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max)?,
            None => max,
        };
        Some(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        };
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(headers: &[(&str, &str)]) -> Request {
        Request {
            method: "GET".into(),
            target: "/".into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: Vec::new(),
            peer: Some("127.0.0.1".parse().unwrap()),
            forwarded_for: None,
        }
    }

    fn settings(proxy: Option<ProxyHeaders>) -> Settings {
        Settings {
            relative_path: "/".into(),
            proxy,
            ..Settings::default()
        }
    }

    fn base(s: &Settings, headers: &[(&str, &str)]) -> String {
        let mut r = request(headers);
        let scheme = adjust_with(s, &mut r, "http");
        base_url_with(s, scheme, &r, None, UrlType::Frontend)
    }

    /// The `xforwarded` matrix from the oracle.
    #[test]
    fn xforwarded_matrix() {
        let s = settings(Some(ProxyHeaders::XForwarded));
        let host = ("Host", "localhost:32080");
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[host], "http://localhost:32080"),
            (&[host, ("X-Forwarded-Proto", "https")], "https://localhost"),
            (
                &[("Host", "kc.example:8080"), ("X-Forwarded-Proto", "https")],
                "https://kc.example",
            ),
            (&[host, ("X-Forwarded-Host", "a, b")], "http://a"),
            (
                &[host, ("X-Forwarded-Proto", "https, http")],
                "https://localhost",
            ),
            (
                &[host, ("X-Forwarded-Host", "a:1"), ("X-Forwarded-Port", "2")],
                "http://a:2",
            ),
            (
                &[host, ("X-Forwarded-Host", "a"), ("X-Forwarded-Port", "443")],
                "http://a:443",
            ),
            (
                &[host, ("X-Forwarded-Host", "a"), ("X-Forwarded-Port", "80")],
                "http://a",
            ),
            (
                &[
                    host,
                    ("X-Forwarded-Host", "a"),
                    ("X-Forwarded-Proto", "https"),
                    ("X-Forwarded-Port", "443"),
                ],
                "https://a",
            ),
            (
                &[
                    host,
                    ("X-Forwarded-Host", "evil:8443"),
                    ("X-Forwarded-Proto", "https"),
                ],
                "https://evil:8443",
            ),
            (
                &[host, ("X-Forwarded-Port", "9999")],
                "http://localhost:9999",
            ),
            (
                &[host, ("Forwarded", "host=evil;proto=https")],
                "http://localhost:32080",
            ),
            (
                &[host, ("X-Forwarded-Prefix", "/auth")],
                "http://localhost:32080",
            ),
        ];
        for (headers, want) in cases {
            assert_eq!(base(&s, headers), *want, "{headers:?}");
        }
    }

    /// §2.4, the `forwarded` matrix from the oracle.
    #[test]
    fn forwarded_matrix() {
        let s = settings(Some(ProxyHeaders::Forwarded));
        let host = ("Host", "localhost:32081");
        let cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[
                    host,
                    ("Forwarded", "for=1.2.3.4;host=test:1234;proto=https"),
                ],
                "https://test:1234",
            ),
            (&[host, ("Forwarded", "proto=https")], "https://localhost"),
            (
                &[host, ("Forwarded", "host=a:443;proto=https")],
                "https://a",
            ),
            (&[host, ("Forwarded", "host=a")], "http://a:32081"),
            (&[host, ("Forwarded", "host=a, host=b")], "http://a:32081"),
            (&[host, ("Forwarded", "host=\"a:5\"")], "http://a:5"),
            (
                &[host, ("X-Forwarded-Host", "evil")],
                "http://localhost:32081",
            ),
        ];
        for (headers, want) in cases {
            assert_eq!(base(&s, headers), *want, "{headers:?}");
        }
        let mut r = request(&[
            host,
            ("Forwarded", "for=12.23.45.67;host=t, for=23.45.67.89"),
        ]);
        adjust_with(&s, &mut r, "http");
        assert_eq!(r.peer, Some("12.23.45.67".parse().unwrap()));
        assert_eq!(r.forwarded_for.as_deref(), Some("12.23.45.67"));
    }

    #[test]
    fn without_proxy_headers_the_request_stands() {
        let s = settings(None);
        assert_eq!(
            base(
                &s,
                &[("Host", "kc.example"), ("X-Forwarded-Proto", "https")]
            ),
            "http://kc.example"
        );
        assert_eq!(base(&s, &[("Host", "kc.example:80")]), "http://kc.example");
    }

    #[test]
    fn untrusted_peers_are_ignored() {
        let mut s = settings(Some(ProxyHeaders::XForwarded));
        s.trusted = vec![Cidr::parse("10.9.9.9").unwrap()];
        assert_eq!(
            base(&s, &[("Host", "localhost:1"), ("X-Forwarded-Host", "evil")]),
            "http://localhost:1"
        );
        s.trusted = vec![Cidr::parse("127.0.0.0/8").unwrap()];
        assert_eq!(
            base(&s, &[("Host", "localhost:1"), ("X-Forwarded-Host", "a")]),
            "http://a"
        );
        assert!(
            Cidr::parse("::1/128")
                .unwrap()
                .contains("::1".parse().unwrap())
        );
        assert!(Cidr::parse("1.0.0.0:8080").is_none());
    }

    /// §2.5: `start-dev --hostname=https://kc.example/auth --hostname-backchannel-dynamic=true`.
    #[test]
    fn hostname_url_with_dynamic_backchannel() {
        let s = Settings {
            hostname_url: parse_url("https://kc.example/auth"),
            backchannel_dynamic: true,
            ..settings(None)
        };
        let r = request(&[("Host", "localhost:5")]);
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Frontend),
            "https://kc.example/auth"
        );
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Backend),
            "http://localhost:5"
        );
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Admin),
            "https://kc.example/auth"
        );
        let r = request(&[("Host", "kc.example:443")]);
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Backend),
            "http://kc.example:443"
        );
        let r = request(&[("Host", "kc.example")]);
        assert_eq!(
            base_url_with(&s, "https", &r, None, UrlType::Backend),
            "https://kc.example/auth"
        );
    }

    #[test]
    fn plain_hostname_replaces_only_the_host() {
        let s = Settings {
            hostname: Some("kc.example".into()),
            ..settings(None)
        };
        let r = request(&[("Host", "localhost:8080")]);
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Frontend),
            "http://kc.example:8080"
        );
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::LocalAdmin),
            "http://localhost:8080"
        );
    }

    #[test]
    fn hostname_validation_follows_java_net_uri() {
        assert!(is_plain_hostname("kc.example"));
        assert!(is_plain_hostname("localhost"));
        assert!(is_plain_hostname("10.0.0.1"));
        assert!(is_plain_hostname("[::1]"));
        assert!(!is_plain_hostname("kc.example:8080"));
        assert!(!is_plain_hostname("kc.example/auth"));
        assert!(!is_plain_hostname("kc_example"));
        assert!(parse_url("https://kc.example?x=1").is_none());
        assert!(parse_url("https://u@kc.example").is_none());
        assert!(parse_url("ftp://x").is_none());
        assert_eq!(
            parse_url("https://kc.example:8443/auth").unwrap(),
            Url::server("https", "kc.example".into(), Some(8443), "/auth".into())
        );
        // Hosts `java.net.URI` accepts and Rust's `Ipv4Addr`/`Ipv6Addr` do not (oracle JVM, dispatch item 108).
        for h in [
            "01.2.3.4",
            "1",
            "1-1",
            "9h",
            "[::1.2.3.04]",
            "[fe80::1%eth0]",
            "[::1%25eth0]",
        ] {
            assert!(is_plain_hostname(h), "{h}");
        }
        for h in [
            "",
            "kc.example.",
            "a..b",
            "-h",
            "1.2.3.256",
            "[::1",
            "[]",
            "h\u{e9}",
        ] {
            assert_eq!(is_plain_hostname(h), h == "kc.example.", "{h}");
        }
        assert!(parse_url("https://kc.example/a|b").is_none());
        assert!(parse_url("https://kc.example/%zz").is_none());
        assert!(parse_url("HTTPS://kc.example").is_none());
        assert!(parse_url("https://kc.example#").is_none());
    }

    /// `start-dev --hostname=<url>` on the oracle (dispatch item 108): what `validateAndCreateUri` accepts without a
    /// host, or with a port past 65535, and the issuer it gives (`.well-known/openid-configuration`).
    #[test]
    fn hostname_urls_the_jdk_accepts_build_as_keycloak_does() {
        let r = request(&[("Host", "localhost:7777")]);
        for (hostname, base) in [
            ("http://kc_x:8080/auth", "http://kc_x:8080/auth"),
            (
                "https://kc.example:70000/auth",
                "https://kc.example:70000/auth",
            ),
            ("http://kc_x:+1", "http://kc_x:+1"),
            ("http:///auth", "http:/auth"),
        ] {
            let s = Settings {
                hostname_url: Some(parse_url(hostname).expect(hostname)),
                ..settings(None)
            };
            assert_eq!(
                base_url_with(&s, "http", &r, None, UrlType::Frontend),
                base,
                "{hostname}"
            );
        }
    }

    /// The realm `frontendUrl` through the template `UriBuilder` and `UriBuilder.path`, as the oracle's discovery
    /// `issuer` shows it (dispatch item 109).
    #[test]
    fn realm_frontend_urls_build_as_the_template_uri_builder_does() {
        let issuer = |raw: &str| {
            template_url(raw).map(|url| {
                Base {
                    prefix: url.base(),
                    suffix: url.suffix(),
                }
                .join("/realms/r")
            })
        };
        for (raw, want) in [
            (
                "https://kc.example/auth?q=1",
                "https://kc.example/auth/realms/r?q=1",
            ),
            (
                "https://u:p@kc.example/auth",
                "https://u:p@kc.example/auth/realms/r",
            ),
            (
                "https://kc.example/auth#frag",
                "https://kc.example/auth/realms/r#frag",
            ),
            (
                "https://kc.example/a b",
                "https://kc.example/a%20b/realms/r",
            ),
            (
                "https://kc.example:443/x?a=b c#f g",
                "https://kc.example/x/realms/r?a=b%20c#f%20g",
            ),
            (
                "https://kc.example/a%20b",
                "https://kc.example/a%20b/realms/r",
            ),
            (
                "https://kc.example/a|b",
                "https://kc.example/a%7Cb/realms/r",
            ),
            ("https://kc_x:8080/auth", "https://kc_x:8080/auth/realms/r"),
            ("https://kc.example?q", "https://kc.example/realms/r?q"),
            (
                "https://kc.example/a/?q=1",
                "https://kc.example/a/realms/r?q=1",
            ),
            ("https://kc.example", "https://kc.example/realms/r"),
            (
                "https://kc.example:8443",
                "https://kc.example:8443/realms/r",
            ),
            (
                "https://[::1]:8443/auth",
                "https://[::1]:8443/auth/realms/r",
            ),
            ("https://[::1]/auth", "https://[::1]/auth/realms/r"),
            (
                "https://kc.example:/auth",
                "https://kc.example/auth/realms/r",
            ),
            ("http://kc.example:080/x", "http://kc.example/x/realms/r"),
            (
                "https://u@kc.example:443/auth",
                "https://u@kc.example/auth/realms/r",
            ),
            (
                "https://kc.example/a%zz",
                "https://kc.example/a%25zz/realms/r",
            ),
            (
                "https://kc.example/a?b?c",
                "https://kc.example/a/realms/r?b?c",
            ),
            ("https://kc.example/#", "https://kc.example/realms/r#"),
            ("https://kc.example/?", "https://kc.example/realms/r"),
            (
                "https://kc.example/\u{e9}",
                "https://kc.example/%C3%A9/realms/r",
            ),
            (
                "https://kc.example/a;b=c",
                "https://kc.example/a;b=c/realms/r",
            ),
            (
                "HTTPS://kc.example:443/x",
                "HTTPS://kc.example:443/x/realms/r",
            ),
            (
                "https://kc.example/x?x=a+b&y=%41|",
                "https://kc.example/x/realms/r?x=a+b&y=%41%7C",
            ),
            ("https://kc.example?q#f", "https://kc.example/realms/r?q#f"),
            ("https://kc.example/a{", "https://kc.example/a%7B/realms/r"),
            ("https:/kc.example/x", "https:/kc.example/x/realms/r"),
            (
                "https://kc.example/a#b#c",
                "https://kc.example/a/realms/r#b%23c",
            ),
            (
                "https://u%20x@kc.example/",
                "https://u%20x@kc.example/realms/r",
            ),
            (
                "https://kc.example:99999/a",
                "https://kc.example:99999/a/realms/r",
            ),
            ("https://KC.Example/A", "https://KC.Example/A/realms/r"),
            (
                "https://kc.example/a\\b",
                "https://kc.example/a%5Cb/realms/r",
            ),
        ] {
            assert_eq!(issuer(raw).as_deref(), Ok(want), "{raw}");
        }
        // The oracle's 500s.
        assert_eq!(
            issuer("https://kc.example/a{b}"),
            Err(BaseError::FrontendUrl(
                "java.lang.IllegalArgumentException: Path parameter not provided b".into()
            ))
        );
        assert!(issuer("https:///x").is_err());
    }

    /// `--hostname=<hostless url> --hostname-backchannel-dynamic=true`: BACKEND on the frontend's scheme throws, on
    /// another scheme it is the request (oracle, dispatch item 109).
    #[test]
    fn hostless_frontend_with_dynamic_backchannel_throws_on_the_same_scheme() {
        for hostname in ["http://kc_x:8080/auth", "http:///auth"] {
            let s = Settings {
                hostname_url: parse_url(hostname),
                backchannel_dynamic: true,
                ..settings(None)
            };
            let r = request(&[("Host", "localhost:5")]);
            assert_eq!(
                resolve(&s, "http", &r, None, UrlType::Backend),
                Err(BaseError::NullHost),
                "{hostname}"
            );
            assert_eq!(
                resolve(&s, "https", &r, None, UrlType::Backend).map(|u| u.base()),
                Ok("https://localhost:5".into())
            );
            assert!(resolve(&s, "http", &r, None, UrlType::Frontend).is_ok());
        }
    }

    /// `--hostname=https://kc.example/auth//`: one trailing slash is absorbed, the other stays (oracle issuer
    /// `https://kc.example/auth//realms/x1`).
    #[test]
    fn only_one_trailing_slash_is_absorbed() {
        let s = Settings {
            hostname_url: parse_url("https://kc.example/auth//"),
            admin_url: parse_url("http:foo//"),
            ..settings(None)
        };
        let r = request(&[("Host", "localhost:5")]);
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Frontend),
            "https://kc.example/auth/"
        );
        assert_eq!(
            base_url_with(&s, "http", &r, None, UrlType::Admin),
            "http:foo/"
        );
    }
}
