//! `SecureRedirectUrisEnforcerExecutor` on `REGISTER` / `UPDATE`
//! (`services/.../clientpolicy/executor/SecureRedirectUrisEnforcerExecutor.java`): the proposed client's redirect URIs
//! and post-logout redirect URIs, resolved as `RedirectUtils.resolveValidRedirects` does, each classified as an IPv4 or
//! IPv6 loopback address, a private-use URI scheme or a normal (`http` / `https`) URI and checked against the
//! executor's configuration (`UriValidation`). URIs parse with [`java_uri`], Keycloak's `new URI(...)`.

use serde_json::Value;

use super::trigger::{Refusal, java_matches, java_split_cfg};
use crate::java::uri::{self as java_uri, JavaUri};
use crate::json::Json;

const ERR_GENERAL: &str = "Invalid Redirect Uri: invalid uri";
const ERR_LOOPBACK: &str = "Invalid Redirect Uri: invalid loopback address";
const ERR_PRIVATESCHEME: &str = "Invalid Redirect Uri: invalid private use scheme";
const ERR_NORMALURI: &str = "Invalid Redirect Uri: invalid uri";

fn invalid(detail: &str) -> Refusal {
    Refusal::Policy {
        error: "invalid_request".into(),
        detail: detail.into(),
    }
}

fn npe() -> Refusal {
    Refusal::Runtime(
        "Cannot invoke \"String.startsWith(String)\" because \"validRedirect\" is null".into(),
    )
}

/// `SecureRedirectUrisEnforcerExecutor.Configuration`: primitive `boolean`s (absent or null is false) and the permitted
/// domains (absent is empty, null is null).
#[derive(Debug, Default)]
pub(super) struct Config {
    pub allow_private_use_uri_scheme: bool,
    pub allow_ipv4_loopback_address: bool,
    pub allow_ipv6_loopback_address: bool,
    pub allow_http_scheme: bool,
    pub allow_wildcard_context_path: bool,
    pub allow_permitted_domains: Option<Vec<String>>,
    pub oauth_2_1_compliant: bool,
    pub allow_open_redirect: bool,
}

impl Config {
    pub(super) fn of(get: impl Fn(&str) -> Option<Json>) -> Config {
        let flag = |name: &str| {
            get(name)
                .as_ref()
                .and_then(crate::admin::realm_input::json_bool)
                .unwrap_or(false)
        };
        let domains = match get("allow-permitted-domains") {
            None => Some(Vec::new()),
            Some(Json::Array(items)) => Some(items.iter().filter_map(super::text).collect()),
            Some(_) => None,
        };
        Config {
            allow_private_use_uri_scheme: flag("allow-private-use-uri-scheme"),
            allow_ipv4_loopback_address: flag("allow-ipv4-loopback-address"),
            allow_ipv6_loopback_address: flag("allow-ipv6-loopback-address"),
            allow_http_scheme: flag("allow-http-scheme"),
            allow_wildcard_context_path: flag("allow-wildcard-context-path"),
            allow_permitted_domains: domains,
            oauth_2_1_compliant: flag("oauth-2-1-compliant"),
            allow_open_redirect: flag("allow-open-redirect"),
        }
    }
}

/// The request's frontend and admin base URIs (`resolveValidRedirects` makes relative URIs absolute with them).
pub struct BaseUrls {
    pub frontend: String,
    pub admin: String,
}

fn list(rep: &Value, name: &str) -> Option<Vec<Option<String>>> {
    match rep.get(name) {
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect(),
        ),
        _ => None,
    }
}

/// `verifyRedirectUris(context)`: with the standard flow (on unless set false) or the implicit flow enabled, the
/// redirect URIs must be present and valid, and so must the effective post-logout redirect URIs.
pub(super) fn verify(config: &Config, rep: &Value, base: Option<&BaseUrls>) -> Result<(), Refusal> {
    let flag = |name: &str| rep.get(name).and_then(Value::as_bool);
    let redirect_flow =
        flag("standardFlowEnabled").is_none_or(|b| b) || flag("implicitFlowEnabled") == Some(true);
    if !redirect_flow {
        return Ok(());
    }
    let root = rep.get("rootUrl").and_then(Value::as_str);
    let redirects = list(rep, "redirectUris").unwrap_or_default();
    if redirects.is_empty() {
        return Err(invalid(ERR_GENERAL));
    }
    verify_uris(config, root, &redirects, base)?;
    // `OIDCAdvancedConfigWrapper.fromClientRepresentation(client).getPostLogoutRedirectUris()`.
    let attribute = rep
        .get("attributes")
        .and_then(|a| a.get("post.logout.redirect.uris"))
        .and_then(Value::as_str);
    let configured: Vec<String> = attribute.map(java_split_cfg).unwrap_or_default();
    let post_logout: Vec<Option<String>> = if configured.is_empty() {
        redirects.clone()
    } else if configured[0] == "-" {
        Vec::new()
    } else if configured.iter().any(|u| u == "+") {
        let mut out: Vec<Option<String>> = configured
            .into_iter()
            .filter(|u| u != "+")
            .map(Some)
            .collect();
        out.extend(redirects.iter().cloned());
        out
    } else {
        configured.into_iter().map(Some).collect()
    };
    if post_logout.is_empty() {
        return Ok(());
    }
    verify_uris(config, root, &post_logout, base)
}

/// `verifyRedirectUris(rootUri, redirectUris)`.
fn verify_uris(
    config: &Config,
    root: Option<&str>,
    uris: &[Option<String>],
    base: Option<&BaseUrls>,
) -> Result<(), Refusal> {
    if config.allow_open_redirect {
        return Ok(());
    }
    let mut set: Vec<String> = Vec::new();
    for uri in uris {
        let uri = uri.clone().ok_or_else(npe)?;
        if !set.contains(&uri) {
            set.push(uri);
        }
    }
    let resolved = match base {
        Some(b) => {
            crate::admin::redirect_uri::resolve_valid_redirects(&b.frontend, &b.admin, root, &set)
        }
        None => set,
    };
    for uri in resolved {
        verify_uri(config, &uri, false)?;
    }
    Ok(())
}

/// `verifyRedirectUri(redirectUri, isRedirectUriParam)`: `new UriValidation(...).validate()`.
pub(super) fn verify_uri(config: &Config, input: &str, parameter: bool) -> Result<(), Refusal> {
    let uri = java_uri::parse(input).map_err(|_| invalid(ERR_GENERAL))?;
    let v = Validation {
        uri: &uri,
        text: input,
        parameter,
        config,
    };
    match v.kind() {
        Kind::Ipv4Loopback => {
            if !config.allow_ipv4_loopback_address || !v.valid_loopback(|_| true) {
                return Err(invalid(ERR_LOOPBACK));
            }
        }
        Kind::Ipv6Loopback => {
            if !config.allow_ipv6_loopback_address
                || !v.valid_loopback(|u| u.host.as_deref() == Some("[::1]"))
            {
                return Err(invalid(ERR_LOOPBACK));
            }
        }
        Kind::PrivateUse => {
            if !config.allow_private_use_uri_scheme || !v.valid_private_use() {
                return Err(invalid(ERR_PRIVATESCHEME));
            }
        }
        Kind::Normal => {
            if !v.valid_normal()? {
                return Err(invalid(ERR_NORMALURI));
            }
        }
        Kind::Invalid => return Err(invalid(ERR_GENERAL)),
    }
    Ok(())
}

enum Kind {
    Ipv4Loopback,
    Ipv6Loopback,
    PrivateUse,
    Normal,
    Invalid,
}

struct Validation<'a> {
    uri: &'a JavaUri,
    /// `uri.toString()`: the parsed string.
    text: &'a str,
    parameter: bool,
    config: &'a Config,
}

/// `InetAddress.getByName(host)`: an IP literal (an IPv6 one in brackets, an IPv4-mapped one becoming IPv4), else the
/// name's first address (IPv4 first). `None` for an unknown host.
fn address(host: &str) -> Option<std::net::IpAddr> {
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|a| std::net::IpAddr::V6(a).to_canonical());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ip.to_canonical());
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    use std::net::ToSocketAddrs;
    let resolved: Vec<std::net::IpAddr> = (host, 0)
        .to_socket_addrs()
        .ok()?
        .map(|a| a.ip().to_canonical())
        .collect();
    resolved
        .iter()
        .find(|a| a.is_ipv4())
        .or(resolved.first())
        .copied()
}

impl Validation<'_> {
    /// `identifyUriType`, in its order.
    fn kind(&self) -> Kind {
        if let Some(addr) = self
            .uri
            .host
            .as_deref()
            .filter(|h| !h.is_empty())
            .and_then(address)
            && addr.is_loopback()
        {
            return if addr.is_ipv4() {
                Kind::Ipv4Loopback
            } else {
                Kind::Ipv6Loopback
            };
        }
        if self.uri.scheme.is_some() && !self.http() && !self.https() {
            Kind::PrivateUse
        } else if self.http() || self.https() {
            Kind::Normal
        } else {
            Kind::Invalid
        }
    }

    fn http(&self) -> bool {
        self.uri.scheme.as_deref() == Some("http")
    }

    fn https(&self) -> bool {
        self.uri.scheme.as_deref() == Some("https")
    }

    fn fragment(&self) -> bool {
        self.text.contains('#')
    }

    fn wildcard(&self) -> bool {
        self.text.contains('*')
    }

    /// `isIncludeInvalidWildcard`: a context-path wildcard (`getPath()` starting `/*` or `*`) that is not the only `*`.
    fn invalid_wildcard(&self) -> bool {
        let context_path = self
            .uri
            .get_path()
            .is_some_and(|p| p.starts_with("/*") || p.starts_with('*'));
        context_path && self.text.matches('*').count() != 1
    }

    fn wildcard_refused(&self) -> bool {
        if self.config.allow_wildcard_context_path {
            self.invalid_wildcard()
        } else {
            self.wildcard()
        }
    }

    /// `isValidLoopbackAddress(p)`.
    fn valid_loopback(&self, oauth_2_1_check: impl Fn(&JavaUri) -> bool) -> bool {
        if !self.config.allow_http_scheme && self.http() {
            return false;
        }
        if self.wildcard_refused() {
            return false;
        }
        if self.config.oauth_2_1_compliant {
            if self.fragment() || self.wildcard() {
                return false;
            }
            if self
                .uri
                .host
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case("localhost"))
            {
                return false;
            }
            let port = self.uri.port;
            if self.parameter {
                if !(0..=65535).contains(&port) {
                    return false;
                }
            } else if port > -1 {
                return false;
            }
            return oauth_2_1_check(self.uri);
        }
        true
    }

    /// `isValidPrivateUseUriScheme`.
    fn valid_private_use(&self) -> bool {
        if self.wildcard_refused() {
            return false;
        }
        if self.config.oauth_2_1_compliant
            && (self.fragment()
                || self.wildcard()
                || !self.uri.scheme.as_deref().is_some_and(|s| s.contains('.')))
        {
            return false;
        }
        true
    }

    /// `isValidNormalUri`; a permitted-domain pattern outside the Java regex subset fails as its exception would.
    fn valid_normal(&self) -> Result<bool, Refusal> {
        if !self.config.allow_http_scheme && self.http() {
            return Ok(false);
        }
        if self.wildcard_refused() {
            return Ok(false);
        }
        if let Some(domains) = self
            .config
            .allow_permitted_domains
            .as_ref()
            .filter(|d| !d.is_empty())
        {
            let Some(host) = &self.uri.host else {
                return Ok(false);
            };
            let mut matched = false;
            for d in domains {
                if java_matches(host, d)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        if self.config.oauth_2_1_compliant && (!self.https() || self.fragment() || self.wildcard())
        {
            return Ok(false);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            allow_permitted_domains: Some(Vec::new()),
            ..Config::default()
        }
    }

    fn check(config: &Config, uri: &str) -> Result<(), String> {
        verify_uri(config, uri, false).map_err(|r| match r {
            Refusal::Policy { detail, .. } => detail,
            Refusal::Runtime(m) => m,
        })
    }

    #[test]
    fn uri_types_as_upstream_classifies_them() {
        let c = cfg();
        assert_eq!(check(&c, "https://app.example/cb"), Ok(()));
        assert_eq!(
            check(&c, "http://app.example/cb").unwrap_err(),
            ERR_NORMALURI
        );
        assert_eq!(check(&c, "https://127.0.0.1/cb").unwrap_err(), ERR_LOOPBACK);
        assert_eq!(check(&c, "https://[::1]/cb").unwrap_err(), ERR_LOOPBACK);
        assert_eq!(
            check(&c, "com.example.app:/cb").unwrap_err(),
            ERR_PRIVATESCHEME
        );
        assert_eq!(check(&c, "/relative").unwrap_err(), ERR_GENERAL);
        assert_eq!(check(&c, "https://a b/").unwrap_err(), ERR_GENERAL);
        assert_eq!(
            check(&c, "https://app.example/*").unwrap_err(),
            ERR_NORMALURI
        );
    }

    #[test]
    fn oauth_2_1_loopback_rules() {
        let c = Config {
            allow_ipv4_loopback_address: true,
            allow_ipv6_loopback_address: true,
            allow_http_scheme: true,
            oauth_2_1_compliant: true,
            ..cfg()
        };
        assert_eq!(check(&c, "http://127.0.0.1/cb"), Ok(()));
        assert_eq!(
            check(&c, "http://127.0.0.1:8080/cb").unwrap_err(),
            ERR_LOOPBACK
        );
        assert_eq!(check(&c, "http://localhost/cb").unwrap_err(), ERR_LOOPBACK);
        assert_eq!(check(&c, "http://[::1]/cb"), Ok(()));
        assert_eq!(
            check(&c, "http://[0:0:0:0:0:0:0:1]/cb").unwrap_err(),
            ERR_LOOPBACK
        );
        assert_eq!(
            verify_uri(&c, "http://127.0.0.1:8080/cb", true).is_ok(),
            true
        );
    }

    #[test]
    fn wildcard_context_path() {
        let c = Config {
            allow_wildcard_context_path: true,
            ..cfg()
        };
        assert_eq!(check(&c, "https://app.example/*"), Ok(()));
        assert_eq!(
            check(&c, "https://app.example/*/*").unwrap_err(),
            ERR_NORMALURI
        );
        assert_eq!(check(&c, "https://app.example/a/*"), Ok(()));
    }
}
