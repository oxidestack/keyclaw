//! The `UrlPathTemplate` Quarkus REST leaves on a request to the main interface, which Micrometer's Vert.x binder
//! tags as `uri` (`ObservabilityCustomizer`, `ObservabilityHandler`).
//!
//! Quarkus REST adds, after matching, a handler to every resource method and sub-resource locator: a root resource's
//! sets the template to its class path and method path, a sub-resource's appends its method path. A locator therefore
//! leaves its template behind when it throws or when the resource it returns has no method for the rest of the path
//! (`/realms/nope/protocol/openid-connect/token` is `/realms/{realm}/protocol/{protocol}`), and a 405 or an automatic
//! OPTIONS answer carries the template of the last locator only. Matching follows JAX-RS 3.7.2 over the resources
//! upstream deploys (`resources.rs`, generated from the upstream sources).

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

use super::resources::{CLASSES, Class, Entry, ROOTS};

/// What the template depends on besides the path: the method, the content negotiation of `AccountLoader`, and the
/// answer's status (which tells whether a locator threw).
pub struct Request<'a> {
    pub method: &'a str,
    /// The path the resources see: below `http-relative-path`, as sent (not percent-decoded).
    pub path: &'a str,
    pub accept: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub status: u16,
    /// The sub-resource locator (upstream class and locator `@Path`) the handler reports as having thrown the answer:
    /// the entity lookups of the admin API (`UsersResource.user`, `ClientsResource.getClient`, ...).
    pub thrown_by: Option<(&'static str, &'static str)>,
    /// Whether a realm of this (percent-decoded) name exists, for the locators that look it up.
    pub realm_exists: &'a dyn Fn(&str) -> bool,
    /// `hostname-debug` is on: `DebugHostnameSettingsResource` is deployed.
    pub hostname_debug: bool,
    /// The `multi-site` feature is on: `LoadBalancerResource` is deployed.
    pub multi_site: bool,
}

/// One JAX-RS method a request ran, as `KeycloakTracingCustomizer` names it: a sub-resource locator on the way, or
/// the resource method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invoked {
    /// `ResourceClass.getClassName()`, e.g. `org.keycloak.services.resources.RealmsResource`.
    pub class: &'static str,
    /// The Java method's name.
    pub method: &'static str,
    /// The `@Path` of the method (relative to its class), as upstream declares it.
    pub path: &'static str,
    pub locator: bool,
}

/// What matching left: the template and the methods that ran, in invocation order (locators first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub template: String,
    pub invoked: Vec<Invoked>,
}

/// The template, `None` when no resource method or locator matched.
pub fn template(request: &Request) -> Option<String> {
    route(request).map(|r| r.template)
}

/// The template and the JAX-RS methods the request ran, `None` when no resource method or locator matched.
pub fn route(request: &Request) -> Option<Route> {
    let mut invoked = Vec::new();
    let template = matched(request, &mut invoked)?;
    Some(Route { template, invoked })
}

fn matched(request: &Request, invoked: &mut Vec<Invoked>) -> Option<String> {
    let index = index();
    // JAX-RS step 1: the root resources whose class path matches best (classes of one path are matched as one).
    // Matching them sets no template yet.
    let mut roots: Vec<_> = ROOTS
        .iter()
        .filter(|name| deployed(name, request))
        .filter_map(|name| {
            let class = index.class(name)?;
            let pattern = &index.roots[name];
            let caps = pattern.regex.captures(or_slash(request.path))?;
            Some((pattern, class, rest_of(&caps)))
        })
        .collect();
    roots.sort_by(|a, b| b.0.rank().cmp(&a.0.rank()));
    let (best, _, rest) = *roots.first()?;
    let classes: Vec<&'static Class> = roots
        .iter()
        .filter(|r| r.0.key == best.key)
        .map(|r| r.1)
        .collect();
    let base = classes[0].path.unwrap_or("/").to_owned();
    walk(index, &classes, rest, &base, None, request, invoked)
}

fn invoked(class: &'static Class, entry: &'static Entry) -> Invoked {
    Invoked {
        class: class.binary_name,
        method: entry.java,
        path: entry.path,
        locator: entry.methods.is_empty(),
    }
}

/// Whether upstream deploys the root resource `name`: `DebugHostnameSettingsResource` only with `hostname-debug`;
/// `LoadBalancerResource` only with the `multi-site` feature.
fn deployed(name: &str, request: &Request) -> bool {
    match name {
        "DebugHostnameSettingsResource" => request.hostname_debug,
        "LoadBalancerResource" => request.multi_site,
        _ => true,
    }
}

/// Matches `rest` against the entries of `classes` (one resource, or the union a locator may return) below `base`;
/// `set` is the template the request carries so far.
fn walk(
    index: &Index,
    classes: &[&'static Class],
    rest: &str,
    base: &str,
    set: Option<String>,
    request: &Request,
    ran: &mut Vec<Invoked>,
) -> Option<String> {
    let mut candidates: Vec<(&Pattern, &'static Class, &'static Entry, Vars)> = Vec::new();
    for class in classes {
        for (entry, pattern) in class.entries.iter().zip(&index.patterns[class.name]) {
            let Some(caps) = pattern.regex.captures(or_slash(rest)) else {
                continue;
            };
            let remainder = rest_of(&caps);
            // A resource method's final group is `(/)?`, a locator's `(/.*)?`.
            if !entry.methods.is_empty() && !remainder.is_empty() && remainder != "/" {
                continue;
            }
            candidates.push((pattern, class, entry, pattern.vars(&caps)));
        }
    }
    // The first entry of the best rank, in upstream's declaration order, and every entry with its regex.
    candidates.sort_by(|a, b| b.0.rank().cmp(&a.0.rank()));
    let Some(first) = candidates.first() else {
        return set;
    };
    let key = first.0.key.clone();
    let best_remainder = rest_of(&first.0.regex.captures(or_slash(rest))?).to_owned();
    let methods: Vec<_> = candidates
        .iter()
        .filter(|c| c.0.key == key && !c.2.methods.is_empty())
        .collect();
    let mut locators = candidates.iter().filter(|c| c.2.methods.is_empty());
    let (_, class, locator, vars) =
        if !methods.is_empty() && (best_remainder.is_empty() || best_remainder == "/") {
            let allowing = |m: &str| methods.iter().find(|c| c.2.methods.contains(&m));
            let method = request.method;
            let chosen =
                allowing(method).or_else(|| (method == "HEAD").then(|| allowing("GET")).flatten());
            if let Some(c) = chosen {
                ran.push(invoked(c.1, c.2));
                return Some(join(base, c.2.path));
            }
            // Quarkus REST tries the locators when no method of the request's HTTP method matches
            // (`POST /realms/master/hostname-debug` is `{realm}/{extension}`); without one it is a 405 or the
            // automatic OPTIONS answer: no method ran, the template is the last locator's.
            match locators.next() {
                Some(c) => c,
                None => return set,
            }
        } else {
            // The first locator of the best rank, in upstream's declaration order.
            locators.find(|c| c.0.key == key)?
        };
    let remainder = rest_of(&locator_caps(index, class, locator, rest)?).to_owned();
    let template = join(base, locator.path);
    ran.push(invoked(class, locator));
    if throws(class.name, locator.path, &vars, request) {
        return Some(template);
    }
    let targets: Vec<&'static Class> = targets(class.name, locator, &vars, request)
        .iter()
        .filter_map(|name| index.class(name))
        .collect();
    if targets.is_empty() {
        return Some(template);
    }
    // A sub-resource with a class `@Path` of its own is not a sub-resource to Quarkus REST: its methods set their
    // template from that path again.
    let next_base = match targets[0].path {
        Some(path) => path.to_owned(),
        None => template.clone(),
    };
    walk(
        index,
        &targets,
        &remainder,
        &next_base,
        Some(template),
        request,
        ran,
    )
}

/// The classes a locator returns for this request.
fn targets(
    class: &str,
    locator: &'static Entry,
    vars: &Vars,
    request: &Request,
) -> &'static [&'static str] {
    if request.method == "OPTIONS" && !locator.preflight.is_empty() {
        return locator.preflight;
    }
    // `IdentityBrokerService.getEndpoint`: `identityProvider.callback(...)`, whose class is the provider's.
    if class == "IdentityBrokerService" && locator.path == "{provider_alias}/endpoint" {
        let provider_id = broker_realm(request.path).and_then(|realm| {
            let alias = vars.iter().find(|(n, _)| n == "provider_alias")?;
            broker_provider_id(
                &crate::realm::http::percent_decode(realm),
                &crate::realm::http::percent_decode(&alias.1),
            )
        });
        let wanted = broker_endpoint(provider_id.as_deref());
        let i = locator
            .targets
            .iter()
            .position(|t| *t == wanted)
            .unwrap_or(0);
        return &locator.targets[i..=i];
    }
    // `AccountLoader.getAccountService`: the REST API for JSON, else the account console's resource provider.
    if class == "AccountLoader" && locator.path == "/" {
        let json = |v: Option<&str>| {
            v.is_some_and(|v| {
                v.split(',').any(|m| {
                    m.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
            })
        };
        let rest_api = (json(request.accept) || json(request.content_type))
            && !request.path.ends_with("keycloak.json");
        return if rest_api {
            &locator.targets[..1]
        } else {
            &locator.targets[1..]
        };
    }
    locator.targets
}

/// The realm segment of `/realms/{realm}/broker/...`.
fn broker_realm(path: &str) -> Option<&str> {
    path.strip_prefix("/realms/")?.split('/').next()
}

/// The factory id of the identity provider `alias` of `realm`, from the realm store.
fn broker_provider_id(realm: &str, alias: &str) -> Option<String> {
    #[cfg(test)]
    if let Some(id) = tests::BROKER_PROVIDERS.with(|m| {
        m.borrow()
            .get(&(realm.to_owned(), alias.to_owned()))
            .cloned()
    }) {
        return Some(id);
    }
    let realm = crate::realm::realm(realm)?;
    Some(realm.identity_provider(alias)?.provider_id.clone())
}

/// The class a provider's `callback(...)` returns, by its factory id: `OIDCIdentityProvider` and its subclasses
/// (`google`, `gitlab`, `linkedin-openid-connect`) `OIDCEndpoint`, `KeycloakOIDCIdentityProvider` `KeycloakEndpoint`,
/// `SAMLIdentityProvider` `SAMLEndpoint`, `TwitterIdentityProvider` its own `Endpoint`, the other
/// `AbstractOAuth2IdentityProvider`s `Endpoint` (`AbstractOAuth2IdentityProvider.java:155`, `OIDCIdentityProvider.java:128`,
/// `KeycloakOIDCIdentityProvider.java:60`, `SAMLIdentityProvider.java:126`, `TwitterIdentityProvider.java:97`). An
/// unknown alias falls back to the abstract one (the locator throws a 404 then).
fn broker_endpoint(provider_id: Option<&str>) -> &'static str {
    match provider_id {
        Some("oidc" | "google" | "gitlab" | "linkedin-openid-connect") => {
            "OIDCIdentityProvider.OIDCEndpoint"
        }
        Some("keycloak-oidc" | "test-keycloak-oidc" | "legacy-id-idp") => {
            "KeycloakOIDCIdentityProvider.KeycloakEndpoint"
        }
        Some("saml") => "SAMLEndpoint",
        Some("twitter") => "TwitterIdentityProvider.Endpoint",
        _ => "AbstractOAuth2IdentityProvider.Endpoint",
    }
}

/// Whether the locator itself threw, judged from the answer: the handler names the locator that threw (the admin
/// API's entity lookups), realm and protocol lookups are repeated here, the providers the stock image lacks always
/// throw, and the admin API authenticates in its `realms` locator.
fn throws(class: &str, path: &str, vars: &Vars, request: &Request) -> bool {
    if request.thrown_by == Some((class, path)) {
        return true;
    }
    let var = |name: &str| {
        vars.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    match request.status {
        404 => {
            let realm_missing = || {
                var("realm").is_some_and(|name| {
                    !(request.realm_exists)(&crate::realm::http::percent_decode(name))
                })
            };
            match (class, path) {
                ("RealmsResource", "{realm}/protocol/{protocol}") => {
                    realm_missing()
                        || !var("protocol").is_some_and(|p| {
                            matches!(
                                crate::realm::http::percent_decode(p).as_str(),
                                "openid-connect" | "saml"
                            )
                        })
                }
                // `RealmResourceProvider`s: none on the stock image.
                ("RealmsResource", "{realm}/{extension}") => true,
                ("RealmsResource" | "RealmsAdminResource" | "AdminRoot", _) => realm_missing(),
                ("RealmAdminResource", "{extension}") => var("extension") != Some("ui-ext"),
                ("OIDCLoginProtocolService", "ext/{extension}") => {
                    !matches!(var("extension"), Some("par" | "ciba"))
                }
                ("ClientRegistrationService", "{provider}") => !matches!(
                    var("provider"),
                    Some("default" | "install" | "openid-connect" | "saml2-entity-descriptor")
                ),
                _ => false,
            }
        }
        // `AdminRoot.getRealmsAdmin` and `AccountLoader.getAccountRestService` authenticate before they return.
        401 => matches!(
            (class, path),
            ("AdminRoot", "realms" | "serverinfo") | ("AccountLoader", _)
        ),
        _ => false,
    }
}

/// `basePath + methodPath`, multiple slashes collapsed (`ObservabilityHandler.setTemplatePath`).
fn join(base: &str, path: &str) -> String {
    let joined = format!("{base}/{path}");
    let mut out = String::with_capacity(joined.len());
    for c in joined.chars() {
        if c == '/' && out.ends_with('/') {
            continue;
        }
        out.push(c);
    }
    out
}

/// The captures of `locator`'s pattern over `rest`.
fn locator_caps<'h>(
    index: &Index,
    class: &'static Class,
    locator: &'static Entry,
    rest: &'h str,
) -> Option<regex::Captures<'h>> {
    let i = class
        .entries
        .iter()
        .position(|e| std::ptr::eq(e, locator))?;
    index.patterns[class.name][i].regex.captures(or_slash(rest))
}

/// What is left of the path, `/` for nothing: the resources' paths all start with one, and a template that is only a
/// variable (`{path:.*}`) matches the empty rest too.
fn or_slash(rest: &str) -> &str {
    if rest.is_empty() { "/" } else { rest }
}

fn rest_of<'h>(caps: &regex::Captures<'h>) -> &'h str {
    caps.name("rest").map_or("", |m| m.as_str())
}

type Vars = Vec<(String, String)>;

/// A `@Path` template compiled as JAX-RS does: literal text, `{name}` as `([^/]+)`, `{name: regex}` as the regex,
/// and a final `(/.*)?` group for what is left.
struct Pattern {
    regex: Regex,
    /// The template's regular expression without the final group: entries with equal keys form one group.
    key: String,
    literals: usize,
    vars: Vec<String>,
    regex_vars: usize,
}

impl Pattern {
    fn new(template: &str) -> Pattern {
        let template = template.trim_matches('/');
        let mut key = String::new();
        let mut literals = 0;
        let mut vars = Vec::new();
        let mut regex_vars = 0;
        let mut chars = template.char_indices().peekable();
        let mut literal = String::new();
        while let Some((i, c)) = chars.next() {
            if c != '{' {
                literal.push(c);
                literals += 1;
                continue;
            }
            key.push_str(&regex::escape(&literal));
            literal.clear();
            // The variable runs to the brace that closes this one (its regex may hold braces of its own).
            let mut depth = 1;
            let mut end = template.len();
            for (j, d) in chars.by_ref() {
                match d {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let inner = &template[i + 1..end];
            let (name, expression) = match inner.split_once(':') {
                Some((name, expression)) => {
                    regex_vars += 1;
                    (name.trim(), expression.trim())
                }
                None => (inner.trim(), "[^/]+"),
            };
            key.push_str(&format!("(?P<v{}>{expression})", vars.len()));
            vars.push(name.to_owned());
        }
        key.push_str(&regex::escape(&literal));
        let source = if template.is_empty() {
            "^(?P<rest>/.*)?$".to_owned()
        } else {
            format!("^/{key}(?P<rest>/.*)?$")
        };
        Pattern {
            regex: Regex::new(&source).unwrap_or_else(|_| Regex::new("^$").expect("valid")),
            key,
            literals,
            vars,
            regex_vars,
        }
    }

    /// JAX-RS's sort: literal characters, then template variables, then variables with a regex, all descending.
    fn rank(&self) -> (usize, usize, usize) {
        (self.literals, self.vars.len(), self.regex_vars)
    }

    fn vars(&self, caps: &regex::Captures) -> Vars {
        self.vars
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                caps.name(&format!("v{i}"))
                    .map(|m| (name.clone(), m.as_str().to_owned()))
            })
            .collect()
    }
}

struct Index {
    classes: HashMap<&'static str, &'static Class>,
    patterns: HashMap<&'static str, Vec<Pattern>>,
    roots: HashMap<&'static str, Pattern>,
}

impl Index {
    fn class(&self, name: &str) -> Option<&'static Class> {
        self.classes.get(name).copied()
    }
}

fn index() -> &'static Index {
    static INDEX: OnceLock<Index> = OnceLock::new();
    INDEX.get_or_init(|| Index {
        classes: CLASSES.iter().map(|c| (c.name, c)).collect(),
        patterns: CLASSES
            .iter()
            .map(|c| {
                (
                    c.name,
                    c.entries.iter().map(|e| Pattern::new(e.path)).collect(),
                )
            })
            .collect(),
        roots: CLASSES
            .iter()
            .filter_map(|c| Some((c.name, Pattern::new(c.path?))))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        /// Identity providers by (realm, alias) -> factory id, seen by [`broker_provider_id`] before the realm store.
        pub(super) static BROKER_PROVIDERS: RefCell<HashMap<(String, String), String>> = RefCell::new(HashMap::new());
    }

    /// Each provider factory's callback class is one of `getEndpoint`'s generated targets.
    #[test]
    fn broker_endpoints_follow_the_provider_factory() {
        let cases = [
            (Some("oidc"), "OIDCIdentityProvider.OIDCEndpoint"),
            (Some("google"), "OIDCIdentityProvider.OIDCEndpoint"),
            (
                Some("keycloak-oidc"),
                "KeycloakOIDCIdentityProvider.KeycloakEndpoint",
            ),
            (Some("saml"), "SAMLEndpoint"),
            (Some("twitter"), "TwitterIdentityProvider.Endpoint"),
            (Some("github"), "AbstractOAuth2IdentityProvider.Endpoint"),
            (None, "AbstractOAuth2IdentityProvider.Endpoint"),
        ];
        let locator = CLASSES
            .iter()
            .find(|c| c.name == "IdentityBrokerService")
            .and_then(|c| c.entries.iter().find(|e| e.java == "getEndpoint"))
            .unwrap();
        for (id, want) in cases {
            assert_eq!(broker_endpoint(id), want, "{id:?}");
            assert!(locator.targets.contains(&want), "{want}");
        }
        assert_eq!(
            broker_realm("/realms/a%20b/broker/idp/endpoint"),
            Some("a%20b")
        );
    }

    /// A twitter alias's callback runs `TwitterIdentityProvider$Endpoint.authResponse` (`TwitterIdentityProvider.java:97`,
    /// `:211`), an oidc alias's `OIDCEndpoint.authResponse`, an unknown alias's the abstract `Endpoint`.
    #[test]
    fn broker_callbacks_name_the_provider_endpoint() {
        BROKER_PROVIDERS.with(|m| {
            let mut m = m.borrow_mut();
            m.insert(("master".into(), "tw".into()), "twitter".into());
            m.insert(("master".into(), "op".into()), "oidc".into());
        });
        let ran = |alias: &str| {
            let path = format!("/realms/master/broker/{alias}/endpoint");
            let r = route(&Request {
                method: "GET",
                path: &path,
                accept: None,
                content_type: None,
                status: 400,
                thrown_by: None,
                realm_exists: &|name| name == "master",
                hostname_debug: false,
                multi_site: false,
            })
            .unwrap();
            // The raw template ends in the method's `/`; Micrometer and the OpenTelemetry route trim it.
            assert_eq!(
                r.template.trim_end_matches('/'),
                "/realms/{realm}/broker/{provider_alias}/endpoint"
            );
            let last = r.invoked.last().unwrap();
            format!("{}.{}", last.class, last.method)
        };
        assert_eq!(
            ran("tw"),
            "org.keycloak.social.twitter.TwitterIdentityProvider$Endpoint.authResponse"
        );
        assert_eq!(
            ran("op"),
            "org.keycloak.broker.oidc.OIDCIdentityProvider$OIDCEndpoint.authResponse"
        );
        assert_eq!(
            ran("nope"),
            "org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider$Endpoint.authResponse"
        );
    }

    /// The `uri` tag of a request, as the oracle tagged it (probed on 26.5.3, `start-dev`: realm `master` only).
    fn uri(method: &str, path: &str, status: u16, accept: Option<&str>) -> String {
        let template = template(&Request {
            method,
            path: path.split('?').next().unwrap_or(""),
            accept,
            content_type: None,
            status,
            thrown_by: None,
            realm_exists: &|name| name == "master",
            hostname_debug: false,
            multi_site: false,
        });
        super::super::request_uri(path, template.as_deref(), false, status)
    }

    #[test]
    fn templates_match_the_oracle() {
        let cases: &[(&str, &str, u16, Option<&str>, &str)] = &[
            (
                "POST",
                "/realms/master/protocol/openid-connect/token",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/token",
            ),
            (
                "POST",
                "/realms/master/protocol/openid-connect/token",
                401,
                None,
                "/realms/{realm}/protocol/{protocol}/token",
            ),
            (
                "POST",
                "/realms/nope/protocol/openid-connect/token",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            ("GET", "/realms/master", 200, None, "/realms/{realm}"),
            ("GET", "/realms/master/", 200, None, "/realms/{realm}"),
            ("GET", "/realms/nope", 404, None, "/realms/{realm}"),
            ("HEAD", "/realms/master", 200, None, "/realms/{realm}"),
            ("OPTIONS", "/realms/master", 200, None, "/realms/{realm}"),
            ("POST", "/realms/master", 405, None, "/realms/{realm}"),
            ("PATCH", "/realms/master", 405, None, "/realms/{realm}"),
            (
                "GET",
                "/realms/master/.well-known/openid-configuration",
                200,
                None,
                "/realms/{realm}/.well-known/{alias}",
            ),
            (
                "GET",
                "/realms/nope/.well-known/openid-configuration",
                404,
                None,
                "/realms/{realm}/.well-known/{alias}",
            ),
            (
                "GET",
                "/.well-known/openid-configuration",
                404,
                None,
                "NOT_FOUND",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/certs",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/certs",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/certs/",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/certs",
            ),
            (
                "HEAD",
                "/realms/master/protocol/openid-connect/certs",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/certs",
            ),
            (
                "OPTIONS",
                "/realms/master/protocol/openid-connect/certs",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/certs",
            ),
            (
                "POST",
                "/realms/master/protocol/openid-connect/certs",
                405,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/certs/x",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            (
                "GET",
                "/realms/nope/protocol/openid-connect/certs",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            (
                "GET",
                "/realms/master/protocol/nope/token",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/nope",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/userinfo",
                401,
                None,
                "/realms/{realm}/protocol/{protocol}/userinfo",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/auth",
                302,
                None,
                "/realms/{realm}/protocol/{protocol}/auth",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/auth",
                400,
                None,
                "/realms/{realm}/protocol/{protocol}/auth",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/3p-cookies/step1.html",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/3p-cookies/step1.html",
            ),
            (
                "OPTIONS",
                "/realms/master/protocol/openid-connect/3p-cookies/step1.html",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/3p-cookies",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/login-status-iframe.html",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/login-status-iframe.html",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/ext/par/request",
                405,
                None,
                "/realms/{realm}/protocol/{protocol}/ext/{extension}/request",
            ),
            (
                "GET",
                "/realms/master/protocol/openid-connect/ext/nope/request",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}/ext/{extension}",
            ),
            (
                "GET",
                "/realms/master/protocol/saml/descriptor",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/descriptor",
            ),
            (
                "GET",
                "/realms/master/foo",
                404,
                None,
                "/realms/{realm}/{extension}",
            ),
            (
                "GET",
                "/realms/master/account",
                200,
                None,
                "/realms/{realm}/account/{path:.*}",
            ),
            (
                "GET",
                "/realms/nope/account",
                404,
                None,
                "/realms/{realm}/account",
            ),
            (
                "GET",
                "/realms/master/account",
                401,
                Some("application/json"),
                "/realms/{realm}/account",
            ),
            (
                "GET",
                "/realms/master/account/credentials",
                401,
                Some("application/json"),
                "/realms/{realm}/account",
            ),
            (
                "GET",
                "/realms/master/account/v1/foo",
                401,
                None,
                r"/realms/{realm}/account/{version : v\d[0-9a-zA-Z_\-]*}",
            ),
            (
                "GET",
                "/realms/master/login-actions/authenticate",
                400,
                None,
                "/realms/{realm}/login-actions/authenticate",
            ),
            (
                "GET",
                "/realms/nope/login-actions/authenticate",
                404,
                None,
                "/realms/{realm}/login-actions",
            ),
            (
                "GET",
                "/realms/master/login-actions/nope",
                404,
                None,
                "/realms/{realm}/login-actions",
            ),
            (
                "GET",
                "/realms/master/broker/nope/endpoint",
                404,
                None,
                "/realms/{realm}/broker/{provider_alias}/endpoint",
            ),
            (
                "GET",
                "/realms/master/clients-registrations/default",
                404,
                None,
                "/realms/{realm}/clients-registrations/{provider}",
            ),
            (
                "GET",
                "/realms/master/clients-registrations/nope/x",
                404,
                None,
                "/realms/{realm}/clients-registrations/{provider}",
            ),
            ("GET", "/", 302, None, "root"),
            ("GET", "/nothing", 404, None, "NOT_FOUND"),
            ("GET", "/q/foo", 404, None, "NOT_FOUND"),
            ("GET", "/resources/x", 404, None, "NOT_FOUND"),
            ("DELETE", "/resources/x", 404, None, "NOT_FOUND"),
            (
                "DELETE",
                "/resources/x/y/z/w",
                405,
                None,
                "/resources/x/y/z/w",
            ),
            (
                "GET",
                "/resources/master/login/keycloak.v2/css/styles.css",
                404,
                None,
                "/resources/{version}/{themeType}/{themeName}/{path:.*}",
            ),
            (
                "GET",
                "/welcome-content/keycloak-logo.png",
                404,
                None,
                "/welcome-content/{path}",
            ),
            ("GET", "/admin", 302, None, "REDIRECTION"),
            ("GET", "/admin/", 302, None, "REDIRECTION"),
            (
                "GET",
                "/admin/master/console/",
                200,
                None,
                "/admin/{realm}/console",
            ),
            (
                "GET",
                "/admin/master/console",
                302,
                None,
                "/admin/{realm}/console",
            ),
            (
                "GET",
                "/admin/nope/console/",
                404,
                None,
                "/admin/{realm}/console",
            ),
            ("GET", "/admin/realms", 200, None, "/admin/realms"),
            ("GET", "/admin/realms", 401, None, "/admin/realms"),
            (
                "GET",
                "/admin/realms/master/users",
                401,
                None,
                "/admin/realms",
            ),
            (
                "OPTIONS",
                "/admin/realms/master/users",
                200,
                None,
                "/admin/realms/{any:.*}",
            ),
            (
                "GET",
                "/admin/realms/master",
                200,
                None,
                "/admin/realms/{realm}",
            ),
            (
                "GET",
                "/admin/realms/nope",
                404,
                None,
                "/admin/realms/{realm}",
            ),
            (
                "GET",
                "/admin/realms/master/users",
                200,
                None,
                "/admin/realms/{realm}/users",
            ),
            (
                "GET",
                "/admin/realms/master/users/count",
                200,
                None,
                "/admin/realms/{realm}/users/count",
            ),
            (
                "GET",
                "/admin/realms/master/users/abc",
                404,
                None,
                "/admin/realms/{realm}/users/{user-id}",
            ),
            (
                "GET",
                "/admin/realms/master/clients",
                200,
                None,
                "/admin/realms/{realm}/clients",
            ),
            (
                "GET",
                "/admin/realms/master/roles",
                200,
                None,
                "/admin/realms/{realm}/roles",
            ),
            (
                "GET",
                "/admin/realms/master/nope",
                404,
                None,
                "/admin/realms/{realm}/{extension}",
            ),
            (
                "GET",
                "/admin/realms/master/ui-ext/nope",
                404,
                None,
                "/admin/realms/{realm}/{extension}",
            ),
            (
                "GET",
                "/admin/realms/master/ui-ext/sessions",
                200,
                None,
                "/admin/realms/{realm}/{extension}/sessions",
            ),
            ("GET", "/admin/serverinfo", 200, None, "/admin/serverinfo"),
        ];
        let failures: Vec<String> = cases
            .iter()
            .filter_map(|&(method, path, status, accept, want)| {
                let got = uri(method, path, status, accept);
                (got != want).then(|| format!("{method} {path} {status}: got {got}, want {want}"))
            })
            .collect();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// The locators and the resource method a request ran, by binary class name and Java method name, as the
    /// oracle's `KeycloakTracingCustomizer` spans name them (`tracing_request_spans`, `tracing_route_spans`).
    #[test]
    fn routes_name_the_methods_that_ran() {
        let ran = |method: &str, path: &str, status: u16, accept: Option<&str>| {
            route(&Request {
                method,
                path,
                accept,
                content_type: None,
                status,
                thrown_by: None,
                realm_exists: &|name| name == "master",
                hostname_debug: false,
                multi_site: false,
            })
            .map(|r| {
                let names: Vec<String> = r
                    .invoked
                    .iter()
                    .map(|i| {
                        let simple = i.class.rsplit('.').next().unwrap_or(i.class);
                        format!("{simple}.{}{}", i.method, if i.locator { "*" } else { "" })
                    })
                    .collect();
                // The raw template may end in the method's `/`; Micrometer and the OpenTelemetry route trim it.
                (r.template.trim_end_matches('/').to_owned(), names.join(" "))
            })
        };
        let cases: &[(&str, &str, u16, Option<&str>, &str, &str)] = &[
            (
                "POST",
                "/realms/master/protocol/openid-connect/token",
                200,
                None,
                "/realms/{realm}/protocol/{protocol}/token",
                "RealmsResource.getProtocol* OIDCLoginProtocolService.token* TokenEndpoint.processGrantRequest",
            ),
            (
                "GET",
                "/realms/nonexistent/protocol/openid-connect/certs",
                404,
                None,
                "/realms/{realm}/protocol/{protocol}",
                "RealmsResource.getProtocol*",
            ),
            (
                "GET",
                "/realms/master/.well-known/openid-configuration",
                200,
                None,
                "/realms/{realm}/.well-known/{alias}",
                "RealmsResource.getWellKnown",
            ),
            (
                "GET",
                "/admin/realms",
                200,
                None,
                "/admin/realms",
                "AdminRoot.getRealmsAdmin* RealmsAdminResource.getRealms",
            ),
            (
                "GET",
                "/admin/realms",
                401,
                None,
                "/admin/realms",
                "AdminRoot.getRealmsAdmin*",
            ),
            (
                "GET",
                "/realms/master/account",
                200,
                Some("text/html"),
                "/realms/{realm}/account/{path:.*}",
                "RealmsResource.getAccountService* AccountLoader.getAccountService* AccountConsole.getMainPage",
            ),
            (
                "GET",
                "/resources/zzzzz/login/keycloak.v2/css/styles.css",
                404,
                None,
                "/resources/{version}/{themeType}/{themeName}/{path:.*}",
                "ThemeResource.getResource",
            ),
        ];
        for (method, path, status, accept, template, names) in cases {
            assert_eq!(
                ran(method, path, *status, *accept),
                Some(((*template).to_owned(), (*names).to_owned())),
                "{method} {path} {status}"
            );
        }
        assert_eq!(ran("GET", "/no/such/resource", 404, None), None);
    }

    /// `LoadBalancerResource` is deployed only with the `multi-site` feature (`KeycloakProcessor.java:897`).
    #[test]
    fn the_load_balancer_resource_is_deployed_with_multi_site_only() {
        let at = |multi_site| {
            template(&Request {
                method: "GET",
                path: "/lb-check",
                accept: None,
                content_type: None,
                status: 200,
                thrown_by: None,
                realm_exists: &|_| false,
                hostname_debug: false,
                multi_site,
            })
        };
        // The raw template ends in the method's `/`; Micrometer trims it (the oracle's series is `/lb-check`).
        assert_eq!(
            at(true).as_deref().map(|t| t.trim_end_matches('/')),
            Some("/lb-check")
        );
        assert_eq!(at(false), None);
    }

    /// A locator the handler reports as having thrown keeps its own template; one it does not name lets the walk go
    /// on (`management_metrics_admin_lookups`).
    #[test]
    fn a_reported_locator_keeps_its_template() {
        let at = |path: &str, thrown_by, hostname_debug| {
            template(&Request {
                method: "GET",
                path,
                accept: None,
                content_type: None,
                status: 404,
                thrown_by,
                realm_exists: &|name| name == "master",
                hostname_debug,
                multi_site: false,
            })
        };
        let user = "/admin/realms/master/users/x/role-mappings/realm";
        assert_eq!(
            at(user, Some(("UsersResource", "{user-id}")), false).as_deref(),
            Some("/admin/realms/{realm}/users/{user-id}")
        );
        assert_eq!(
            at(user, None, false).as_deref(),
            Some("/admin/realms/{realm}/users/{user-id}/role-mappings/realm")
        );
        assert_eq!(
            at(
                "/admin/realms/master/users/u/role-mappings/clients/x",
                Some(("RoleMapperResource", "clients/{client-id}")),
                false
            )
            .as_deref(),
            Some("/admin/realms/{realm}/users/{user-id}/role-mappings/clients/{client-id}")
        );
        // `DebugHostnameSettingsResource` is deployed with `hostname-debug` only.
        assert_eq!(
            at("/realms/master/hostname-debug", None, true).as_deref(),
            Some("/realms/{realmName}/hostname-debug")
        );
        assert_eq!(
            at("/realms/master/hostname-debug", None, false).as_deref(),
            Some("/realms/{realm}/{extension}")
        );
    }
}
