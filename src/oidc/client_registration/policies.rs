//! Client registration policies (`ClientRegistrationPolicyManager` and `policy/impl/*`): the realm's
//! `org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy` components whose sub type is the request's
//! `RegistrationAuth` (`anonymous` or `authenticated`), run in stored order before and after each operation, and each
//! factory's `validateConfiguration` for the components resource.

use serde_json::{Value, json};

use crate::http1::Request;
use crate::java::uri as java_uri;
use crate::realm::Realm;
use crate::realm::import::{boolean, field, strings, text};
use crate::realm::keys::{Config, Invalid};
use crate::realm::model::Client;
use crate::realm::rows::Staging;

pub const PROVIDER_TYPE: &str =
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy";

/// `RegistrationAuth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationAuth {
    Anonymous,
    Authenticated,
}

impl RegistrationAuth {
    /// `ClientRegistrationPolicyManager.getComponentTypeKey`: the lower-case name.
    pub fn key(self) -> &'static str {
        match self {
            RegistrationAuth::Anonymous => "anonymous",
            RegistrationAuth::Authenticated => "authenticated",
        }
    }

    /// `RegistrationAuth.fromString`: `Enum.valueOf` of the upper-cased name.
    pub fn parse(s: &str) -> Option<RegistrationAuth> {
        match s.to_uppercase().as_str() {
            "ANONYMOUS" => Some(RegistrationAuth::Anonymous),
            "AUTHENTICATED" => Some(RegistrationAuth::Authenticated),
            _ => None,
        }
    }
}

/// A stored policy component.
#[derive(Debug, Clone)]
pub struct Policy {
    pub name: Option<String>,
    pub provider_id: String,
    pub sub_type: Option<String>,
    pub config: Config,
}

impl Policy {
    fn list(&self, key: &str) -> Vec<String> {
        self.config
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn first(&self, key: &str) -> Option<&str> {
        crate::realm::keys::get(&self.config, key)
    }

    /// `ComponentModel.getName()` as `String.format("%s")` writes it.
    fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| "null".into())
    }
}

/// The realm's policy components (`realm.getComponentsStream(realm.getId(), ClientRegistrationPolicy)`), in stored
/// order, with their configuration.
pub async fn load(realm: &Realm) -> Result<Vec<Policy>, String> {
    let backend = crate::store::backend();
    let rows = backend
        .select(
            "component",
            &[
                ("realm_id", json!(realm.id)),
                ("parent_id", json!(realm.id)),
                ("provider_type", json!(PROVIDER_TYPE)),
            ],
        )
        .await?;
    let mut out = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        let config_rows = backend
            .select("component_config", &[("component_id", json!(id))])
            .await?;
        let mut config: Config = Vec::new();
        for c in config_rows.iter() {
            let name = c.str("name").to_owned();
            let value = c.opt("value").unwrap_or_default().to_owned();
            match config.iter_mut().find(|(k, _)| *k == name) {
                Some((_, values)) => values.push(value),
                None => config.push((name, vec![value])),
            }
        }
        out.push(Policy {
            name: r.opt("name").map(str::to_owned),
            provider_id: r.opt("provider_id").unwrap_or_default().to_owned(),
            sub_type: r.opt("sub_type").map(str::to_owned),
            config,
        });
    }
    Ok(out)
}

/// What a policy refused: `ClientRegistrationPolicyException` (with the policy model set when the policy itself threw),
/// or an unexpected failure inside a policy (a server error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Policy {
        /// `getMessage()`: `Policy '<name>' rejected request to client-registration service. Details: <message>` when
        /// the policy is known.
        message: String,
        /// The policy's name for the `client_registration_policy` event detail.
        policy: Option<String>,
    },
    Server(String),
}

/// The operation a policy runs before.
pub enum Before<'a> {
    /// `beforeRegister(context)`: the client representation being registered.
    Register(&'a Value),
    /// `beforeUpdate(context, clientModel)`.
    Update(&'a Value, &'a Client),
    /// `beforeView(provider, clientModel)`.
    View(&'a Client),
    /// `beforeDelete(provider, clientModel)`.
    Delete(&'a Client),
}

impl Before<'_> {
    /// The operation description `ClientRegistrationPolicyManager` logs.
    fn description(&self) -> String {
        match self {
            Before::Register(_) => "before register client".into(),
            Before::Update(_, c) => format!("before update client {}", c.client_id),
            Before::View(c) => format!("before view client {}", c.client_id),
            Before::Delete(c) => format!("before delete client {}", c.client_id),
        }
    }
}

/// Runs the policies of `auth` before `op`; on success, the web origins the policies added to the request's `Cors`.
pub async fn before(
    policies: &[Policy],
    auth: RegistrationAuth,
    op: &Before<'_>,
    realm: &Realm,
    request: &Request,
) -> Result<Vec<String>, Refusal> {
    let mut origins = Vec::new();
    for p in policies
        .iter()
        .filter(|p| p.sub_type.as_deref() == Some(auth.key()))
    {
        let result = match p.provider_id.as_str() {
            "trusted-hosts" => trusted_hosts(p, op, request).await,
            "consent-required" => flag_kept(op, "consentRequired", |c| c.consent_required, true)
                .map_err(|_| "Not permitted to update consentRequired to false".to_owned()),
            "scope" => flag_kept(op, "fullScopeAllowed", |c| c.full_scope_allowed, false)
                .map_err(|_| "Not permitted to enable fullScopeAllowed".to_owned()),
            "client-disabled" => flag_kept(op, "enabled", |c| c.enabled, false)
                .map_err(|_| "Not permitted to enable client".to_owned()),
            "max-clients" => max_clients(p, op, realm),
            "allowed-protocol-mappers" => protocol_mappers(p, op),
            "allowed-client-templates" => client_scopes(p, op, realm).await,
            "registration-web-origins" => {
                let configured = p.list("web-origins");
                if !configured.is_empty() {
                    origins.extend(configured);
                }
                Ok(())
            }
            other => {
                // `runPolicy`: the factory is missing; thrown before the policy model is attached.
                return Err(Refusal::Policy {
                    message: format!("Policy of type '{other}' not found"),
                    policy: None,
                });
            }
        };
        match result {
            Ok(()) => {}
            Err(m) if m.starts_with(SERVER_ERROR_PREFIX) => {
                return Err(Refusal::Server(m[SERVER_ERROR_PREFIX.len()..].to_owned()));
            }
            Err(m) => {
                let message = format!(
                    "Policy '{}' rejected request to client-registration service. Details: {m}",
                    p.display_name()
                );
                crate::admin::warn(&format!(
                    "KC-SERVICES0099: Operation '{}' rejected. {message}",
                    op.description()
                ));
                return Err(Refusal::Policy {
                    message,
                    policy: p.name.clone(),
                });
            }
        }
    }
    Ok(origins)
}

/// Marks a policy failure that is an unexpected exception rather than a `ClientRegistrationPolicyException`.
const SERVER_ERROR_PREFIX: &str = "\u{0}server:";

fn server_error(message: impl Into<String>) -> String {
    format!("{SERVER_ERROR_PREFIX}{}", message.into())
}

/// `ConsentRequired` / `Scope` / `ClientDisabled` `beforeUpdate`: refuses turning `property` away from `kept` once the
/// client has it.
fn flag_kept(
    op: &Before<'_>,
    property: &str,
    current: fn(&Client) -> bool,
    kept: bool,
) -> Result<(), ()> {
    let Before::Update(rep, client) = op else {
        return Ok(());
    };
    let Some(new) = boolean(field(rep, property)) else {
        return Ok(());
    };
    if current(client) == kept && new != kept {
        Err(())
    } else {
        Ok(())
    }
}

/// `MaxClientsClientRegistrationPolicy.beforeRegister`.
fn max_clients(p: &Policy, op: &Before<'_>, realm: &Realm) -> Result<(), String> {
    let Before::Register(_) = op else {
        return Ok(());
    };
    let max: i64 = match p.first("max-clients") {
        None => 200,
        Some(v) => v
            .parse::<i32>()
            .map(i64::from)
            .map_err(|_| server_error(format!("For input string: \"{v}\"")))?,
    };
    if realm.clients.len() as i64 >= max {
        return Err(format!("It's allowed to have max {max} clients per realm"));
    }
    Ok(())
}

/// `ProtocolMappersClientRegistrationPolicy.testMappers` before register and update.
fn protocol_mappers(p: &Policy, op: &Before<'_>) -> Result<(), String> {
    let (rep, client) = match op {
        Before::Register(rep) => (*rep, None),
        Before::Update(rep, client) => (*rep, Some(*client)),
        _ => return Ok(()),
    };
    let Some(Value::Array(mappers)) = field(rep, "protocolMappers") else {
        return Ok(());
    };
    let allowed = p.list("allowed-protocol-mapper-types");
    for m in mappers {
        let mapper_type = text(field(m, "protocolMapper"));
        if mapper_type.as_ref().is_some_and(|t| allowed.contains(t)) {
            continue;
        }
        let name = text(field(m, "name")).unwrap_or_else(|| "null".into());
        let not_allowed = || {
            crate::admin::warn(&format!(
                "KC-SERVICES0100: ProtocolMapper '{name}' of type '{}' not allowed",
                mapper_type.as_deref().unwrap_or("null")
            ));
            "ProtocolMapper type not allowed".to_owned()
        };
        let Some(client) = client else {
            return Err(not_allowed());
        };
        let Some(id) = text(field(m, "id")) else {
            let message = format!("Missing id for mapper named '{name}'");
            crate::admin::warn(&message);
            return Err(message);
        };
        let Some(model) = client.mappers.iter().find(|x| x.id == id) else {
            let message = format!("No existing mapper model found for id '{id}'");
            crate::admin::warn(&message);
            return Err(message);
        };
        // `Objects.equals(representationConfig, modelConfig)`: a null representation config never equals the model's.
        let same = match field(m, "config") {
            Some(Value::Object(config)) => {
                config.len() == model.config.len()
                    && config.iter().all(|(k, v)| {
                        model
                            .config
                            .get(k)
                            .is_some_and(|mv| v.as_str() == Some(mv.as_str()))
                    })
            }
            _ => false,
        };
        if !same {
            return Err(not_allowed());
        }
    }
    Ok(())
}

/// The realm's default (`true`) or optional client scope names (`realm.getDefaultClientScopesStream`).
async fn realm_default_scopes(realm: &Realm, default: bool) -> Result<Vec<String>, String> {
    let rows = crate::store::backend()
        .select("default_client_scope", &[("realm_id", json!(realm.id))])
        .await?;
    Ok(rows
        .iter()
        .filter(|r| r.value("default_scope").as_bool() == Some(default))
        .filter_map(|r| {
            realm
                .client_scope(r.str("scope_id"))
                .map(|s| s.name.clone())
        })
        .collect())
}

/// `ClientScopesClientRegistrationPolicy` before register and update.
async fn client_scopes(p: &Policy, op: &Before<'_>, realm: &Realm) -> Result<(), String> {
    let (rep, client) = match op {
        Before::Register(rep) => (*rep, None),
        Before::Update(rep, client) => (*rep, Some(*client)),
        _ => return Ok(()),
    };
    let allow_defaults = p
        .first("allow-default-scopes")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let mut allowed: Vec<String> = Vec::new();
    for default in [true, false] {
        allowed.extend(p.list("allowed-client-scopes"));
        if allow_defaults {
            allowed.extend(
                realm_default_scopes(realm, default)
                    .await
                    .map_err(server_error)?,
            );
        }
    }
    let mut requested_default = strings(field(rep, "defaultClientScopes"));
    let mut requested_optional = strings(field(rep, "optionalClientScopes"));
    if let Some(client) = client {
        // Scopes the client already has are allowed.
        let attached = |default: bool| -> Vec<String> {
            crate::admin::clients::attached_scopes(realm, client, default)
                .into_iter()
                .map(|(_, n)| n.to_owned())
                .collect()
        };
        let (d, o) = (attached(true), attached(false));
        requested_default.retain(|s| !d.contains(s));
        requested_optional.retain(|s| !o.contains(s));
    }
    for requested in requested_default.iter().chain(requested_optional.iter()) {
        if !allowed.contains(requested) {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.services.clientregistration.policy.impl.ClientScopesClientRegistrationPolicy",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!(
                    "Requested scope '{requested}' not trusted in the list: [{}]",
                    allowed.join(", ")
                ),
            });
            return Err("Not permitted to use specified clientScope".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Trusted hosts
// ---------------------------------------------------------------------------------------------------------------

/// `TrustedHostClientRegistrationPolicy`: the requesting host before every operation, the client's URLs before register
/// and update.
async fn trusted_hosts(p: &Policy, op: &Before<'_>, request: &Request) -> Result<(), String> {
    // True unless configured otherwise (`Boolean.parseBoolean`).
    let flag = |key: &str| p.first(key).is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let configured = p.list("trusted-hosts");
    let hosts: Vec<String> = configured
        .iter()
        .filter(|h| !h.starts_with("*."))
        .cloned()
        .collect();
    let domains = configured;
    if flag("host-sending-registration-request-must-match") {
        let address = request.peer.map(crate::java::ip::java_ip);
        let verified = match &address {
            None => false,
            Some(a) => {
                in_trusted_hosts(a, &hosts).await
                    || in_trusted_domains(request.peer, &domains).await
            }
        };
        if !verified {
            // `failedToVerifyRemoteHost(getRemoteHost())`: the forwarded text, where the check used the address.
            crate::admin::warn(&format!(
                "KC-SERVICES0101: Failed to verify remote host : {}",
                request.remote_host().as_deref().unwrap_or("null")
            ));
            return Err("Host not trusted.".into());
        }
    }
    let rep = match op {
        Before::Register(rep) | Before::Update(rep, _) => *rep,
        _ => return Ok(()),
    };
    if !flag("client-uris-must-match") {
        return Ok(());
    }
    let root = text(field(rep, "rootUrl"));
    let absolute = |relative: Option<String>| -> Option<String> {
        let relative = relative?;
        if !relative.starts_with('/') {
            return Some(relative);
        }
        match &root {
            Some(r) if !r.is_empty() => Some(format!("{r}{relative}")),
            _ => None,
        }
    };
    let base = absolute(text(field(rep, "baseUrl")));
    let admin = absolute(text(field(rep, "adminUrl")));
    // `PairwiseSubMapperUtils.resolveValidRedirectUris`.
    let mut redirects: Vec<String> = Vec::new();
    for uri in strings(field(rep, "redirectUris")) {
        let uri = if uri.starts_with('/') {
            match &root {
                Some(r) if !r.is_empty() => Some(format!("{r}{uri}")),
                _ => None,
            }
        } else {
            Some(uri)
        };
        if let Some(u) = uri.filter(|u| !u.trim().is_empty())
            && !redirects.contains(&u)
        {
            redirects.push(u);
        }
    }
    for url in [&root, &base, &admin].into_iter().flatten() {
        let host = url_host(url).ok_or_else(|| "URL is malformed".to_owned())?;
        if !host_trusted(&host, &hosts, &domains) {
            crate::admin::warn(&format!(
                "KC-SERVICES0102: URL '{url}' doesn't match any trustedHost or trustedDomain"
            ));
            return Err("URL doesn't match any trusted host or trusted domain".into());
        }
    }
    for uri in &redirects {
        let host = match uri_host(uri) {
            Err(()) => return Err("URI is malformed".into()),
            // `host.equals(...)` on a URI without host.
            Ok(None) => {
                return Err(server_error(
                    "Cannot invoke \"String.equals(Object)\" because \"host\" is null",
                ));
            }
            Ok(Some(h)) => h,
        };
        if !host_trusted(&host, &hosts, &domains) {
            crate::admin::warn(&format!(
                "KC-SERVICES0108: URI '{uri}' doesn't match any trustedHost or trustedDomain"
            ));
            return Err("URI doesn't match any trusted host or trusted domain".into());
        }
    }
    Ok(())
}

fn trusted_domain(hostname: &str, domain: &str) -> bool {
    match domain.strip_prefix("*.") {
        Some(d) => hostname == d || hostname.ends_with(&format!(".{d}")),
        None => hostname == domain,
    }
}

fn host_trusted(host: &str, hosts: &[String], domains: &[String]) -> bool {
    hosts.iter().any(|h| h == host) || domains.iter().any(|d| trusted_domain(host, d))
}

/// `InetAddress.getByName(name).getHostAddress()`: a literal as Java formats it, or the first address the name resolves
/// to (IPv4 first, Java's default preference).
async fn host_address(name: &str) -> Option<String> {
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return Some(crate::java::ip::java_ip(ip));
    }
    let resolved: Vec<std::net::IpAddr> = tokio::net::lookup_host((name, 0))
        .await
        .ok()?
        .map(|a| a.ip())
        .collect();
    resolved
        .iter()
        .find(|a| a.is_ipv4())
        .or(resolved.first())
        .map(|a| crate::java::ip::java_ip(*a))
}

/// `verifyHostInTrustedHosts`.
async fn in_trusted_hosts(address: &str, hosts: &[String]) -> bool {
    for h in hosts {
        if host_address(h).await.as_deref() == Some(address) {
            return true;
        }
    }
    false
}

/// `InetAddress.getHostName()` of a peer: `localhost` for loopback, else the name the system resolver's reverse
/// lookup gives the address (`getnameinfo` with `NI_NAMEREQD`: `/etc/hosts` and DNS in nsswitch order, as the JDK's
/// `getnameinfo` call); `None` when the address has no name.
async fn host_name(peer: std::net::IpAddr) -> Option<String> {
    let peer = peer.to_canonical();
    if peer.is_loopback() {
        return Some("localhost".into());
    }
    // `getnameinfo` blocks on the resolver: off the async workers.
    tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&peer).ok())
        .await
        .ok()
        .flatten()
}

/// `verifyHostInTrustedDomains`: the peer's host name (forward-confirmed unless loopback) against the domains.
async fn in_trusted_domains(peer: Option<std::net::IpAddr>, domains: &[String]) -> bool {
    let Some(peer) = peer else {
        return false;
    };
    let Some(hostname) = host_name(peer).await else {
        return false;
    };
    if !peer.to_canonical().is_loopback() {
        let confirmed = match tokio::net::lookup_host((hostname.as_str(), 0)).await {
            Ok(addrs) => addrs
                .map(|a| a.ip().to_canonical())
                .any(|a| a == peer.to_canonical()),
            Err(_) => false,
        };
        if !confirmed {
            return false;
        }
    }
    domains.iter().any(|d| trusted_domain(&hostname, d))
}

/// `ClientUpdaterSourceHostsCondition.isHostMatched`: the request's address equals the address of a trusted host
/// (`verifyHostInTrustedHosts`), or the address's host name ends with a trusted domain, a `*.`-prefixed entry
/// without its prefix (`verifyHostInTrustedDomains`; `getHostName()` is the address itself when it has no name).
pub(crate) async fn source_host_matched(
    peer: Option<std::net::IpAddr>,
    trusted: &[String],
) -> bool {
    let Some(peer) = peer else {
        return false;
    };
    let hosts: Vec<String> = trusted
        .iter()
        .filter(|h| !h.starts_with("*."))
        .cloned()
        .collect();
    if in_trusted_hosts(&crate::java::ip::java_ip(peer), &hosts).await {
        return true;
    }
    let domains: Vec<&str> = trusted
        .iter()
        .filter_map(|h| h.strip_prefix("*."))
        .collect();
    if domains.is_empty() {
        return false;
    }
    let hostname = match host_name(peer).await {
        Some(name) if peer.to_canonical().is_loopback() => name,
        Some(name) => {
            let confirmed = match tokio::net::lookup_host((name.as_str(), 0)).await {
                Ok(addrs) => addrs
                    .map(|a| a.ip().to_canonical())
                    .any(|a| a == peer.to_canonical()),
                Err(_) => false,
            };
            if confirmed {
                name
            } else {
                crate::java::ip::java_ip(peer)
            }
        }
        None => crate::java::ip::java_ip(peer),
    };
    domains.iter().any(|d| hostname.ends_with(d))
}

/// `new URL(url).getHost()`: `None` for a `MalformedURLException`.
fn url_host(url: &str) -> Option<String> {
    java_uri::parse_url(url).ok().map(|u| u.host)
}

/// `new URI(uri).getHost()`: `Err` for a `URISyntaxException`, `Ok(None)` for a URI without a (server-based) host.
pub(super) fn uri_host(uri: &str) -> Result<Option<String>, ()> {
    java_uri::parse(uri).map(|u| u.host).map_err(|_| ())
}

// ---------------------------------------------------------------------------------------------------------------
// After register
// ---------------------------------------------------------------------------------------------------------------

/// `afterRegister` of the policies of `auth` on the staged new client: consent required, full scope off, client
/// disabled, mappers of types not allowed removed.
pub fn after_register(policies: &[Policy], auth: RegistrationAuth, st: &mut Staging, client: &str) {
    for p in policies
        .iter()
        .filter(|p| p.sub_type.as_deref() == Some(auth.key()))
    {
        let set = |st: &mut Staging, column: &'static str, value: bool| {
            if let Some(i) = st.position("client", |r| r.str("id") == client) {
                st.set("client", i, column, json!(value));
            }
        };
        match p.provider_id.as_str() {
            "consent-required" => set(st, "consent_required", true),
            "scope" => set(st, "full_scope_allowed", false),
            "client-disabled" => set(st, "enabled", false),
            "allowed-protocol-mappers" => {
                let allowed = p.list("allowed-protocol-mapper-types");
                while let Some(i) = st.position("protocol_mapper", |r| {
                    r.str("client_id") == client
                        && !allowed.iter().any(|a| a == r.str("protocol_mapper_name"))
                }) {
                    let id = st.rows("protocol_mapper")[i].str("id").to_owned();
                    st.remove("protocol_mapper", i);
                    while let Some(j) = st.position("protocol_mapper_config", |r| {
                        r.str("protocol_mapper_id") == id
                    }) {
                        st.remove("protocol_mapper_config", j);
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Factories
// ---------------------------------------------------------------------------------------------------------------

fn values<'a>(config: &'a Config, key: &str) -> &'a [String] {
    config
        .iter()
        .find(|(k, _)| k == key)
        .map_or(&[], |(_, v)| v.as_slice())
}

/// `ConfigurationValidationHelper.checkSingle(key, label, required)`.
fn check_single(config: &Config, key: &str, label: &str, required: bool) -> Result<(), Invalid> {
    let v = values(config, key);
    if v.len() > 1 {
        return Err(Invalid::Message(format!(
            "'{label}' should be a single entry"
        )));
    }
    if required && v.first().is_none_or(|s| s.is_empty()) {
        return Err(Invalid::Message(format!("'{label}' is required")));
    }
    Ok(())
}

/// `validateConfiguration` of a policy factory, on the configuration as the component will store it.
pub fn validate(provider_id: &str, realm: &Realm, config: &Config) -> Result<(), Invalid> {
    match provider_id {
        "trusted-hosts" => {
            for (key, label) in [
                (
                    "host-sending-registration-request-must-match",
                    "Host Sending Client Registration Request Must Match",
                ),
                ("client-uris-must-match", "Client URIs Must Match"),
            ] {
                check_single(config, key, label, true)?;
                let v = values(config, key)
                    .first()
                    .map(String::as_str)
                    .unwrap_or_default();
                if !(v == "true" || v == "false") {
                    return Err(Invalid::Message(format!(
                        "'{label}' should be 'true' or 'false'"
                    )));
                }
            }
            let on = |key: &str| {
                values(config, key)
                    .first()
                    .is_none_or(|v| v.eq_ignore_ascii_case("true"))
            };
            if !on("host-sending-registration-request-must-match") && !on("client-uris-must-match")
            {
                return Err(Invalid::Message(
                    "At least one of hosts verification or client URIs validation must be enabled"
                        .into(),
                ));
            }
            Ok(())
        }
        "max-clients" => {
            check_single(config, "max-clients", "Max Clients Per Realm", true)?;
            let v = values(config, "max-clients")
                .first()
                .map(String::as_str)
                .unwrap_or_default();
            if v.parse::<i32>().is_err() {
                return Err(Invalid::Message(
                    "'Max Clients Per Realm' should be a number".into(),
                ));
            }
            Ok(())
        }
        "allowed-client-templates" => {
            let mut scopes: Vec<String> =
                realm.client_scopes.iter().map(|s| s.name.clone()).collect();
            if !scopes.iter().any(|s| s == "openid") {
                scopes.push("openid".into());
            }
            let wanted = values(config, "allowed-client-scopes");
            if !wanted.iter().all(|w| scopes.contains(w)) {
                return Err(Invalid::Message(format!(
                    "Client scopes not allowed: [{}]",
                    wanted.join(", ")
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_domains_match_as_keycloak_does() {
        assert!(trusted_domain("a.example.org", "*.example.org"));
        assert!(trusted_domain("example.org", "*.example.org"));
        assert!(!trusted_domain("badexample.org", "*.example.org"));
        assert!(trusted_domain("localhost", "localhost"));
    }

    #[tokio::test]
    async fn loopback_peers_are_named_localhost() {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let peer: std::net::IpAddr = ip.parse().unwrap();
            assert_eq!(host_name(peer).await.as_deref(), Some("localhost"), "{ip}");
        }
    }

    #[test]
    fn hosts_of_urls_and_uris() {
        assert_eq!(
            url_host("https://user@Host.example:8443/x?y").as_deref(),
            Some("Host.example")
        );
        assert_eq!(url_host("http://[::1]:80/").as_deref(), Some("[::1]"));
        assert_eq!(url_host("foo://x"), None);
        assert_eq!(url_host("no-scheme"), None);
        assert_eq!(url_host("mailto://h/x").as_deref(), Some(""));
        assert_eq!(url_host("http://a b/"), None);
        assert_eq!(url_host("http://h:80:80/"), None);
        assert_eq!(url_host("http://[00001::]/").as_deref(), Some("[00001::]"));
        assert_eq!(uri_host("https://h/p"), Ok(Some("h".into())));
        assert_eq!(uri_host("urn:x"), Ok(None));
        assert_eq!(uri_host("https://h/a b"), Err(()));
    }

    #[test]
    fn registration_auth_names() {
        assert_eq!(
            RegistrationAuth::parse("anonymous"),
            Some(RegistrationAuth::Anonymous)
        );
        assert_eq!(RegistrationAuth::Authenticated.key(), "authenticated");
        assert_eq!(RegistrationAuth::parse("x"), None);
    }
}
