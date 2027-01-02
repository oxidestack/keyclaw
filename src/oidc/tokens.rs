//! Tokens as `TokenManager` builds them: the client session context (requested and allowed client scopes), role
//! resolution, the built-in OIDC protocol mappers, the access, refresh and ID token payloads in Jackson's property
//! order, and the token response. Where Keycloak collects into a `HashSet`/`HashMap`, only membership is kept: the
//! iteration order is not contract, so sets and maps here are ordinary Rust collections.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet as StdSet};

use crate::json::{JMap, JValue, ObjectWriter};
use crate::realm::model::{Client, ProtocolMapper, Role};
use crate::realm::{ClientScope, Realm};
use crate::users::User;

/// A member of the client session's scope set: a client scope, or the client itself (a scope container too).
#[derive(Clone, Copy)]
pub enum Scope<'a> {
    Scope(&'a ClientScope),
    /// `OrganizationScope.toClientScope`'s `ClientScopeDecorator`: the organization client scope under the requested
    /// name (`organization:<alias>`, `organization:*`).
    Dynamic(&'a ClientScope, &'a str),
    Client(&'a Client),
}

impl<'a> Scope<'a> {
    pub fn id(&self) -> &'a str {
        match self {
            Scope::Scope(s) | Scope::Dynamic(s, _) => &s.id,
            Scope::Client(c) => &c.id,
        }
    }

    fn mappers(&self) -> &'a [ProtocolMapper] {
        match self {
            Scope::Scope(s) | Scope::Dynamic(s, _) => &s.mappers,
            Scope::Client(c) => &c.mappers,
        }
    }

    fn scope_mappings(&self) -> &'a [String] {
        match self {
            Scope::Scope(s) | Scope::Dynamic(s, _) => &s.scope_mappings,
            Scope::Client(c) => &c.scope_mappings,
        }
    }
}

/// `String.split(" ")`: empty strings kept, trailing empty strings removed; an input the separator never matches is
/// returned as is, so `""` is `[""]` (one empty scope, which `isValidScope` refuses) while `" "` is `[]`.
pub fn java_split_space(s: &str) -> Vec<&str> {
    if !s.contains(' ') {
        return vec![s];
    }
    let mut parts: Vec<&str> = s.split(' ').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// `TokenManager.parseScopeParameter`: split on single spaces, distinct, in order.
pub fn parse_scope_parameter(s: &str) -> Vec<&str> {
    let mut seen = StdSet::new();
    java_split_space(s)
        .into_iter()
        .filter(|p| seen.insert(*p))
        .collect()
}

/// `TokenUtil.isOIDCRequest`.
pub fn is_oidc_request(scope: Option<&str>) -> bool {
    scope.is_some_and(|s| parse_scope_parameter(s).contains(&"openid"))
}

fn accepted_protocol(client: &Client, scope: &ClientScope) -> bool {
    match client.protocol.as_deref() {
        None | Some("openid-connect") => matches!(
            scope.protocol.as_deref(),
            Some("openid-connect") | Some("oid4vc")
        ),
        Some(p) => scope.protocol.as_deref() == Some(p),
    }
}

/// `client.getClientScopes(default)` (`RealmCacheSession.getClientScopes`): the client's default or optional scopes of
/// its protocol, by name (a `HashMap` upstream; its order is not contract).
pub fn client_scopes<'a>(
    realm: &'a Realm,
    client: &'a Client,
    default: bool,
) -> BTreeMap<String, &'a ClientScope> {
    let mut map = BTreeMap::new();
    let removed =
        crate::realm::scope_cache::read(&client.id, default, |id| realm.client_scope(id).is_some());
    let held = client
        .scopes
        .iter()
        .filter(|(_, is_default)| *is_default == default)
        .map(|(id, _)| id);
    for id in held.chain(&removed) {
        if let Some(scope) = realm.client_scope(id)
            && accepted_protocol(client, scope)
        {
            map.insert(scope.name.clone(), scope);
        }
    }
    map
}

/// The distinct items by `key`, first occurrence kept: the membership of a Java `Set` built from them.
fn distinct_by<T, K: Eq + std::hash::Hash>(
    items: impl IntoIterator<Item = T>,
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let mut seen = StdSet::new();
    items.into_iter().filter(|t| seen.insert(key(t))).collect()
}

/// Whether the `dynamic-scopes` feature is on (`Profile.isFeatureEnabled(DYNAMIC_SCOPES)`), which routes the
/// requested scopes, their validation and the scope string through [`parse_scopes`].
pub fn dynamic_scopes() -> bool {
    crate::realm::features::enabled("dynamic-scopes")
}

/// `ClientScopeModel.isDynamicScope`: `Boolean.parseBoolean` of `is.dynamic.scope`.
fn is_dynamic_scope(scope: &ClientScope) -> bool {
    scope
        .attributes
        .get("is.dynamic.scope")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// One `AuthorizationDetails` entry of `ClientScopeAuthorizationRequestParser.parseScopes` (source `SCOPE`): the
/// client scope and the requested scope string its `access` custom data carries (the scope's name for a static one).
#[derive(Clone)]
pub struct ScopeEntry<'a> {
    pub scope: &'a ClientScope,
    pub access: String,
    /// `AuthorizationDetails.getDynamicScopeParam`: the matched parameter of a dynamic scope.
    pub parameter: Option<String>,
}

/// The regexp `getMatchingClientScope` compiles for a dynamic scope: its stored `dynamic.scope.regexp` with the `*`
/// as the `(.*)` capture group.
fn dynamic_regexp(scope: &ClientScope) -> String {
    scope
        .attributes
        .get("dynamic.scope.regexp")
        .map(String::as_str)
        .unwrap_or_default()
        .replace('*', "(.*)")
}

/// With dynamic scopes on, the `PatternSyntaxException.getMessage()` that
/// `ClientScopeAuthorizationRequestParser.parseScopes` throws for `scope_param`: a client's optional dynamic scope
/// whose regexp (`a(*`, which `dynamicScreenPattern` accepts) Java does not compile, reached by a requested scope.
/// Upstream compiles each dynamic scope as it iterates the optional scopes (a `HashMap`'s values) for every requested
/// scope, so a requested scope no other optional scope matches always reaches it; one that another scope matches
/// reaches it or not by that iteration order, which is not contract: here it is matched and passes.
/// Callers answer as the endpoint's catch does (500 for the token grants, the invalid-request page for the
/// authorization endpoint and PAR).
pub fn scope_regexp_failure(
    realm: &Realm,
    client: &Client,
    scope_param: Option<&str>,
) -> Option<String> {
    if !dynamic_scopes() {
        return None;
    }
    let param = scope_param?;
    let optional: Vec<&ClientScope> = client_scopes(realm, client, false).into_values().collect();
    let failure = optional
        .iter()
        .filter(|s| is_dynamic_scope(s))
        .find_map(|s| {
            let regexp = dynamic_regexp(s);
            crate::java::pattern::error(&regexp)
        })?;
    // An empty parameter requests `""` ([`java_split_space`]).
    parse_scope_parameter(param)
        .into_iter()
        .any(|requested| matching_client_scope(requested, &optional).is_none())
        .then_some(failure)
}

/// `ClientScopeAuthorizationRequestParser.getMatchingClientScope`: the first optional scope a requested scope
/// matches, a dynamic one by its regexp (the single `*` becomes the `(.*)` capture group, whole-string match), a static
/// one by name ignoring case; with the matched dynamic parameter.
fn matching_client_scope<'a>(
    requested: &str,
    optional: &[&'a ClientScope],
) -> Option<(&'a ClientScope, Option<String>, String)> {
    for scope in optional {
        if is_dynamic_scope(scope) {
            let regexp = dynamic_regexp(scope);
            // `Pattern.compile` + `matches()`; fancy-regex for Java's lookaround and backreferences. A regexp Java
            // refuses is answered before matching ([`scope_regexp_failure`]); here it matches nothing.
            if crate::java::pattern::error(&regexp).is_some() {
                continue;
            }
            let Ok(pattern) = fancy_regex::Regex::new(&format!("^(?:{regexp})$")) else {
                continue;
            };
            if let Ok(Some(caps)) = pattern.captures(requested) {
                let parameter = caps.get(1).map(|m| m.as_str().to_owned());
                return Some((scope, parameter, requested.to_owned()));
            }
        } else if requested.to_lowercase() == scope.name.to_lowercase() {
            return Some((scope, None, scope.name.clone()));
        }
    }
    None
}

/// `ClientScopeAuthorizationRequestParser.parseScopes`: the optional scopes the scope parameter matches and the
/// client's static default scopes, distinct by (name, parameter, dynamic) as `IntermediaryScopeRepresentation`'s
/// equality has it (a `HashSet` upstream, its order not contract).
pub fn parse_scopes<'a>(
    realm: &'a Realm,
    client: &'a Client,
    scope_param: Option<&str>,
) -> Vec<ScopeEntry<'a>> {
    let mut keyed: Vec<((String, Option<String>, bool), ScopeEntry<'a>)> = Vec::new();
    if let Some(param) = scope_param {
        let optional: Vec<&ClientScope> =
            client_scopes(realm, client, false).into_values().collect();
        for requested in parse_scope_parameter(param) {
            if let Some((scope, parameter, access)) = matching_client_scope(requested, &optional) {
                let dynamic = is_dynamic_scope(scope) && parameter.is_some();
                let entry = ScopeEntry {
                    scope,
                    access,
                    parameter: parameter.clone().filter(|_| dynamic),
                };
                keyed.push(((scope.name.clone(), parameter, dynamic), entry));
            }
        }
    }
    for scope in client_scopes(realm, client, true).into_values() {
        if !is_dynamic_scope(scope) {
            let entry = ScopeEntry {
                scope,
                access: scope.name.clone(),
                parameter: None,
            };
            keyed.push(((scope.name.clone(), None, false), entry));
        }
    }
    let mut seen = StdSet::new();
    keyed
        .into_iter()
        .filter(|(key, _)| seen.insert(key.clone()))
        .map(|(_, entry)| entry)
        .collect()
}

/// The client session context's scopes (`DefaultClientSessionContext.fromClientSessionAndScopeParameter`,
/// `TokenManager.attachAuthenticationSession`): [`requested_client_scopes`], or with dynamic scopes on
/// `AuthorizationContextUtil.getClientScopesStreamFromAuthorizationRequestContextWithClient`.
pub fn session_context_scopes<'a>(
    realm: &'a Realm,
    client: &'a Client,
    scope_param: Option<&str>,
) -> Vec<Scope<'a>> {
    session_context_scopes_parsed_by(realm, client, scope_param, None)
}

/// [`session_context_scopes`] where the session's `ClientScopeAuthorizationRequestParser` is bound to `parser` (a
/// realm and client) rather than to `client`: the provider is cached per `KeycloakSession` and keeps the client of the
/// context it was created in, see [`Context::parser`]. The client itself is still the context's.
pub fn session_context_scopes_parsed_by<'a>(
    realm: &'a Realm,
    client: &'a Client,
    scope_param: Option<&str>,
    parser: Option<(&'a Realm, &'a Client)>,
) -> Vec<Scope<'a>> {
    if !dynamic_scopes() {
        return requested_client_scopes(realm, client, scope_param);
    }
    let (parser_realm, parser_client) = parser.unwrap_or((realm, client));
    let mut out: Vec<Scope<'a>> = parse_scopes(parser_realm, parser_client, scope_param)
        .into_iter()
        .map(|e| Scope::Scope(e.scope))
        .collect();
    out.push(Scope::Client(client));
    distinct(out)
}

/// `TokenManager.getRequestedClientScopes`, as the stream it returns. It ignores the `dynamic-scopes` feature: an
/// optional scope is found by its name only, so `dyn:5` resolves to nothing and a bare `dyn` to the dynamic scope.
/// `setClientScopesInSession` (what consent stores) and the admin evaluate endpoints use it whatever the feature.
pub fn requested_client_scopes<'a>(
    realm: &'a Realm,
    client: &'a Client,
    scope_param: Option<&str>,
) -> Vec<Scope<'a>> {
    let defaults = client_scopes(realm, client, true);
    let mut base: Vec<Scope<'a>> = defaults.values().map(|s| Scope::Scope(s)).collect();
    base.push(Scope::Client(client));
    let Some(param) = scope_param else {
        return distinct(base);
    };
    let optional = client_scopes(realm, client, false);
    let mut out: Vec<Scope<'a>> = parse_scope_parameter(param)
        .into_iter()
        .filter_map(|name| optional.get(name).map(|s| Scope::Scope(s)))
        .collect();
    out.extend(base);
    distinct(out)
}

fn distinct(items: Vec<Scope<'_>>) -> Vec<Scope<'_>> {
    let mut seen = StdSet::new();
    items.into_iter().filter(|s| seen.insert(s.id())).collect()
}

/// `TokenManager.isValidScope`.
pub fn is_valid_scope(realm: &Realm, client: &Client, scope_param: Option<&str>) -> bool {
    is_valid_scope_with(realm, client, scope_param, &|_| false)
}

/// [`is_valid_scope`] where `dynamic` accepts a requested scope beside the client's scopes (the organization scopes'
/// `organization:<value>`, `OrganizationScope.toClientScope`).
pub fn is_valid_scope_with(
    realm: &Realm,
    client: &Client,
    scope_param: Option<&str>,
    dynamic: &dyn Fn(&str) -> bool,
) -> bool {
    let Some(param) = scope_param else {
        return true;
    };
    let mut raw: Vec<&str> = parse_scope_parameter(param);
    if raw.iter().filter(|s| s.starts_with("organization")).count() > 1 {
        return false;
    }
    if is_oidc_request(Some(param)) {
        raw.retain(|s| *s != "openid");
    }
    if raw.is_empty() {
        return true;
    }
    if dynamic_scopes() {
        // `isValidScope` with the parser's context (OAuth2GrantTypeBase:244): the entries' requested strings;
        // `client.getDynamicClientScope` is null for every stored client.
        let names: Vec<String> = parse_scopes(realm, client, Some(param))
            .into_iter()
            .map(|e| e.access)
            .collect();
        return !names.is_empty() && raw.iter().all(|r| names.iter().any(|n| n == r));
    }
    let names: Vec<&str> = requested_client_scopes(realm, client, Some(param))
        .into_iter()
        .filter_map(|s| match s {
            Scope::Scope(s) => Some(s.name.as_str()),
            Scope::Dynamic(_, name) => Some(name),
            Scope::Client(_) => None,
        })
        .collect();
    !names.is_empty() && raw.iter().all(|r| names.contains(r) || dynamic(r))
}

/// `RoleUtils.expandCompositeRolesStream` over `roles` with a shared visited set, as Keycloak streams it (the stack is
/// an `ArrayDeque` used with `add`/`pop`, so a queue).
fn expand<'a>(realm: &'a Realm, roles: impl IntoIterator<Item = &'a Role>) -> Vec<&'a Role> {
    let mut visited: StdSet<&str> = StdSet::new();
    let mut out = Vec::new();
    for role in roles {
        if visited.contains(role.id.as_str()) {
            continue;
        }
        let mut queue = std::collections::VecDeque::from([role]);
        while let Some(current) = queue.pop_front() {
            out.push(current);
            for child in &current.composites {
                if let Some(r) = realm.roles.get(child)
                    && visited.insert(r.id.as_str())
                {
                    queue.push_back(r);
                }
            }
        }
    }
    out
}

fn role_set<'a>(roles: Vec<&'a Role>) -> Vec<&'a Role> {
    distinct_by(roles, |r| r.id.clone())
}

/// `getRolesStream()`: what `client` may see of the user's roles through its allowed scopes.
fn permitted_roles<'a>(
    realm: &'a Realm,
    client: &'a Client,
    allowed: &[Scope<'a>],
    user_roles: &[&'a Role],
) -> Vec<&'a Role> {
    if client.full_scope_allowed {
        return user_roles.to_vec();
    }
    let mut scope_roles: Vec<&Role> = realm
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .collect();
    scope_roles.sort_by(|a, b| a.id.cmp(&b.id));
    for s in allowed {
        scope_roles.extend(
            s.scope_mappings()
                .iter()
                .filter_map(|id| realm.roles.get(id)),
        );
    }
    let permitted: StdSet<&str> = expand(realm, scope_roles)
        .into_iter()
        .map(|r| r.id.as_str())
        .collect();
    user_roles
        .iter()
        .copied()
        .filter(|r| permitted.contains(r.id.as_str()))
        .collect()
}

/// What a client session context knows for one grant.
pub struct Context<'a> {
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub user: &'a User,
    /// The client session's `scope` note (the request's `scope` parameter).
    pub scope_param: Option<String>,
    /// `requestedScopes` (a set upstream).
    pub requested: Vec<Scope<'a>>,
    /// `getClientScopesStream()`: the allowed scopes (a set upstream).
    pub allowed: Vec<Scope<'a>>,
    /// The user's roles, composites expanded (`getDeepUserRoleMappings`, a set upstream).
    pub user_roles: Vec<&'a Role>,
    /// `getRolesStream()`: what the client may see of them (a set upstream).
    pub roles: Vec<&'a Role>,
    pub lightweight: bool,
    pub grant_shortcut: &'static str,
    /// The user session's notes (`UserSessionModel.getNote`), for the note mappers.
    pub user_session_notes: std::collections::HashMap<String, String>,
    /// The client session's notes (`AuthenticatedClientSessionModel.getNote`), for the `acr`, nonce, claims-parameter
    /// and organization mappers.
    pub client_session_notes: std::collections::HashMap<String, String>,
    /// `UserSessionModel.getId` where the claims under construction carry no `sid` (userinfo), for the session state
    /// mapper.
    pub session_id: Option<String>,
    /// What the organization and amr mappers read from the store, see [`load_mapper_inputs`].
    pub inputs: MapperInputs,
    /// With dynamic scopes on, the realm and client the session's `ClientScopeAuthorizationRequestParser` was created
    /// for when it is not `client` (`None`: `client`). The provider is cached per `KeycloakSession` with the context's
    /// client at its creation (`ClientScopeAuthorizationRequestParserProviderFactory.create`), so a request that parsed
    /// scopes for another client first keeps that client's scopes (the admin evaluate endpoints after
    /// `resolveLightweightAccessTokenRoles`).
    pub parser: Option<(&'a Realm, &'a Client)>,
    /// The JSON array of `authorization_details` a grant adds to the access token and the response.
    pub authorization_details: Option<String>,
    /// The JSON array of `authorization_details` only the response carries (the authorization code grant's
    /// `addCustomTokenResponseClaims`; the access token has none).
    pub response_authorization_details: Option<String>,
    /// `REQUESTED_AUDIENCE_CLIENTS`, by client id ([`Context::restrict_audience`]).
    pub requested_audience: Option<Vec<&'a str>>,
}

/// One organization the user is a member of (`OrganizationProvider.getByMember`), as the organization membership
/// mapper reads it.
#[derive(Debug, Clone)]
pub struct MemberOrganization {
    pub id: String,
    pub alias: String,
    /// `OrganizationAdapter.isEnabled`: the realm's `organizationsEnabled` and the organization's own flag.
    pub enabled: bool,
    /// `getAttributes`: the organization group's attributes, in stored order.
    pub attributes: Vec<(String, Vec<String>)>,
}

/// The store-backed inputs of the mappers `apply_mappers` cannot read synchronously; empty unless
/// [`load_mapper_inputs`] found a mapper that needs them.
#[derive(Debug, Clone, Default)]
pub struct MapperInputs {
    pub organizations: Vec<MemberOrganization>,
    /// The realm's executions with an authenticator config, by execution id (`AmrUtils`).
    pub execution_configs:
        std::collections::HashMap<String, std::collections::HashMap<String, String>>,
}

/// The organization membership mapper's provider id.
const ORGANIZATION_MAPPER: &str = "oidc-organization-membership-mapper";

/// Loads what the organization membership and amr mappers among the context's mappers read from the store.
pub async fn load_mapper_inputs(ctx: &mut Context<'_>) -> Result<(), String> {
    if ctx.has_dynamic_organization_scope() {
        ctx.inputs.organizations = member_organizations(ctx.realm, &ctx.user.id).await?;
        ctx.resolve_organization_scopes();
    }
    let mappers = ctx.sorted_mappers();
    if mappers.iter().any(|m| m.mapper == "oidc-amr-mapper") {
        ctx.inputs.execution_configs = super::browser::execution_configs(ctx.realm).await?;
    }
    if mappers.iter().any(|m| m.mapper == ORGANIZATION_MAPPER) {
        ctx.inputs.organizations = member_organizations(ctx.realm, &ctx.user.id).await?;
    }
    Ok(())
}

/// The `Scope::Dynamic` names, interned: a scope reaches one only when it names an existing organization (or `*`),
/// so the set is bounded by the realms' organizations.
fn intern(name: &str) -> &'static str {
    static NAMES: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = names.iter().find(|n| **n == name) {
        return found;
    }
    let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(leaked);
    leaked
}

impl<'a> Context<'a> {
    /// Whether the scope parameter has an organization scope in its `name:value` form, which
    /// [`Context::resolve_organization_scopes`] resolves once the user's organizations are loaded.
    fn has_dynamic_organization_scope(&self) -> bool {
        if !crate::realm::features::enabled("organization") {
            return false;
        }
        let Some(param) = self.scope_param.as_deref() else {
            return false;
        };
        param.contains(':')
            && parse_scope_parameter(param).into_iter().any(|s| {
                s.contains(':')
                    && super::organization::scope_ref(self.realm, self.client, s).is_some()
            })
    }

    /// `TokenManager.getRequestedClientScopes` for the organization scopes (`tryResolveDynamicClientScope`,
    /// `OrganizationScope.toClientScope`): each `organization:<value>` of the scope parameter the user maps to becomes
    /// a `Scope::Dynamic` of the organization client scope; a default organization scope named in that form is
    /// dropped. Needs [`MapperInputs::organizations`].
    fn resolve_organization_scopes(&mut self) {
        use super::organization::{Kind, kind_of, resolve, scope_ref};
        let (realm, client) = (self.realm, self.client);
        let Some(param) = self.scope_param.clone() else {
            return;
        };
        let selected = self.client_session_notes.get("kc.org").cloned();
        let member = &self.inputs.organizations;
        let Some(kind) = kind_of(realm, client, &param) else {
            return;
        };
        if resolve(realm, client, kind, &param, member, selected.as_deref()).is_empty() {
            return;
        }
        let optional = client_scopes(realm, client, false);
        let defaults = client_scopes(realm, client, true);
        let mut dynamic: Vec<Scope<'a>> = Vec::new();
        for name in parse_scope_parameter(&param) {
            if optional.contains_key(name) {
                continue;
            }
            let Some(base) = scope_ref(realm, client, name) else {
                continue;
            };
            let Some(kind) = kind_of(realm, client, name) else {
                continue;
            };
            let orgs = resolve(realm, client, kind, name, member, selected.as_deref());
            if kind == Kind::Single && orgs.is_empty() {
                continue;
            }
            dynamic.push(Scope::Dynamic(base, intern(name)));
        }
        if dynamic.is_empty() {
            return;
        }
        let dropped = |s: &Scope<'_>| match s {
            Scope::Scope(s) => {
                defaults.contains_key(&s.name)
                    && param.contains(&format!("{}:", s.name))
                    && s.mappers.iter().any(|m| m.mapper == ORGANIZATION_MAPPER)
            }
            _ => false,
        };
        let mut requested = dynamic.clone();
        requested.extend(self.requested.iter().copied().filter(|s| !dropped(s)));
        self.requested = distinct(requested);
        let mut allowed = dynamic;
        allowed.extend(self.allowed.iter().copied().filter(|s| !dropped(s)));
        self.allowed = distinct(allowed);
    }
}

/// `OrganizationProvider.getByMember`: the realm's organizations whose group the user is in, in membership order.
pub(crate) async fn member_organizations(
    realm: &Realm,
    user_id: &str,
) -> Result<Vec<MemberOrganization>, String> {
    use serde_json::json;
    let backend = crate::store::backend();
    let memberships = backend
        .select("user_group_membership", &[("user_id", json!(user_id))])
        .await?;
    if memberships.iter().next().is_none() {
        return Ok(Vec::new());
    }
    let orgs = backend
        .select("org", &[("realm_id", json!(realm.id))])
        .await?;
    let realm_enabled = realm
        .attribute("organizationsEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut out = Vec::new();
    for m in memberships.iter() {
        let Some(org) = orgs.iter().find(|o| o.str("group_id") == m.str("group_id")) else {
            continue;
        };
        let mut attributes: Vec<(String, Vec<String>)> = Vec::new();
        for r in backend
            .select(
                "group_attribute",
                &[("group_id", json!(org.str("group_id")))],
            )
            .await?
            .iter()
        {
            let (name, value) = (
                r.str("name").to_owned(),
                r.opt("value").unwrap_or("").to_owned(),
            );
            match attributes.iter_mut().find(|(n, _)| *n == name) {
                Some((_, vs)) => vs.push(value),
                None => attributes.push((name, vec![value])),
            }
        }
        let enabled = match org.value("enabled") {
            Value::Bool(b) => *b,
            Value::String(s) => matches!(s.as_str(), "true" | "t" | "1"),
            _ => false,
        };
        out.push(MemberOrganization {
            id: org.str("id").to_owned(),
            alias: org.str("alias").to_owned(),
            enabled: realm_enabled && enabled,
            attributes,
        });
    }
    Ok(out)
}

impl<'a> Context<'a> {
    pub fn new(
        realm: &'a Realm,
        client: &'a Client,
        user: &'a User,
        user_role_ids: &[String],
        scope_param: Option<&str>,
        grant_shortcut: &'static str,
    ) -> Context<'a> {
        Self::restricted(
            realm,
            client,
            user,
            user_role_ids,
            scope_param,
            grant_shortcut,
            None,
        )
    }

    /// [`Context::new`] with `restrictedScopes` (`DefaultClientSessionContext.isAllowed`): only the requested scopes
    /// named in it are allowed, the client itself (a `ClientScopeModel` named by the client's `name`) included.
    pub fn restricted(
        realm: &'a Realm,
        client: &'a Client,
        user: &'a User,
        user_role_ids: &[String],
        scope_param: Option<&str>,
        grant_shortcut: &'static str,
        restricted: Option<&[String]>,
    ) -> Context<'a> {
        Self::parsed_by(
            realm,
            client,
            user,
            user_role_ids,
            scope_param,
            grant_shortcut,
            restricted,
            None,
        )
    }

    /// [`Context::restricted`] with the session's scope parser bound to `parser` ([`Context::parser`]).
    #[allow(clippy::too_many_arguments)]
    pub fn parsed_by(
        realm: &'a Realm,
        client: &'a Client,
        user: &'a User,
        user_role_ids: &[String],
        scope_param: Option<&str>,
        grant_shortcut: &'static str,
        restricted: Option<&[String]>,
        parser: Option<(&'a Realm, &'a Client)>,
    ) -> Context<'a> {
        let direct: Vec<&Role> = user_role_ids
            .iter()
            .filter_map(|id| {
                realm
                    .roles
                    .get(id)
                    .or_else(|| user.directory_roles.iter().find(|r| r.id == *id))
            })
            .collect();
        let mappings = role_set(direct);
        let user_roles = role_set(expand(realm, mappings));
        let requested = session_context_scopes_parsed_by(realm, client, scope_param, parser);
        let user_role_ids: StdSet<&str> = user_roles.iter().map(|r| r.id.as_str()).collect();
        let allowed: Vec<Scope<'a>> = requested
            .iter()
            .filter(|s| {
                let name = match s {
                    Scope::Client(c) => c.columns.get("name").and_then(serde_json::Value::as_str),
                    Scope::Scope(scope) => Some(scope.name.as_str()),
                    Scope::Dynamic(_, name) => Some(*name),
                };
                restricted.is_none_or(|r| name.is_some_and(|n| r.iter().any(|x| x == n)))
            })
            .filter(|s| match s {
                Scope::Client(_) => true,
                Scope::Scope(scope) | Scope::Dynamic(scope, _) => {
                    let mapped: Vec<&Role> = scope
                        .scope_mappings
                        .iter()
                        .filter_map(|id| realm.roles.get(id))
                        .collect();
                    mapped.is_empty()
                        || expand(realm, mapped)
                            .iter()
                            .any(|r| user_role_ids.contains(r.id.as_str()))
                }
            })
            .copied()
            .collect();
        let roles = permitted_roles(realm, client, &allowed, &user_roles);
        Context {
            realm,
            client,
            user,
            scope_param: scope_param.map(str::to_owned),
            requested,
            allowed,
            user_roles,
            roles,
            lightweight: client.attribute_true("client.use.lightweight.access.token.enabled"),
            grant_shortcut,
            user_session_notes: std::collections::HashMap::new(),
            client_session_notes: std::collections::HashMap::new(),
            session_id: None,
            inputs: MapperInputs::default(),
            parser,
            authorization_details: None,
            response_authorization_details: None,
            requested_audience: None,
        }
    }

    /// `REQUESTED_AUDIENCE_CLIENTS` (the token exchange's `audience`, and the refresh of what it issued): a scope's
    /// mapped roles of other clients no longer permit it (`DefaultClientSessionContext.isClientScopePermittedForUser`),
    /// and the access token's audiences are cut down to these clients.
    pub fn restrict_audience(&mut self, clients: &[&'a Client]) {
        self.restrict_token_audience(clients);
        let realm = self.realm;
        let user_role_ids: StdSet<&str> = self.user_roles.iter().map(|r| r.id.as_str()).collect();
        self.allowed.retain(|s| match s {
            Scope::Client(_) => true,
            Scope::Scope(scope) | Scope::Dynamic(scope, _) => {
                let mapped: Vec<&Role> = scope
                    .scope_mappings
                    .iter()
                    .filter_map(|id| realm.roles.get(id))
                    .collect();
                mapped.is_empty()
                    || expand(realm, mapped).iter().any(|r| {
                        r.client
                            .as_deref()
                            .is_none_or(|c| clients.iter().any(|a| a.id == c))
                            && user_role_ids.contains(r.id.as_str())
                    })
            }
        });
        self.roles = permitted_roles(realm, self.client, &self.allowed, &self.user_roles);
    }

    /// [`Context::restrict_audience`] once the allowed scopes have been read: upstream keeps them, and only the access
    /// token's audiences are cut down.
    pub fn restrict_token_audience(&mut self, clients: &[&'a Client]) {
        self.requested_audience = Some(clients.iter().map(|c| c.client_id.as_str()).collect());
    }

    /// `getScopeString(ignoreIncludeInTokenScope)`.
    pub fn scope_string(&self, ignore_include: bool) -> String {
        if dynamic_scopes() {
            return self.dynamic_scope_string(ignore_include);
        }
        let names: Vec<&str> = self
            .allowed
            .iter()
            .filter_map(|s| match s {
                Scope::Scope(scope) if ignore_include || scope.include_in_token_scope() => {
                    Some(scope.name.as_str())
                }
                Scope::Dynamic(scope, name) if ignore_include || scope.include_in_token_scope() => {
                    Some(*name)
                }
                _ => None,
            })
            .collect();
        let joined = names.join(" ");
        if is_oidc_request(self.scope_param.as_deref()) {
            attach_oidc_scope(&joined)
        } else {
            joined
        }
    }

    /// `getScopeString` with dynamic scopes on (`buildScopesStringFromAuthorizationRequest`): the requested strings of
    /// the parser's entries for the client session's `scope` note, included in the token scope and permitted for the
    /// user; `openid` attached when that note asks for it.
    fn dynamic_scope_string(&self, ignore_include: bool) -> String {
        let note = self
            .client_session_notes
            .get("scope")
            .map(String::as_str)
            .or(self.scope_param.as_deref());
        let (parser_realm, parser_client) = self.parser.unwrap_or((self.realm, self.client));
        let names: Vec<String> = parse_scopes(parser_realm, parser_client, note)
            .into_iter()
            .filter(|e| ignore_include || e.scope.include_in_token_scope())
            .filter(|e| self.scope_permitted(e.scope))
            .map(|e| e.access)
            .collect();
        let joined = names.join(" ");
        if is_oidc_request(note) {
            attach_oidc_scope(&joined)
        } else {
            joined
        }
    }

    /// `isClientScopePermittedForUser`: a scope without role scope mappings, or one of whose expanded mappings the
    /// user has.
    fn scope_permitted(&self, scope: &ClientScope) -> bool {
        let mapped: Vec<&Role> = scope
            .scope_mappings
            .iter()
            .filter_map(|id| self.realm.roles.get(id))
            .collect();
        mapped.is_empty()
            || expand(self.realm, mapped)
                .iter()
                .any(|r| self.user_roles.iter().any(|u| u.id == r.id))
    }

    /// `isOfflineTokenRequested`: the realm's `offline_access` scope is among the requested scopes.
    pub fn offline_requested(&self) -> bool {
        self.realm
            .client_scope_by_name("offline_access")
            .is_some_and(|o| self.requested.iter().any(|s| s.id() == o.id))
    }

    /// `loadProtocolMappers` then `getSortedProtocolMappers`: the allowed scopes' distinct mappers (by id) of the
    /// client's protocol, stably sorted by priority.
    pub fn sorted_mappers(&self) -> Vec<&'a ProtocolMapper> {
        let protocol = self.client.protocol.as_deref().unwrap_or("openid-connect");
        let mappers = distinct_by(
            self.allowed
                .iter()
                .flat_map(|s| s.mappers().iter())
                .filter(|m| m.protocol == protocol && priority(&m.mapper).is_some()),
            |m| m.id.clone(),
        );
        let mut sorted = mappers;
        sorted.sort_by_key(|m| priority(&m.mapper).unwrap_or(0));
        sorted
    }

    /// `isDisabledClient` (Keycloak 26.8.0): such a client's roles stay out of the token. A name that is no client's
    /// is not disabled.
    fn is_disabled_client(&self, client_id: &str) -> bool {
        self.realm
            .any_client_by_client_id(client_id)
            .is_some_and(|c| !c.enabled)
    }

    /// `RoleResolveUtil`: realm role names and client role names per client id (`HashSet`s upstream).
    fn resolved_roles(&self) -> (BTreeSet<String>, BTreeMap<String, BTreeSet<String>>) {
        let mut realm_roles = BTreeSet::new();
        let mut clients: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for role in &self.roles {
            match &role.client {
                None => {
                    realm_roles.insert(role.name.clone());
                }
                Some(cid) => {
                    let Some(app) = self.realm.any_client_by_id(cid).filter(|c| c.enabled) else {
                        continue;
                    };
                    clients
                        .entry(app.client_id.clone())
                        .or_default()
                        .insert(role.name.clone());
                }
            }
        }
        (realm_roles, clients)
    }
}

/// `TokenUtil.attachOIDCScope`.
fn attach_oidc_scope(scope: &str) -> String {
    if scope.is_empty() {
        "openid".into()
    } else {
        format!("openid {scope}")
    }
}

/// The priorities of the built-in OIDC mappers keyclaw runs (`ProtocolMapper.getPriority`); `None` for mapper
/// types it does not implement, which are left out as an unknown provider would be.
fn priority(mapper: &str) -> Option<i32> {
    Some(match mapper {
        "oidc-sub-mapper" => -10,
        "oidc-role-name-mapper" => 10,
        "oidc-hardcoded-role-mapper" => 20,
        "oidc-audience-resolve-mapper" => 30,
        "oidc-usermodel-realm-role-mapper" | "oidc-usermodel-client-role-mapper" => 40,
        "oidc-usermodel-attribute-mapper"
        | "oidc-usermodel-property-mapper"
        | "oidc-full-name-mapper"
        | "oidc-address-mapper"
        | "oidc-allowed-origins-mapper"
        | "oidc-usersessionmodel-note-mapper"
        | "oidc-hardcoded-claim-mapper"
        | "oidc-audience-mapper"
        | "oidc-group-membership-mapper"
        | "oidc-amr-mapper"
        | "oidc-session-state-mapper"
        | "oidc-nonce-backwards-compatible-mapper"
        | "oidc-claims-param-token-mapper"
        | "oidc-claims-param-value-idtoken-mapper"
        | super::pairwise::MAPPER => 0,
        // `OrganizationMembershipMapper.isSupported`: deployed with the `organization` feature.
        ORGANIZATION_MAPPER if crate::realm::features::enabled("organization") => 0,
        // `AcrProtocolMapper.isSupported`: deployed only with `step-up-authentication`.
        "oidc-acr-mapper" if crate::realm::features::enabled("step-up-authentication") => 0,
        // `ProtocolMapperUtils.PRIORITY_SCRIPT_MAPPER`: `DeployedScriptOIDCProtocolMapper`, with the `scripts` feature.
        id if crate::providers::scripts::mapper(id).is_some() => 50,
        _ => return None,
    })
}

/// Which token a mapper runs for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Access,
    Id,
    /// `UserInfoTokenMapper.transformUserInfoToken`.
    UserInfo,
    /// `TokenIntrospectionTokenMapper.transformIntrospectionToken`.
    Introspection,
    /// `OIDCAccessTokenResponseMapper.transformAccessTokenResponse` (`TokenManager.transformAccessTokenResponse`):
    /// the claims join the `AccessTokenResponse` JSON as other claims.
    TokenResponse,
    /// `LogoutTokenMapper.transformLogoutToken` (`DefaultTokenManager.initLogoutToken`): only
    /// `AbstractPairwiseSubMapper` is a logout token mapper.
    Logout,
}

/// The claims of an `IDToken`/`AccessToken` under construction.
#[derive(Default)]
pub struct Claims {
    pub exp: Option<i64>,
    pub iat: Option<i64>,
    pub auth_time: Option<i64>,
    pub jti: Option<String>,
    pub iss: Option<String>,
    pub aud: Vec<String>,
    pub sub: Option<String>,
    pub typ: Option<String>,
    pub azp: Option<String>,
    pub nonce: Option<String>,
    pub sid: Option<String>,
    pub at_hash: Option<String>,
    pub acr: Option<String>,
    pub allowed_origins: Option<Vec<String>>,
    pub realm_access: Option<BTreeSet<String>>,
    pub resource_access: Option<BTreeMap<String, BTreeSet<String>>>,
    /// `cnf.jkt` (`AccessToken.Confirmation.keyThumbprint`): the DPoP key the token is bound to.
    pub cnf_jkt: Option<String>,
    /// `cnf.x5t#S256` (`AccessToken.Confirmation.certThumbprint`): the client certificate the token is bound to.
    pub cnf_x5t: Option<String>,
    pub scope: Option<String>,
    pub other: JMap,
    /// Claims of an `AccessTokenResponse` (`OIDCAttributeMapperHelper.responsePropertySetters`): the reserved
    /// properties are not assignable, every other claim is an other claim.
    pub response: bool,
}

impl Claims {
    fn aud_json(&self) -> Option<String> {
        match self.aud.as_slice() {
            [] => None,
            [one] => Some(crate::json::json_string(one)),
            many => Some(format!(
                "[{}]",
                many.iter()
                    .map(|a| crate::json::json_string(a))
                    .collect::<Vec<_>>()
                    .join(",")
            )),
        }
    }

    fn add_audience(&mut self, aud: &str) {
        if !self.aud.iter().any(|a| a == aud) {
            self.aud.push(aud.to_owned());
        }
    }

    /// Jackson's order for `AccessToken`/`RefreshToken`/`IDToken` (research §5.2).
    pub fn to_json(&self) -> String {
        let roles = |set: &BTreeSet<String>| {
            let names: Vec<String> = set.iter().map(|n| crate::json::json_string(n)).collect();
            format!(r#"{{"roles":[{}]}}"#, names.join(","))
        };
        let mut w = ObjectWriter::new();
        w.num("exp", self.exp)
            .num("iat", self.iat)
            .num("auth_time", self.auth_time)
            .str("jti", self.jti.as_deref())
            .str("iss", self.iss.as_deref());
        if let Some(aud) = self.aud_json() {
            w.raw("aud", &aud);
        }
        w.str("sub", self.sub.as_deref())
            .str("typ", self.typ.as_deref())
            .str("azp", self.azp.as_deref())
            .str("nonce", self.nonce.as_deref())
            .str("sid", self.sid.as_deref())
            .str("at_hash", self.at_hash.as_deref())
            .str("acr", self.acr.as_deref());
        if let Some(origins) = &self.allowed_origins {
            let list: Vec<String> = origins
                .iter()
                .map(|o| crate::json::json_string(o))
                .collect();
            w.raw("allowed-origins", &format!("[{}]", list.join(",")));
        }
        if let Some(r) = &self.realm_access {
            w.raw("realm_access", &roles(r));
        }
        if let Some(ra) = &self.resource_access {
            let entries: Vec<String> = ra
                .iter()
                .map(|(k, v)| format!("{}:{}", crate::json::json_string(k), roles(v)))
                .collect();
            w.raw("resource_access", &format!("{{{}}}", entries.join(",")));
        }
        // `Confirmation`'s field order: `x5t#S256`, then `jkt`.
        match (&self.cnf_x5t, &self.cnf_jkt) {
            (None, None) => {}
            (x5t, jkt) => {
                let mut members = Vec::new();
                if let Some(x5t) = x5t {
                    members.push(format!(r#""x5t#S256":{}"#, crate::json::json_string(x5t)));
                }
                if let Some(jkt) = jkt {
                    members.push(format!(r#""jkt":{}"#, crate::json::json_string(jkt)));
                }
                w.raw("cnf", &format!("{{{}}}", members.join(",")));
            }
        }
        w.str("scope", self.scope.as_deref()).any(&self.other);
        w.finish()
    }
}

/// `JsonUtils.splitClaimPath`: split on dots not escaped by a backslash; a backslash escapes the next character.
pub fn split_claim_path(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    current.push(n);
                }
            }
            '.' => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    out.push(current);
    out
}

/// A raw value before `mapAttributeValue`: a string, a boolean, or a collection.
#[derive(Debug, Clone)]
enum Raw {
    Str(Option<String>),
    List(Vec<Option<String>>),
}

/// A mapper that fails the token request; the exception text `KeycloakErrorHandler` logs, when the mapper has one.
#[derive(Debug)]
pub struct MapperFailure(pub Option<String>);

impl MapperFailure {
    /// The failure as the `String` error the token handlers pass on.
    pub fn text(self) -> String {
        self.0.unwrap_or_else(|| "mapper failure".to_owned())
    }
}

/// `ServicesLogger.multipleValuesForMapper`, the values as Java prints the list.
#[cold]
fn multiple_values(mapper: &ProtocolMapper, items: &[Option<String>]) {
    let values: Vec<&str> = items
        .iter()
        .map(|v| v.as_deref().unwrap_or("null"))
        .collect();
    crate::logging::request_record(
        crate::logging::Level::Warn,
        "org.keycloak.services",
        &format!(
            "KC-SERVICES0046: Multiple values found '[{}]' for protocol mapper '{}' but expected just single value",
            values.join(", "),
            mapper.name
        ),
    );
}

/// `OIDCAttributeMapperHelper.mapAttributeValue` + `convertToType`; `Ok(None)` when no claim results.
fn map_attribute_value(mapper: &ProtocolMapper, raw: Raw) -> Result<Option<JValue>, MapperFailure> {
    let value = match raw {
        Raw::List(items) => {
            if items.is_empty() {
                return Ok(None);
            }
            if mapper.flag("multivalued") {
                let mut out = Vec::new();
                for item in items {
                    out.push(
                        map_attribute_value(mapper, Raw::Str(item))?
                            .unwrap_or(JValue::Json(Value::Null)),
                    );
                }
                return Ok(Some(JValue::List(out)));
            }
            if items.len() > 1 {
                multiple_values(mapper, &items);
            }
            items.into_iter().next().flatten()
        }
        Raw::Str(s) => s,
    };
    let Some(value) = value else { return Ok(None) };
    Ok(Some(match mapper.config("jsonType.label") {
        Some("boolean") => JValue::Json(Value::Bool(value == "true")),
        Some("long") => JValue::Json(Value::from(
            value.parse::<i64>().map_err(|_| MapperFailure(None))?,
        )),
        Some("int") => JValue::Json(Value::from(
            value.parse::<i32>().map_err(|_| MapperFailure(None))?,
        )),
        Some("JSON") => {
            JValue::Json(serde_json::from_str(&value).map_err(|_| MapperFailure(None))?)
        }
        _ => JValue::str(value),
    }))
}

/// `OIDCAttributeMapperHelper.mapClaim` into the token's property setters or otherClaims.
fn map_claim(claims: &mut Claims, mapper: &ProtocolMapper, raw: Raw) -> Result<(), MapperFailure> {
    let Some(value) = map_attribute_value(mapper, raw)? else {
        return Ok(());
    };
    put_claim(claims, mapper, value);
    Ok(())
}

/// The second half of `mapClaim`: the mapped value under the mapper's `claim.name`.
fn put_claim(claims: &mut Claims, mapper: &ProtocolMapper, value: JValue) {
    let Some(name) = mapper.config("claim.name") else {
        return;
    };
    let split = split_claim_path(name);
    if split.is_empty() || (split.len() == 1 && split[0].is_empty() && name.is_empty()) {
        return;
    }
    if claims.response {
        // `responsePropertySetters`: server-assigned properties are non-modifiable (a deeper path through one is
        // refused before the setter runs, with the other text).
        if RESPONSE_PROPERTIES.contains(&split[0].as_str()) {
            if split.len() > 1 {
                crate::logging::request_record(
                    crate::logging::Level::Warn,
                    "org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper",
                    &format!(
                        "Claim '{name}' contains more than one level in a setter. Ignoring the assignment for mapper '{}'.",
                        mapper.name
                    ),
                );
            } else {
                crate::logging::request_record(
                    crate::logging::Level::Warn,
                    "org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper",
                    &format!(
                        "Claim '{name}' is non-modifiable in AccessTokenResponse. Ignoring the assignment for mapper '{}'.",
                        mapper.name
                    ),
                );
            }
            return;
        }
        put_other(&mut claims.other, &split, value, mapper.flag("multivalued"));
        return;
    }
    let text = |v: &JValue| match v {
        JValue::Json(Value::String(s)) => s.clone(),
        JValue::Json(other) => other.to_string(),
        _ => String::new(),
    };
    const SETTERS: [&str; 13] = [
        "sub",
        "azp",
        "acr",
        "auth_time",
        "aud",
        "jti",
        "typ",
        "iat",
        "exp",
        "iss",
        "scope",
        "nonce",
        "session_state",
    ];
    const HELPER: &str = "org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper";
    if SETTERS.contains(&split[0].as_str()) && split.len() > 1 {
        crate::logging::request_record(
            crate::logging::Level::Warn,
            HELPER,
            &format!(
                "Claim '{name}' contains more than one level in a setter. Ignoring the assignment for mapper '{}'.",
                mapper.name
            ),
        );
        return;
    }
    match split[0].as_str() {
        "sub" => claims.sub = Some(text(&value)),
        "azp" => claims.azp = Some(text(&value)),
        "acr" => claims.acr = Some(text(&value)),
        "auth_time" => {
            if let Ok(t) = text(&value).parse() {
                claims.auth_time = Some(t);
            }
        }
        "aud" => {
            claims.aud = match &value {
                JValue::List(items) => items.iter().map(text).collect(),
                v => vec![text(v)],
            }
        }
        "jti" | "typ" | "iat" | "exp" | "iss" | "scope" | "nonce" | "session_state" => {
            crate::logging::request_record(
                crate::logging::Level::Warn,
                HELPER,
                &format!(
                    "Claim '{name}' is non-modifiable in IDToken. Ignoring the assignment for mapper '{}'.",
                    mapper.name
                ),
            );
        }
        _ => put_other(&mut claims.other, &split, value, mapper.flag("multivalued")),
    }
}

/// `OIDCAttributeMapperHelper.responsePropertySetters`: the `AccessTokenResponse` properties a mapper cannot set.
const RESPONSE_PROPERTIES: [&str; 9] = [
    "access_token",
    "token_type",
    "session_state",
    "expires_in",
    "id_token",
    "refresh_token",
    "refresh_expires_in",
    "not-before-policy",
    "scope",
];

fn put_other(map: &mut JMap, path: &[String], value: JValue, multivalued: bool) {
    let (head, rest) = path.split_first().expect("non-empty path");
    if rest.is_empty() {
        if !multivalued {
            map.insert(head.clone(), value);
            return;
        }
        match map.get_mut(head) {
            None => {
                map.insert(head.clone(), value);
            }
            Some(existing) => {
                let mut items = match std::mem::replace(existing, JValue::List(Vec::new())) {
                    JValue::List(items) => items,
                    other => vec![other],
                };
                let incoming = match value {
                    JValue::List(v) => v,
                    other => vec![other],
                };
                for v in incoming {
                    if !items.contains(&v) {
                        items.push(v);
                    }
                }
                *existing = JValue::List(items);
            }
        }
        return;
    }
    if !matches!(map.get(head), Some(JValue::Map(_))) {
        map.insert(head.clone(), JValue::Map(JMap::new()));
    }
    if let Some(JValue::Map(nested)) = map.get_mut(head) {
        put_other(nested, rest, value, multivalued);
    }
}

/// Whether a mapper runs for `target` (`AbstractOIDCProtocolMapper.transform*` and the overrides of the audience and
/// web-origin mappers).
fn included(mapper: &ProtocolMapper, target: Target, lightweight: bool) -> bool {
    // `OIDCAccessTokenResponseMapper` is implemented by the hardcoded claim, user session note and deployed script
    // mappers only; `AbstractOIDCProtocolMapper.transformAccessTokenResponse` needs `access.tokenResponse.claim`
    // (default false).
    if target == Target::TokenResponse {
        let implements = matches!(
            mapper.mapper.as_str(),
            "oidc-hardcoded-claim-mapper" | "oidc-usersessionmodel-note-mapper"
        ) || crate::providers::scripts::mapper(&mapper.mapper).is_some();
        return implements && mapper.flag("access.tokenResponse.claim");
    }
    // `AbstractPairwiseSubMapper` overrides every `transform*` without the include flags.
    if mapper.mapper == super::pairwise::MAPPER {
        return true;
    }
    match mapper.mapper.as_str() {
        // `NonceBackwardsCompatibleMapper` is only an access token mapper, without the include flags.
        "oidc-nonce-backwards-compatible-mapper" => return target == Target::Access,
        // `HardcodedRole` and `RoleNameMapper` override the access token, userinfo and introspection transforms
        // without the include flags. They change the client session context's resolved roles, which the ID token
        // (built after the access token from the same context) sees too, so they run for it as well.
        "oidc-hardcoded-role-mapper" | "oidc-role-name-mapper" => return target != Target::Logout,
        // `AmrProtocolMapper`: an access and ID token mapper only.
        "oidc-amr-mapper" if matches!(target, Target::UserInfo | Target::Introspection) => {
            return false;
        }
        // `ClaimsParameterTokenMapper`: an ID token and userinfo mapper only.
        "oidc-claims-param-token-mapper" if target == Target::Access => return false,
        // `ClaimsParameterWithValueIdTokenMapper`: an ID token mapper only.
        "oidc-claims-param-value-idtoken-mapper" if target != Target::Id => return false,
        _ => {}
    }
    let defaults_true = matches!(
        mapper.mapper.as_str(),
        "oidc-audience-resolve-mapper" | "oidc-allowed-origins-mapper"
    );
    match target {
        Target::Access => {
            if lightweight {
                mapper.flag("lightweight.claim")
            } else if defaults_true {
                mapper
                    .config("access.token.claim")
                    .is_none_or(|v| v == "true")
            } else {
                mapper.flag("access.token.claim")
            }
        }
        Target::Id => {
            // The sub, audience and web-origin mappers are not ID token mappers.
            !matches!(
                mapper.mapper.as_str(),
                "oidc-sub-mapper" | "oidc-audience-resolve-mapper" | "oidc-allowed-origins-mapper"
            ) && mapper.flag("id.token.claim")
        }
        // `OIDCAttributeMapperHelper.includeInUserInfo`: unset follows the ID token flag. The sub, acr, audience and
        // web-origin mappers are not userinfo mappers.
        Target::UserInfo => {
            !matches!(
                mapper.mapper.as_str(),
                "oidc-sub-mapper"
                    | "oidc-acr-mapper"
                    | "oidc-audience-mapper"
                    | "oidc-audience-resolve-mapper"
                    | "oidc-allowed-origins-mapper"
            ) && match mapper.config("userinfo.token.claim") {
                None => mapper.flag("id.token.claim"),
                Some(v) => v == "true",
            }
        }
        // `includeInIntrospection`: unset follows the access token flag, or is true for the audience-resolve and
        // web-origin mappers. The claims-parameter mapper is not an introspection mapper.
        Target::Introspection => {
            mapper.mapper != "oidc-claims-param-token-mapper"
                && match mapper.config("introspection.token.claim") {
                    None => defaults_true || mapper.flag("access.token.claim"),
                    Some(v) => v == "true",
                }
        }
        Target::Logout | Target::TokenResponse => false,
    }
}

/// `WebOriginsUtils.resolveValidWebOrigins`: `+` stands for the origins of the redirect URIs.
fn web_origins(client: &Client) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for o in &client.web_origins {
        if o == "+" {
            for uri in &client.redirect_uris {
                if let Some(origin) = origin_of(uri) {
                    origins.push(origin);
                }
            }
        } else {
            origins.push(o.clone());
        }
    }
    distinct_by(origins, String::clone)
}

fn origin_of(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    if host.is_empty() || host.contains('*') {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// Runs the sorted mappers on `claims` for `target`.
pub fn apply_mappers(
    ctx: &Context<'_>,
    claims: &mut Claims,
    target: Target,
) -> Result<(), MapperFailure> {
    let lightweight = target == Target::Access && ctx.lightweight;
    let user = ctx.user;
    let (mut realm_roles, mut client_roles) = ctx.resolved_roles();
    for mapper in ctx.sorted_mappers() {
        if !included(mapper, target, lightweight) {
            continue;
        }
        match mapper.mapper.as_str() {
            "oidc-sub-mapper" => claims.sub = Some(user.id.clone()),
            // `AbstractPairwiseSubMapper`: the subject, in userinfo an other-claim `sub` (which wins over the subject
            // in `generateUserInfoClaims`).
            super::pairwise::MAPPER => {
                let sub = super::pairwise::subject(mapper, ctx.client, &user.id)
                    .ok_or(MapperFailure(None))?;
                if target == Target::UserInfo {
                    claims.other.insert("sub".into(), JValue::str(sub));
                } else {
                    claims.sub = Some(sub);
                }
            }
            "oidc-usermodel-attribute-mapper" => {
                let Some(name) = mapper.config("user.attribute") else {
                    continue;
                };
                // `Boolean.valueOf(config.get(AGGREGATE_ATTRS))`
                let aggregate = mapper
                    .config("aggregate.attrs")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let values = user.resolve_attribute(name, aggregate);
                if values.is_empty() {
                    continue;
                }
                map_claim(claims, mapper, Raw::List(values))?;
            }
            "oidc-usermodel-property-mapper" => {
                let Some(name) = mapper
                    .config("user.attribute")
                    .filter(|n| !n.trim().is_empty())
                else {
                    continue;
                };
                map_claim(claims, mapper, Raw::Str(user.property(name)))?;
            }
            "oidc-full-name-mapper" => full_name(claims, user),
            "oidc-address-mapper" => {
                let mut address = match claims.other.get("address") {
                    Some(JValue::Map(m)) => m.clone(),
                    _ => JMap::new(),
                };
                for (claim, config_key, default_attr) in [
                    ("street_address", "user.attribute.street", "street"),
                    ("locality", "user.attribute.locality", "locality"),
                    ("region", "user.attribute.region", "region"),
                    ("postal_code", "user.attribute.postal_code", "postal_code"),
                    ("country", "user.attribute.country", "country"),
                    ("formatted", "user.attribute.formatted", "formatted"),
                ] {
                    let attr = mapper.config(config_key).unwrap_or(default_attr);
                    if let Some(v) = user.first_attribute(attr) {
                        address.insert(claim.to_owned(), JValue::str(v));
                    }
                }
                if !address.is_empty() {
                    claims.other.insert("address".into(), JValue::Map(address));
                }
            }
            "oidc-usermodel-realm-role-mapper" => {
                let prefix = mapper
                    .config("usermodel.realmRoleMapping.rolePrefix")
                    .unwrap_or_default();
                let names: Vec<String> = realm_roles.iter().cloned().collect();
                if names.is_empty() {
                    continue;
                }
                set_role_claim(claims, mapper, names, prefix, None, target)?;
            }
            "oidc-usermodel-client-role-mapper" => {
                let prefix = mapper
                    .config("usermodel.clientRoleMapping.rolePrefix")
                    .unwrap_or_default();
                let only = mapper
                    .config("usermodel.clientRoleMapping.clientId")
                    .filter(|c| !c.is_empty());
                for (client_id, set) in client_roles.iter() {
                    if only.is_some_and(|o| o != client_id) {
                        continue;
                    }
                    let names: Vec<String> = set.iter().cloned().collect();
                    if names.is_empty() {
                        continue;
                    }
                    set_role_claim(claims, mapper, names, prefix, Some(client_id), target)?;
                }
            }
            "oidc-audience-resolve-mapper" => {
                for (client_id, set) in client_roles.iter() {
                    if *client_id == ctx.client.client_id || set.is_empty() {
                        continue;
                    }
                    claims.add_audience(client_id);
                }
            }
            // `AudienceProtocolMapper.setClaim`: the included client, else the custom audience.
            "oidc-audience-mapper" => {
                // Keycloak 26.8.0: an included client that is gone or disabled adds nothing.
                let audience = match mapper.config("included.client.audience") {
                    Some(id) => ctx
                        .realm
                        .any_client_by_client_id(id)
                        .is_some_and(|c| c.enabled)
                        .then_some(id),
                    None => mapper.config("included.custom.audience"),
                };
                if let Some(aud) = audience {
                    claims.add_audience(aud);
                }
            }
            "oidc-allowed-origins-mapper" => {
                if !ctx.client.web_origins.is_empty() {
                    claims.allowed_origins = Some(web_origins(ctx.client));
                }
            }
            "oidc-acr-mapper" => claims.acr = Some(acr(ctx)),
            "oidc-usersessionmodel-note-mapper" => {
                let note = mapper
                    .config("user.session.note")
                    .and_then(|n| ctx.user_session_notes.get(n));
                if let Some(value) = note {
                    map_claim(claims, mapper, Raw::Str(Some(value.clone())))?;
                }
            }
            // `HardcodedRole.setClaim`: the role added to the resolved realm roles, or to a client's for
            // `clientId.role`.
            "oidc-hardcoded-role-mapper" => {
                let Some(role) = mapper.config("role") else {
                    continue;
                };
                match parse_role(role) {
                    (Some(app), name) => {
                        if !ctx.is_disabled_client(app) {
                            client_roles
                                .entry(app.to_owned())
                                .or_default()
                                .insert(name.to_owned());
                        }
                    }
                    (None, _) => {
                        realm_roles.insert(role.to_owned());
                    }
                }
            }
            // `RoleNameMapper.setClaim`: a resolved role renamed, or moved to another client's roles.
            "oidc-role-name-mapper" => {
                let (Some(role), Some(new_name)) =
                    (mapper.config("role"), mapper.config("new.role.name"))
                else {
                    continue;
                };
                let removed = match parse_role(role) {
                    (Some(app), name) => client_roles
                        .get_mut(app)
                        .is_some_and(|set| set.remove(name)),
                    (None, name) => realm_roles.remove(name),
                };
                if !removed {
                    continue;
                }
                match parse_role(new_name) {
                    (Some(app), name) => {
                        if !ctx.is_disabled_client(app) {
                            client_roles
                                .entry(app.to_owned())
                                .or_default()
                                .insert(name.to_owned());
                        }
                    }
                    (None, name) => {
                        realm_roles.insert(name.to_owned());
                    }
                }
            }
            "oidc-amr-mapper" => {
                let refs = amr(ctx)?;
                claims.other.insert(
                    "amr".into(),
                    JValue::List(refs.into_iter().map(JValue::str).collect()),
                );
            }
            // `SessionStateMapper`: the user session's id as `session_state`.
            "oidc-session-state-mapper" => {
                if let Some(id) = ctx.session_id.clone().or_else(|| claims.sid.clone()) {
                    claims.other.insert("session_state".into(), JValue::str(id));
                }
            }
            // `NonceBackwardsCompatibleMapper`: the client session context's `nonce` attribute, which the code grant
            // and refresh take from the client session's note.
            "oidc-nonce-backwards-compatible-mapper" => {
                claims.nonce = ctx.client_session_notes.get("nonce").cloned();
            }
            "oidc-claims-param-token-mapper" => claims_parameter_token(ctx, claims)?,
            "oidc-claims-param-value-idtoken-mapper" => {
                claims_parameter_value(ctx, claims, mapper)?
            }
            ORGANIZATION_MAPPER => organization_membership(ctx, claims, mapper)?,
            "oidc-hardcoded-claim-mapper" => {
                if let Some(v) = mapper.config("claim.value") {
                    map_claim(claims, mapper, Raw::Str(Some(v.to_owned())))?;
                }
            }
            // `DeployedScriptOIDCProtocolMapper` (`ScriptBasedOIDCProtocolMapper.setClaim`): the deployed script's
            // value, a failing script (logged) leaves the claim out.
            id if crate::providers::scripts::mapper(id).is_some() => {
                if let Some(raw) = script_claim(id, mapper, ctx)? {
                    map_claim(claims, mapper, raw)?;
                }
            }
            "oidc-group-membership-mapper" => {
                let full = mapper.flag("full.path");
                let names: Vec<Option<String>> = user
                    .groups
                    .iter()
                    .map(|g| Some(if full { g.path.clone() } else { g.name.clone() }))
                    .collect();
                let mut forced = mapper.clone();
                forced.config.insert("multivalued".into(), "true".into());
                map_claim(claims, &forced, Raw::List(names))?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `ScriptBasedOIDCProtocolMapper.evaluateScript`: the deployed script `id` evaluated for the user, as the raw
/// value `OIDCAttributeMapperHelper.mapClaim` takes; `None` for `null` and for a script that fails
/// (`LOGGER.error("Error during execution of ProtocolMapper script", ex)`). A script that does not compile is a
/// `ScriptCompilationException` outside that `try` (`ScriptBasedOIDCProtocolMapper.java:154`): the request fails.
fn script_claim(
    id: &str,
    mapper: &ProtocolMapper,
    ctx: &Context<'_>,
) -> Result<Option<Raw>, MapperFailure> {
    use crate::scripts::{Failure, Value as Js};
    let Some(script) = crate::providers::scripts::mapper(id) else {
        return Ok(None);
    };
    let bindings = crate::scripts::oidc_bindings(ctx.user, ctx.realm);
    let name = format!("token-mapper-script_{}", mapper.name);
    let value = match crate::scripts::eval_named(&name, &script.code, &bindings) {
        Ok(value) => value,
        Err(Failure::Compile(exception)) => return Err(MapperFailure(Some(exception))),
        Err(Failure::Execution(exception)) => {
            crate::logging::request_record(
                crate::logging::Level::Error,
                "org.keycloak.protocol.oidc.mappers.ScriptBasedOIDCProtocolMapper",
                &format!("Error during execution of ProtocolMapper script: {exception}"),
            );
            return Ok(None);
        }
    };
    // Nashorn's `String.valueOf` of a number: an integral value prints without a fraction.
    fn text(value: &Js) -> Option<String> {
        match value {
            Js::Null => None,
            Js::Str(s) => Some(s.clone()),
            Js::Bool(b) => Some(b.to_string()),
            Js::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => Some(format!("{}", *n as i64)),
            Js::Num(n) => Some(n.to_string()),
            Js::Object { class, .. } => Some(format!("[object {class}]")),
            Js::List(_) => None,
        }
    }
    Ok(Some(match &value {
        Js::Null => return Ok(None),
        Js::List(items) => Raw::List(items.iter().map(text).collect()),
        // A mirror is no `Collection`: `JSON` maps it to the object itself, the other types to its string.
        Js::Object { json, .. } if mapper.config("jsonType.label") == Some("JSON") => {
            Raw::Str(Some(json.clone()))
        }
        other => Raw::Str(text(other)),
    }))
}

/// `KeycloakModelUtils.parseRole`: `client.role` split at the last dot, a realm role otherwise.
fn parse_role(role: &str) -> (Option<&str>, &str) {
    match role.rfind('.') {
        Some(i) => (Some(&role[..i]), &role[i + 1..]),
        None => (None, role),
    }
}

/// `FullNameMapper.setClaim`: first and last name, the blank ones left out, as `name`.
fn full_name(claims: &mut Claims, user: &User) {
    let parts: Vec<&str> = [user.first_name.as_deref(), user.last_name.as_deref()]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect();
    if !parts.is_empty() {
        claims
            .other
            .insert("name".into(), JValue::str(parts.join(" ")));
    }
}

/// A mapper model built in code, as `UserAttributeMapper.createClaimMapper` and `HardcodedClaim.create` build them.
fn synthetic_mapper(mapper: &str, config: &[(&str, &str)]) -> ProtocolMapper {
    ProtocolMapper {
        id: String::new(),
        name: String::new(),
        protocol: "openid-connect".into(),
        mapper: mapper.into(),
        config: config
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

/// `AmrProtocolMapper.getAmr`: for each execution of the user session's `authenticators-completed` note (in the
/// note's order), its authenticator config's `default.reference.value` while `default.reference.maxAge` has not
/// passed since it completed.
fn amr(ctx: &Context<'_>) -> Result<Vec<String>, MapperFailure> {
    let note = ctx
        .user_session_notes
        .get("authenticators-completed")
        .map_or("{}", String::as_str);
    // `parseCompletedExecutions` throws on a note that is not a map of integers.
    let parsed: BTreeMap<String, i64> =
        serde_json::from_str(note).map_err(|_| MapperFailure(None))?;
    let mut executions: Vec<(&String, &i64)> = parsed.iter().collect();
    // Jackson reads the note into a `LinkedHashMap`: the note's own order.
    executions.sort_by_key(|(id, _)| note.find(&format!("{}:", crate::json::json_string(id))));
    let now = crate::clock::current_time();
    let mut out = Vec::new();
    for (id, completed) in executions {
        let Some(config) = ctx.inputs.execution_configs.get(id) else {
            continue;
        };
        let max_age = config
            .get("default.reference.maxAge")
            .map_or("0", String::as_str);
        let Ok(max_age) = max_age.parse::<i32>() else {
            continue;
        };
        if completed + i64::from(max_age) < now {
            continue;
        }
        if let Some(reference) = config
            .get("default.reference.value")
            .filter(|r| !r.is_empty())
        {
            out.push(reference.clone());
        }
    }
    Ok(out)
}

/// `ClaimsParameterTokenMapper.setClaim`: the standard claims the `claims` parameter asks for as essential in the ID
/// token (`id_token`) or userinfo (`userinfo`), mapped from the user.
fn claims_parameter_token(ctx: &Context<'_>, claims: &mut Claims) -> Result<(), MapperFailure> {
    let Some(raw) = ctx.client_session_notes.get("claims") else {
        return Ok(());
    };
    let Ok(params) = serde_json::from_str::<Value>(raw) else {
        return Ok(());
    };
    let key = if claims.typ.as_deref() == Some("ID") {
        "id_token"
    } else {
        "userinfo"
    };
    let Some(node) = params.get(key) else {
        return Ok(());
    };
    // `OIDCWellKnownProvider.DEFAULT_CLAIMS_SUPPORTED`, of which these five are acted on.
    for name in [
        "name",
        "given_name",
        "family_name",
        "preferred_username",
        "email",
    ] {
        let essential = node
            .get(name)
            .and_then(|c| c.get("essential"))
            .and_then(Value::as_bool)
            == Some(true);
        if !essential {
            continue;
        }
        let attribute = match name {
            "name" => {
                full_name(claims, ctx.user);
                continue;
            }
            "given_name" => "firstName",
            "family_name" => "lastName",
            "preferred_username" => "username",
            _ => "email",
        };
        let values = ctx.user.resolve_attribute(attribute, false);
        if values.is_empty() {
            continue;
        }
        let model = synthetic_mapper(
            "oidc-usermodel-attribute-mapper",
            &[("claim.name", name), ("jsonType.label", "String")],
        );
        map_claim(claims, &model, Raw::List(values))?;
    }
    Ok(())
}

/// `ClaimsParameterWithValueIdTokenMapper.setClaim`: the value the `claims` parameter gives the mapper's claim in the
/// ID token, when it is essential, as a hardcoded string claim.
fn claims_parameter_value(
    ctx: &Context<'_>,
    claims: &mut Claims,
    mapper: &ProtocolMapper,
) -> Result<(), MapperFailure> {
    if claims.typ.as_deref() != Some("ID") {
        return Ok(());
    }
    let (Some(raw), Some(name)) = (
        ctx.client_session_notes.get("claims"),
        mapper.config("claim.name"),
    ) else {
        return Ok(());
    };
    let Ok(params) = serde_json::from_str::<Value>(raw) else {
        return Ok(());
    };
    // `isPresent` and not `isPresentAsNullClaim`.
    let Some(claim) = params
        .get("id_token")
        .and_then(|n| n.get(name))
        .filter(|c| !c.is_null())
    else {
        return Ok(());
    };
    if claim.get("essential").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let value = match claim.get("value") {
        Some(Value::String(s)) => s.clone(),
        Some(v @ (Value::Number(_) | Value::Bool(_))) => v.to_string(),
        _ => return Ok(()),
    };
    let model = synthetic_mapper(
        "oidc-hardcoded-claim-mapper",
        &[("claim.name", name), ("jsonType.label", "String")],
    );
    map_claim(claims, &model, Raw::Str(Some(value)))
}

/// `OrganizationMembershipMapper.getEffectiveModel`.
pub(crate) fn organization_model(mapper: &ProtocolMapper) -> ProtocolMapper {
    let parse_bool =
        |m: &ProtocolMapper, k: &str| m.config(k).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut model = mapper.clone();
    model
        .config
        .entry("jsonType.label".into())
        .or_insert_with(|| "String".into());
    if !model.flag("multivalued") {
        model
            .config
            .insert("addOrganizationAttributes".into(), "false".into());
        model
            .config
            .insert("addOrganizationId".into(), "false".into());
    }
    if parse_bool(&model, "addOrganizationAttributes") || parse_bool(&model, "addOrganizationId") {
        model.config.insert("jsonType.label".into(), "JSON".into());
    }
    model
        .config
        .entry("claim.name".into())
        .or_insert_with(|| "organization".into());
    // `setDefaultValues`: the first config property with a default (an include flag, `true`) as `multivalued`.
    model
        .config
        .entry("multivalued".into())
        .or_insert_with(|| "true".into());
    model
}

/// `OrganizationScope.resolveClientScope`'s client scope for a scope parameter value (`name` or `name:value`): the
/// client's optional or default scope of that name, when it has an organization membership mapper.
fn organization_scope<'a>(ctx: &Context<'a>, scope: &str) -> Option<&'a ClientScope> {
    if scope.trim().is_empty() {
        return None;
    }
    let base = scope.rsplit_once(':').map_or(scope, |(name, _)| name);
    let found = client_scopes(ctx.realm, ctx.client, false)
        .remove(base)
        .or_else(|| client_scopes(ctx.realm, ctx.client, true).remove(base))?;
    found
        .mappers
        .iter()
        .any(|m| m.mapper == ORGANIZATION_MAPPER)
        .then_some(found)
}

/// `OrganizationScope.parseScopeValue`: `""` for the scope's own name, the value after the last `:` otherwise.
fn organization_scope_value<'s>(ctx: &Context<'_>, scope: &'s str) -> Option<&'s str> {
    if let Some(found) = organization_scope(ctx, scope)
        && found.name == scope
    {
        return Some("");
    }
    scope.rsplit_once(':').map(|(_, value)| value)
}

/// `OrganizationMembershipMapper.resolveFromRequestedScopes`: the organizations the first organization scope among
/// the granted scopes names (`OrganizationScope` `ALL`, `SINGLE` or `ANY`), enabled ones only.
fn organizations_from_scopes<'c>(ctx: &'c Context<'_>) -> Vec<&'c MemberOrganization> {
    let raw = ctx.scope_string(true);
    let scopes: Vec<&str> = parse_scope_parameter(&raw)
        .into_iter()
        .filter(|s| organization_scope(ctx, s).is_some())
        .collect();
    let kind = scopes
        .iter()
        .find_map(|s| match organization_scope_value(ctx, s) {
            Some("*") => Some("*"),
            Some(v) if !v.trim().is_empty() => Some("single"),
            Some("") => Some(""),
            _ => None,
        });
    let orgs = &ctx.inputs.organizations;
    let resolved: Vec<&MemberOrganization> = match kind {
        None => return Vec::new(),
        Some("*") => orgs.iter().collect(),
        // `SINGLE`: the first scope whose value is an organization's alias, if the user is a member.
        Some("single") => scopes
            .iter()
            .filter_map(|s| organization_scope_value(ctx, s))
            .find_map(|alias| orgs.iter().find(|o| o.alias == alias))
            .into_iter()
            .collect(),
        // `ANY`: the user's one organization (more need the client session's `kc.org`, which is not set here).
        _ if orgs.len() == 1 => orgs.iter().collect(),
        _ => Vec::new(),
    };
    resolved.into_iter().filter(|o| o.enabled).collect()
}

/// `OrganizationMembershipMapper.setClaim`.
fn organization_membership(
    ctx: &Context<'_>,
    claims: &mut Claims,
    mapper: &ProtocolMapper,
) -> Result<(), MapperFailure> {
    let organizations: Vec<&MemberOrganization> = match ctx.client_session_notes.get("kc.org") {
        Some(id) => ctx
            .inputs
            .organizations
            .iter()
            .filter(|o| o.id == *id)
            .collect(),
        None => organizations_from_scopes(ctx),
    };
    let model = organization_model(mapper);
    let Some(first) = organizations.first() else {
        return Ok(());
    };
    if !model.flag("multivalued") {
        return map_claim(claims, &model, Raw::Str(Some(first.alias.clone())));
    }
    let attributes = model
        .config("addOrganizationAttributes")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let with_id = model
        .config("addOrganizationId")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    // A `HashMap` upstream (order not contract).
    let mut value = serde_json::Map::new();
    for o in organizations.iter().filter(|o| o.enabled) {
        let mut entry = serde_json::Map::new();
        if attributes {
            for (k, vs) in &o.attributes {
                entry.insert(k.clone(), Value::from(vs.clone()));
            }
        }
        if with_id {
            entry.insert("id".into(), Value::from(o.id.clone()));
        }
        value.insert(o.alias.clone(), Value::Object(entry));
    }
    if value.is_empty() {
        return Ok(());
    }
    if model.config("jsonType.label") == Some("JSON") {
        put_claim(claims, &model, JValue::Json(Value::Object(value)));
        return Ok(());
    }
    map_claim(
        claims,
        &model,
        Raw::List(value.keys().cloned().map(Some).collect()),
    )
}

/// `AcrProtocolMapper.getAcr` from the client session's notes (a context without them, as a password grant's before
/// its session exists: no level, not SSO).
fn acr(ctx: &Context<'_>) -> String {
    super::acr::of_client_session(&ctx.client_session_notes, ctx.client, ctx.realm)
}

/// `AbstractUserRoleMappingMapper.setClaim`/`mapClaim`, with the access token's `realm_access`/`resource_access`
/// special case.
fn set_role_claim(
    claims: &mut Claims,
    mapper: &ProtocolMapper,
    names: Vec<String>,
    prefix: &str,
    client_id: Option<&str>,
    target: Target,
) -> Result<(), MapperFailure> {
    let names: Vec<String> = if prefix.is_empty() {
        names
    } else {
        distinct_by(names.iter().map(|n| format!("{prefix}{n}")), String::clone)
    };
    let value = map_attribute_value(mapper, Raw::List(names.into_iter().map(Some).collect()))?;
    let Some(value) = value else { return Ok(()) };
    let Some(mut claim) = mapper.config("claim.name").map(str::to_owned) else {
        return Ok(());
    };
    if let Some(cid) = client_id {
        claim = claim.replace(
            "${client_id}",
            &cid.replace('\\', "\\\\").replace('.', "\\."),
        );
    }
    let split = split_claim_path(&claim);
    if target != Target::Id
        && let JValue::List(items) = &value
    {
        let names: Vec<String> = items
            .iter()
            .map(|v| match v {
                JValue::Json(Value::String(s)) => s.clone(),
                other => {
                    let mut s = String::new();
                    other.write(&mut s);
                    s
                }
            })
            .collect();
        if split.len() == 2 && split[0] == "realm_access" && split[1] == "roles" {
            claims
                .realm_access
                .get_or_insert_with(BTreeSet::new)
                .extend(names);
            return Ok(());
        }
        if split.len() == 3 && split[0] == "resource_access" && split[2] == "roles" {
            let ra = claims.resource_access.get_or_insert_with(BTreeMap::new);
            ra.entry(split[1].clone()).or_default().extend(names);
            return Ok(());
        }
    }
    // Other paths go to otherClaims; an existing collection is added to.
    let mut map = &mut claims.other;
    for (i, component) in split.iter().enumerate() {
        if i == split.len() - 1 {
            match (map.get_mut(component), &value) {
                (Some(JValue::List(existing)), JValue::List(add)) => {
                    existing.extend(add.iter().cloned());
                }
                _ => {
                    map.insert(component.clone(), value.clone());
                }
            }
        } else {
            if !matches!(map.get(component), Some(JValue::Map(_))) {
                map.insert(component.clone(), JValue::Map(JMap::new()));
            }
            map = match map.get_mut(component) {
                Some(JValue::Map(m)) => m,
                _ => unreachable!(),
            };
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parameters_split_as_java_does() {
        assert_eq!(java_split_space("openid  email "), ["openid", "", "email"]);
        assert_eq!(java_split_space(" profile"), ["", "profile"]);
        // No separator match returns the input itself, empty or not; all-separator input is all trailing empties.
        assert_eq!(java_split_space(""), [""]);
        assert_eq!(java_split_space(" "), Vec::<&str>::new());
        assert_eq!(java_split_space("   "), Vec::<&str>::new());
        assert_eq!(java_split_space("a"), ["a"]);
        assert_eq!(java_split_space("a  b"), ["a", "", "b"]);
        assert_eq!(parse_scope_parameter(""), [""]);
        assert_eq!(
            parse_scope_parameter("openid email openid"),
            ["openid", "email"]
        );
        assert!(is_oidc_request(Some("email openid")));
        assert!(!is_oidc_request(Some("openidx")));
        assert_eq!(attach_oidc_scope(""), "openid");
    }

    /// The oracle's hardcoded-claim check (research §5.7): `a.b\.c` nests as `{"a":{"b.c":..}}`.
    #[test]
    fn claim_paths_split_on_unescaped_dots() {
        assert_eq!(split_claim_path(r"a.b\.c"), ["a", "b.c"]);
        assert_eq!(
            split_claim_path("resource_access.${client_id}.roles").len(),
            3
        );
    }

    #[test]
    fn claims_serialise_in_jacksons_order() {
        // Declared properties in Jackson's order; the `@JsonAnyGetter` map in key order (not contract).
        let mut c = Claims {
            exp: Some(2),
            iat: Some(1),
            jti: Some("j".into()),
            iss: Some("i".into()),
            aud: vec!["a".into()],
            typ: Some("Bearer".into()),
            azp: Some("z".into()),
            sid: Some("s".into()),
            acr: Some("1".into()),
            scope: Some("email profile".into()),
            ..Claims::default()
        };
        c.other.insert("tenant".into(), JValue::str("t"));
        c.other.insert("email".into(), JValue::str("e"));
        assert_eq!(
            c.to_json(),
            r#"{"exp":2,"iat":1,"jti":"j","iss":"i","aud":"a","typ":"Bearer","azp":"z","sid":"s","acr":"1","scope":"email profile","email":"e","tenant":"t"}"#
        );
        c.add_audience("b");
        assert!(c.to_json().contains(r#""aud":["a","b"]"#));
    }

    #[test]
    fn web_origins_expand_plus_from_redirect_uris() {
        assert_eq!(
            origin_of("https://app.example:8443/cb?x"),
            Some("https://app.example:8443".into())
        );
        assert_eq!(origin_of("/relative"), None);
    }
}
