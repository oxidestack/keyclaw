//! The browser flow's `organization` authenticator (`OrganizationAuthenticator`,
//! `organization/authentication/authenticators/browser/OrganizationAuthenticator.java`): identity-first login. With
//! organizations enabled and present it asks for the username alone (`login-username.ftl`), resolves the user's
//! organization (`Organizations.resolveOrganization`: the auth session's `kc.org` note, membership, the email domain),
//! redirects to the organization's broker for an email-matching domain, shows the domain-match error to an unknown
//! user of an organization's domain, and otherwise is attempted with the username remembered (`ATTEMPTED_USERNAME`,
//! `USERNAME_HIDDEN`) so the password form asks for the password only.
//!
//! The authenticator's decisions are computed on copies of the tab ([`Tab`]); the caller commits them only when the
//! flow's walk reaches the execution.

use serde_json::{Value, json};

use super::auth_session::AuthSession;
use super::login_actions::required_actions::TabState;
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;
use crate::store;
use crate::theme::login_forms::IdentityProviderView;
use crate::users::User;

/// `OrganizationModel.ORGANIZATION_ATTRIBUTE`: the auth note (and client note) naming the organization.
pub const ORGANIZATION_ATTRIBUTE: &str = "kc.org";
/// `AbstractUsernameFormAuthenticator.USERNAME_HIDDEN`.
pub const USERNAME_HIDDEN: &str = "USERNAME_HIDDEN";
/// `OrganizationModel.ORGANIZATION_DOMAIN_ATTRIBUTE`.
const DOMAIN_ATTRIBUTE: &str = "kc.org.domain";
/// `IdentityProviderRedirectMode.EMAIL_MATCH`.
const EMAIL_MATCH: &str = "kc.org.broker.redirect.mode.email-matches";
/// `OrganizationDomainModel.ANY_DOMAIN`.
const ANY_DOMAIN: &str = "ANY";
/// `OrganizationAuthenticatorFactory.REQUIRES_USER_MEMBERSHIP`.
pub const REQUIRES_USER_MEMBERSHIP: &str = "requiresUserMembership";

/// An organization (`OrganizationModel`) of the realm.
#[derive(Clone, Debug)]
pub struct Org {
    pub id: String,
    pub alias: String,
    pub name: String,
    /// `OrganizationAdapter.isEnabled`: the organization's flag (organizations are enabled in the realm here).
    pub enabled: bool,
    pub group_id: String,
}

fn truthy(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "t" | "1")))
}

/// `realm.isOrganizationsEnabled()`.
pub fn enabled(realm: &Realm) -> bool {
    realm
        .attribute("organizationsEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// The realm's organizations.
pub async fn all(realm: &Realm) -> Result<Vec<Org>, String> {
    let rows = store::backend()
        .select("org", &[("realm_id", json!(realm.id))])
        .await?;
    Ok(rows
        .iter()
        .map(|o| Org {
            id: o.str("id").to_owned(),
            alias: o.str("alias").to_owned(),
            name: o.str("name").to_owned(),
            enabled: truthy(o.value("enabled")),
            group_id: o.str("group_id").to_owned(),
        })
        .collect())
}

/// `Organizations.isEnabledAndOrganizationsPresent`.
pub async fn enabled_and_present(realm: &Realm) -> Result<bool, String> {
    Ok(enabled(realm) && !crate::stack::debug_boxed(|| all(realm)).await?.is_empty())
}

/// `OrganizationModel.getDomains` names.
async fn domains(org: &Org) -> Result<Vec<String>, String> {
    let rows = store::backend()
        .select("org_domain", &[("org_id", json!(org.id))])
        .await?;
    Ok(rows.iter().map(|d| d.str("name").to_owned()).collect())
}

/// The user's memberships of organization groups: (group id, `MANAGED`).
async fn memberships(user_id: &str) -> Result<Vec<(String, bool)>, String> {
    let rows = store::backend()
        .select("user_group_membership", &[("user_id", json!(user_id))])
        .await?;
    Ok(rows
        .iter()
        .map(|m| {
            (
                m.str("group_id").to_owned(),
                m.opt("membership_type") == Some("MANAGED"),
            )
        })
        .collect())
}

/// `OrganizationProvider.getByMember`, each with `isManaged`.
async fn by_member(realm: &Realm, user: &User) -> Result<Vec<(Org, bool)>, String> {
    let orgs = crate::stack::debug_boxed(|| all(realm)).await?;
    let mut out = Vec::new();
    for (group, managed) in crate::stack::debug_boxed(|| memberships(&user.id)).await? {
        if let Some(org) = orgs.iter().find(|o| o.group_id == group) {
            out.push((org.clone(), managed));
        }
    }
    Ok(out)
}

/// `OrganizationModel.isMember`.
pub async fn is_member(org: &Org, user: &User) -> Result<bool, String> {
    Ok(crate::stack::debug_boxed(|| memberships(&user.id))
        .await?
        .iter()
        .any(|(g, _)| *g == org.group_id))
}

/// `OrganizationProvider.getByDomainName`: the domain lower-cased.
async fn by_domain(realm: &Realm, domain: &str) -> Result<Option<Org>, String> {
    let domain = domain.to_lowercase();
    for org in crate::stack::debug_boxed(|| all(realm)).await? {
        if crate::stack::debug_boxed(|| domains(&org))
            .await?
            .iter()
            .any(|d| *d == domain)
        {
            return Ok(Some(org));
        }
    }
    Ok(None)
}

/// `OrganizationProvider.getById`.
pub async fn by_id(realm: &Realm, id: &str) -> Result<Option<Org>, String> {
    Ok(crate::stack::debug_boxed(|| all(realm))
        .await?
        .into_iter()
        .find(|o| o.id == id))
}

/// `OrganizationProvider.getByAlias`.
pub async fn by_alias(realm: &Realm, alias: &str) -> Result<Option<Org>, String> {
    Ok(crate::stack::debug_boxed(|| all(realm))
        .await?
        .into_iter()
        .find(|o| o.alias == alias))
}

/// The organization of a first broker login (`LoginActionsService.configureOrganization`): the one the provider
/// belongs to, which `Organizations.resolveOrganization` then returns as the context's current organization.
pub async fn of_broker(realm: &Realm, idp: &IdentityProvider) -> Result<Option<Org>, String> {
    match idp.organization_id.as_deref() {
        Some(id) if enabled(realm) => crate::stack::debug_boxed(|| by_id(realm, id)).await,
        _ => Ok(None),
    }
}

/// `IdpAddOrganizationMemberAuthenticator.configuredFor`, past the organization's resolution: organizations are
/// enabled and present, the organization is enabled and has a broker.
pub async fn broker_flow_configured(realm: &Realm, org: Option<&Org>) -> Result<bool, String> {
    Ok(
        crate::stack::debug_boxed(|| enabled_and_present(realm)).await?
            && org.is_some_and(|o| o.enabled && !brokers(realm, o).is_empty()),
    )
}

/// `OrganizationProvider.addManagedMember`: the user joins the organization's group as a `MANAGED` member; `false`
/// when it is a member already.
pub async fn add_managed_member(org: &Org, user: &User) -> Result<bool, String> {
    if crate::stack::debug_boxed(|| is_member(org, user)).await? {
        return Ok(false);
    }
    store::backend()
        .execute(&[store::Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(org.group_id)),
                ("user_id", json!(user.id)),
                ("membership_type", json!("MANAGED")),
            ],
        }])
        .await?;
    Ok(true)
}

/// `Organizations.isReadOnlyOrganizationMember` (`UserStorageManager.isReadOnlyOrganizationMember`): a managed member
/// of a disabled organization, or of any organization while the realm's organizations are off.
pub async fn read_only_member(realm: &Realm, user: &User) -> Result<bool, String> {
    if crate::stack::debug_boxed(|| all(realm)).await?.is_empty() {
        return Ok(false);
    }
    let on = enabled(realm);
    Ok(crate::stack::debug_boxed(|| by_member(realm, user))
        .await?
        .iter()
        .any(|(org, managed)| *managed && (!on || !org.enabled)))
}

/// `OrganizationModel.getIdentityProviders`.
fn brokers<'r>(realm: &'r Realm, org: &Org) -> Vec<&'r IdentityProvider> {
    realm
        .identity_providers
        .iter()
        .filter(|idp| idp.organization_id.as_deref() == Some(org.id.as_str()))
        .collect()
}

/// `Organizations.getEmailDomain`: what follows the first `@`.
pub fn email_domain(email: Option<&str>) -> Option<&str> {
    email?.split_once('@').map(|(_, d)| d)
}

/// `matchesOrganizationDomain`.
async fn matches_domain(org: &Org, user: &User, domain: Option<&str>) -> Result<bool, String> {
    let Some(domain) = domain.or_else(|| email_domain(user.email.as_deref())) else {
        return Ok(false);
    };
    Ok(crate::stack::debug_boxed(|| domains(org))
        .await?
        .iter()
        .any(|d| d == domain))
}

/// `resolveUserOrganization`: the first organization managing the user, else the last whose domain matches.
async fn resolve_user_organization(
    orgs: &[(Org, bool)],
    user: Option<&User>,
    domain: Option<&str>,
) -> Result<Option<Org>, String> {
    let mut by_domain = None;
    for (org, managed) in orgs {
        if *managed {
            return Ok(Some(org.clone()));
        }
        if let Some(user) = user
            && crate::stack::debug_boxed(|| matches_domain(org, user, domain)).await?
        {
            by_domain = Some(org.clone());
        }
    }
    Ok(by_domain)
}

/// What the authenticator reads and changes of the authentication session: the tab (client notes, the
/// `ATTEMPTED_USERNAME` note) and its state (the user, the auth notes).
#[derive(Clone)]
pub struct Tab {
    pub tab: AuthSession,
    pub state: TabState,
}

/// `OrganizationScope` of the authentication session's requested scopes (`valueOfScope`).
#[derive(Clone, Debug, PartialEq)]
enum Scope {
    /// `organization:*`.
    All,
    /// `organization:<alias>`: the requested values, in order.
    Single(Vec<String>),
    /// `organization`.
    Any,
}

/// `OrganizationScope.resolveClientScope`: the client's default or optional scope named by `scope` (`name` or
/// `name:value`) when it has an organization membership mapper; its name.
fn organization_client_scope(
    realm: &Realm,
    client: &crate::realm::model::Client,
    scope: &str,
) -> Option<String> {
    if scope.trim().is_empty() {
        return None;
    }
    let base = scope.rsplit_once(':').map_or(scope, |(name, _)| name);
    let found = super::tokens::client_scopes(realm, client, false)
        .remove(base)
        .or_else(|| super::tokens::client_scopes(realm, client, true).remove(base))?;
    found
        .mappers
        .iter()
        .any(|m| m.mapper == "oidc-organization-membership-mapper")
        .then(|| found.name.clone())
}

/// The aliases of the realm's enabled organizations (none with organizations disabled).
pub async fn enabled_aliases(realm: &Realm) -> Result<Vec<String>, String> {
    if !enabled(realm) {
        return Ok(Vec::new());
    }
    Ok(crate::stack::debug_boxed(|| all(realm))
        .await?
        .into_iter()
        .filter(|o| o.enabled)
        .map(|o| o.alias)
        .collect())
}

/// `OrganizationScope.toClientScope` without a user: `organization:*` is valid, `organization:<alias>` when an
/// enabled organization has that alias (`aliases`).
pub fn valid_dynamic_scope(
    realm: &Realm,
    client: &crate::realm::model::Client,
    scope: &str,
    aliases: &[String],
) -> bool {
    let Some(name) = organization_client_scope(realm, client, scope) else {
        return false;
    };
    match scope.rsplit_once(':') {
        _ if name == scope => true,
        Some((_, "*")) => true,
        Some((_, value)) => aliases.iter().any(|a| a == value),
        None => false,
    }
}

/// `TokenManager.isValidScope` of the token endpoint's grants (`OAuth2GrantTypeBase.getRequestedScope`, no user): the
/// scope parameter against the client's scopes, with the organization scopes' `organization:<value>` accepted as at
/// the authorization endpoint.
pub async fn is_valid_scope(
    realm: &Realm,
    client: &crate::realm::model::Client,
    scope: Option<&str>,
) -> Result<bool, String> {
    let aliases = crate::stack::debug_boxed(|| enabled_aliases(realm)).await?;
    let dynamic = |s: &str| valid_dynamic_scope(realm, client, s, &aliases);
    Ok(super::tokens::is_valid_scope_with(
        realm, client, scope, &dynamic,
    ))
}

/// `OrganizationBean` of the login page of `tab` for `user` (`FreeMarkerLoginFormsProvider.prepareBaseAttributes`):
/// the organization `Organizations.resolveOrganization(session, user)` finds, `current` being the one the
/// authenticator already put in the context.
pub async fn login_view(
    realm: &Realm,
    tab: &Tab,
    current: Option<&str>,
    user: Option<&User>,
) -> Result<Option<crate::theme::login_forms::OrganizationView>, String> {
    if !enabled(realm) {
        return Ok(None);
    }
    let current = match current {
        Some(id) => crate::stack::debug_boxed(|| by_id(realm, id)).await?,
        None => None,
    };
    let Some(org) = crate::stack::debug_boxed(|| {
        resolve_organization(realm, tab, current.as_ref(), user, None)
    })
    .await?
    else {
        return Ok(None);
    };
    let member = match user {
        Some(user) => crate::stack::debug_boxed(|| is_member(&org, user)).await?,
        None => false,
    };
    let mut attributes: Vec<(String, Vec<String>)> = Vec::new();
    for r in store::backend()
        .select("group_attribute", &[("group_id", json!(org.group_id))])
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
    Ok(Some(crate::theme::login_forms::OrganizationView {
        name: org.name.clone(),
        alias: org.alias.clone(),
        domains: crate::stack::debug_boxed(|| domains(&org)).await?,
        attributes,
        member,
    }))
}

/// `OrganizationScope`'s three kinds: `*` (every organization of the user), `<alias>` (that organization) and the bare
/// scope name (the user's single organization).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    All,
    Single,
    Any,
}

/// `OrganizationScope.parseScopeValue`: `""` for the scope's own name, the value after the last `:` otherwise.
fn scope_value(realm: &Realm, client: &crate::realm::model::Client, scope: &str) -> Option<String> {
    let name = organization_client_scope(realm, client, scope)?;
    if name == scope {
        return Some(String::new());
    }
    scope.rsplit_once(':').map(|(_, v)| v.to_owned())
}

/// `OrganizationScope.valueOfScope(session, raw)`: the kind of the first organization scope in `raw`.
pub(crate) fn kind_of(
    realm: &Realm,
    client: &crate::realm::model::Client,
    raw: &str,
) -> Option<Kind> {
    super::tokens::parse_scope_parameter(raw)
        .into_iter()
        .filter_map(|s| scope_value(realm, client, s))
        .find_map(|v| {
            if v == "*" {
                Some(Kind::All)
            } else if !v.trim().is_empty() {
                Some(Kind::Single)
            } else if v.is_empty() {
                Some(Kind::Any)
            } else {
                None
            }
        })
}

/// `OrganizationScope.resolveOrganizations(user, scopes, session)` of `kind` over the user's `member` organizations
/// (enabled ones only): `All` every one, `Single` the one the first alias of `scopes` names, `Any` the single one
/// (or the one the client session's `kc.org` note names).
pub(crate) fn resolve<'m>(
    realm: &Realm,
    client: &crate::realm::model::Client,
    kind: Kind,
    scopes: &str,
    member: &'m [super::tokens::MemberOrganization],
    selected: Option<&str>,
) -> Vec<&'m super::tokens::MemberOrganization> {
    let enabled = member.iter().filter(|o| o.enabled);
    match kind {
        Kind::All => enabled.collect(),
        Kind::Single => {
            let aliases: Vec<String> = super::tokens::parse_scope_parameter(scopes)
                .into_iter()
                .filter_map(|s| scope_value(realm, client, s))
                .collect();
            aliases
                .iter()
                .find_map(|a| enabled.clone().find(|o| o.alias == *a))
                .into_iter()
                .collect()
        }
        Kind::Any => {
            let all: Vec<_> = enabled.collect();
            if member.len() == 1 {
                return all;
            }
            match selected {
                Some(id) => all.into_iter().filter(|o| o.id == id).collect(),
                None => Vec::new(),
            }
        }
    }
}

/// The realm's client scope `scope` (`name` or `name:value`) names, when it has an organization membership mapper
/// (`OrganizationScope.resolveClientScope`).
pub(crate) fn scope_ref<'a>(
    realm: &'a Realm,
    client: &'a crate::realm::model::Client,
    scope: &str,
) -> Option<&'a crate::realm::ClientScope> {
    if scope.trim().is_empty() {
        return None;
    }
    let base = scope.rsplit_once(':').map_or(scope, |(name, _)| name);
    let found = super::tokens::client_scopes(realm, client, false)
        .remove(base)
        .or_else(|| super::tokens::client_scopes(realm, client, true).remove(base))?;
    found
        .mappers
        .iter()
        .any(|m| m.mapper == "oidc-organization-membership-mapper")
        .then_some(found)
}

/// The scope string a refresh keeps (`TokenManager.transformScopes`): each scope of the old token's scope that is among
/// the requested ones, or that its organization scope's name resolver maps to one of them.
pub(crate) fn transform_refresh_scope(
    realm: &Realm,
    client: &crate::realm::model::Client,
    old: &str,
    requested: &str,
) -> String {
    let requested: Vec<&str> = java_set_order(requested.split(' ').collect());
    old.split(' ')
        .filter_map(|scope| {
            if requested.contains(&scope) {
                return Some(scope.to_owned());
            }
            if !crate::realm::features::enabled("organization") {
                return None;
            }
            let previous = kind_of(realm, client, scope)?;
            requested.iter().find_map(|current| {
                let current_kind = kind_of(realm, client, current);
                match previous {
                    Kind::All => Some(if current_kind.is_none() {
                        scope.to_owned()
                    } else {
                        (*current).to_owned()
                    }),
                    Kind::Single | Kind::Any => {
                        if *current == scope {
                            Some(scope.to_owned())
                        } else if current_kind == Some(Kind::All) {
                            Some(scope.to_owned())
                        } else {
                            None
                        }
                    }
                }
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The iteration order of a `java.util.HashSet<String>` filled with `items` in this order (default capacity,
/// growing at the 0.75 load factor): by bucket, insertion order within one.
fn java_set_order(items: Vec<&str>) -> Vec<&str> {
    let mut distinct: Vec<&str> = Vec::new();
    for i in items {
        if !distinct.contains(&i) {
            distinct.push(i);
        }
    }
    let mut capacity = 16usize;
    while distinct.len() * 4 > capacity * 3 {
        capacity *= 2;
    }
    let bucket = |s: &str| {
        let h = java_compat::lang::string_hash(s) as u32;
        ((h ^ (h >> 16)) as usize) & (capacity - 1)
    };
    distinct.sort_by_key(|s| bucket(s));
    distinct
}

/// `OrganizationScope.valueOfScope(session)`: the first requested organization scope's kind.
fn scope_of(realm: &Realm, tab: &AuthSession) -> Option<Scope> {
    let client = realm.any_client_by_id(&tab.client_uuid)?;
    let raw = tab.note("scope").unwrap_or_default();
    let mut values = Vec::new();
    for s in super::tokens::parse_scope_parameter(raw) {
        let Some(name) = organization_client_scope(realm, client, s) else {
            continue;
        };
        // `parseScopeValue`: `""` for the scope's own name, the value after the last `:` otherwise.
        let value = if name == s {
            Some(String::new())
        } else {
            s.rsplit_once(':').map(|(_, v)| v.to_owned())
        };
        if let Some(v) = value {
            values.push(v);
        }
    }
    let first = values.first()?;
    Some(if first == "*" {
        Scope::All
    } else if !first.trim().is_empty() {
        Scope::Single(values.clone())
    } else {
        Scope::Any
    })
}

/// `OrganizationScope.resolveOrganizations(user, session)`: enabled organizations only.
async fn scope_organizations(
    realm: &Realm,
    scope: &Scope,
    user: Option<&User>,
) -> Result<Vec<Org>, String> {
    let orgs = match scope {
        Scope::All => match user {
            Some(u) => crate::stack::debug_boxed(|| by_member(realm, u))
                .await?
                .into_iter()
                .map(|(o, _)| o)
                .collect(),
            None => Vec::new(),
        },
        Scope::Single(values) => {
            let mut found = None;
            for alias in values {
                if let Some(org) = crate::stack::debug_boxed(|| by_alias(realm, alias)).await? {
                    found = Some(org);
                    break;
                }
            }
            match (found, user) {
                (None, _) => Vec::new(),
                (Some(org), None) => vec![org],
                (Some(org), Some(u)) => {
                    if crate::stack::debug_boxed(|| is_member(&org, u)).await? {
                        vec![org]
                    } else {
                        Vec::new()
                    }
                }
            }
        }
        // Without a client session (`ClientSessionContext`), only a user of one organization resolves.
        Scope::Any => match user {
            Some(u) => {
                let orgs: Vec<Org> = crate::stack::debug_boxed(|| by_member(realm, u))
                    .await?
                    .into_iter()
                    .map(|(o, _)| o)
                    .collect();
                if orgs.len() == 1 { orgs } else { Vec::new() }
            }
            None => Vec::new(),
        },
    };
    Ok(orgs.into_iter().filter(|o| o.enabled).collect())
}

/// `Organizations.resolveOrganization(session, user, domain)` for an authentication session.
pub async fn resolve_organization(
    realm: &Realm,
    tab: &Tab,
    current: Option<&Org>,
    user: Option<&User>,
    domain: Option<&str>,
) -> Result<Option<Org>, String> {
    if !enabled(realm) {
        return Ok(None);
    }
    if let Some(org) = current {
        return Ok(Some(org.clone()));
    }
    if crate::stack::debug_boxed(|| all(realm)).await?.is_empty() {
        return Ok(None);
    }
    let scope = scope_of(realm, &tab.tab);
    let orgs: Vec<Org> = match tab.state.note(ORGANIZATION_ATTRIBUTE) {
        Some(id) => crate::stack::debug_boxed(|| by_id(realm, id))
            .await?
            .into_iter()
            .collect(),
        None => match &scope {
            Some(scope) => {
                crate::stack::debug_boxed(|| scope_organizations(realm, scope, user)).await?
            }
            None => Vec::new(),
        },
    };
    if orgs.len() == 1 {
        let org = orgs.into_iter().next().expect("one organization");
        let Some(user) = user else {
            return Ok(Some(org));
        };
        if crate::stack::debug_boxed(|| is_member(&org, user)).await?
            || crate::stack::debug_boxed(|| matches_domain(&org, user, domain)).await?
        {
            return Ok(Some(org));
        }
        return Ok(None);
    } else if scope.is_some()
        && let Some(user) = user
    {
        let memberships = crate::stack::debug_boxed(|| memberships(&user.id)).await?;
        let flagged: Vec<(Org, bool)> = orgs
            .into_iter()
            .map(|o| {
                let managed = memberships.iter().any(|(g, m)| *g == o.group_id && *m);
                (o, managed)
            })
            .collect();
        return crate::stack::debug_boxed(|| {
            resolve_user_organization(&flagged, Some(user), domain)
        })
        .await;
    }
    let Some(user) = user else {
        return Ok(match domain {
            Some(d) => crate::stack::debug_boxed(|| by_domain(realm, d)).await?,
            None => None,
        });
    };
    let orgs: Vec<(Org, bool)> = crate::stack::debug_boxed(|| by_member(realm, user))
        .await?
        .into_iter()
        .filter(|(o, _)| o.enabled)
        .collect();
    if orgs.len() == 1 {
        return Ok(Some(orgs[0].0.clone()));
    }
    if let Some(org) =
        crate::stack::debug_boxed(|| resolve_user_organization(&orgs, Some(user), domain)).await?
    {
        return Ok(Some(org));
    }
    match domain.or_else(|| email_domain(user.email.as_deref())) {
        Some(d) => crate::stack::debug_boxed(|| by_domain(realm, d)).await,
        None => Ok(None),
    }
}

/// The organization `Organizations.resolveOrganization(session, user)` finds without an authentication session.
async fn resolve_for_user(realm: &Realm, user: &User) -> Result<Option<(Org, bool)>, String> {
    if !enabled(realm) || crate::stack::debug_boxed(|| all(realm)).await?.is_empty() {
        return Ok(None);
    }
    let orgs: Vec<(Org, bool)> = crate::stack::debug_boxed(|| by_member(realm, user))
        .await?
        .into_iter()
        .filter(|(o, _)| o.enabled)
        .collect();
    let found = if orgs.len() == 1 {
        Some(orgs[0].0.clone())
    } else if let Some(org) =
        crate::stack::debug_boxed(|| resolve_user_organization(&orgs, Some(user), None)).await?
    {
        Some(org)
    } else {
        match email_domain(user.email.as_deref()) {
            Some(d) => crate::stack::debug_boxed(|| by_domain(realm, d)).await?,
            None => None,
        }
    };
    Ok(found.map(|o| {
        let managed = orgs.iter().any(|(m, managed)| m.id == o.id && *managed);
        (o, managed)
    }))
}

/// The domains a broker's `kc.org.domain` allows (`ANY` stands for the organization's domains).
async fn broker_domains(org: &Org, brokers: &[&IdentityProvider]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for b in brokers {
        match b.config(DOMAIN_ATTRIBUTE) {
            Some(ANY_DOMAIN) => out.extend(crate::stack::debug_boxed(|| domains(org)).await?),
            Some(d) => out.push(d.to_owned()),
            None => {}
        }
    }
    Ok(out)
}

/// `OrganizationMemberValidator` for a user in a user context (admin API, account): skipped unless the resolved
/// organization has the user as a member; a managed member's email domain must match its home brokers' domains.
pub async fn member_email_check(
    realm: &Realm,
    user: &User,
) -> Result<Option<crate::user_profile::OrganizationMember>, String> {
    let Some((org, managed)) = crate::stack::debug_boxed(|| resolve_for_user(realm, user)).await?
    else {
        return Ok(None);
    };
    if !crate::stack::debug_boxed(|| is_member(&org, user)).await? {
        return Ok(None);
    }
    let mut expected = Vec::new();
    if managed
        && !crate::stack::debug_boxed(|| domains(&org))
            .await?
            .is_empty()
    {
        let aliases = crate::stack::debug_boxed(|| home_brokers(realm, user)).await?;
        let linked: Vec<&IdentityProvider> = brokers(realm, &org)
            .into_iter()
            .filter(|b| {
                b.alias
                    .as_deref()
                    .is_some_and(|a| aliases.iter().any(|x| x == a))
            })
            .collect();
        expected = crate::stack::debug_boxed(|| broker_domains(&org, &linked)).await?;
    }
    Ok(Some(crate::user_profile::OrganizationMember {
        expected_domains: expected,
    }))
}

/// `OrganizationMemberValidator` in `IDP_REVIEW`: the broker being authenticated must belong to the organization;
/// its domain (or the organization's, for `ANY`) is what the email's domain must match.
pub async fn review_email_check(
    realm: &Realm,
    broker: &IdentityProvider,
) -> Result<Option<crate::user_profile::OrganizationMember>, String> {
    let Some(org) = crate::stack::debug_boxed(|| of_broker(realm, broker)).await? else {
        return Ok(None);
    };
    if !crate::stack::debug_boxed(|| domains(&org))
        .await?
        .is_empty()
    {
        let expected = broker_domains(&org, &[broker]).await?;
        return Ok(Some(crate::user_profile::OrganizationMember {
            expected_domains: expected,
        }));
    }
    Ok(Some(Default::default()))
}

/// `resolveHomeBroker`: the brokers of the enabled organizations managing the user that the user is linked to.
async fn home_brokers(realm: &Realm, user: &User) -> Result<Vec<String>, String> {
    let managed: Vec<Org> = crate::stack::debug_boxed(|| by_member(realm, user))
        .await?
        .into_iter()
        .filter(|(o, managed)| o.enabled && *managed)
        .map(|(o, _)| o)
        .collect();
    if managed.is_empty() {
        return Ok(Vec::new());
    }
    let links = store::backend()
        .select("federated_identity", &[("user_id", json!(user.id))])
        .await?;
    let mut out = Vec::new();
    for org in &managed {
        let org_brokers: Vec<&str> = brokers(realm, org)
            .iter()
            .filter_map(|b| b.alias.as_deref())
            .collect();
        for link in links.iter() {
            let alias = link.str("identity_provider");
            if org_brokers.contains(&alias) {
                out.push(alias.to_owned());
            }
        }
    }
    Ok(out)
}

/// The identity-first page an outcome renders (`login-username.ftl`).
#[derive(Debug, Default)]
pub struct IdentityFirst {
    /// `(field, message)`: `global` for a message without field.
    pub error: Option<(String, String)>,
    /// `unknownUserChallenge` with public brokers: the organization's public brokers only, and no registration
    /// link (`OrganizationAwareRealmBean`); otherwise the realm's own brokers.
    pub organization_brokers: Option<String>,
    /// `createLoginForm`'s `login_hint` form data.
    pub login_hint: Option<String>,
}

/// How the authenticator ended.
#[derive(Debug)]
pub enum Outcome {
    /// `context.attempted()`: the flow goes on.
    Attempted,
    /// `context.challenge(login-username.ftl)`.
    IdentityFirst(IdentityFirst),
    /// `IdentityProviderAuthenticator.redirect`: a `303` to the broker, with the login hint.
    Redirect {
        alias: String,
        login_hint: Option<String>,
    },
    /// `context.success()` (an SSO re-authentication in an organization's scope).
    Success,
    /// `context.failure(INVALID_USER)`: a disabled user.
    InvalidUser,
    /// An exception (its `Throwable.toString`) the authenticator did not catch: `handleBrowserException`'s 400 page.
    Thrown(String),
    /// `shouldUserSelectOrganization`: `select-organization.ftl` with the user's organizations (alias, name) and the
    /// username shown.
    SelectOrganization {
        organizations: Vec<(String, String)>,
        username: String,
    },
    /// `isMembershipRequired`: `notMemberOfOrganization` (with the organization's name) or
    /// `notMemberOfAnyOrganization`, a `403` error page without the try-another-way link.
    NotMember {
        organization: Option<Org>,
        username: String,
        /// The user, whose failure brute-force detection counts (`logFailure`).
        user_id: String,
    },
}

/// The authenticator's configuration and the request's inputs.
pub struct Inputs<'a> {
    /// The execution's `requiresUserMembership`.
    pub requires_membership: bool,
    /// The posted `kc.org` (the organization selection page's alias).
    pub selected: Option<&'a str>,
}

/// `OrganizationAuthenticator.authenticate`.
pub async fn authenticate(
    realm: &Realm,
    tab: &mut Tab,
    inputs: &Inputs<'_>,
) -> Result<Outcome, String> {
    if !crate::stack::debug_boxed(|| enabled_and_present(realm)).await? {
        return Ok(Outcome::Attempted);
    }
    let login_hint = tab.tab.note("login_hint").map(str::to_owned);
    let organization =
        crate::stack::debug_boxed(|| resolve_organization(realm, tab, None, None, None)).await?;
    if login_hint.is_none() && organization.is_none() {
        return crate::stack::debug_boxed(|| initial_challenge(realm, tab, None)).await;
    }
    if let Some(org) = &organization {
        tab.state.set_note(ORGANIZATION_ATTRIBUTE, &org.id);
    }
    crate::users::boxed(|| action_with(realm, tab, inputs, login_hint.as_deref())).await
}

/// `OrganizationAuthenticator.action` with the posted `username`.
pub async fn action(
    realm: &Realm,
    tab: &mut Tab,
    inputs: &Inputs<'_>,
    username: Option<&str>,
) -> Result<Outcome, String> {
    if tab.state.user_id.is_none() && username.is_none_or(|u| u.trim().is_empty()) {
        return crate::stack::debug_boxed(|| {
            initial_challenge(
                realm,
                tab,
                Some(("username".to_owned(), "invalidUsernameMessage".to_owned())),
            )
        })
        .await;
    }
    crate::stack::debug_boxed(|| action_with(realm, tab, inputs, username)).await
}

/// `initialChallenge`: the identity-first page without a user; with one, an SSO re-authentication selects an
/// organization or succeeds, another re-authentication (`prompt=login`, `max_age`, a step-up) is attempted.
async fn initial_challenge(
    realm: &Realm,
    tab: &mut Tab,
    error: Option<(String, String)>,
) -> Result<Outcome, String> {
    let Some(id) = tab.state.user_id.clone() else {
        return Ok(Outcome::IdentityFirst(IdentityFirst {
            error,
            organization_brokers: None,
            login_hint: tab.tab.note("login_hint").map(str::to_owned),
        }));
    };
    let user = crate::stack::debug_boxed(|| crate::users::by_id(&id)).await?;
    if is_sso_authentication(tab) {
        if let Some(outcome) =
            crate::stack::debug_boxed(|| select_organization(realm, tab, user.as_ref())).await?
        {
            return Ok(outcome);
        }
        return Ok(Outcome::Success);
    }
    attempted(tab, user.map(|u| u.username).as_deref());
    Ok(Outcome::Attempted)
}

/// `AuthenticatorUtil.isSSOAuthentication`: the cookie authenticator's `SSO_AUTH` auth note (an SSO login in an
/// organization's scope, `CookieAuthenticator.isOrganizationContext`).
fn is_sso_authentication(tab: &Tab) -> bool {
    let user = tab.state.user_id.as_deref().unwrap_or_default();
    super::acr::sso_authentication(tab.state.note(super::acr::SSO_AUTH), user) == Ok(true)
}

/// `CookieAuthenticator.isOrganizationContext`: organizations enabled and present, and an organization scope
/// requested (`OrganizationScope.valueOfScope`).
pub async fn is_organization_context(realm: &Realm, tab: &AuthSession) -> Result<bool, String> {
    Ok(
        crate::stack::debug_boxed(|| enabled_and_present(realm)).await?
            && scope_of(realm, tab).is_some(),
    )
}

/// `shouldUserSelectOrganization`: `organization` requested by a member of several organizations, none selected yet.
async fn select_organization(
    realm: &Realm,
    tab: &mut Tab,
    user: Option<&User>,
) -> Result<Option<Outcome>, String> {
    let Some(user) = user else {
        return Ok(None);
    };
    if scope_of(realm, &tab.tab) != Some(Scope::Any)
        || tab.tab.note(ORGANIZATION_ATTRIBUTE).is_some()
    {
        return Ok(None);
    }
    let orgs = crate::stack::debug_boxed(|| by_member(realm, user)).await?;
    if orgs.len() <= 1 {
        return Ok(None);
    }
    tab.state.remove_note(ORGANIZATION_ATTRIBUTE);
    Ok(Some(Outcome::SelectOrganization {
        organizations: orgs.into_iter().map(|(o, _)| (o.alias, o.name)).collect(),
        username: tab
            .tab
            .attempted_username
            .clone()
            .unwrap_or_else(|| user.username.clone()),
    }))
}

/// `attempted(context, username)`: the username shown (and the username field hidden) by the next form.
fn attempted(tab: &mut Tab, username: Option<&str>) {
    if let Some(username) = username {
        tab.tab.attempted_username = Some(username.to_owned());
        tab.state.set_note(USERNAME_HIDDEN, "true");
    }
}

/// `action(context, username)`.
async fn action_with(
    realm: &Realm,
    tab: &mut Tab,
    inputs: &Inputs<'_>,
    username: Option<&str>,
) -> Result<Outcome, String> {
    // `findUserByNameOrEmail` is not caught here: an `ldap` import's `ModelDuplicateException` ends the flow in
    // `handleBrowserException` (recorded: `ldap_duplicate_other_flows`).
    let user = match crate::users::boxed(|| resolve_user(realm, tab, username)).await {
        Ok(user) => user,
        Err(crate::users::UserError::Duplicate(d)) => return Ok(Outcome::Thrown(d.to_string())),
        Err(crate::users::UserError::Failed(e)) => return Err(e),
    };
    let domain = email_domain(username);
    let organization = match inputs.selected {
        Some(alias) => {
            let org = crate::stack::debug_boxed(|| by_alias(realm, alias)).await?;
            if let Some(org) = &org {
                // The selection is the client session's organization (mappers, tokens).
                tab.tab.set_note(ORGANIZATION_ATTRIBUTE, &org.id);
            }
            org
        }
        None => {
            let org = crate::stack::debug_boxed(|| {
                resolve_organization(realm, tab, None, user.as_ref(), domain)
            })
            .await?;
            if let Some(org) = &org
                && is_sso_authentication(tab)
            {
                // The organization of an SSO re-authentication is the client session's (mappers, tokens).
                tab.tab.set_note(ORGANIZATION_ATTRIBUTE, &org.id);
            }
            org
        }
    };
    let Some(org) = organization else {
        if let Some(outcome) =
            crate::stack::debug_boxed(|| select_organization(realm, tab, user.as_ref())).await?
        {
            return Ok(outcome);
        }
        if let Some(outcome) = crate::stack::debug_boxed(|| {
            membership_required(realm, tab, inputs, None, user.as_ref())
        })
        .await?
        {
            return Ok(outcome);
        }
        tab.state.remove_note(ORGANIZATION_ATTRIBUTE);
        attempted(tab, username);
        return Ok(Outcome::Attempted);
    };
    tab.state.set_note(ORGANIZATION_ATTRIBUTE, &org.id);
    // `session.getContext().setOrganization(organization)` (`OrganizationAuthenticator.java:161`).
    crate::logging::mdc_request_put("org", Some(&org.alias));
    if let Some(outcome) = crate::stack::debug_boxed(|| {
        membership_required(realm, tab, inputs, Some(&org), user.as_ref())
    })
    .await?
    {
        return Ok(outcome);
    }
    if let Some(outcome) = crate::stack::debug_boxed(|| {
        try_redirect_broker(realm, &org, user.as_ref(), username, domain)
    })
    .await?
    {
        return Ok(outcome);
    }
    let Some(user) = user else {
        // `unknownUserChallenge`.
        let public = brokers(realm, &org)
            .iter()
            .any(|b| b.hide_on_login() != Some(true));
        let error = domain.is_some().then(|| {
            (
                "global".to_owned(),
                format!(
                    "Your email domain matches the {} organization but you don't have an account yet.",
                    org.name
                ),
            )
        });
        return Ok(Outcome::IdentityFirst(IdentityFirst {
            error,
            organization_brokers: public.then(|| org.id.clone()),
            login_hint: None,
        }));
    };
    if !user.enabled {
        return Ok(Outcome::InvalidUser);
    }
    if is_sso_authentication(tab) {
        // Re-authenticating in the scope of an organization.
        return Ok(Outcome::Success);
    }
    attempted(tab, username);
    Ok(Outcome::Attempted)
}

/// `resolveUser`: the flow's user, else the user of the username or email (the `kc.org` note cleared).
async fn resolve_user(
    realm: &Realm,
    tab: &mut Tab,
    username: Option<&str>,
) -> Result<Option<User>, crate::users::UserError> {
    if let Some(id) = tab.state.user_id.clone() {
        return Ok(crate::stack::debug_boxed(|| crate::users::by_id(&id)).await?);
    }
    let Some(username) = username else {
        return Ok(None);
    };
    let user = crate::users::boxed(|| super::password::find_user(realm, username))
        .await?
        .ok()
        .flatten();
    tab.state.remove_note(ORGANIZATION_ATTRIBUTE);
    tab.state.user_id = user.as_ref().map(|u| u.id.clone());
    Ok(user)
}

/// `tryRedirectBroker`: a user without credentials goes to its home broker, or to the organization's broker matching
/// the email domain.
async fn try_redirect_broker(
    realm: &Realm,
    org: &Org,
    user: Option<&User>,
    username: Option<&str>,
    domain: Option<&str>,
) -> Result<Option<Outcome>, String> {
    if user.is_some_and(|u| !u.credentials.is_empty()) {
        return Ok(None);
    }
    if let Some(user) = user {
        let home = crate::stack::debug_boxed(|| home_brokers(realm, user)).await?;
        if home.len() == 1 {
            return Ok(Some(Outcome::Redirect {
                alias: home[0].clone(),
                login_hint: user.email.clone(),
            }));
        }
    }
    let Some(domain) = domain.or_else(|| user.and_then(|u| email_domain(u.email.as_deref())))
    else {
        return Ok(None);
    };
    let org_brokers = brokers(realm, org);
    let matching = |b: &&&IdentityProvider| {
        b.config(EMAIL_MATCH)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    };
    let exact = org_brokers.iter().filter(matching).find(|b| {
        b.config(DOMAIN_ATTRIBUTE)
            .is_some_and(|d| d.eq_ignore_ascii_case(domain))
    });
    let found = match exact {
        Some(b) => Some(*b),
        None => {
            let org_domains = crate::stack::debug_boxed(|| domains(org)).await?;
            org_brokers
                .iter()
                .filter(matching)
                .filter(|b| b.config(DOMAIN_ATTRIBUTE) == Some(ANY_DOMAIN))
                .find(|_| org_domains.iter().any(|d| d == domain))
                .copied()
        }
    };
    // `IdentityProviderAuthenticator.redirect`: a broker that is not enabled is attempted.
    Ok(found
        .filter(|b| b.enabled)
        .and_then(|b| b.alias.clone())
        .map(|alias| Outcome::Redirect {
            alias,
            login_hint: username.map(str::to_owned),
        }))
}

/// `isMembershipRequired`.
async fn membership_required(
    realm: &Realm,
    tab: &Tab,
    inputs: &Inputs<'_>,
    org: Option<&Org>,
    user: Option<&User>,
) -> Result<Option<Outcome>, String> {
    let Some(user) = user else {
        return Ok(None);
    };
    if !inputs.requires_membership {
        return Ok(None);
    }
    // Without an organization, the one `organization:<alias>` names.
    let scoped = match (org, scope_of(realm, &tab.tab)) {
        (None, Some(scope @ Scope::Single(_))) => {
            crate::stack::debug_boxed(|| scope_organizations(realm, &scope, None))
                .await?
                .into_iter()
                .next()
        }
        _ => None,
    };
    let org = org.or(scoped.as_ref());
    if let Some(org) = org
        && crate::stack::debug_boxed(|| is_member(org, user)).await?
    {
        return Ok(None);
    }
    Ok(Some(Outcome::NotMember {
        organization: org.cloned(),
        username: user.username.clone(),
        user_id: user.id.clone(),
    }))
}

/// The brokers a login page offers in a realm with organizations enabled (`OrganizationAwareIdentityProviderBean`):
/// the realm's own login brokers, then the public brokers of the organization `org_id`, or of any organization
/// without one; `organization_only`: that organization's public brokers alone.
pub fn login_providers(
    realm: &Realm,
    org_id: Option<&str>,
    organization_only: bool,
) -> Vec<IdentityProviderView> {
    let mut out = if organization_only {
        Vec::new()
    } else {
        super::browser::login_providers(realm)
    };
    out.extend(
        realm
            .identity_providers
            .iter()
            .filter(|idp| idp.enabled)
            .filter(|idp| idp.link_only != Some(true) && idp.hide_on_login() != Some(true))
            .filter(|idp| match (&idp.organization_id, org_id) {
                (Some(o), Some(want)) => o == want,
                (Some(_), None) => true,
                (None, _) => false,
            })
            .filter(|idp| {
                let types = crate::realm::idps::types(&idp.provider_id);
                types.is_empty() || types.contains(&"USER_AUTHENTICATION")
            })
            .filter(|idp| crate::realm::idps::known_provider(&idp.provider_id))
            .map(IdentityProviderView::of),
    );
    out
}

/// `IdentityProviderBean.getLinkedBrokerAliases` and `getFederatedIdentityProviders`: with a user in the flow, the
/// login page offers only the brokers the user is linked to (when it is linked to any, or the realm has no
/// organizations), by the login predicate and, with organizations, the organization-aware one. `None`: no
/// restriction (no user, or a user without links in a realm with organizations).
pub async fn linked_login_providers(
    realm: &Realm,
    user_id: Option<&str>,
    org_id: Option<&str>,
) -> Result<Option<Vec<IdentityProviderView>>, String> {
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    let links = store::backend()
        .select("federated_identity", &[("user_id", json!(user_id))])
        .await?;
    let aliases: Vec<String> = links
        .iter()
        .map(|l| l.str("identity_provider").to_owned())
        .collect();
    let orgs_on = enabled(realm);
    if aliases.is_empty() && orgs_on {
        return Ok(None);
    }
    Ok(Some(
        realm
            .identity_providers
            .iter()
            .filter(|idp| {
                idp.alias
                    .as_deref()
                    .is_some_and(|a| aliases.iter().any(|x| x == a))
            })
            .filter(|idp| idp.enabled)
            .filter(|idp| idp.link_only != Some(true) && idp.hide_on_login() != Some(true))
            .filter(|idp| {
                !orgs_on
                    || match (&idp.organization_id, org_id) {
                        (None, _) => true,
                        (Some(o), Some(want)) => o == want,
                        (Some(_), None) => true,
                    }
            })
            .filter(|idp| {
                let types = crate::realm::idps::types(&idp.provider_id);
                types.is_empty() || types.contains(&"USER_AUTHENTICATION")
            })
            .filter(|idp| crate::realm::idps::known_provider(&idp.provider_id))
            .map(IdentityProviderView::of)
            .collect(),
    ))
}

/// The authenticator's decision at the flow's current request, on copies of the tab: `None` when the flow has no
/// enabled `organization` execution. `username`: the posted username of an action (`None`: `authenticate`).
/// `cookie_user`: the user the cookie authenticator set before it at the authorization endpoint, with whether it is an
/// SSO login (`SSO_AUTH`) rather than a re-authentication.
pub async fn step(
    realm: &Realm,
    flow: &[crate::realm::model::Execution],
    root_id: &str,
    tab: &AuthSession,
    posted: Option<(Option<&str>, Option<&str>)>,
    cookie_user: Option<(&User, bool)>,
) -> Result<Option<super::browser::OrgStep>, String> {
    let Some(e) = super::browser::find_execution(flow, "organization") else {
        return Ok(None);
    };
    let configs = crate::stack::debug_boxed(|| super::browser::execution_configs(realm)).await?;
    let requires_membership = configs
        .get(&e.id)
        .and_then(|c| c.get(REQUIRES_USER_MEMBERSHIP))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut copy = Tab {
        tab: tab.clone(),
        state: super::login_actions::required_actions::state(root_id, &tab.tab_id),
    };
    if let Some((user, sso)) = cookie_user {
        copy.state.user_id = Some(user.id.clone());
        if sso {
            copy.state.set_note(super::acr::SSO_AUTH, &user.id);
        }
    }
    let outcome = match posted {
        None => {
            let inputs = Inputs {
                requires_membership,
                selected: None,
            };
            crate::stack::debug_boxed(|| authenticate(realm, &mut copy, &inputs)).await?
        }
        Some((username, selected)) => {
            let inputs = Inputs {
                requires_membership,
                selected,
            };
            crate::stack::debug_boxed(|| action(realm, &mut copy, &inputs, username)).await?
        }
    };
    Ok(Some(super::browser::OrgStep::new(outcome, copy)))
}

/// Commits the notes and user of a step the walk reached. `next`: the form the flow goes on to; the username/password
/// form with the user set asks for the password only (`UsernamePasswordForm.authenticate`).
pub async fn commit(
    step: &super::browser::OrgStep,
    root_id: &str,
    tab: &mut AuthSession,
    next: Option<super::browser::Form>,
) -> Result<(), String> {
    if !step.reached.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    use super::login_actions::required_actions;
    tab.attempted_username = step.tab.tab.attempted_username.clone();
    match step.tab.tab.note(ORGANIZATION_ATTRIBUTE) {
        Some(id) => tab.set_note(ORGANIZATION_ATTRIBUTE, id),
        None => tab
            .client_notes
            .retain(|(k, _)| k != ORGANIZATION_ATTRIBUTE),
    }
    // The authenticator's user and notes over the tab's state as it is now (the walk saved its step-up notes since).
    let mut state = required_actions::state(root_id, &tab.tab_id);
    state.user_id = step.tab.state.user_id.clone();
    for name in [
        ORGANIZATION_ATTRIBUTE,
        USERNAME_HIDDEN,
        super::acr::SSO_AUTH,
    ] {
        match step.tab.state.note(name) {
            Some(v) => state.set_note(name, v),
            None => state.remove_note(name),
        }
    }
    required_actions::put_state(root_id, &tab.tab_id, state);
    if next == Some(super::browser::Form::UsernamePassword)
        && let Some(id) = &step.tab.state.user_id
        && let Some(user) = crate::stack::debug_boxed(|| crate::users::by_id(id)).await?
    {
        super::browser::set_user_before_password_form(root_id, &tab.tab_id, &user);
    }
    Ok(())
}

/// The answer of a challenging outcome: the identity-first page, the broker redirect or the error page. `form_data`:
/// the posted form (`AuthenticationFlowContext.form()` of a `POST`); `replace_history`: the answer to a form `POST`.
#[allow(clippy::too_many_arguments)]
pub async fn respond(
    request: &crate::http1::Request,
    realm: &Realm,
    client: &crate::realm::model::Client,
    root_id: &str,
    tab: &mut AuthSession,
    outcome: &Outcome,
    form_data: std::collections::BTreeMap<String, String>,
    headers: super::browser::Headers,
    event: &mut super::event::EventBuilder,
    replace_history: bool,
) -> crate::http1::Response {
    use super::browser::{self, Form, FormState};
    match outcome {
        Outcome::IdentityFirst(page) => {
            let mut form_data = form_data;
            if let Some(hint) = &page.login_hint {
                form_data.insert("username".into(), hint.clone());
            }
            let state = FormState {
                error: page.error.clone(),
                form_data,
                replace_history,
                organization_brokers: page.organization_brokers.clone(),
                ..FormState::default()
            };
            event.rollback();
            crate::stack::debug_boxed(|| {
                browser::form_page(
                    request,
                    realm,
                    client,
                    root_id,
                    tab,
                    Form::Organization,
                    state,
                    headers,
                )
            })
            .await
        }
        Outcome::Redirect { alias, login_hint } => {
            event.rollback();
            let location =
                browser::broker_location(request, realm, tab, alias, login_hint.as_deref());
            // A form `POST` gets the HTML security headers.
            headers.redirect_with(realm, 303, &location, replace_history)
        }
        Outcome::InvalidUser => {
            event.error("user_not_found");
            crate::stack::debug_boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    root_id,
                    tab,
                    headers,
                    replace_history,
                    400,
                    "invalidUserMessage",
                    &[],
                )
            })
            .await
        }
        Outcome::Thrown(exception) => {
            crate::stack::debug_boxed(|| {
                browser::thrown_page(
                    request,
                    realm,
                    client,
                    root_id,
                    tab,
                    headers,
                    replace_history,
                    event,
                    exception,
                )
            })
            .await
        }
        Outcome::NotMember {
            organization,
            username,
            user_id,
        } => {
            let (message, detail) = match organization {
                Some(org) => (
                    "notMemberOfOrganization",
                    format!("User {username} not a member of organization {}", org.alias),
                ),
                None => (
                    "notMemberOfAnyOrganization",
                    format!("User {username} not a member of any organization"),
                ),
            };
            // `context.failure` with a challenge: the error page, no event; `logFailure` counts the failure of the
            // flow's user for brute-force detection.
            let _ = detail;
            event.rollback();
            if let Err(e) = crate::stack::debug_boxed(|| {
                crate::admin::attack_detection::failed_login_after(realm, request, user_id, event)
            })
            .await
            {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
            let parameters: Vec<&str> = organization.iter().map(|o| o.name.as_str()).collect();
            crate::stack::debug_boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    root_id,
                    tab,
                    headers,
                    replace_history,
                    403,
                    message,
                    &parameters,
                )
            })
            .await
        }
        Outcome::SelectOrganization {
            organizations,
            username,
        } => {
            let state = FormState {
                replace_history,
                select_organizations: Some(organizations.clone()),
                show_username: true,
                attempted_username: Some(username.clone()),
                ..FormState::default()
            };
            event.rollback();
            crate::stack::debug_boxed(|| {
                browser::form_page(
                    request,
                    realm,
                    client,
                    root_id,
                    tab,
                    Form::Organization,
                    state,
                    headers,
                )
            })
            .await
        }
        Outcome::Attempted | Outcome::Success => {
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    }
}
