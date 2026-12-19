//! The old suite's `OrganizationCacheTest`: its run-on-server lambdas call `OrganizationProvider` and
//! `IdentityProviderStorageProvider` as Keycloak's Infinispan providers wrap the JPA ones
//! (`InfinispanOrganizationProvider`, `InfinispanIdentityProviderStorageProvider`, 26.5.3), and read three kinds of
//! `realms` cache entries straight from `RealmCacheSession.getCache()`:
//!
//! - `<realm>.org.<org>.members.count`, a `CachedCount` put by `getMembersCount`;
//! - `<realm>.<org>.idp.orgId`, an `IdentityProviderListQuery` put by `getByOrganization(org, first, max)`, one id set
//!   per `<first>.<max>` search key (`-1` for null);
//! - `<realm>.idp.login.<FetchMode>`, an `IdentityProviderListQuery` put by `getForLogin(mode, org)`, one id set per
//!   organization id (`""` for null).
//!
//! keyclaw reads organizations and brokers from the store and its realm model, so nothing else needs these
//! entries; this module keeps them only for what the test can see. An entry is put where the Infinispan provider puts
//! it and leaves the cache in two ways:
//!
//! - the invalidations a ported body registers (`registerMemberInvalidation`, `registerOrganizationInvalidation`, the
//!   login keys of an identity provider write) are kept per session and applied when the body ends, as
//!   `RealmCacheSession` applies them at commit, entries put in the same session included;
//! - writes made elsewhere (the admin REST resources) cannot register anything here, so each entry also keeps a
//!   fingerprint of the data its invalidation rules watch, and is gone once that data differs: the organization's
//!   members for a count; the organization's row, domains, attributes and linked brokers for `idp.orgId`; the realm's
//!   login brokers (`LoginFilter.getLoginPredicate`) with their organization links for `idp.login`. Every fingerprint
//!   also names the realm's incarnation (its `<realm>-realm` client in master), since removing a realm drops its
//!   entries (`InRealm`).
//!
//! Boundary: an admin write that leaves the watched data as it was (an identity provider PUT with its current
//! representation, a member added and removed again between two reads) invalidates in Keycloak and not here; so does
//! `clear-realm-cache`. No test of the old or new suite reads an entry across such a write.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use serde_json::{Value as Json, json};

use super::super::lambdas::{self, Stop, sorted_idps, user_authentication};
use super::super::run_on_server::{Answer, Captured, Thrown};
use super::run_on_server::organization_lambdas as lambdas_0612;
use super::run_on_server::{Org, junit4, organization, remove_organization, remove_user};
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;
use crate::store::{self, Write};

/// `IdentityProviderModel.ORGANIZATION_DOMAIN_ATTRIBUTE`.
const DOMAIN_ATTRIBUTE: &str = "kc.org.domain";

/// `CachedCount.toString()` and the other `Object.toString()`s an `assertNull` prints (without the `@hash`).
const CACHED_COUNT: &str = "org.keycloak.models.cache.infinispan.CachedCount";
const LIST_QUERY: &str = "org.keycloak.models.cache.infinispan.idp.IdentityProviderListQuery";
const ORG_ADAPTER: &str = "org.keycloak.models.cache.infinispan.organization.OrganizationAdapter";
const USER_ADAPTER: &str = "org.keycloak.models.cache.infinispan.UserAdapter";

// ---------------------------------------------------------------------------------------------------------------
// The cache entries

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Cached {
    /// `CachedCount.getCount()`.
    Count(i64),
    /// `IdentityProviderListQuery`: search key -> the identity providers' internal ids.
    IdpList(BTreeMap<String, Vec<String>>),
}

impl Cached {
    fn count(&self) -> Option<i64> {
        match self {
            Cached::Count(c) => Some(*c),
            Cached::IdpList(_) => None,
        }
    }

    /// `getIDPs(searchKey)`: `None` for a search key it does not hold.
    fn idps(&self, search_key: &str) -> Option<&[String]> {
        match self {
            Cached::IdpList(m) => m.get(search_key).map(Vec::as_slice),
            Cached::Count(_) => None,
        }
    }
}

/// What an entry's invalidation rules watch.
#[derive(Debug, Clone, PartialEq)]
enum Watch {
    Members { realm_id: String, group_id: String },
    Org { realm_id: String, org_id: String },
    Login { realm_id: String },
}

struct Slot {
    value: Cached,
    watch: Watch,
    fingerprint: String,
}

static CACHE: Mutex<BTreeMap<String, Slot>> = Mutex::new(BTreeMap::new());

fn cache() -> std::sync::MutexGuard<'static, BTreeMap<String, Slot>> {
    CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `InfinispanOrganizationProvider.cacheKeyOrgMemberCount(realm, organization)`.
pub(super) fn members_count_key(realm_id: &str, org_id: &str) -> String {
    format!("{realm_id}.org.{org_id}.members.count")
}

/// `InfinispanIdentityProviderStorageProvider.cacheKeyOrgId(realm, orgId)`.
pub(super) fn org_key(realm_id: &str, org_id: &str) -> String {
    format!("{realm_id}.{org_id}.idp.orgId")
}

/// `InfinispanIdentityProviderStorageProvider.cacheKeyForLogin(realm, fetchMode)`.
pub(super) fn login_key(realm_id: &str, mode: FetchMode) -> String {
    format!("{realm_id}.idp.login.{}", mode.name())
}

/// The realm's incarnation: the id of its `<name>-realm` client in master, new with every realm creation.
fn incarnation(realm_id: &str) -> String {
    let name = crate::realm::realm_by_id(realm_id).map(|r| r.name.clone());
    let master = crate::realm::realm("master");
    match (name, master) {
        (Some(n), Some(m)) => m
            .client_by_client_id(&format!("{n}-realm"))
            .map(|c| c.id.clone())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Sorted JSON texts of a table's rows: a fingerprint of them that ignores the store's row order.
async fn rows_text(table: &str, key: &[(&str, Json)]) -> Result<Vec<String>, String> {
    let rows = store::backend().select(table, key).await?;
    let mut out: Vec<String> = rows
        .0
        .rows
        .iter()
        .map(|r| Json::Array(r.clone()).to_string())
        .collect();
    out.sort();
    Ok(out)
}

/// `LoginFilter.getLoginPredicate()` on a model.
fn login_qualifies(i: &IdentityProvider) -> bool {
    i.enabled && i.link_only != Some(true) && i.hide_on_login() != Some(true)
}

async fn fingerprint(watch: &Watch) -> Result<String, String> {
    let text = match watch {
        Watch::Members { realm_id, group_id } => {
            let members =
                rows_text("user_group_membership", &[("group_id", json!(group_id))]).await?;
            json!([incarnation(realm_id), members]).to_string()
        }
        Watch::Org { realm_id, org_id } => {
            let org = rows_text("org", &[("id", json!(org_id))]).await?;
            let domains = rows_text("org_domain", &[("org_id", json!(org_id))]).await?;
            let group = store::backend()
                .select("org", &[("id", json!(org_id))])
                .await?
                .first()
                .map(|r| r.str("group_id").to_owned())
                .unwrap_or_default();
            let attributes = rows_text("group_attribute", &[("group_id", json!(group))]).await?;
            let mut brokers: Vec<String> = crate::realm::realm_by_id(realm_id)
                .map(|r| {
                    r.identity_providers
                        .iter()
                        .filter(|i| i.organization_id.as_deref() == Some(org_id))
                        .map(|i| format!("{i:?}"))
                        .collect()
                })
                .unwrap_or_default();
            brokers.sort();
            json!([incarnation(realm_id), org, domains, attributes, brokers]).to_string()
        }
        Watch::Login { realm_id } => {
            let mut brokers: Vec<(String, Option<String>)> = crate::realm::realm_by_id(realm_id)
                .map(|r| {
                    r.identity_providers
                        .iter()
                        .filter(|i| login_qualifies(i))
                        .map(|i| (i.internal_id.clone(), i.organization_id.clone()))
                        .collect()
                })
                .unwrap_or_default();
            brokers.sort();
            json!([incarnation(realm_id), brokers]).to_string()
        }
    };
    Ok(text)
}

/// `RealmCacheManager.get(key, type)`: the entry while the data it watches is as it was when it was put.
pub(super) async fn get(key: &str) -> Result<Option<Cached>, String> {
    let Some(watch) = cache().get(key).map(|s| s.watch.clone()) else {
        return Ok(None);
    };
    let now = fingerprint(&watch).await?;
    let mut c = cache();
    match c.get(key) {
        Some(s) if s.fingerprint == now => Ok(Some(s.value.clone())),
        Some(_) => {
            c.remove(key);
            Ok(None)
        }
        None => Ok(None),
    }
}

/// `addRevisioned`: the entry put, its watched data fingerprinted now.
async fn put(key: String, value: Cached, watch: Watch) -> Result<(), String> {
    let fingerprint = fingerprint(&watch).await?;
    cache().insert(
        key,
        Slot {
            value,
            watch,
            fingerprint,
        },
    );
    Ok(())
}

/// One `KeycloakSession`'s `RealmCacheSession.registerInvalidation` keys, applied when the body ends.
#[derive(Default)]
pub(super) struct Session {
    invalid: HashSet<String>,
}

impl Session {
    fn register(&mut self, key: String) {
        self.invalid.insert(key);
    }

    fn is_invalid(&self, key: &str) -> bool {
        self.invalid.contains(key)
    }

    /// The transaction's end: every registered key leaves the cache.
    pub(super) fn commit(self) {
        let mut c = cache();
        for k in &self.invalid {
            c.remove(k);
        }
    }

    /// `registerMemberInvalidation(organization, member)` as far as the `realms` cache goes.
    fn member_invalidation(&mut self, realm: &Realm, org: &Org) {
        self.register(members_count_key(&realm.id, &org.id));
    }

    /// `registerOrganizationInvalidation(organization)`: its broker list, its id and its domains' lookups.
    async fn organization_invalidation(&mut self, realm: &Realm, org: &Org) -> Result<(), String> {
        self.register(org_key(&realm.id, &org.id));
        self.register(org.id.clone());
        for (name, _) in domains(&org.id).await? {
            self.register(format!("{}.org.domain.name.{name}", realm.id));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `OrganizationProvider`

fn org_of(r: &crate::realm::Row<'_>) -> Org {
    Org {
        id: r.str("id").to_owned(),
        realm_id: r.str("realm_id").to_owned(),
        group_id: r.str("group_id").to_owned(),
    }
}

async fn domains(org_id: &str) -> Result<Vec<(String, bool)>, String> {
    let rows = store::backend()
        .select("org_domain", &[("org_id", json!(org_id))])
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.str("name").to_owned(),
                r.get("verified").as_bool().unwrap_or(false),
            )
        })
        .collect())
}

/// `getByDomainName(domain)`: the session realm's organization holding the lower-cased domain.
async fn by_domain(realm: &Realm, domain: &str) -> Result<Option<Org>, Stop> {
    let rows = store::backend()
        .select("org_domain", &[("name", json!(domain.to_lowercase()))])
        .await?;
    for d in rows.iter() {
        let orgs = store::backend()
            .select(
                "org",
                &[
                    ("id", json!(d.str("org_id"))),
                    ("realm_id", json!(realm.id)),
                ],
            )
            .await?;
        if let Some(o) = orgs.first() {
            return Ok(Some(org_of(&o)));
        }
    }
    Ok(None)
}

/// `OrganizationAdapter.setDomains(domains)` (the cache adapter: the organization invalidated, then the JPA one):
/// each name validated, missing ones removed (with any linked broker's domain), the others' `verified` set, new ones
/// added. The names come as `new OrganizationDomainModel(name)` (not verified).
async fn set_domains(
    session: &mut Session,
    realm: &Realm,
    org: &Org,
    names: &[&str],
) -> Result<(), Stop> {
    session.organization_invalidation(realm, org).await?;
    for name in names {
        if name.trim().is_empty()
            || !crate::user_profile::valid_email(&format!("nouser@{name}"), 64)
        {
            return Err(Stop::Server(format!(
                "org.keycloak.models.ModelValidationException: The specified domain is invalid: {name}"
            )));
        }
        if by_domain(realm, name)
            .await?
            .is_some_and(|o| o.id != org.id)
        {
            return Err(Stop::Server(format!(
                "org.keycloak.models.ModelValidationException: Domain {name} is already linked to another organization in realm {}",
                realm.name
            )));
        }
    }
    let current = domains(&org.id).await?;
    let brokers: Vec<IdentityProvider> = crate::realm::realm_by_id(&realm.id)
        .map(|r| {
            r.identity_providers
                .iter()
                .filter(|i| i.organization_id.as_deref() == Some(org.id.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut writes = Vec::new();
    for (name, verified) in &current {
        if names.contains(&name.as_str()) {
            if *verified {
                writes.push(Write::Update {
                    table: "org_domain",
                    key: vec![("org_id", json!(org.id)), ("name", json!(name))],
                    set: vec![("verified", json!(false))],
                });
            }
            continue;
        }
        writes.push(Write::Delete {
            table: "org_domain",
            key: vec![("org_id", json!(org.id)), ("name", json!(name))],
        });
        // `idp.getConfig().remove(ORGANIZATION_DOMAIN_ATTRIBUTE); session.identityProviders().update(idp)`: the
        // broker's own entries, no login change (its availability and link stay), and its organization invalidated.
        for b in brokers
            .iter()
            .filter(|b| b.config(DOMAIN_ATTRIBUTE) == Some(name.as_str()))
        {
            writes.push(Write::Delete {
                table: "identity_provider_config",
                key: vec![
                    ("identity_provider_id", json!(b.internal_id)),
                    ("name", json!(DOMAIN_ATTRIBUTE)),
                ],
            });
            session.register(b.internal_id.clone());
            if let Some(alias) = &b.alias {
                session.register(format!("{}.{alias}.idp.alias", realm.id));
            }
        }
    }
    for name in names
        .iter()
        .filter(|n| !current.iter().any(|(c, _)| c == *n))
    {
        writes.push(Write::Insert {
            table: "org_domain",
            values: vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name)),
                ("verified", json!(false)),
                ("org_id", json!(org.id)),
            ],
        });
    }
    commit(realm, writes).await
}

async fn commit(realm: &Realm, writes: Vec<Write>) -> Result<(), Stop> {
    if writes.is_empty() {
        return Ok(());
    }
    crate::admin::clients::commit(realm, writes, None)
        .await
        .map_err(|r| Stop::Server(format!("organization write failed ({})", r.status)))
}

/// `remove(organization)`: invalidated, then removed as `JpaOrganizationProvider.remove` does; `remove(null)`
/// dereferences it.
async fn remove(session: &mut Session, realm: &Realm, org: Option<&Org>) -> Result<(), Stop> {
    let org = org.ok_or(Thrown::NullPointer)?;
    session.organization_invalidation(realm, org).await?;
    remove_organization(realm, org).await
}

/// The organization's memberships: (user id, membership type).
async fn memberships(org: &Org) -> Result<Vec<(String, String)>, String> {
    let rows = store::backend()
        .select(
            "user_group_membership",
            &[("group_id", json!(org.group_id))],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.str("user_id").to_owned(),
                r.str("membership_type").to_owned(),
            )
        })
        .collect())
}

/// `addMember(organization, user)`: false for another realm's user or a member; else an unmanaged membership.
async fn add_member(
    session: &mut Session,
    realm: &Realm,
    org: Option<&Org>,
    user: Option<&str>,
) -> Result<bool, Stop> {
    // `registerMemberInvalidation` dereferences both before the JPA provider's null checks.
    let (org, user) = (
        org.ok_or(Thrown::NullPointer)?,
        user.ok_or(Thrown::NullPointer)?,
    );
    session.member_invalidation(realm, org);
    if let Some(exists) = lambdas_0612::props_user_exists(&org.realm_id, user).await? {
        // A `user-password-props-arq` user with federated storage:
        // `AbstractUserAdapterFederatedStorage.isMemberOf` and `joinGroup`.
        if !exists || lambdas_0612::federated_member_of(realm, user, &org.group_id).await? {
            return Ok(false);
        }
        lambdas_0612::federated_join(realm, user, &org.group_id).await?;
        return Ok(true);
    }
    let Some(u) = crate::users::by_id_in(&org.realm_id, user).await? else {
        return Ok(false);
    };
    if memberships(org).await?.iter().any(|(m, _)| *m == u.id) {
        return Ok(false);
    }
    store::backend()
        .execute(&[Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(org.group_id)),
                ("user_id", json!(u.id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        }])
        .await?;
    Ok(true)
}

/// `removeMember(organization, member)`: false for no member; a managed member removed as a user, an unmanaged one
/// out of the group.
async fn remove_member(
    session: &mut Session,
    realm: &Realm,
    org: Option<&Org>,
    user: Option<&str>,
) -> Result<bool, Stop> {
    let (org, user) = (
        org.ok_or(Thrown::NullPointer)?,
        user.ok_or(Thrown::NullPointer)?,
    );
    session.member_invalidation(realm, org);
    let Some((_, kind)) = memberships(org).await?.into_iter().find(|(m, _)| m == user) else {
        return Ok(false);
    };
    if kind == "MANAGED" {
        remove_user_in(session, realm, user).await?;
    } else {
        store::backend()
            .execute(&[Write::Delete {
                table: "user_group_membership",
                key: vec![("group_id", json!(org.group_id)), ("user_id", json!(user))],
            }])
            .await?;
    }
    Ok(true)
}

/// `UserProvider.removeUser(realm, user)`: `UserPreRemovedEvent` first, which registers the member invalidation of
/// every organization the user belongs to (`InfinispanOrganizationProviderFactory`).
async fn remove_user_in(session: &mut Session, realm: &Realm, user_id: &str) -> Result<(), Stop> {
    for org_id in by_member(realm, user_id).await? {
        if let Some(org) = organization(realm, &org_id).await? {
            session.member_invalidation(realm, &org);
        }
    }
    remove_user(realm, user_id).await
}

/// `getByMember(member)`: the ids of the session realm's organizations whose group the user is in.
/// A `user-password-props-arq` id reads `FED_USER_GROUP_MEMBERSHIP` (`getGroupsByFederatedMember`).
/// Boundary: Keycloak reads that table for every federated id; a `user-password-map-arq` user keeps the local
/// membership rows `addMember` writes here.
async fn by_member(realm: &Realm, user_id: &str) -> Result<Vec<String>, Stop> {
    let groups: Vec<String> = if lambdas_0612::is_props_id(user_id).await? {
        lambdas_0612::federated_groups(user_id).await?
    } else {
        store::backend()
            .select("user_group_membership", &[("user_id", json!(user_id))])
            .await?
            .iter()
            .map(|g| g.str("group_id").to_owned())
            .collect()
    };
    let mut out = Vec::new();
    for g in &groups {
        let orgs = store::backend()
            .select(
                "org",
                &[("group_id", json!(g)), ("realm_id", json!(realm.id))],
            )
            .await?;
        out.extend(orgs.iter().map(|o| o.str("id").to_owned()));
    }
    Ok(out)
}

/// `OrganizationProvider.getByDomainName(domain)` for another test's lambda.
pub(super) async fn by_domain_name(realm: &Realm, domain: &str) -> Result<Option<Org>, Stop> {
    by_domain(realm, domain).await
}

/// `OrganizationProvider.addMember(organization, user)` in a session of its own, committed.
pub(super) async fn add_member_committed(
    realm: &Realm,
    org: Option<&Org>,
    user: Option<&str>,
) -> Result<bool, Stop> {
    let mut session = Session::default();
    let added = add_member(&mut session, realm, org, user).await;
    session.commit();
    added
}

/// `OrganizationProvider.getByMember(member)`'s organization ids.
pub(super) async fn by_member_ids(realm: &Realm, user_id: &str) -> Result<Vec<String>, Stop> {
    by_member(realm, user_id).await
}

/// `getMemberById(organization, id)`: the realm's user while it is a member.
async fn member_by_id(realm: &Realm, org: Option<&Org>, id: &str) -> Result<Option<String>, Stop> {
    // `cacheKeyMembership(realm, organization, user)` dereferences the organization.
    let org = org.ok_or(Thrown::NullPointer)?;
    match crate::users::by_id_in(&realm.id, id).await? {
        Some(u) if by_member(realm, &u.id).await?.contains(&org.id) => {
            Ok(Some(u.id))
        }
        _ => Ok(None),
    }
}

/// `getMembersCount(organization)`: the cached count unless invalidated in this session, else counted
/// (`getUsersCount(realm, {group})`) and put.
async fn members_count(session: &Session, realm: &Realm, org: &Org) -> Result<i64, Stop> {
    let key = members_count_key(&realm.id, &org.id);
    if let Some(c) = get(&key).await?.and_then(|c| c.count())
        && !session.is_invalid(&key)
    {
        return Ok(c);
    }
    let mut count = 0;
    for (user, _) in memberships(org).await? {
        if crate::users::by_id_in(&realm.id, &user).await?.is_some() {
            count += 1;
        }
    }
    let watch = Watch::Members {
        realm_id: realm.id.clone(),
        group_id: org.group_id.clone(),
    };
    put(key, Cached::Count(count), watch).await?;
    Ok(count)
}

// ---------------------------------------------------------------------------------------------------------------
// `IdentityProviderStorageProvider`

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchMode {
    RealmOnly,
    OrgOnly,
    All,
}

impl FetchMode {
    /// `FetchMode.values()`.
    const VALUES: [FetchMode; 3] = [FetchMode::RealmOnly, FetchMode::OrgOnly, FetchMode::All];

    fn name(self) -> &'static str {
        match self {
            FetchMode::RealmOnly => "REALM_ONLY",
            FetchMode::OrgOnly => "ORG_ONLY",
            FetchMode::All => "ALL",
        }
    }
}

fn fresh(realm: &Realm) -> std::sync::Arc<Realm> {
    crate::realm::realm_by_id(&realm.id).unwrap_or_else(|| std::sync::Arc::new(realm.clone()))
}

/// The JPA `getForLogin(mode, organizationId)`: `getAllStream` of user-authentication brokers that are enabled, not
/// link-only and not hidden on login (null columns count as false), realm-level ones then the organizations' (or the
/// given organization's), each by alias.
fn jpa_for_login(realm: &Realm, mode: FetchMode, org_id: Option<&str>) -> Vec<String> {
    let all = sorted_idps(realm);
    let usable = |i: &&IdentityProvider| {
        user_authentication(i)
            && i.enabled
            && i.link_only != Some(true)
            && i.hide_on_login_column != Some(true)
    };
    let mut out = Vec::new();
    if matches!(mode, FetchMode::RealmOnly | FetchMode::All) {
        out.extend(
            all.iter()
                .filter(usable)
                .filter(|i| i.organization_id.is_none())
                .map(|i| i.internal_id.clone()),
        );
    }
    if matches!(mode, FetchMode::OrgOnly | FetchMode::All) {
        out.extend(
            all.iter()
                .filter(usable)
                .filter(|i| match org_id {
                    Some(o) => i.organization_id.as_deref() == Some(o),
                    None => i.organization_id.is_some(),
                })
                .map(|i| i.internal_id.clone()),
        );
    }
    out
}

/// The JPA `getByOrganization(orgId, first, max)`: the organization's user-authentication brokers by alias, paged
/// (a null or negative bound ignored).
fn jpa_by_organization(
    realm: &Realm,
    org_id: &str,
    first: Option<i64>,
    max: Option<i64>,
) -> Vec<String> {
    let ids = sorted_idps(realm)
        .into_iter()
        .filter(|i| user_authentication(i) && i.organization_id.as_deref() == Some(org_id))
        .map(|i| i.internal_id);
    let skip = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
    let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
    ids.skip(skip).take(take).collect()
}

/// The cached ids resolved through `getById`: a missing broker invalidates the entry and answers the delegate's.
fn resolve(
    session: &mut Session,
    realm: &Realm,
    key: &str,
    cached: Vec<String>,
    delegate: impl Fn() -> Vec<String>,
) -> Vec<String> {
    let current = fresh(realm);
    if cached.iter().all(|id| {
        current
            .identity_providers
            .iter()
            .any(|i| i.internal_id == *id)
    }) {
        return cached;
    }
    session.register(key.to_owned());
    delegate()
}

/// `getForLogin(mode, organizationId)` through the cache.
async fn for_login(
    session: &mut Session,
    realm: &Realm,
    mode: FetchMode,
    org_id: Option<&str>,
) -> Result<Vec<String>, Stop> {
    let key = login_key(&realm.id, mode);
    let current = fresh(realm);
    if session.is_invalid(&key) {
        return Ok(jpa_for_login(&current, mode, org_id));
    }
    let search_key = org_id.unwrap_or("").to_owned();
    let mut lists = match get(&key).await? {
        Some(Cached::IdpList(m)) => m,
        _ => BTreeMap::new(),
    };
    let cached = match lists.get(&search_key) {
        Some(ids) => ids.clone(),
        None => {
            let ids = jpa_for_login(&current, mode, org_id);
            lists.insert(search_key, ids.clone());
            let watch = Watch::Login {
                realm_id: realm.id.clone(),
            };
            put(key.clone(), Cached::IdpList(lists), watch).await?;
            ids
        }
    };
    Ok(resolve(session, realm, &key, cached, || {
        jpa_for_login(&current, mode, org_id)
    }))
}

/// `getByOrganization(orgId, first, max)` through the cache.
async fn by_organization(
    session: &mut Session,
    realm: &Realm,
    org_id: &str,
    first: Option<i64>,
    max: Option<i64>,
) -> Result<Vec<String>, Stop> {
    let key = org_key(&realm.id, org_id);
    let current = fresh(realm);
    if session.is_invalid(&key) || session.is_invalid(org_id) {
        return Ok(jpa_by_organization(&current, org_id, first, max));
    }
    let search_key = format!("{}.{}", first.unwrap_or(-1), max.unwrap_or(-1));
    let mut lists = match get(&key).await? {
        Some(Cached::IdpList(m)) => m,
        _ => BTreeMap::new(),
    };
    let cached = match lists.get(&search_key) {
        Some(ids) => ids.clone(),
        None => {
            let ids = jpa_by_organization(&current, org_id, first, max);
            lists.insert(search_key, ids.clone());
            let watch = Watch::Org {
                realm_id: realm.id.clone(),
                org_id: org_id.to_owned(),
            };
            put(key.clone(), Cached::IdpList(lists), watch).await?;
            ids
        }
    };
    Ok(resolve(session, realm, &key, cached, || {
        jpa_by_organization(&current, org_id, first, max)
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// The test's lambdas

/// `OrganizationCacheTest`'s lambdas, in source order per test (`javap -p`: `$1` is the first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    ByDomain(u8),
    ByMember(u8),
    ByMemberId(u8),
    MembersCount(u8),
    IdpByOrg(u8),
    /// `testCacheIDPForLogin`: 1 populates, 2 and 3 find the entries, 4 and 5 find them gone and repopulate.
    IdpForLogin(u8),
}

/// `session.users().getUserByUsername(realm, name)`'s id.
async fn user_named(realm: &Realm, name: &str) -> Result<Option<String>, Stop> {
    Ok(crate::users::by_username(&realm.id, name)
        .await?
        .map(|u| u.id))
}

/// `session.users().addUser(realm, name)` then `setEnabled(true)`; a taken name is `ModelDuplicateException`.
async fn add_enabled_user(realm: &Realm, name: &str) -> Result<String, Stop> {
    if user_named(realm, name).await?.is_some() {
        return Err(Stop::Server(format!(
            "org.keycloak.models.ModelDuplicateException: {name}"
        )));
    }
    let id = lambdas::add_user(realm, name, None).await?;
    store::backend()
        .execute(&[Write::Update {
            table: "user_entity",
            key: vec![("id", json!(id))],
            set: vec![("enabled", json!(true))],
        }])
        .await?;
    Ok(id)
}

/// `member.getId()` of a looked-up member: null dereferenced.
fn id_of(user: Option<String>) -> Result<String, Stop> {
    user.ok_or(Stop::Thrown(Thrown::NullPointer))
}

fn present(found: bool, class: &str) -> Option<&str> {
    found.then_some(class)
}

/// `addUser(realm, "member")`, enabled, a member of orga then of orgb (the first lambda of testGetByMember and
/// testGetByMemberId).
async fn member_of_both(session: &mut Session, realm: &Realm) -> Result<(), Stop> {
    let orga = by_domain(realm, "orga.org").await?;
    let member = add_enabled_user(realm, "member").await?;
    add_member(session, realm, orga.as_ref(), Some(&member)).await?;
    let orgb = by_domain(realm, "orgb.org").await?;
    add_member(session, realm, orgb.as_ref(), Some(&member)).await?;
    Ok(())
}

/// `cacheKeyOrgMemberCount(realm, orgb)`, the entry asserted absent, the count asserted, the entry asserted holding it.
async fn count_cached(
    session: &Session,
    realm: &Realm,
    org: Option<&Org>,
    expected: i64,
) -> Result<(), Stop> {
    let org = org.ok_or(Thrown::NullPointer)?;
    let key = members_count_key(&realm.id, &org.id);
    junit4::assert_null(present(get(&key).await?.is_some(), CACHED_COUNT))?;
    junit4::assert_equals(expected, members_count(session, realm, org).await?)?;
    let cached = get(&key).await?;
    junit4::assert_not_null(cached.is_some())?;
    junit4::assert_equals(expected, cached.and_then(|c| c.count()).unwrap_or(0))?;
    Ok(())
}

/// `assertEquals(expected, query.getIDPs(searchKey).size())`; a search key the entry lacks is null dereferenced.
fn assert_ids(expected: i64, cached: &Option<Cached>, search_key: &str) -> Result<(), Stop> {
    let ids = cached
        .as_ref()
        .and_then(|c| c.idps(search_key))
        .ok_or(Thrown::NullPointer)?;
    junit4::assert_equals(expected, ids.len() as i64)?;
    Ok(())
}

/// The login entries of every mode asserted absent (`present == false`) or present.
async fn assert_login_entries(realm: &Realm, present_now: bool) -> Result<(), Stop> {
    for mode in FetchMode::VALUES {
        let found = get(&login_key(&realm.id, mode)).await?.is_some();
        if present_now {
            junit4::assert_not_null(found)?;
        } else {
            junit4::assert_null(present(found, LIST_QUERY))?;
        }
    }
    Ok(())
}

/// `getForLogin` of each mode (orga for the organization ones), each entry asserted holding `expected` of that mode.
async fn login_searches(
    session: &mut Session,
    realm: &Realm,
    orga: &str,
    expected: [i64; 3],
) -> Result<(), Stop> {
    for (mode, n) in FetchMode::VALUES.into_iter().zip(expected) {
        let org = (mode != FetchMode::RealmOnly).then_some(orga);
        for_login(session, realm, mode, org).await?;
        let cached = get(&login_key(&realm.id, mode)).await?;
        junit4::assert_not_null(cached.is_some())?;
        assert_ids(n, &cached, org.unwrap_or(""))?;
    }
    Ok(())
}

pub async fn run(realm: &Realm, step: Step, captured: &[Captured]) -> Result<Answer, Stop> {
    let mut session = Session::default();
    let result = body(&mut session, realm, step, captured).await;
    session.commit();
    result.map(|()| Answer::Nothing)
}

async fn body(
    session: &mut Session,
    realm: &Realm,
    step: Step,
    captured: &[Captured],
) -> Result<(), Stop> {
    let s = &mut *session;
    match step {
        Step::ByDomain(1) => {
            let acme = by_domain(realm, "orga.org").await?;
            junit4::assert_not_null(acme.is_some())?;
            set_domains(
                s,
                realm,
                acme.as_ref().ok_or(Thrown::NullPointer)?,
                &["acme.org"],
            )
            .await?;
        }
        Step::ByDomain(2) => {
            let acme = by_domain(realm, "orga.org").await?;
            junit4::assert_null(present(acme.is_some(), ORG_ADAPTER))?;
            junit4::assert_not_null(by_domain(realm, "acme.org").await?.is_some())?;
        }
        Step::ByDomain(3) => {
            let acme = by_domain(realm, "acme.org").await?;
            junit4::assert_not_null(acme.is_some())?;
            remove(s, realm, acme.as_ref()).await?;
        }
        Step::ByDomain(_) => {
            let acme = by_domain(realm, "acme.org").await?;
            junit4::assert_null(present(acme.is_some(), ORG_ADAPTER))?;
        }
        Step::ByMember(1) | Step::ByMemberId(1) => member_of_both(s, realm).await?,
        Step::ByMember(n @ (2 | 4 | 6)) => {
            let member = id_of(user_named(realm, "member").await?)?;
            let expected = match n {
                2 => 2,
                4 => 1,
                _ => 0,
            };
            junit4::assert_equals(expected, by_member(realm, &member).await?.len() as i64)?;
        }
        Step::ByMember(3) => {
            let orga = by_domain(realm, "orga.org").await?;
            remove(s, realm, orga.as_ref()).await?;
        }
        Step::ByMember(_) => {
            let member = user_named(realm, "member").await?;
            let orgb = by_domain(realm, "orgb.org").await?;
            remove_member(s, realm, orgb.as_ref(), member.as_deref()).await?;
        }
        Step::ByMemberId(2) => {
            let org = by_domain(realm, "orga.org").await?;
            let member = id_of(user_named(realm, "member").await?)?;
            junit4::assert_not_null(member_by_id(realm, org.as_ref(), &member).await?.is_some())?;
        }
        Step::ByMemberId(3) => {
            let org = by_domain(realm, "orga.org").await?;
            let member = user_named(realm, "member").await?;
            remove_member(s, realm, org.as_ref(), member.as_deref()).await?;
        }
        Step::ByMemberId(4) => {
            let orga = by_domain(realm, "orga.org").await?;
            let member = id_of(user_named(realm, "member").await?)?;
            let found = member_by_id(realm, orga.as_ref(), &member).await?;
            junit4::assert_null(present(found.is_some(), USER_ADAPTER))?;
            let orgb = by_domain(realm, "orgb.org").await?;
            junit4::assert_not_null(member_by_id(realm, orgb.as_ref(), &member).await?.is_some())?;
        }
        Step::ByMemberId(5) => {
            let orgb = by_domain(realm, "orgb.org").await?;
            let member = id_of(user_named(realm, "member").await?)?;
            junit4::assert_equals(1, by_member(realm, &member).await?.len() as i64)?;
            remove(s, realm, orgb.as_ref()).await?;
        }
        Step::ByMemberId(_) => {
            let member = id_of(user_named(realm, "member").await?)?;
            junit4::assert_equals(0, by_member(realm, &member).await?.len() as i64)?;
        }
        Step::MembersCount(1) => {
            let orgb = by_domain(realm, "orgb.org").await?;
            let member = add_enabled_user(realm, "member").await?;
            add_member(s, realm, orgb.as_ref(), Some(&member)).await?;
            count_cached(s, realm, orgb.as_ref(), 1).await?;
            let user = add_enabled_user(realm, "another-member").await?;
            add_member(s, realm, orgb.as_ref(), Some(&user)).await?;
        }
        Step::MembersCount(2) => {
            let orgb = by_domain(realm, "orgb.org").await?;
            count_cached(s, realm, orgb.as_ref(), 2).await?;
            let user = user_named(realm, "another-member").await?;
            remove_member(s, realm, orgb.as_ref(), user.as_deref()).await?;
        }
        Step::MembersCount(3) => {
            let orgb = by_domain(realm, "orgb.org").await?;
            count_cached(s, realm, orgb.as_ref(), 1).await?;
            // `removeUser(realm, null)` dereferences the user.
            let member = id_of(user_named(realm, "member").await?)?;
            remove_user_in(s, realm, &member).await?;
        }
        Step::MembersCount(_) => {
            let orgb = by_domain(realm, "orgb.org").await?;
            count_cached(s, realm, orgb.as_ref(), 0).await?;
        }
        Step::IdpByOrg(n) => {
            let (orga, orgb) = (captured[0].str(), captured[1].str());
            let (key_a, key_b) = (org_key(&realm.id, orga), org_key(&realm.id, orgb));
            junit4::assert_null(present(get(&key_a).await?.is_some(), LIST_QUERY))?;
            junit4::assert_null(present(get(&key_b).await?.is_some(), LIST_QUERY))?;
            if n == 1 {
                by_organization(s, realm, orga, None, None).await?;
                let cached = get(&key_a).await?;
                junit4::assert_not_null(cached.is_some())?;
                assert_ids(6, &cached, "-1.-1")?;
                by_organization(s, realm, orgb, Some(0), Some(2)).await?;
                by_organization(s, realm, orgb, Some(2), Some(6)).await?;
                let cached = get(&key_b).await?;
                junit4::assert_not_null(cached.is_some())?;
                assert_ids(2, &cached, "0.2")?;
                assert_ids(4, &cached, "2.6")?;
            }
        }
        Step::IdpForLogin(1) => {
            assert_login_entries(realm, false).await?;
            login_searches(s, realm, captured[0].str(), [5, 5, 10]).await?;
        }
        Step::IdpForLogin(2 | 3) => assert_login_entries(realm, true).await?,
        Step::IdpForLogin(n) => {
            assert_login_entries(realm, false).await?;
            let expected = if n == 4 { [6, 5, 11] } else { [5, 6, 11] };
            login_searches(s, realm, captured[0].str(), expected).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_keys_are_infinispan_s() {
        assert_eq!(members_count_key("r1", "o1"), "r1.org.o1.members.count");
        assert_eq!(org_key("r1", "o1"), "r1.o1.idp.orgId");
        assert_eq!(login_key("r1", FetchMode::OrgOnly), "r1.idp.login.ORG_ONLY");
    }

    #[test]
    fn a_session_s_invalidations_leave_the_cache_at_its_end() {
        let key = "test-realm.idp.login.ALL".to_owned();
        cache().insert(
            key.clone(),
            Slot {
                value: Cached::IdpList(BTreeMap::new()),
                watch: Watch::Login {
                    realm_id: "test-realm".into(),
                },
                fingerprint: String::new(),
            },
        );
        let mut s = Session::default();
        s.register(key.clone());
        assert!(s.is_invalid(&key));
        assert!(cache().contains_key(&key));
        s.commit();
        assert!(!cache().contains_key(&key));
    }

    /// Every lambda the 26.5.3 tests JAR holds for the class (`javap -p`: 27), each key once.
    #[test]
    fn every_lambda_of_the_class_is_recognised() {
        use super::super::run_on_server::{OldLambda, TABLE};
        let ours: Vec<_> = TABLE
            .iter()
            .filter(|e| matches!(e.lambda, OldLambda::OrganizationCache(_)))
            .collect();
        assert_eq!(ours.len(), 27);
        let mut keys: Vec<_> = ours.iter().map(|e| (e.class, e.method)).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), 27);
        assert!(
            ours.iter()
                .all(|e| e.class
                    == "org.keycloak.testsuite.organization.cache.OrganizationCacheTest")
        );
    }

    #[test]
    fn search_keys_hold_their_own_ids() {
        let mut m = BTreeMap::new();
        m.insert("0.2".to_owned(), vec!["a".to_owned(), "b".to_owned()]);
        let c = Cached::IdpList(m);
        assert_eq!(c.idps("0.2").map(<[String]>::len), Some(2));
        assert_eq!(c.idps("2.6"), None);
        assert_eq!(c.count(), None);
        assert_eq!(Cached::Count(3).count(), Some(3));
    }
}
