//! The group and role LDAP mappers' synchronisation: `syncDataFromFederationProviderToKeycloak` and
//! `syncDataFromKeycloakToFederationProvider` of `GroupLDAPStorageMapper` and `RoleLDAPStorageMapper`
//! (`federation/ldap/src/main/java/org/keycloak/storage/ldap/mappers/membership/{group,role}`), with
//! `GroupTreeResolver`. The admin `user-storage/{id}/mappers/{mapperId}/sync` action and `syncMappers` (the first step
//! of a user sync, [`super::sync`]) call them. Every other mapper type answers `new SynchronizationResult()`.
//!
//! Not ported here (the mappers' other halves, outside the sync): importing a user's role and group memberships,
//! the `proxy` that merges them into a loaded user, `getGroupMembers` / `getRoleMembers`, and the `UID` membership
//! type's member loading (group inheritance does not exist for `UID`: `getLDAPSubgroups` is empty).
//!
//! Notes on the differences that cannot show on the wire:
//! - Upstream creates and updates groups of a flat sync in transactions of `batchSizeForSync` groups, each group in an
//!   inner transaction that may fail alone (`failed`: a name or an attribute value past its 255 character
//!   column); here a failing group writes nothing and the others' writes are one batch.
//! - Children of a group tree entry come from a `HashSet` upstream (Java hash order); sorted here.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use super::directory::{self, Entry, Failure};
use super::{Provider, first, log_as, parse_rdn, split_first_rdn};
use crate::admin::groups::{self, GroupData};
use crate::admin::roles::java_cmp;
use crate::logging::Level;
use crate::realm::model::Component;
use crate::store::{self, Write};
use crate::user_storage_sync::SyncResult;

const CATEGORY: &str = "org.keycloak.storage.ldap.mappers.membership";
/// `LDAPConstants.EMPTY_MEMBER_ATTRIBUTE_VALUE`.
const EMPTY_MEMBER: &str = "cn=empty-membership-placeholder";

pub const ROLE_MAPPER: &str = "role-ldap-mapper";
pub const GROUP_MAPPER: &str = "group-ldap-mapper";

/// A mapper's `SynchronizationResult`: the counters and the mapper's own `getStatus()`.
#[derive(Debug, Clone)]
pub struct MapperSync {
    pub result: SyncResult,
    pub status: String,
}

impl MapperSync {
    /// `new SynchronizationResult()`, the default of a mapper that synchronises nothing.
    fn empty() -> MapperSync {
        MapperSync {
            result: SyncResult::empty(),
            status: SyncResult::empty().status(),
        }
    }

    fn with(result: SyncResult, status: String) -> MapperSync {
        MapperSync { result, status }
    }
}

/// An exception of a mapper sync with `LDAPServerCapabilitiesManager.getErrorCode` of its root.
#[derive(Debug)]
pub struct SyncError {
    pub code: &'static str,
    pub message: String,
}

impl SyncError {
    /// A `ModelException` without a cause, or any exception that is neither a naming nor a group tree error.
    fn model(message: impl Into<String>) -> SyncError {
        SyncError {
            code: "UnknownError",
            message: message.into(),
        }
    }

    fn ldap(f: &Failure) -> SyncError {
        // Measured on 26.5.3: the `ModelException` of a failed query (an unreachable directory included) is
        // `UnknownError`, not the naming exception's code.
        SyncError {
            code: "UnknownError",
            message: f.message().to_owned(),
        }
    }

    fn tree(message: String) -> SyncError {
        SyncError {
            code: "GroupsMultipleParents",
            message: format!(
                "Couldn't resolve groups from LDAP. Fix LDAP or skip preserve inheritance. Details: {message}"
            ),
        }
    }

    fn store(message: String) -> SyncError {
        SyncError::model(message)
    }
}

/// `LDAPGroupMapperMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Import,
    ReadOnly,
    LdapOnly,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Import => "IMPORT",
            Mode::ReadOnly => "READ_ONLY",
            Mode::LdapOnly => "LDAP_ONLY",
        }
    }
}

/// `CommonLDAPGroupMapperConfig.getMode`.
fn mode_of(mapper: &Component) -> Result<Mode, SyncError> {
    match first(&mapper.config, "mode") {
        None | Some("") => Err(SyncError::model(
            "Mode is missing! Check your configuration",
        )),
        Some(m) => match m.to_uppercase().as_str() {
            "IMPORT" => Ok(Mode::Import),
            "READ_ONLY" => Ok(Mode::ReadOnly),
            "LDAP_ONLY" => Ok(Mode::LdapOnly),
            other => Err(SyncError::model(format!(
                "No enum constant org.keycloak.storage.ldap.mappers.membership.LDAPGroupMapperMode.{other}"
            ))),
        },
    }
}

/// `CommonLDAPGroupMapperConfig.getConfigValues`: the comma separated values, trimmed, blanks dropped (a `HashSet`
/// upstream; sorted here).
fn config_values(value: &str) -> Vec<String> {
    let set: BTreeSet<String> = value
        .split(',')
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    set.into_iter().collect()
}

/// `parseBooleanParameter`: `Boolean.parseBoolean`, false when unset.
fn boolean(mapper: &Component, key: &str) -> bool {
    first(&mapper.config, key).is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// `getRelativeCreateDn`.
fn relative_create_dn(mapper: &Component, key: &str) -> String {
    match first(&mapper.config, key) {
        Some(r) => {
            let r = r.trim();
            if r.ends_with(',') {
                r.to_owned()
            } else {
                format!("{r},")
            }
        }
        None => String::new(),
    }
}

/// The membership-related configuration both mappers share.
struct Common {
    dn: String,
    relative_create: String,
    name_attribute: String,
    classes: Vec<String>,
    filter: Option<String>,
    member_attribute: String,
    dn_membership: bool,
    /// `getMembershipUserLdapAttribute`: the user's attribute a `UID` membership holds.
    user_attribute: String,
    /// `getUserRolesRetrieveStrategy` / `getUserGroupsRetrieveStrategy`.
    strategy: Option<String>,
    /// `memberof.ldap.attribute` (`CommonLDAPGroupMapperConfig.getMemberOfLdapAttribute`).
    member_of_attribute: String,
}

impl Common {
    /// `RoleMapperConfig` (`role`) or `GroupMapperConfig` (`!role`).
    fn read(p: &Provider<'_>, mapper: &Component, role: bool) -> Result<Common, SyncError> {
        let (dn_key, relative_key, name_key, classes_key, filter_key, thing) = if role {
            (
                "roles.dn",
                "roles.relative.create.dn",
                "role.name.ldap.attribute",
                "role.object.classes",
                "roles.ldap.filter",
                "Roles",
            )
        } else {
            (
                "groups.dn",
                "groups.relative.create.dn",
                "group.name.ldap.attribute",
                "group.object.classes",
                "groups.ldap.filter",
                "Groups",
            )
        };
        let dn = first(&mapper.config, dn_key)
            .ok_or_else(|| {
                SyncError::model(format!("{thing} DN is null! Check your configuration"))
            })?
            .to_owned();
        let default_class = if p.active_directory() {
            "group"
        } else {
            "groupOfNames"
        };
        let classes = config_values(first(&mapper.config, classes_key).unwrap_or(default_class));
        let dn_membership = match first(&mapper.config, "membership.attribute.type") {
            None | Some("") | Some("DN") => true,
            Some("UID") => false,
            Some(other) => {
                return Err(SyncError::model(format!(
                    "No enum constant org.keycloak.storage.ldap.mappers.membership.MembershipType.{other}"
                )));
            }
        };
        Ok(Common {
            dn,
            relative_create: relative_create_dn(mapper, relative_key),
            name_attribute: first(&mapper.config, name_key).unwrap_or("cn").to_owned(),
            classes,
            filter: first(&mapper.config, filter_key).map(str::to_owned),
            member_attribute: first(&mapper.config, "membership.ldap.attribute")
                .unwrap_or("member")
                .to_owned(),
            dn_membership,
            user_attribute: first(&mapper.config, "membership.user.ldap.attribute")
                .map_or_else(|| p.username_attribute(), str::to_owned),
            // `USER_ROLES_RETRIEVE_STRATEGY` is the key of both mappers.
            strategy: first(&mapper.config, "user.roles.retrieve.strategy").map(str::to_owned),
            member_of_attribute: member_of_attribute(mapper),
        })
    }

    /// `LDAPQuery.getResultList` of `createRoleQuery` / `createGroupQuery`: the entries under the mapper's DN with
    /// every object class and the custom filter, returning the name attribute and `more`.
    async fn query(&self, p: &Provider<'_>, more: &[String]) -> Result<Vec<Entry>, SyncError> {
        self.query_where(p, more, None).await
    }

    /// [`Common::query`] with one more condition (`addWhereCondition`) after the custom filter.
    async fn query_where(
        &self,
        p: &Provider<'_>,
        more: &[String],
        condition: Option<&str>,
    ) -> Result<Vec<Entry>, SyncError> {
        let mut returning = vec![self.name_attribute.clone()];
        for m in more {
            if !returning.iter().any(|r| r.eq_ignore_ascii_case(m)) {
                returning.push(m.clone());
            }
        }
        let mut filter = String::from("(&");
        for c in &self.classes {
            filter.push_str(&format!("(objectClass={c})"));
        }
        if let Some(custom) = self
            .filter
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            if custom.starts_with('(') {
                filter.push_str(custom);
            } else {
                filter.push_str(&format!("({custom})"));
            }
        }
        if let Some(c) = condition {
            filter.push_str(c);
        }
        filter.push(')');
        let scope = p.search_scope();
        let operation = format!(
            "LdapOperation: search\n baseDn: {}\n filter: {filter}\n searchScope: {scope}\n returningAttrs: [{}]\n \
             resultSize: 0",
            self.dn,
            returning.join(", ")
        );
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let found = c
            .search(&self.dn, scope, &filter, &returning, operation)
            .await;
        c.close().await;
        found.map_err(|e| SyncError::ldap(&e))
    }

    /// `LDAPUtils.createLDAPGroup`: the entry `<name attribute>=<name>,<relative create DN><DN>` with the object
    /// classes, the empty member for a `groupOf*` class and the attributes with values; its DN.
    async fn create(
        &self,
        p: &Provider<'_>,
        name: &str,
        extra: &[(String, Vec<String>)],
    ) -> Result<String, SyncError> {
        let parent = format!("{}{}", self.relative_create, self.dn);
        let dn = format!(
            "{}={},{parent}",
            self.name_attribute,
            super::escape_rdn_value(name)
        );
        let mut attrs: Vec<(String, Vec<String>)> = vec![
            ("objectclass".to_owned(), self.classes.clone()),
            (self.name_attribute.clone(), vec![name.to_owned()]),
        ];
        let of_names = self.classes.iter().any(|c| {
            ["groupOfNames", "groupOfEntries", "groupOfUniqueNames"]
                .iter()
                .any(|g| c.eq_ignore_ascii_case(g))
        });
        let has_member = extra
            .iter()
            .any(|(k, v)| k == &self.member_attribute && !v.is_empty());
        if of_names && !has_member {
            attrs.push((self.member_attribute.clone(), vec![EMPTY_MEMBER.to_owned()]));
        }
        for (k, v) in extra {
            if !v.is_empty() {
                attrs.push((k.clone(), v.clone()));
            }
        }
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let added = c.add(&dn, attrs, &p.uuid_attribute()).await;
        c.close().await;
        added.map_err(|e| SyncError::ldap(&e))?;
        Ok(dn)
    }

    /// `LDAPOperationManager.removeEntry`.
    async fn remove(&self, p: &Provider<'_>, dn: &str) -> Result<(), SyncError> {
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let removed = c.delete(dn).await;
        c.close().await;
        removed.map_err(|e| SyncError::ldap(&e))
    }

    /// `LDAPObject.setAttribute` + `LDAPIdentityStore.update` of attributes that are not the RDN: one modify that
    /// replaces each (no values removes it).
    async fn replace(
        &self,
        p: &Provider<'_>,
        dn: &str,
        attributes: Vec<(String, Vec<String>)>,
    ) -> Result<(), SyncError> {
        if attributes.is_empty() {
            return Ok(());
        }
        let mods = attributes
            .into_iter()
            .map(|(n, v)| (n, v.into_iter().map(String::into_bytes).collect()))
            .collect();
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let done = c.replace(dn, mods).await;
        c.close().await;
        done.map_err(|e| SyncError::ldap(&e))
    }

    /// `LDAPUtils.addMember` of a group as a member (`MembershipType.DN`).
    async fn add_member(
        &self,
        p: &Provider<'_>,
        group_dn: &str,
        member_dn: &str,
    ) -> Result<(), SyncError> {
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let done = c
            .add_value(group_dn, &self.member_attribute, member_dn)
            .await;
        c.close().await;
        done.map_err(|e| SyncError::ldap(&e))
    }

    /// `LDAPUtils.deleteMember`.
    async fn remove_member(
        &self,
        p: &Provider<'_>,
        group_dn: &str,
        member_dn: &str,
    ) -> Result<(), SyncError> {
        let mut c = directory::connect(&p.settings())
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let done = c
            .remove_value(group_dn, &self.member_attribute, member_dn, EMPTY_MEMBER)
            .await;
        c.close().await;
        done.map_err(|e| SyncError::ldap(&e))
    }
}

/// The length of the `NAME` and `VALUE` columns of `KEYCLOAK_GROUP` and `GROUP_ATTRIBUTE`.
const COLUMN: usize = 255;

fn error(message: &str) {
    log_as(Level::Error, CATEGORY, message);
}

fn warn(message: &str) {
    log_as(Level::Warn, CATEGORY, message);
}

/// `syncDataFromFederationProviderToKeycloak` of `mapper`.
pub async fn sync_from_federation(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<MapperSync, SyncError> {
    match mapper.provider_id.as_deref() {
        Some(ROLE_MAPPER) => role_from_federation(p, mapper).await,
        Some(GROUP_MAPPER) => group_from_federation(p, mapper).await,
        _ => Ok(MapperSync::empty()),
    }
}

/// `syncDataFromKeycloakToFederationProvider` of `mapper`.
pub async fn sync_to_federation(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<MapperSync, SyncError> {
    match mapper.provider_id.as_deref() {
        Some(ROLE_MAPPER) => role_to_federation(p, mapper).await,
        Some(GROUP_MAPPER) => group_to_federation(p, mapper).await,
        _ => Ok(MapperSync::empty()),
    }
}

/// Runs a batch of writes and refreshes the realm model (`commit` of the admin resources, without an event).
async fn commit(p: &Provider<'_>, writes: Vec<Write>) -> Result<(), SyncError> {
    if writes.is_empty() {
        return Ok(());
    }
    store::backend()
        .execute(&writes)
        .await
        .map_err(SyncError::store)?;
    if crate::realm::model_reads(&writes) {
        crate::realm::apply_writes(&p.realm.id, &writes)
            .await
            .map_err(SyncError::store)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Roles

/// The `RoleContainerModel` a role mapper targets: the realm, or a client by its internal id.
enum Container {
    Realm,
    Client(String),
}

/// `RoleLDAPStorageMapper.getTargetRoleContainer`; `Ok(None)` for a client that does not exist (a WARN).
fn role_container(p: &Provider<'_>, mapper: &Component) -> Result<Option<Container>, SyncError> {
    let realm_roles = first(&mapper.config, "use.realm.roles.mapping")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    if realm_roles {
        return Ok(Some(Container::Realm));
    }
    let Some(client_id) = first(&mapper.config, "client.id") else {
        return Err(SyncError::model(
            "Using client roles mapping is requested, but parameter client.id not found!",
        ));
    };
    match p.realm.client_by_client_id(client_id) {
        Some(c) => Ok(Some(Container::Client(c.id.clone()))),
        None => {
            warn(&format!(
                "Cannot find requested client with clientId '{client_id}' in federation mapper '{}'",
                mapper.name.as_deref().unwrap_or("")
            ));
            Ok(None)
        }
    }
}

/// The names of the container's roles, sorted.
fn container_roles(p: &Provider<'_>, container: &Container) -> Vec<String> {
    let mut names: Vec<String> = p
        .realm
        .roles
        .values()
        .filter(|r| match container {
            Container::Realm => r.client.is_none(),
            Container::Client(id) => r.client.as_deref() == Some(id.as_str()),
        })
        .map(|r| r.name.clone())
        .collect();
    names.sort_by(|a, b| java_cmp(a, b));
    names
}

/// `JpaRealmProvider.addRealmRole` / `addClientRole`.
fn role_insert(p: &Provider<'_>, container: &Container, name: &str) -> Write {
    role_insert_as(p, container, name, &crate::crypto::uuid_v4())
}

fn role_insert_as(p: &Provider<'_>, container: &Container, name: &str, id: &str) -> Write {
    let client = match container {
        Container::Realm => None,
        Container::Client(id) => Some(id.as_str()),
    };
    Write::Insert {
        table: "keycloak_role",
        values: vec![
            ("id", json!(id)),
            (
                "client_realm_constraint",
                json!(client.unwrap_or(&p.realm.id)),
            ),
            ("client_role", json!(client.is_some())),
            ("description", Value::Null),
            ("name", json!(name)),
            ("realm_id", json!(p.realm.id)),
            ("client", client.map_or(Value::Null, |c| json!(c))),
            ("realm", Value::Null),
        ],
    }
}

/// `RoleLDAPStorageMapper.syncDataFromFederationProviderToKeycloak`.
async fn role_from_federation(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<MapperSync, SyncError> {
    let status = |r: &SyncResult| {
        format!(
            "{} imported roles, {} roles already exists in Keycloak",
            r.added, r.updated
        )
    };
    let mut result = SyncResult::empty();
    let config = Common::read(p, mapper, true)?;
    let Some(container) = role_container(p, mapper)? else {
        warn(&format!(
            "Ignored sync for federation mapper '{}' as client not found: '{}'",
            mapper.name.as_deref().unwrap_or(""),
            first(&mapper.config, "client.id").unwrap_or("")
        ));
        return Ok(MapperSync::with(result, status(&result)));
    };
    let entries = config.query(p, &[]).await?;
    let mut known: HashSet<String> = container_roles(p, &container).into_iter().collect();
    let mut writes = Vec::new();
    for entry in &entries {
        let Some(name) = super::attribute_as_string(entry, &config.name_attribute) else {
            continue;
        };
        if known.contains(name) {
            result.updated += 1;
        } else {
            writes.push(role_insert(p, &container, name));
            known.insert(name.to_owned());
            result.added += 1;
        }
    }
    commit(p, writes).await?;
    Ok(MapperSync::with(result, status(&result)))
}

/// `RoleLDAPStorageMapper.syncDataFromKeycloakToFederationProvider`.
async fn role_to_federation(p: &Provider<'_>, mapper: &Component) -> Result<MapperSync, SyncError> {
    let status = |r: &SyncResult| {
        format!(
            "{} roles imported to LDAP, {} roles already existed in LDAP",
            r.added, r.updated
        )
    };
    let mut result = SyncResult::empty();
    let mode = mode_of(mapper)?;
    if mode != Mode::LdapOnly {
        warn(&format!(
            "Ignored sync for federation mapper '{}' as it's mode is '{}'",
            mapper.name.as_deref().unwrap_or(""),
            mode.name()
        ));
        return Ok(MapperSync::with(result, status(&result)));
    }
    let config = Common::read(p, mapper, true)?;
    let Some(container) = role_container(p, mapper)? else {
        warn(&format!(
            "Ignored sync for federation mapper '{}' as client not found: '{}'",
            mapper.name.as_deref().unwrap_or(""),
            first(&mapper.config, "client.id").unwrap_or("")
        ));
        return Ok(MapperSync::with(result, status(&result)));
    };
    let entries = config.query(p, &[]).await?;
    let ldap_names: HashSet<&str> = entries
        .iter()
        .filter_map(|e| super::attribute_as_string(e, &config.name_attribute))
        .collect();
    for name in container_roles(p, &container) {
        if ldap_names.contains(name.as_str()) {
            result.updated += 1;
        } else {
            config.create(p, &name, &[]).await?;
            result.added += 1;
        }
    }
    Ok(MapperSync::with(result, status(&result)))
}

// ---------------------------------------------------------------------------------------------------------------
// Groups

/// `GroupMapperConfig`.
struct GroupConfig {
    common: Common,
    path: String,
    attributes: Vec<String>,
    preserve_inheritance: bool,
    ignore_missing: bool,
    drop_non_existing: bool,
}

impl GroupConfig {
    fn read(p: &Provider<'_>, mapper: &Component) -> Result<GroupConfig, SyncError> {
        let common = Common::read(p, mapper, false)?;
        let path = first(&mapper.config, "groups.path")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("/")
            .to_owned();
        Ok(GroupConfig {
            common,
            path,
            attributes: first(&mapper.config, "mapped.group.attributes")
                .map(config_values)
                .unwrap_or_default(),
            preserve_inheritance: boolean(mapper, "preserve.group.inheritance"),
            ignore_missing: boolean(mapper, "ignore.missing.groups"),
            drop_non_existing: boolean(mapper, "drop.non.existing.groups.during.sync"),
        })
    }

    /// `getAllLDAPGroups`: the group query, returning the members with a preserved inheritance and the mapped
    /// attributes.
    async fn all_ldap_groups(&self, p: &Provider<'_>) -> Result<Vec<Entry>, SyncError> {
        let mut more = Vec::new();
        if self.preserve_inheritance {
            more.push(self.common.member_attribute.clone());
        }
        more.extend(self.attributes.iter().cloned());
        self.common.query(p, &more).await
    }

    /// `getLDAPSubgroups` (`MembershipType.DN`; `UID` has none): the members under the groups DN whose first RDN
    /// carries the name attribute, as DN strings in member order.
    fn subgroups(&self, entry: &Entry) -> Vec<String> {
        if !self.common.dn_membership {
            return Vec::new();
        }
        let groups_dn = dn_components(&self.common.dn);
        entry
            .values(&self.common.member_attribute)
            .unwrap_or_default()
            .iter()
            .filter(|m| {
                is_descendant_of(m, &groups_dn)
                    && first_rdn_value(m, &self.common.name_attribute).is_some()
            })
            .cloned()
            .collect()
    }
}

/// A DN as `LdapName` compares it: the RDNs from the root, each a sorted, lower-cased set of `type=value`.
fn dn_components(dn: &str) -> Vec<Vec<(String, String)>> {
    let mut rdns = Vec::new();
    let mut rest = dn;
    while !rest.trim().is_empty() {
        let (rdn, tail) = split_first_rdn(rest);
        let mut pairs: Vec<(String, String)> = parse_rdn(rdn)
            .into_iter()
            .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
            .collect();
        pairs.sort();
        rdns.push(pairs);
        rest = tail;
    }
    rdns.reverse();
    rdns
}

/// `LDAPDn.isDescendantOf`: the parent DN starts with `expected` (the parent is `expected` or below it).
fn is_descendant_of(dn: &str, expected: &[Vec<(String, String)>]) -> bool {
    let components = dn_components(dn);
    if components.len() < 2 {
        return false;
    }
    components[..components.len() - 1].starts_with(expected)
}

/// `getFirstRdn().getAttrValue(attribute)`.
fn first_rdn_value(dn: &str, attribute: &str) -> Option<String> {
    let (rdn, _) = split_first_rdn(dn);
    parse_rdn(rdn)
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attribute))
        .map(|(_, v)| v)
}

/// Two DNs as `LdapName.equals` sees them.
fn same_dn(a: &str, b: &str) -> bool {
    dn_components(a) == dn_components(b)
}

/// The realm's groups as one sync sees and changes them.
struct Tree {
    groups: Vec<GroupData>,
    /// The groups' stored attributes by group id, read on first use.
    attributes: HashMap<String, Vec<(String, Vec<String>)>>,
    writes: Vec<Write>,
    realm_id: String,
    /// The group configured as groups path (`None`: top level).
    path_group: Option<String>,
}

impl Tree {
    async fn load(p: &Provider<'_>, config: &GroupConfig) -> Result<Tree, SyncError> {
        let all = groups::load_all(p.realm).await.map_err(SyncError::store)?;
        // `KeycloakModelUtils.findGroupByPath`: a missing group is `null`, which reads as the top level.
        let path_group = if config.path == "/" {
            None
        } else {
            groups::find_id_by_path(&config.path, |parent, name| {
                all.iter()
                    .find(|g| g.parent.as_deref() == parent && g.name == name)
                    .map(|g| g.id.clone())
            })
        };
        Ok(Tree {
            groups: all,
            attributes: HashMap::new(),
            writes: Vec::new(),
            realm_id: p.realm.id.clone(),
            path_group,
        })
    }

    /// `getKcSubGroups(realm, parent)`: the children of `parent`, or of the groups path when `None`.
    fn sub_groups(&self, parent: Option<&str>) -> Vec<GroupData> {
        let parent = parent.or(self.path_group.as_deref());
        self.groups
            .iter()
            .filter(|g| g.parent.as_deref() == parent)
            .cloned()
            .collect()
    }

    /// `getAllKcGroups(realm, topParent)`: every group below the groups path, all groups for the top level.
    fn all_groups(&self) -> Vec<GroupData> {
        let Some(top) = self.path_group.as_deref() else {
            return self.groups.clone();
        };
        self.groups
            .iter()
            .filter(|g| {
                let mut parent = g.parent.clone();
                while let Some(id) = parent {
                    if id == top {
                        return true;
                    }
                    parent = self
                        .groups
                        .iter()
                        .find(|x| x.id == id)
                        .and_then(|x| x.parent.clone());
                }
                false
            })
            .cloned()
            .collect()
    }

    /// `GroupAdapter.getAttributes` of a group in values order.
    async fn attributes_of(&mut self, id: &str) -> Result<Vec<(String, Vec<String>)>, SyncError> {
        if let Some(a) = self.attributes.get(id) {
            return Ok(a.clone());
        }
        let rows = store::backend()
            .select("group_attribute", &[("group_id", json!(id))])
            .await
            .map_err(SyncError::store)?;
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for a in rows.iter() {
            let (n, v) = (
                a.str("name").to_owned(),
                a.opt("value").unwrap_or_default().to_owned(),
            );
            match out.iter_mut().find(|(k, _)| *k == n) {
                Some((_, vs)) => vs.push(v),
                None => out.push((n, vec![v])),
            }
        }
        self.attributes.insert(id.to_owned(), out.clone());
        Ok(out)
    }

    /// `createKcGroup`: a group under `parent` (the groups path when `None`).
    fn create(&mut self, name: &str, parent: Option<&str>) -> GroupData {
        let parent = parent.or(self.path_group.as_deref()).map(str::to_owned);
        let group = GroupData {
            id: crate::crypto::uuid_v4(),
            name: name.to_owned(),
            parent,
            description: None,
        };
        self.writes.push(Write::Insert {
            table: "keycloak_group",
            values: vec![
                ("id", json!(group.id)),
                ("name", json!(group.name)),
                (
                    "parent_group",
                    json!(group.parent.as_deref().unwrap_or(groups::TOP_PARENT)),
                ),
                ("realm_id", json!(self.realm_id)),
                ("type", json!(0)),
                ("description", Value::Null),
            ],
        });
        self.groups.push(group.clone());
        self.attributes.insert(group.id.clone(), Vec::new());
        group
    }

    /// `updateAttributesOfKCGroup`: each mapped attribute takes the entry's values (removed when it has none).
    async fn update_attributes(
        &mut self,
        group: &str,
        mapped: &[String],
        entry: &Entry,
    ) -> Result<(), SyncError> {
        let current = self.attributes_of(group).await?;
        for attribute in mapped {
            let wanted: Option<Vec<String>> = entry.values(attribute).map(|vs| {
                let mut seen = Vec::new();
                for v in vs {
                    if !seen.contains(v) {
                        seen.push(v.clone());
                    }
                }
                seen
            });
            let now = current
                .iter()
                .find(|(n, _)| n == attribute)
                .map(|(_, v)| v.clone());
            let same = match (&now, &wanted) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    let (mut a, mut b) = (a.clone(), b.clone());
                    a.sort();
                    b.sort();
                    a == b
                }
                _ => false,
            };
            if same {
                continue;
            }
            if now.is_some() {
                self.writes.push(Write::Delete {
                    table: "group_attribute",
                    key: vec![("group_id", json!(group)), ("name", json!(attribute))],
                });
            }
            for v in wanted.iter().flatten() {
                self.writes.push(Write::Insert {
                    table: "group_attribute",
                    values: vec![
                        ("id", json!(crate::crypto::uuid_v4())),
                        ("name", json!(attribute)),
                        ("value", json!(v)),
                        ("group_id", json!(group)),
                    ],
                });
            }
        }
        Ok(())
    }

    /// `dropNonExistingKcGroups`: the groups below the groups path that the sync did not visit are removed.
    async fn drop_unvisited(
        &mut self,
        p: &Provider<'_>,
        visited: &HashSet<String>,
    ) -> Result<i32, SyncError> {
        let doomed: Vec<GroupData> = self
            .all_groups()
            .into_iter()
            .filter(|g| !visited.contains(&g.id))
            .collect();
        let mut removed = 0;
        let mut gone: HashSet<String> = HashSet::new();
        for group in &doomed {
            removed += 1;
            // A group below one already removed goes with it.
            let mut ancestor = group.parent.clone();
            let mut covered = false;
            while let Some(id) = ancestor {
                if gone.contains(&id) {
                    covered = true;
                    break;
                }
                ancestor = self
                    .groups
                    .iter()
                    .find(|x| x.id == id)
                    .and_then(|x| x.parent.clone());
            }
            if covered {
                continue;
            }
            let mut subtree = vec![group.clone()];
            let mut i = 0;
            while i < subtree.len() {
                let id = subtree[i].id.clone();
                subtree.extend(
                    self.groups
                        .iter()
                        .filter(|g| g.parent.as_deref() == Some(id.as_str()))
                        .cloned(),
                );
                i += 1;
            }
            let objects: Vec<_> = subtree
                .iter()
                .map(|g| crate::authz::stored::Removed::Group(&g.id))
                .collect();
            let authz = crate::authz::stored::object_removal_writes(p.realm, &objects)
                .await
                .map_err(SyncError::store)?;
            self.writes.extend(authz);
            groups::removal_writes(&subtree, group, &mut self.writes);
            gone.extend(subtree.iter().map(|g| g.id.clone()));
        }
        self.groups.retain(|g| !gone.contains(&g.id));
        Ok(removed)
    }
}

/// `GroupTreeResolver.GroupTreeEntry`.
#[derive(Debug)]
struct TreeEntry {
    name: String,
    children: Vec<TreeEntry>,
}

/// `GroupTreeResolver.resolveGroupTree` over `(name, children names)`; `Err` is a `GroupTreeResolveException`'s
/// message. Children that name no group are dropped with `ignore_missing`.
fn resolve_group_tree(
    groups: &mut [(String, Vec<String>)],
    ignore_missing: bool,
) -> Result<Vec<TreeEntry>, String> {
    // 1 - the parents of each group (a `TreeMap` by name)
    let mut names: Vec<String> = groups.iter().map(|(n, _)| n.clone()).collect();
    names.sort_by(|a, b| java_cmp(a, b));
    names.dedup();
    let mut parents: HashMap<String, Vec<String>> =
        names.iter().map(|n| (n.clone(), Vec::new())).collect();
    for (name, children) in groups.iter_mut() {
        let mut kept = Vec::new();
        for child in children.iter() {
            match parents.get_mut(child) {
                Some(list) => {
                    list.push(name.clone());
                    kept.push(child.clone());
                }
                None if ignore_missing => {}
                None => {
                    return Err(format!(
                        "Group '{child}' referenced as member of group '{name}' doesn't exist"
                    ));
                }
            }
        }
        *children = kept;
    }
    // 2 - the roots, and a group with several parents
    let mut roots = Vec::new();
    for name in &names {
        let list = &parents[name];
        match list.len() {
            0 => roots.push(name.clone()),
            1 => {}
            _ => {
                return Err(format!(
                    "Group '{name}' detected to have multiple parents. This is not allowed in Keycloak. Parents are: [{}]",
                    list.join(", ")
                ));
            }
        }
    }
    // 3 - by name; the last of equal names wins
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (n, c) in groups.iter() {
        by_name.insert(n.clone(), c.clone());
    }
    // 4 - the trees of the roots
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut result = Vec::new();
    for root in &roots {
        result.push(resolve_entry(
            root,
            &by_name,
            &mut visited,
            &mut vec![root.clone()],
        )?);
    }
    // 5 - recursion
    if visited.len() != by_name.len() {
        for name in &names {
            if !visited.contains(name) {
                let mut again = BTreeSet::new();
                resolve_entry(name, &by_name, &mut again, &mut vec![name.clone()])?;
                visited.extend(again);
            }
        }
        return Err("Illegal state: Recursion detected, but wasn't able to find it".to_owned());
    }
    Ok(result)
}

fn resolve_entry(
    name: &str,
    by_name: &HashMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
    path: &mut Vec<String>,
) -> Result<TreeEntry, String> {
    if visited.contains(name) {
        return Err(format!(
            "Recursion detected when trying to resolve group '{name}'. Whole recursion path: [{}]",
            path.join(", ")
        ));
    }
    visited.insert(name.to_owned());
    let mut children = Vec::new();
    let mut names = by_name.get(name).cloned().unwrap_or_default();
    names.sort_by(|a, b| java_cmp(a, b));
    for child in names {
        let mut next = path.clone();
        next.push(child.clone());
        children.push(resolve_entry(&child, by_name, visited, &mut next)?);
    }
    Ok(TreeEntry {
        name: name.to_owned(),
        children,
    })
}

/// `GroupLDAPStorageMapper.syncDataFromFederationProviderToKeycloak`.
async fn group_from_federation(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<MapperSync, SyncError> {
    let config = GroupConfig::read(p, mapper)?;
    let entries = config.all_ldap_groups(p).await?;
    let mut ldap_groups: Vec<(String, &Entry)> = Vec::new();
    let mut rep: Vec<(String, Vec<String>)> = Vec::new();
    for entry in &entries {
        let Some(name) = super::attribute_as_string(entry, &config.common.name_attribute) else {
            continue;
        };
        if config.preserve_inheritance {
            let mut children: Vec<String> = Vec::new();
            for dn in config.subgroups(entry) {
                if let Some(sub) = first_rdn_value(&dn, &config.common.name_attribute)
                    && !children.contains(&sub)
                {
                    children.push(sub);
                }
            }
            // A `HashSet` upstream.
            children.sort_by(|a, b| java_cmp(a, b));
            rep.push((name.to_owned(), children));
        }
        match ldap_groups.iter_mut().find(|(n, _)| n == name) {
            Some((_, e)) => *e = entry,
            None => ldap_groups.push((name.to_owned(), entry)),
        }
    }
    let mut tree = Tree::load(p, &config).await?;
    let mut result = SyncResult::empty();
    let mut visited: HashSet<String> = HashSet::new();
    if config.preserve_inheritance {
        let roots = resolve_group_tree(&mut rep, config.ignore_missing).map_err(SyncError::tree)?;
        // Pre-order, each entry under its parent.
        let mut stack: Vec<(&TreeEntry, Option<String>)> =
            roots.iter().rev().map(|r| (r, None)).collect();
        while let Some((node, parent)) = stack.pop() {
            let existing = tree
                .sub_groups(parent.as_deref())
                .into_iter()
                .find(|g| g.name == node.name);
            let group = match existing {
                Some(g) => {
                    result.updated += 1;
                    g
                }
                None => {
                    result.added += 1;
                    tree.create(&node.name, parent.as_deref())
                }
            };
            if let Some((_, entry)) = ldap_groups.iter().find(|(n, _)| *n == group.name) {
                tree.update_attributes(&group.id, &config.attributes, entry)
                    .await?;
            }
            visited.insert(group.id.clone());
            for child in node.children.iter().rev() {
                stack.push((child, Some(group.id.clone())));
            }
        }
    } else {
        for (name, entry) in &ldap_groups {
            let existing = tree.sub_groups(None).into_iter().find(|g| &g.name == name);
            // Each group is its own inner transaction upstream (`syncExistingGroup` / `syncNonExistingGroup`): a
            // `ModelException` (here a name or an attribute value past the 255 characters of its column, measured on
            // 26.5.3) counts `failed` and rolls that group back. A group created, or updated, and then rolled back at
            // the inner commit was counted `added` / `updated` first and is `failed` as well; the existing one stays
            // visited, so `drop.non.existing.groups.during.sync` keeps it.
            let overflow = config.attributes.iter().any(|a| {
                entry
                    .values(a)
                    .is_some_and(|vs| vs.iter().any(|v| v.chars().count() > COLUMN))
            });
            match existing {
                Some(g) => {
                    result.updated += 1;
                    visited.insert(g.id.clone());
                    if overflow {
                        error(&format!(
                            "Failed to update attributes of LDAP group {name}: "
                        ));
                        result.failed += 1;
                        continue;
                    }
                    tree.update_attributes(&g.id, &config.attributes, entry)
                        .await?;
                }
                None => {
                    if name.chars().count() > COLUMN {
                        error(&format!("Failed to sync group {name} from LDAP: "));
                        result.failed += 1;
                        continue;
                    }
                    result.added += 1;
                    if overflow {
                        error(&format!("Failed to sync group {name} from LDAP: "));
                        result.failed += 1;
                        continue;
                    }
                    let group = tree.create(name, None);
                    tree.update_attributes(&group.id, &config.attributes, entry)
                        .await?;
                    visited.insert(group.id.clone());
                }
            }
        }
    }
    if config.drop_non_existing {
        result.removed += tree.drop_unvisited(p, &visited).await?;
    }
    let writes = std::mem::take(&mut tree.writes);
    commit(p, writes).await?;
    let status = format!(
        "{} imported groups, {} updated groups, {} removed groups",
        result.added, result.updated, result.removed
    );
    Ok(MapperSync::with(result, status))
}

/// `GroupLDAPStorageMapper.syncDataFromKeycloakToFederationProvider`.
async fn group_to_federation(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<MapperSync, SyncError> {
    let mut result = SyncResult::empty();
    let status = |r: &SyncResult| {
        format!(
            "{} groups imported to LDAP, {} groups updated to LDAP, {} groups removed from LDAP",
            r.added, r.updated, r.removed
        )
    };
    let mode = mode_of(mapper)?;
    if mode != Mode::LdapOnly {
        warn(&format!(
            "Ignored sync for federation mapper '{}' as it's mode is '{}'",
            mapper.name.as_deref().unwrap_or(""),
            mode.name()
        ));
        return Ok(MapperSync::with(result, status(&result)));
    }
    let config = GroupConfig::read(p, mapper)?;
    let entries = config.all_ldap_groups(p).await?;
    // The LDAP groups by name: DN and member values.
    let mut ldap_groups: Vec<(String, Entry)> = Vec::new();
    for entry in entries {
        let Some(name) = entry
            .first(&config.common.name_attribute)
            .map(str::to_owned)
        else {
            continue;
        };
        match ldap_groups.iter_mut().find(|(n, _)| *n == name) {
            Some((_, e)) => *e = entry,
            None => ldap_groups.push((name, entry)),
        }
    }
    let mut tree = Tree::load(p, &config).await?;
    let mut seen: HashSet<String> = HashSet::new();
    // Create or update every Keycloak group, parents first.
    let mut stack: Vec<GroupData> = tree.sub_groups(None).into_iter().rev().collect();
    let mut order: Vec<GroupData> = Vec::new();
    while let Some(group) = stack.pop() {
        order.push(group.clone());
        let attrs = tree.attributes_of(&group.id).await?;
        let wanted: Vec<(String, Vec<String>)> = config
            .attributes
            .iter()
            .map(|a| {
                let mut values: Vec<String> = Vec::new();
                for (n, vs) in attrs.iter().filter(|(n, _)| n == a) {
                    let _ = n;
                    for v in vs {
                        if !values.contains(v) {
                            values.push(v.clone());
                        }
                    }
                }
                (a.clone(), values)
            })
            .collect();
        match ldap_groups.iter_mut().find(|(n, _)| *n == group.name) {
            None => {
                let dn = config.common.create(p, &group.name, &wanted).await?;
                let mut entry = Entry {
                    dn,
                    ..Entry::default()
                };
                entry.attributes.insert(
                    config.common.name_attribute.to_lowercase(),
                    vec![group.name.clone()],
                );
                entry.attributes.insert(
                    config.common.member_attribute.to_lowercase(),
                    vec![EMPTY_MEMBER.to_owned()],
                );
                ldap_groups.push((group.name.clone(), entry));
                result.added += 1;
            }
            Some((_, entry)) => {
                config.common.replace(p, &entry.dn.clone(), wanted).await?;
                result.updated += 1;
            }
        }
        seen.insert(group.name.clone());
        for child in tree.sub_groups(Some(&group.id)).into_iter().rev() {
            stack.push(child);
        }
    }
    if config.drop_non_existing {
        let doomed: Vec<(String, Entry)> = ldap_groups
            .iter()
            .filter(|(n, _)| !seen.contains(n))
            .cloned()
            .collect();
        for (name, entry) in doomed {
            config.common.remove(p, &entry.dn).await?;
            ldap_groups.retain(|(n, _)| *n != name);
            result.removed += 1;
        }
    }
    // Finally the memberships.
    if config.preserve_inheritance {
        for group in &order {
            let Some((_, entry)) = ldap_groups.iter().find(|(n, _)| *n == group.name) else {
                continue;
            };
            let (group_dn, mut to_remove) = (entry.dn.clone(), config.subgroups(entry));
            let kc_subgroups = tree.sub_groups(Some(&group.id));
            for sub in &kc_subgroups {
                let Some((_, sub_entry)) = ldap_groups.iter().find(|(n, _)| *n == sub.name) else {
                    continue;
                };
                match to_remove.iter().position(|d| same_dn(d, &sub_entry.dn)) {
                    Some(i) => {
                        to_remove.remove(i);
                    }
                    None => {
                        config
                            .common
                            .add_member(p, &group_dn, &sub_entry.dn)
                            .await?
                    }
                }
            }
            for dn in to_remove {
                config.common.remove_member(p, &group_dn, &dn).await?;
            }
        }
    }
    Ok(MapperSync::with(result, status(&result)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(name: &str, children: &[&str]) -> (String, Vec<String>) {
        (
            name.to_owned(),
            children.iter().map(|c| (*c).to_owned()).collect(),
        )
    }

    fn names(tree: &[TreeEntry]) -> Vec<String> {
        tree.iter()
            .map(|e| format!("{}({})", e.name, names(&e.children).join(",")))
            .collect()
    }

    /// `GroupTreeResolverTest`: roots, nesting and the three refusals.
    #[test]
    fn group_tree_resolves_and_refuses() {
        let mut ok = vec![
            group("a", &["b"]),
            group("b", &["c"]),
            group("c", &[]),
            group("d", &[]),
        ];
        assert_eq!(
            names(&resolve_group_tree(&mut ok, false).unwrap()),
            ["a(b(c()))", "d()"]
        );
        let mut two = vec![group("a", &["c"]), group("b", &["c"]), group("c", &[])];
        assert!(
            resolve_group_tree(&mut two, false)
                .unwrap_err()
                .contains("multiple parents")
        );
        let mut missing = vec![group("a", &["x"])];
        assert!(
            resolve_group_tree(&mut missing, false)
                .unwrap_err()
                .contains("doesn't exist")
        );
        let mut missing = vec![group("a", &["x"])];
        assert_eq!(
            names(&resolve_group_tree(&mut missing, true).unwrap()),
            ["a()"]
        );
        let mut cycle = vec![group("r", &[]), group("a", &["b"]), group("b", &["a"])];
        assert!(resolve_group_tree(&mut cycle, false).is_err());
    }

    #[test]
    fn dns_compare_as_ldap_names() {
        let groups = dn_components("ou=Groups, dc=keycloak,dc=org");
        assert!(is_descendant_of(
            "cn=g,ou=groups,dc=keycloak,dc=org",
            &groups
        ));
        assert!(is_descendant_of(
            "cn=g,ou=x\\,y,ou=Groups,dc=keycloak,dc=org",
            &groups
        ));
        assert!(!is_descendant_of("ou=Groups,dc=keycloak,dc=org", &groups));
        assert!(!is_descendant_of(
            "cn=empty-membership-placeholder",
            &groups
        ));
        assert!(same_dn(
            "CN=g,ou=Groups,dc=keycloak,dc=org",
            "cn=g, ou=groups,dc=keycloak,dc=org"
        ));
        assert_eq!(
            first_rdn_value("cn=g\\,h,ou=Groups", "CN").as_deref(),
            Some("g,h")
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A user's memberships

const MAPPER_TYPE: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";

impl Common {
    /// `UserRolesRetrieveStrategy.getLDAPRoleMappings` of `LoadRolesByMember`: the role or group entries whose
    /// membership attribute holds the user (`LDAPUtils.getMemberValueOfChildObject`: the DN, or the user's
    /// `membership.user.ldap.attribute` for a `UID` membership).
    async fn mappings_of(
        &self,
        p: &Provider<'_>,
        user: &Entry,
        more: &[String],
    ) -> Result<Vec<Entry>, SyncError> {
        if self.member_of() {
            return self.mappings_from_member_of(p, user, more).await;
        }
        let value = if self.dn_membership {
            user.dn.clone()
        } else {
            match user.first(&self.user_attribute) {
                Some(v) => v.to_owned(),
                None => return Ok(Vec::new()),
            }
        };
        // `LoadRolesByMemberRecursively.getMembershipCondition`: the attribute carries Active Directory's
        // `LDAP_MATCHING_RULE_IN_CHAIN` (`LDAPConstants`), whichever directory answers.
        let attribute = if self.recursive() {
            format!("{}{LDAP_MATCHING_RULE_IN_CHAIN}", self.member_attribute)
        } else {
            self.member_attribute.clone()
        };
        let condition = format!("({attribute}={})", directory::escape(&value));
        self.query_where(p, more, Some(&condition)).await
    }

    /// The strategy is `LoadRolesByMemberRecursively` (`LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY` or
    /// `LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY`).
    fn recursive(&self) -> bool {
        matches!(
            self.strategy.as_deref(),
            Some(
                "LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY"
                    | "LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY"
            )
        )
    }
}

/// `LDAPConstants.LDAP_MATCHING_RULE_IN_CHAIN`.
const LDAP_MATCHING_RULE_IN_CHAIN: &str = ":1.2.840.113556.1.4.1941:";

impl Common {
    /// The strategy is `GetRolesFromUserMemberOfAttribute` (`GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE` or
    /// `GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE`).
    fn member_of(&self) -> bool {
        is_member_of_strategy(self.strategy.as_deref())
    }

    /// `GetRolesFromUserMemberOfAttribute.getLDAPRoleMappings`: the user's `memberOf` values below the roles / groups
    /// DN name the entries to load, by one OR query on the name attribute (the custom filter and object classes
    /// apply); no value left means no query.
    async fn mappings_from_member_of(
        &self,
        p: &Provider<'_>,
        user: &Entry,
        more: &[String],
    ) -> Result<Vec<Entry>, SyncError> {
        let base = dn_components(&self.dn);
        let mut names: Vec<String> = Vec::new();
        for value in user.values(&self.member_of_attribute).unwrap_or_default() {
            if is_descendant_of(value, &base)
                && let Some(name) = first_rdn_value(value, &self.name_attribute)
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let condition = or_condition(&self.name_attribute, &names);
        self.query_where(p, more, Some(&condition)).await
    }
}

/// `memberof.ldap.attribute`, default `memberOf`.
fn member_of_attribute(mapper: &Component) -> String {
    first(&mapper.config, "memberof.ldap.attribute")
        .unwrap_or("memberOf")
        .to_owned()
}

fn is_member_of_strategy(strategy: Option<&str>) -> bool {
    matches!(
        strategy,
        Some("GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE" | "GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE")
    )
}

/// `beforeUserLDAPQuery` of the role and group mappers: the `memberOf` attribute a user query must return, one per
/// mapper using the `memberOf` strategy, in the mappers' `sortAsc` order.
pub fn user_query_attributes(p: &Provider<'_>) -> Vec<String> {
    let mut mappers = membership_mappers(p);
    mappers.reverse();
    mappers
        .into_iter()
        .filter(|m| is_member_of_strategy(first(&m.config, "user.roles.retrieve.strategy")))
        .map(member_of_attribute)
        .collect()
}

/// The mapper components of the provider in `LDAPMappersComparator.sortDesc` order (the group and role mappers
/// only; the user-attribute ones sort last there).
fn membership_mappers<'a>(p: &'a Provider<'_>) -> Vec<&'a Component> {
    let mut found: Vec<&Component> = p
        .realm
        .components
        .iter()
        .filter(|c| {
            c.parent_id.as_deref() == Some(p.component.id.as_str())
                && c.provider_type.as_deref() == Some(MAPPER_TYPE)
                && matches!(
                    c.provider_id.as_deref(),
                    Some(ROLE_MAPPER) | Some(GROUP_MAPPER)
                )
        })
        .collect();
    found.sort_by(|a, b| b.id.cmp(&a.id));
    found
}

/// `onImportUserFromLDAP(ldapUser, user, realm, true)` of the group and role mappers for the local user `user_id`
/// just imported from `entry`: in `IMPORT` mode the roles and groups the directory holds for the user are granted
/// and joined (a missing role is created, a missing group created or synced from the directory).
pub async fn on_import(
    p: &Provider<'_>,
    user_id: &str,
    username: &str,
    entry: &Entry,
) -> Result<(), String> {
    for mapper in membership_mappers(p) {
        let result = match mapper.provider_id.as_deref() {
            Some(ROLE_MAPPER) => import_roles(p, mapper, user_id, username, entry).await,
            _ => import_groups(p, mapper, user_id, username, entry).await,
        };
        result.map_err(|e| e.message)?;
    }
    Ok(())
}

async fn import_roles(
    p: &Provider<'_>,
    mapper: &Component,
    user_id: &str,
    username: &str,
    entry: &Entry,
) -> Result<(), SyncError> {
    // `mode` is read first (`getMode` throws for a missing one).
    if mode_of(mapper)? != Mode::Import {
        return Ok(());
    }
    let config = Common::read(p, mapper, true)?;
    let mappings = config.mappings_of(p, entry, &[]).await?;
    let Some(container) = role_container(p, mapper)? else {
        warn(&format!(
            "Ignored client role grant for federation mapper '{}' as client not found: '{}'",
            mapper.name.as_deref().unwrap_or(""),
            first(&mapper.config, "client.id").unwrap_or("")
        ));
        return Ok(());
    };
    let constraint = match &container {
        Container::Realm => p.realm.id.clone(),
        Container::Client(id) => id.clone(),
    };
    let mut writes = Vec::new();
    for ldap_role in &mappings {
        let Some(name) = ldap_role.first(&config.name_attribute) else {
            continue;
        };
        let rows = store::backend()
            .select(
                "keycloak_role",
                &[
                    ("client_realm_constraint", json!(constraint)),
                    ("name", json!(name)),
                ],
            )
            .await
            .map_err(SyncError::store)?;
        let role_id = match rows.first() {
            Some(r) => r.str("id").to_owned(),
            None => {
                let id = crate::crypto::uuid_v4();
                writes.push(role_insert_as(p, &container, name, &id));
                // Applied before the grant reads it back.
                commit(p, std::mem::take(&mut writes)).await?;
                id
            }
        };
        log_as(
            Level::Debug,
            CATEGORY,
            &format!("Granting role [{name}] to user [{username}] during import from LDAP"),
        );
        grant(user_id, &role_id).await?;
    }
    Ok(())
}

/// `UserModel.grantRole`: nothing when the user holds the role directly.
async fn grant(user_id: &str, role_id: &str) -> Result<(), SyncError> {
    let backend = store::backend();
    let held = backend
        .select(
            "user_role_mapping",
            &[("user_id", json!(user_id)), ("role_id", json!(role_id))],
        )
        .await
        .map_err(SyncError::store)?;
    if held.is_empty() {
        backend
            .execute(&[Write::Insert {
                table: "user_role_mapping",
                values: vec![("role_id", json!(role_id)), ("user_id", json!(user_id))],
            }])
            .await
            .map_err(SyncError::store)?;
    }
    Ok(())
}

async fn import_groups(
    p: &Provider<'_>,
    mapper: &Component,
    user_id: &str,
    username: &str,
    entry: &Entry,
) -> Result<(), SyncError> {
    if mode_of(mapper)? != Mode::Import {
        return Ok(());
    }
    let config = GroupConfig::read(p, mapper)?;
    let mappings = config
        .common
        .mappings_of(p, entry, &config.attributes)
        .await?;
    if mappings.is_empty() {
        return Ok(());
    }
    let mut synced = false;
    for ldap_group in &mappings {
        let Some(name) = ldap_group.first(&config.common.name_attribute) else {
            continue;
        };
        let name = name.to_owned();
        let found =
            find_or_sync(p, mapper, &config, &name, ldap_group, &mut synced, username).await?;
        if let Some(group) = found {
            log_as(
                Level::Debug,
                CATEGORY,
                &format!(
                    "User '{username}' joins group '{}' during import from LDAP",
                    group.name
                ),
            );
            join(user_id, &group.id).await?;
        }
    }
    Ok(())
}

/// `findKcGroupByLDAPGroup`: with a preserved inheritance the first group of that name anywhere below the groups
/// path, otherwise the child of the groups path.
fn find_kc_group(tree: &Tree, config: &GroupConfig, name: &str) -> Option<GroupData> {
    if config.preserve_inheritance {
        tree.all_groups().into_iter().find(|g| g.name == name)
    } else {
        tree.sub_groups(None).into_iter().find(|g| g.name == name)
    }
}

/// `UserModel.joinGroup`: nothing when the user is a member already.
async fn join(user_id: &str, group_id: &str) -> Result<(), SyncError> {
    let backend = store::backend();
    let held = backend
        .select(
            "user_group_membership",
            &[("user_id", json!(user_id)), ("group_id", json!(group_id))],
        )
        .await
        .map_err(SyncError::store)?;
    if held.is_empty() {
        backend
            .execute(&[Write::Insert {
                table: "user_group_membership",
                values: vec![
                    ("group_id", json!(group_id)),
                    ("user_id", json!(user_id)),
                    ("membership_type", json!("UNMANAGED")),
                ],
            }])
            .await
            .map_err(SyncError::store)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// The user proxy

use crate::users::User;

/// What a mapper's `proxy` answers for a grant, a delete, a join or a leave.
#[derive(Debug)]
pub enum Routed {
    /// Not the mapper's: the database (the next delegate) takes it.
    Database,
    /// The mapper handled it against the directory (or decided nothing is to be done).
    Done,
    /// A `ModelException`.
    Refused(String),
}

/// The proxy mappers of the provider in `LDAPMappersComparator.sortAsc` order (the delegates wrap in that order, the
/// last is the outermost): the group and role mappers whose mode is not `IMPORT`.
fn proxy_mappers<'a>(p: &'a Provider<'_>) -> Vec<&'a Component> {
    let mut found = membership_mappers(p);
    found.reverse();
    found
        .into_iter()
        .filter(|m| mode_of(m).is_ok_and(|mode| mode != Mode::Import))
        .collect()
}

/// Whether any mapper of the provider proxies a user's roles or groups.
pub fn proxies(p: &Provider<'_>) -> bool {
    !proxy_mappers(p).is_empty()
        || !hardcoded_mappers(p, HARDCODED_ROLE_MAPPER).is_empty()
        || !hardcoded_mappers(p, HARDCODED_GROUP_MAPPER).is_empty()
}

pub const HARDCODED_ROLE_MAPPER: &str = "hardcoded-ldap-role-mapper";
pub const HARDCODED_GROUP_MAPPER: &str = "hardcoded-ldap-group-mapper";

/// The provider's mappers of `provider_id` (`HardcodedLDAPRoleStorageMapper`, `HardcodedLDAPGroupStorageMapper`), in the order [`membership_mappers`] uses.
fn hardcoded_mappers<'a>(p: &'a Provider<'_>, provider_id: &str) -> Vec<&'a Component> {
    let mut found: Vec<&Component> = p
        .realm
        .components
        .iter()
        .filter(|c| {
            c.parent_id.as_deref() == Some(p.component.id.as_str())
                && c.provider_type.as_deref() == Some(MAPPER_TYPE)
                && c.provider_id.as_deref() == Some(provider_id)
        })
        .collect();
    found.sort_by(|a, b| b.id.cmp(&a.id));
    found
}

/// `HardcodedLDAPRoleStorageMapper.getRole`: `KeycloakModelUtils.getRoleFromString` of the mapper's `role` (a client
/// role for the first split at a dot, from the last one, whose prefix names a client; else a realm role), its id.
fn hardcoded_role(p: &Provider<'_>, mapper: &Component) -> Option<String> {
    let name = first(&mapper.config, "role")?;
    let realm = p.realm;
    let found = 'found: {
        let mut end = name.len();
        let mut tries = 0;
        while let Some(i) = name[..end].rfind('.') {
            tries += 1;
            if tries > 25 {
                break 'found None;
            }
            if let Some(client) = realm.client_by_client_id(&name[..i]) {
                let role = &name[i + 1..];
                break 'found realm
                    .roles
                    .values()
                    .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role)
                    .map(|r| r.id.clone());
            }
            if i == 0 {
                break;
            }
            end = i;
        }
        realm
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == name)
            .map(|r| r.id.clone())
    };
    if found.is_none() {
        // The upstream format has no arguments for its two placeholders.
        warn("Hardcoded role '%s' configured in mapper '%s' is not available anymore");
    }
    found
}

/// `HardcodedLDAPGroupStorageMapper.getGroup`: `KeycloakModelUtils.findGroupByPath` of the mapper's `group`, its id.
async fn hardcoded_group(
    p: &Provider<'_>,
    mapper: &Component,
) -> Result<Option<String>, SyncError> {
    let Some(path) = first(&mapper.config, "group") else {
        return Ok(None);
    };
    let rows = store::backend()
        .select("keycloak_group", &[("realm_id", json!(p.realm.id))])
        .await
        .map_err(SyncError::store)?;
    let found = groups::find_id_by_path(&path, |parent, name| {
        rows.iter()
            .find(|g| {
                g.str("name") == name
                    && g.opt("parent_group").filter(|p| !p.trim().is_empty()) == parent
                    && g.value("type").as_i64().unwrap_or(0) == 0
            })
            .map(|g| g.str("id").to_owned())
    });
    if found.is_none() {
        warn("Hardcoded group '%s' configured in mapper '%s' is not available anymore");
    }
    Ok(found)
}

/// The hardcoded role mappers' `proxy`: `getRoleMappingsStream` (and `hasRole`) add the role.
fn proxy_hardcoded_roles(p: &Provider<'_>, user: &mut User) {
    for mapper in hardcoded_mappers(p, HARDCODED_ROLE_MAPPER) {
        if let Some(id) = hardcoded_role(p, mapper)
            && !user.role_ids.contains(&id)
        {
            user.role_ids.push(id);
        }
    }
}

/// The hardcoded group mappers' `proxy`: `getGroupsStream` (and `isMemberOf`) add the group.
async fn proxy_hardcoded_groups(p: &Provider<'_>, user: &mut User) -> Result<(), SyncError> {
    let mappers = hardcoded_mappers(p, HARDCODED_GROUP_MAPPER);
    if mappers.is_empty() {
        return Ok(());
    }
    let mut merged: Vec<(crate::users::Group, Vec<Vec<(String, String)>>)> =
        std::mem::take(&mut user.groups)
            .into_iter()
            .zip(std::mem::take(&mut user.group_attributes))
            .collect();
    for mapper in mappers {
        let Some(id) = hardcoded_group(p, mapper).await? else {
            continue;
        };
        if merged.iter().any(|(g, _)| g.id == id) {
            continue;
        }
        if let Some(loaded) = crate::users::group_with_lineage(&id)
            .await
            .map_err(SyncError::store)?
        {
            merged.push(loaded);
        }
    }
    merged.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    for (g, a) in merged {
        user.groups.push(g);
        user.group_attributes.push(a);
    }
    Ok(())
}

/// `deleteRoleMapping` of a hardcoded role mapper's role: `ModelException`.
fn hardcoded_role_refusal(
    p: &Provider<'_>,
    role_name: &str,
    role_client: Option<&str>,
) -> Option<Routed> {
    let role = p.realm.roles.values().find(|r| {
        r.name == role_name
            && match role_client {
                None => r.client.is_none(),
                Some(c) => r.client.as_deref() == Some(c),
            }
    })?;
    hardcoded_mappers(p, HARDCODED_ROLE_MAPPER)
        .into_iter()
        .any(|m| hardcoded_role(p, m).as_deref() == Some(role.id.as_str()))
        .then(|| {
            Routed::Refused("Not possible to delete role. It's hardcoded by LDAP mapper".into())
        })
}

/// The ids of the container's roles in the realm model.
fn container_role_ids(p: &Provider<'_>, container: &Container) -> HashSet<String> {
    p.realm
        .roles
        .values()
        .filter(|r| match container {
            Container::Realm => r.client.is_none(),
            Container::Client(id) => r.client.as_deref() == Some(id.as_str()),
        })
        .map(|r| r.id.clone())
        .collect()
}

/// The id of the container's role `name`, if it has one.
async fn role_id(
    p: &Provider<'_>,
    container: &Container,
    name: &str,
) -> Result<Option<String>, SyncError> {
    let constraint = match container {
        Container::Realm => p.realm.id.clone(),
        Container::Client(id) => id.clone(),
    };
    let rows = store::backend()
        .select(
            "keycloak_role",
            &[
                ("client_realm_constraint", json!(constraint)),
                ("name", json!(name)),
            ],
        )
        .await
        .map_err(SyncError::store)?;
    Ok(rows.first().map(|r| r.str("id").to_owned()))
}

/// [`role_id`], the role created when the container has none (`getLDAPRoleMappingsConverted`).
async fn role_id_or_create(
    p: &Provider<'_>,
    container: &Container,
    name: &str,
) -> Result<String, SyncError> {
    if let Some(id) = role_id(p, container, name).await? {
        return Ok(id);
    }
    let id = crate::crypto::uuid_v4();
    commit(p, vec![role_insert_as(p, container, name, &id)]).await?;
    Ok(id)
}

/// The mappers' `proxy` of a loaded user: each non-`IMPORT` role mapper merges the directory's role mappings into
/// the user's (`LDAP_ONLY` drops the database's mappings of its container), each group mapper the directory's groups
/// (`LDAP_ONLY` on the top-level groups path drops the groups below it, other mappers' too).
///
/// A mapper's directory error is not raised here: the proxied user's mapping reads raise it
/// (`User::proxy_roles_error`, `User::proxy_groups_error`), as upstream's lazy `getRoleMappingsStream` /
/// `getGroupsStream` do.
pub async fn proxy(p: &Provider<'_>, user: &mut User, entry: &Entry) {
    for mapper in proxy_mappers(p) {
        if mapper.provider_id.as_deref() == Some(ROLE_MAPPER) {
            if let Err(e) = proxy_roles(p, mapper, user, entry).await {
                user.proxy_roles_error.get_or_insert(e.message);
            }
        } else if let Err(e) = proxy_groups(p, mapper, user, entry).await {
            user.proxy_groups_error.get_or_insert(e.message);
        }
    }
    proxy_hardcoded_roles(p, user);
    if let Err(e) = proxy_hardcoded_groups(p, user).await {
        user.proxy_groups_error.get_or_insert(e.message);
    }
}

async fn proxy_roles(
    p: &Provider<'_>,
    mapper: &Component,
    user: &mut User,
    entry: &Entry,
) -> Result<(), SyncError> {
    let Some(container) = role_container(p, mapper)? else {
        return Ok(());
    };
    let config = Common::read(p, mapper, true)?;
    let mut ids = Vec::new();
    for ldap_role in config.mappings_of(p, entry, &[]).await? {
        if let Some(name) = ldap_role.first(&config.name_attribute) {
            let id = if super::session::mappings_unread() {
                let Some(id) = role_id(p, &container, name).await? else {
                    user.mappings_unread = true;
                    continue;
                };
                id
            } else {
                role_id_or_create(p, &container, name).await?
            };
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    if mode_of(mapper)? == Mode::LdapOnly {
        let own = container_role_ids(p, &container);
        user.role_ids.retain(|id| !own.contains(id));
    }
    if let Some(realm) = crate::realm::realm_by_id(&p.realm.id) {
        let roles = ids.iter().filter_map(|id| realm.roles.get(id).cloned());
        user.directory_roles.extend(roles);
    }
    for id in ids {
        if !user.role_ids.contains(&id) {
            user.role_ids.push(id);
        }
    }
    Ok(())
}

async fn proxy_groups(
    p: &Provider<'_>,
    mapper: &Component,
    user: &mut User,
    entry: &Entry,
) -> Result<(), SyncError> {
    let config = GroupConfig::read(p, mapper)?;
    let mode = mode_of(mapper)?;
    let mappings = config
        .common
        .mappings_of(p, entry, &config.attributes)
        .await?;
    let mut found: Vec<(crate::users::Group, Vec<Vec<(String, String)>>)> = Vec::new();
    let mut synced = false;
    for ldap_group in &mappings {
        let Some(name) = ldap_group.first(&config.common.name_attribute) else {
            continue;
        };
        let name = name.to_owned();
        if super::session::mappings_unread()
            && find_kc_group(&Tree::load(p, &config).await?, &config, &name).is_none()
        {
            user.mappings_unread = true;
            continue;
        }
        if let Some(group) = find_or_sync(
            p,
            mapper,
            &config,
            &name,
            ldap_group,
            &mut synced,
            &user.username,
        )
        .await?
        {
            if found.iter().any(|(g, _)| g.id == group.id) {
                continue;
            }
            if let Some(loaded) = crate::users::group_with_lineage(&group.id)
                .await
                .map_err(SyncError::store)?
            {
                found.push(loaded);
            }
        }
    }
    // `isTopLevelGroupsPath() && LDAP_ONLY`: just the mappings from the directory.
    let top_level = config.path == "/";
    let mut merged: Vec<(crate::users::Group, Vec<Vec<(String, String)>>)> = found;
    // The groups below this delegate (the database's, other mappers'): dropped for a top-level `LDAP_ONLY` mapper,
    // otherwise merged after the directory's (they were kept beside the directory's before).
    let below: Vec<_> = std::mem::take(&mut user.groups)
        .into_iter()
        .zip(std::mem::take(&mut user.group_attributes))
        .collect();
    if !(top_level && mode == Mode::LdapOnly) {
        for (g, a) in below {
            if !merged.iter().any(|(m, _)| m.id == g.id) {
                merged.push((g, a));
            }
        }
    }
    merged.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    for (g, a) in merged {
        user.groups.push(g);
        user.group_attributes.push(a);
    }
    Ok(())
}

/// `findKcGroupOrSyncFromLDAP`: the group of `name` below the groups path (anywhere below it with a preserved
/// inheritance), otherwise created (without inheritance) or, with it, found after one full sync from the directory.
async fn find_or_sync(
    p: &Provider<'_>,
    mapper: &Component,
    config: &GroupConfig,
    name: &str,
    ldap_group: &Entry,
    synced: &mut bool,
    username: &str,
) -> Result<Option<GroupData>, SyncError> {
    let mut tree = Tree::load(p, config).await?;
    let mut found = find_kc_group(&tree, config, name);
    if found.is_none() {
        if config.preserve_inheritance {
            // Better to sync all groups from the directory with the inheritance preserved.
            if !*synced {
                group_from_federation(p, mapper).await?;
                *synced = true;
                tree = Tree::load(p, config).await?;
                found = find_kc_group(&tree, config, name);
            }
        } else {
            let group = tree.create(name, None);
            tree.update_attributes(&group.id, &config.attributes, ldap_group)
                .await?;
            let writes = std::mem::take(&mut tree.writes);
            commit(p, writes).await?;
            found = Some(group);
        }
        if found.is_none() {
            warn(&format!(
                "User '{username}' is member of group '{name}', which doesn't exist in LDAP"
            ));
        }
    }
    Ok(found)
}

impl Common {
    /// `LDAPUtils.getMemberValueOfChildObject` of the user.
    fn member_value(&self, user: &Entry) -> Option<String> {
        if self.dn_membership {
            Some(user.dn.clone())
        } else {
            user.first(&self.user_attribute).map(str::to_owned)
        }
    }

    /// `loadLDAPRoleByName` / `loadLDAPGroupByName` (`more` the attributes returned besides the name).
    async fn by_name(
        &self,
        p: &Provider<'_>,
        name: &str,
        more: &[String],
    ) -> Result<Option<Entry>, SyncError> {
        let mut returning = vec![self.member_attribute.clone()];
        returning.extend(more.iter().cloned());
        let condition = format!("({}={})", self.name_attribute, directory::escape(name));
        Ok(self
            .query_where(p, &returning, Some(&condition))
            .await?
            .into_iter()
            .next())
    }

    /// The entry of this name that holds the user as a member (`deleteRoleMapping` / `leaveGroup`'s query).
    async fn mapping_of(
        &self,
        p: &Provider<'_>,
        name: &str,
        user: &Entry,
    ) -> Result<Option<Entry>, SyncError> {
        let Some(value) = self.member_value(user) else {
            return Ok(None);
        };
        let condition = format!(
            "({}={})({}={})",
            self.name_attribute,
            directory::escape(name),
            self.member_attribute,
            directory::escape(&value)
        );
        let returning = vec![self.member_attribute.clone()];
        Ok(self
            .query_where(p, &returning, Some(&condition))
            .await?
            .into_iter()
            .next())
    }
}

/// The user's directory entry as the request's session manages it (`loadAndValidateUser`).
async fn user_entry(p: &Provider<'_>, user: &User) -> Result<Entry, SyncError> {
    let uuid = user
        .first_attribute(super::LDAP_ID)
        .ok_or_else(|| SyncError::model("User has no LDAP_ID"))?;
    match p.load_managed(&user.id, &uuid).await {
        Ok(Some(entry)) => Ok(entry),
        Ok(None) => Err(SyncError::model(format!(
            "LDAP user '{}' no longer exists",
            user.username
        ))),
        Err(super::Lookup::Unavailable(m, _) | super::Lookup::Error(m)) => Err(SyncError::model(m)),
    }
}

fn in_container(container: &Container, role_client: Option<&str>) -> bool {
    match container {
        Container::Realm => role_client.is_none(),
        Container::Client(id) => role_client == Some(id.as_str()),
    }
}

/// `LDAPRoleMappingsUserDelegate.grantRole` down the delegate chain: an `LDAP_ONLY` mapper whose container holds the
/// role adds the mapping in the directory (creating the directory role), anything else reaches the database.
pub async fn grant_role(
    p: &Provider<'_>,
    user: &User,
    role_name: &str,
    role_client: Option<&str>,
) -> Result<Routed, SyncError> {
    let mappers: Vec<_> = proxy_mappers(p)
        .into_iter()
        .rev()
        .filter(|m| m.provider_id.as_deref() == Some(ROLE_MAPPER))
        .collect();
    for mapper in mappers {
        let Some(container) = role_container(p, mapper)? else {
            continue;
        };
        if mode_of(mapper)? == Mode::LdapOnly && in_container(&container, role_client) {
            let config = Common::read(p, mapper, true)?;
            let entry = user_entry(p, user).await?;
            let ldap_role = match config.by_name(p, role_name, &[]).await? {
                Some(r) => r,
                None => {
                    let dn = config.create(p, role_name, &[]).await?;
                    Entry {
                        dn,
                        ..Entry::default()
                    }
                }
            };
            let Some(value) = config.member_value(&entry) else {
                return Ok(Routed::Done);
            };
            config.add_member(p, &ldap_role.dn, &value).await?;
            super::session::evict(&user.id);
            return Ok(Routed::Done);
        }
    }
    Ok(Routed::Database)
}

/// `LDAPRoleMappingsUserDelegate.deleteRoleMapping` down the chain.
pub async fn delete_role_mapping(
    p: &Provider<'_>,
    user: &User,
    role_name: &str,
    role_client: Option<&str>,
) -> Result<Routed, SyncError> {
    if let Some(refused) = hardcoded_role_refusal(p, role_name, role_client) {
        return Ok(refused);
    }
    let mappers: Vec<_> = proxy_mappers(p)
        .into_iter()
        .rev()
        .filter(|m| m.provider_id.as_deref() == Some(ROLE_MAPPER))
        .collect();
    for mapper in mappers {
        let Some(container) = role_container(p, mapper)? else {
            continue;
        };
        if !in_container(&container, role_client) {
            continue;
        }
        let config = Common::read(p, mapper, true)?;
        let mode = mode_of(mapper)?;
        let entry = user_entry(p, user).await?;
        match config.mapping_of(p, role_name, &entry).await? {
            // Not in the directory: nothing to do for `LDAP_ONLY`, the database's for `READ_ONLY`.
            None if mode == Mode::ReadOnly => continue,
            None => return Ok(Routed::Done),
            Some(_) if mode == Mode::ReadOnly => {
                return Ok(Routed::Refused(
                    "Not possible to delete LDAP role mappings as mapper mode is READ_ONLY".into(),
                ));
            }
            Some(ldap_role) => {
                if let Some(value) = config.member_value(&entry) {
                    config.remove_member(p, &ldap_role.dn, &value).await?;
                }
                super::session::evict(&user.id);
                return Ok(Routed::Done);
            }
        }
    }
    Ok(Routed::Database)
}

/// `isGroupInGroupPath`.
async fn in_group_path(
    p: &Provider<'_>,
    config: &GroupConfig,
    group_id: &str,
) -> Result<bool, SyncError> {
    if config.path == "/" {
        return Ok(true);
    }
    let tree = Tree::load(p, config).await?;
    let Some(top) = tree.path_group.as_deref() else {
        return Ok(false);
    };
    let mut at = Some(group_id.to_owned());
    while let Some(id) = at {
        if id == top {
            return Ok(true);
        }
        at = tree
            .groups
            .iter()
            .find(|g| g.id == id)
            .and_then(|g| g.parent.clone());
    }
    Ok(false)
}

/// `LDAPGroupMappingsUserDelegate.joinGroup` down the chain: an `LDAP_ONLY` mapper whose groups path holds the group
/// adds the membership in the directory (creating the directory group from the Keycloak one).
pub async fn join_group(
    p: &Provider<'_>,
    user: &User,
    group: &crate::admin::groups::GroupData,
) -> Result<Routed, SyncError> {
    let mappers: Vec<_> = proxy_mappers(p)
        .into_iter()
        .rev()
        .filter(|m| m.provider_id.as_deref() == Some(GROUP_MAPPER))
        .collect();
    for mapper in mappers {
        if mode_of(mapper)? != Mode::LdapOnly {
            continue;
        }
        let config = GroupConfig::read(p, mapper)?;
        if !in_group_path(p, &config, &group.id).await? {
            continue;
        }
        let entry = user_entry(p, user).await?;
        let ldap_group = match config
            .common
            .by_name(p, &group.name, &config.attributes)
            .await?
        {
            Some(g) => g,
            None => {
                let dn = sync_group_to_directory(p, &config, group).await?;
                Entry {
                    dn,
                    ..Entry::default()
                }
            }
        };
        if let Some(value) = config.common.member_value(&entry) {
            config.common.add_member(p, &ldap_group.dn, &value).await?;
        }
        super::session::evict(&user.id);
        return Ok(Routed::Done);
    }
    Ok(Routed::Database)
}

/// `addGroupMappingInLDAP` for a group the directory lacks: with a preserved inheritance the highest predecessor
/// absent from the directory is synced with its subgroups and their memberships and the joined group (not the
/// highest predecessor, as upstream has it) is added as a member of the highest one's parent directory group
/// (GroupLDAPStorageMapper.java:593-611); otherwise the group and its subgroups are created without memberships
/// (`:612-617`). The DN of the directory group of `group`.
async fn sync_group_to_directory(
    p: &Provider<'_>,
    config: &GroupConfig,
    group: &crate::admin::groups::GroupData,
) -> Result<String, SyncError> {
    let mut tree = Tree::load(p, config).await?;
    let mut highest = group.clone();
    if config.preserve_inheritance {
        // `getHighestPredecessorNotExistentInLdap`.
        loop {
            let Some(parent_id) = highest.parent.clone() else {
                break;
            };
            if Some(parent_id.as_str()) == tree.path_group.as_deref() {
                break;
            }
            let Some(parent) = tree.groups.iter().find(|g| g.id == parent_id).cloned() else {
                break;
            };
            if config
                .common
                .by_name(p, &parent.name, &config.attributes)
                .await?
                .is_some()
            {
                break;
            }
            highest = parent;
        }
    }
    let root = if config.preserve_inheritance {
        highest
    } else {
        group.clone()
    };
    // `processKeycloakGroupSyncToLDAP`: each group of the subtree is created (the map of synced groups starts empty).
    let mut created: Vec<(crate::admin::groups::GroupData, String)> = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(g) = stack.pop() {
        let current = tree.attributes_of(&g.id).await?;
        let extra: Vec<(String, Vec<String>)> = config
            .attributes
            .iter()
            .filter_map(|a| {
                current
                    .iter()
                    .find(|(n, _)| n == a)
                    .map(|(n, v)| (n.clone(), v.clone()))
            })
            .collect();
        let dn = config.common.create(p, &g.name, &extra).await?;
        created.push((g.clone(), dn));
        for child in tree.sub_groups(Some(&g.id)).into_iter().rev() {
            stack.push(child);
        }
    }
    if config.preserve_inheritance {
        // `processKeycloakGroupMembershipsSyncToLDAP`: the subgroups become members of their group.
        for (g, dn) in &created {
            for sub in tree.sub_groups(Some(&g.id)) {
                if let Some((_, sub_dn)) = created.iter().find(|(c, _)| c.id == sub.id) {
                    config.common.add_member(p, dn, sub_dn).await?;
                }
            }
        }
    }
    let dn = created
        .iter()
        .find(|(g, _)| g.id == group.id)
        .map(|(_, dn)| dn.clone())
        .unwrap_or_default();
    if config.preserve_inheritance
        && let Some(parent_id) = root.parent.as_deref()
        && Some(parent_id) != tree.path_group.as_deref()
        && let Some(parent) = tree.groups.iter().find(|g| g.id == parent_id)
        && let Some(ldap_parent) = config
            .common
            .by_name(p, &parent.name, &config.attributes)
            .await?
    {
        config.common.add_member(p, &ldap_parent.dn, &dn).await?;
    }
    Ok(dn)
}

/// `LDAPGroupMappingsUserDelegate.leaveGroup` down the chain.
pub async fn leave_group(
    p: &Provider<'_>,
    user: &User,
    group: &crate::admin::groups::GroupData,
) -> Result<Routed, SyncError> {
    for mapper in hardcoded_mappers(p, HARDCODED_GROUP_MAPPER) {
        if hardcoded_group(p, mapper).await?.as_deref() == Some(group.id.as_str()) {
            return Ok(Routed::Refused(
                "Not possible to delete group. It's hardcoded by LDAP mapper".into(),
            ));
        }
    }
    let mappers: Vec<_> = proxy_mappers(p)
        .into_iter()
        .rev()
        .filter(|m| m.provider_id.as_deref() == Some(GROUP_MAPPER))
        .collect();
    for mapper in mappers {
        let config = GroupConfig::read(p, mapper)?;
        let mode = mode_of(mapper)?;
        // A group outside the groups path goes to the next delegate first, and the mapper still asks the directory.
        let mut pass = !in_group_path(p, &config, &group.id).await?;
        let entry = user_entry(p, user).await?;
        match config.common.mapping_of(p, &group.name, &entry).await? {
            None if mode == Mode::ReadOnly => pass = true,
            None => {}
            Some(_) if mode == Mode::ReadOnly => {
                return Ok(Routed::Refused(
                    "Not possible to delete LDAP group mappings as mapper mode is READ_ONLY".into(),
                ));
            }
            Some(ldap_group) => {
                if let Some(value) = config.common.member_value(&entry) {
                    config
                        .common
                        .remove_member(p, &ldap_group.dn, &value)
                        .await?;
                }
                super::session::evict(&user.id);
            }
        }
        if !pass {
            return Ok(Routed::Done);
        }
    }
    Ok(Routed::Database)
}

// ---------------------------------------------------------------------------------------------------------------
// Members of a role or a group

impl Provider<'_> {
    /// `MembershipType.getGroupMembers` of the directory entry `ldap_group` with the mapper's `common`: the users
    /// the entry names as members (full DNs below the users DN with the provider's RDN attribute, or `UID` values
    /// of the mapper's user attribute), loaded by one OR query and answered as local users (`importUserFromLDAP`
    /// with `NOT_FORCED_RETURN_EXISTING`), `first` skipped and at most `max`.
    async fn members_of(
        &self,
        common: &Common,
        ldap_group: &Entry,
        first: usize,
        max: usize,
    ) -> Result<Vec<User>, SyncError> {
        let memberships = self
            .existing_memberships(ldap_group, &common.member_attribute)
            .await?;
        let (attribute, wanted): (String, Vec<String>) = if common.dn_membership {
            let users_dn = dn_components(&self.users_dn());
            let rdn = self.rdn_attribute();
            let mut dns: Vec<(String, String)> = Vec::new();
            for m in &memberships {
                if is_descendant_of(m, &users_dn)
                    && let Some(v) = first_rdn_value(m, &rdn)
                    && !dns.iter().any(|(d, _)| same_dn(d, m))
                {
                    dns.push((m.clone(), v));
                }
            }
            if dns.len() <= first {
                return Ok(Vec::new());
            }
            (rdn, dns.into_iter().map(|(d, _)| d).collect())
        } else {
            let mut uids: Vec<String> = Vec::new();
            for m in memberships {
                if !uids.contains(&m) {
                    uids.push(m);
                }
            }
            if uids.len() <= first {
                return Ok(Vec::new());
            }
            (common.user_attribute.clone(), uids)
        };
        let condition = if common.dn_membership {
            let rdn = attribute.clone();
            let values: Vec<String> = wanted
                .iter()
                .filter_map(|d| first_rdn_value(d, &rdn))
                .collect();
            or_condition(&attribute, &values)
        } else {
            or_condition(&attribute, &wanted)
        };
        let entries = self
            .query(&condition)
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let mut users = Vec::new();
        for entry in entries
            .iter()
            .filter(|e| !common.dn_membership || wanted.iter().any(|d| same_dn(d, &e.dn)))
            .skip(first)
            .take(max)
        {
            if let Some(u) = self.existing_or_imported(entry).await? {
                users.push(u);
            }
        }
        Ok(users)
    }

    /// `LDAPUtils.getExistingMemberships` (`fillRangedAttribute`): the entry's values of `attribute`. A directory that
    /// answers a large attribute in ranges (`member;range=0-29`) is asked for the rest at the entry's
    /// DN (`member;range=30-*`, and on) until a range ends with `*`.
    async fn existing_memberships(
        &self,
        entry: &Entry,
        attribute: &str,
    ) -> Result<Vec<String>, SyncError> {
        let prefix = format!("{};range=", attribute.to_lowercase());
        // `rangePattern`: `<name>;range=<low>-<high or *>`; the high bound of an incomplete range.
        let ranged = |e: &Entry| -> Option<(Vec<String>, Option<usize>)> {
            e.attributes.iter().find_map(|(k, v)| {
                let range = k.strip_prefix(&prefix)?;
                let high = range.rsplit_once('-')?.1;
                Some((
                    v.clone(),
                    if high == "*" { None } else { high.parse().ok() },
                ))
            })
        };
        let Some((mut values, mut high)) = ranged(entry) else {
            return Ok(entry.values(attribute).unwrap_or_default().to_vec());
        };
        while let Some(h) = high {
            let wanted = vec![format!("{attribute};range={}-*", h + 1)];
            let operation = format!("LdapOperation: search\n baseDn: {}", entry.dn);
            let mut c = directory::connect(&self.settings())
                .await
                .map_err(|e| SyncError::ldap(&e))?;
            let found = c
                .search(&entry.dn, 0, "(objectclass=*)", &wanted, operation)
                .await;
            c.close().await;
            let next = found.map_err(|e| SyncError::ldap(&e))?.into_iter().next();
            match next.as_ref().and_then(ranged) {
                Some((more, next_high)) => {
                    values.extend(more);
                    // A range that does not move on ends the reads.
                    high = next_high.filter(|n| *n > h);
                }
                None => {
                    // The rest answered without a range: the attribute itself.
                    if let Some(rest) = next.as_ref().and_then(|e| e.values(attribute)) {
                        values.extend(rest.iter().cloned());
                    }
                    high = None;
                }
            }
        }
        Ok(values)
    }

    /// `GetRolesFromUserMemberOfAttribute.getLDAPRoleMembers`: the users whose `memberOf` attribute holds the role or
    /// group entry's DN (`searchForUserByUserAttributeStream`), `first` skipped and at most `max`.
    async fn members_by_member_of(
        &self,
        common: &Common,
        ldap_group: &Entry,
        first: usize,
        max: usize,
    ) -> Result<Vec<User>, SyncError> {
        let condition = format!(
            "({}={})",
            common.member_of_attribute,
            directory::escape(&ldap_group.dn)
        );
        let entries = self
            .query(&condition)
            .await
            .map_err(|e| SyncError::ldap(&e))?;
        let mut users = Vec::new();
        for entry in entries.iter().skip(first).take(max) {
            if let Some(u) = self.existing_or_imported(entry).await? {
                users.push(u);
            }
        }
        Ok(users)
    }

    /// `importUserFromLDAP(.., ImportType.NOT_FORCED_RETURN_EXISTING)`.
    async fn existing_or_imported(&self, entry: &Entry) -> Result<Option<User>, SyncError> {
        let found = if self.import_enabled() {
            let uuid = self.uuid(entry).map_err(SyncError::model)?;
            match super::local_by_ldap_id(&self.realm.id, &uuid)
                .await
                .map_err(SyncError::store)?
            {
                Some(id) => Some(super::Found::Local(id)),
                None => self.found(entry, true).await.map_err(SyncError::model)?,
            }
        } else {
            self.found(entry, true).await.map_err(SyncError::model)?
        };
        match found {
            Some(super::Found::Local(id)) => crate::users::stored_in(&self.realm.id, &id)
                .await
                .map_err(SyncError::store),
            Some(super::Found::Federated(u)) => Ok(Some(*u)),
            None => Ok(None),
        }
    }
}

/// `LDAPQueryConditionsBuilder.orCondition` over `attribute=value`.
fn or_condition(attribute: &str, values: &[String]) -> String {
    let parts: String = values
        .iter()
        .map(|v| format!("({attribute}={})", directory::escape(v)))
        .collect();
    if values.len() == 1 {
        parts
    } else {
        format!("(|{parts})")
    }
}

/// `LDAPStorageProvider.getRoleMembersStream` (`role`) or `getGroupMembersStream` of one provider: the first mapper
/// (in `sortAsc` order) whose members are not empty answers; an `IMPORT` mapper answers none (the local storage has
/// them), a group mapper none for a group outside its groups path.
pub async fn members(
    p: &Provider<'_>,
    role: bool,
    name: &str,
    group_id: Option<&str>,
) -> Result<Vec<User>, SyncError> {
    let mut mappers = membership_mappers(p);
    mappers.reverse();
    for mapper in mappers {
        let is_role = mapper.provider_id.as_deref() == Some(ROLE_MAPPER);
        if is_role != role {
            continue;
        }
        if mode_of(mapper)? == Mode::Import {
            continue;
        }
        let (common, more) = if role {
            (Common::read(p, mapper, true)?, Vec::new())
        } else {
            let config = GroupConfig::read(p, mapper)?;
            if let Some(id) = group_id
                && !in_group_path(p, &config, id).await?
            {
                continue;
            }
            let more = config.attributes.clone();
            (config.common, more)
        };
        let Some(ldap_group) = common.by_name(p, name, &more).await? else {
            continue;
        };
        let users = if common.member_of() {
            p.members_by_member_of(&common, &ldap_group, 0, usize::MAX)
                .await?
        } else {
            p.members_of(&common, &ldap_group, 0, usize::MAX).await?
        };
        if !users.is_empty() {
            return Ok(users);
        }
    }
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------------------------------------------
// The old suite's group mapper lambdas (`providers/testsuite/ldap_lambdas.rs`)

/// `LDAPTestUtils.getGroupMapper(mapperModel, ldapProvider, realm)` as the old suite's group mapper lambdas reach it,
/// with `LDAPUtils.addMember` / `deleteMember` beside it.
pub(crate) struct TestGroupMapper<'p, 'r> {
    p: &'p Provider<'r>,
    config: GroupConfig,
}

impl<'p, 'r> TestGroupMapper<'p, 'r> {
    pub(crate) fn of(p: &'p Provider<'r>, mapper: &Component) -> Result<Self, String> {
        let config = GroupConfig::read(p, mapper).map_err(|e| e.message)?;
        Ok(TestGroupMapper { p, config })
    }

    /// `getMembershipLdapAttribute`.
    pub(crate) fn member_attribute(&self) -> &str {
        &self.config.common.member_attribute
    }

    /// `getLDAPGroupsDn`.
    pub(crate) fn groups_dn(&self) -> &str {
        &self.config.common.dn
    }

    /// The DN `createLDAPGroup(name, …)` gives the group (`LDAPUtils.createLDAPGroup`), whatever the groups filter.
    pub(crate) fn dn_of(&self, name: &str) -> String {
        let c = &self.config.common;
        format!(
            "{}={},{}{}",
            c.name_attribute,
            super::escape_rdn_value(name),
            c.relative_create,
            c.dn
        )
    }

    /// `loadLDAPGroupByName(name)`: the entry with its members and mapped attributes.
    pub(crate) async fn group(&self, name: &str) -> Result<Option<Entry>, String> {
        self.config
            .common
            .by_name(self.p, name, &self.config.attributes)
            .await
            .map_err(|e| e.message)
    }

    /// `createLDAPGroup(name, attributes)`: the new entry's DN.
    pub(crate) async fn create(
        &self,
        name: &str,
        attributes: &[(String, String)],
    ) -> Result<String, String> {
        let extra: Vec<(String, Vec<String>)> = attributes
            .iter()
            .map(|(k, v)| (k.clone(), vec![v.clone()]))
            .collect();
        self.config
            .common
            .create(self.p, name, &extra)
            .await
            .map_err(|e| e.message)
    }

    /// `LDAPUtils.getMemberValueOfChildObject(user, membershipType, membershipUserLdapAttribute)`.
    pub(crate) fn member_value(&self, user: &Entry) -> Option<String> {
        self.config.common.member_value(user)
    }

    /// `ldapProvider.getLdapIdentityStore().update(group)` after `setSingleAttribute(name, value)` (`setAttribute(name,
    /// null)` for `None`, which removes it).
    pub(crate) async fn set_attribute(
        &self,
        dn: &str,
        name: &str,
        value: Option<&str>,
    ) -> Result<(), String> {
        let values = value.map(|v| vec![v.to_owned()]).unwrap_or_default();
        self.config
            .common
            .replace(self.p, dn, vec![(name.to_owned(), values)])
            .await
            .map_err(|e| e.message)
    }
}

/// `LDAPTestUtils.getRoleMapper(mapperModel, ldapProvider, realm)` as the old suite's role mapper lambdas reach it
pub(crate) struct TestRoleMapper<'p, 'r> {
    p: &'p Provider<'r>,
    common: Common,
}

impl<'p, 'r> TestRoleMapper<'p, 'r> {
    pub(crate) fn of(p: &'p Provider<'r>, mapper: &Component) -> Result<Self, String> {
        let common = Common::read(p, mapper, true).map_err(|e| e.message)?;
        Ok(TestRoleMapper { p, common })
    }

    /// `loadLDAPRoleByName(name)`: the entry with its members.
    pub(crate) async fn role(&self, name: &str) -> Result<Option<Entry>, String> {
        self.common
            .by_name(self.p, name, &[])
            .await
            .map_err(|e| e.message)
    }

    /// `createLDAPRole(name)`: the new entry's DN.
    pub(crate) async fn create(&self, name: &str) -> Result<String, String> {
        self.common
            .create(self.p, name, &[])
            .await
            .map_err(|e| e.message)
    }

    /// `createRoleQuery(false).getResultList()`: the DNs of every directory role of the mapper.
    pub(crate) async fn all(&self) -> Result<Vec<String>, String> {
        Ok(self
            .common
            .query(self.p, &[])
            .await
            .map_err(|e| e.message)?
            .into_iter()
            .map(|e| e.dn)
            .collect())
    }

    /// `addRoleMappingInLDAP(name, user)`: the role (created when the directory lacks it) gets the user as a member.
    pub(crate) async fn add_mapping(&self, name: &str, user: &Entry) -> Result<(), String> {
        let dn = match self.role(name).await? {
            Some(r) => r.dn,
            None => self.create(name).await?,
        };
        let Some(value) = self.common.member_value(user) else {
            return Ok(());
        };
        self.common
            .add_member(self.p, &dn, &value)
            .await
            .map_err(|e| e.message)
    }

    /// `deleteRoleMappingInLDAP(user, loadLDAPRoleByName(name))`; a null role dereferenced is the caller's.
    pub(crate) async fn delete_mapping(&self, role_dn: &str, user: &Entry) -> Result<(), String> {
        let Some(value) = self.common.member_value(user) else {
            return Ok(());
        };
        self.common
            .remove_member(self.p, role_dn, &value)
            .await
            .map_err(|e| e.message)
    }
}

impl Provider<'_> {
    /// `ldapProvider.getLdapIdentityStore().getConfig()`'s `getRdnLdapAttribute()` and `getUsersDn()`.
    pub(crate) fn test_rdn_and_users_dn(&self) -> (String, String) {
        (self.rdn_attribute(), self.users_dn())
    }

    /// `LDAPTestUtils.addLdapOUinBaseDn(provider, name)`: the `organizationalUnit` below the base DN, removed first
    /// when it exists.
    pub(crate) async fn add_test_ou(&self, name: &str) -> Result<(), String> {
        let base = self.get("baseDn").unwrap_or_default().to_owned();
        self.add_test_ou_at(name, &base, true).await
    }

    /// `LDAPObject.getUuid()` of a loaded entry.
    pub(crate) fn test_uuid(&self, entry: &Entry) -> Option<String> {
        self.uuid(entry).ok()
    }

    /// `LDAPTestUtils.addLdapOU(provider, name)`: the `organizationalUnit` below the users DN, added
    /// without removing an existing one first.
    pub(crate) async fn add_test_ou_below_users(&self, name: &str) -> Result<(), String> {
        let users_dn = self.users_dn();
        self.add_test_ou_at(name, &users_dn, false).await
    }

    /// `LDAPIdentityStore.remove(object)` of the entry at `dn`: `LDAPOperationManager.removeEntry`'s
    /// `destroySubcontext` removes the entries below it first, depth first.
    pub(crate) async fn remove_test_tree(&self, dn: &str) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        // Depth-first walk: a DN is deleted once its children are.
        let mut pending = vec![(dn.to_owned(), false)];
        let mut result = Ok(());
        while let Some((at, expanded)) = pending.pop() {
            if expanded {
                if let Err(e) = c.delete(&at).await {
                    result = Err(format!(
                        "Could not remove entry from DN [{dn}]: {}",
                        e.message()
                    ));
                    break;
                }
                continue;
            }
            let children = match c
                .search(
                    &at,
                    1,
                    "(objectclass=*)",
                    &["1.1".to_owned()],
                    format!("LdapOperation: listBindings\n dn: {at}"),
                )
                .await
            {
                Ok(found) => found,
                Err(e) => {
                    result = Err(format!(
                        "Could not remove entry from DN [{dn}]: {}",
                        e.message()
                    ));
                    break;
                }
            };
            pending.push((at, true));
            pending.extend(children.into_iter().map(|e| (e.dn, false)));
        }
        c.close().await;
        result
    }

    async fn add_test_ou_at(&self, name: &str, parent: &str, replace: bool) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let dn = format!("ou={},{parent}", super::escape_rdn_value(name));
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        if replace {
            // `remove` of an absent entry: the `ModelException` is ignored.
            let _ = c.delete(&dn).await;
        }
        let attributes = vec![
            (
                "objectclass".to_owned(),
                vec!["organizationalUnit".to_owned()],
            ),
            ("ou".to_owned(), vec![name.to_owned()]),
        ];
        let added = c.add(&dn, attributes, &self.uuid_attribute()).await;
        c.close().await;
        added.map(|_| ()).map_err(failed)
    }

    /// `LDAPUtils.deleteMember(provider, DN, attribute, …, parent, child)`: the value removed from the parent's
    /// attribute, the empty member put in its place when the directory refuses to leave the attribute empty.
    pub(crate) async fn remove_test_member(
        &self,
        dn: &str,
        attribute: &str,
        value: &str,
    ) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let done = c.remove_value(dn, attribute, value, EMPTY_MEMBER).await;
        c.close().await;
        done.map_err(failed)
    }
}
