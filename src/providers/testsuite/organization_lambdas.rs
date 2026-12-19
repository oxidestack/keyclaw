//! Old-suite organization lambdas:
//!
//! - `OrganizationGroupTest.testManagingOrganizationGroupNotInOrganizationScope`: every write to an organization's
//!   internal group outside an organization's scope fails. The JPA adapters write first and publish the `GroupEvent`
//!   after (`GroupAdapter.setName`, `setSingleAttribute`, `addChild`, `JpaRealmProvider.moveGroup`,
//!   `RealmAdapter.addDefaultGroup`, `UserAdapter.joinGroupImpl`, `leaveGroup`); `JpaOrganizationProviderFactory`'s
//!   listener answers the event with `ModelValidationException("Can not update organization group")` when
//!   `Organizations.canManageOrganizationGroup` is false, which it is for an `ORGANIZATION` group while no
//!   organization resolves (a run-on-server request has none in its context, no authentication session and no user).
//!   The test catches each exception, so the run-on-server transaction commits the writes made before it: the group
//!   keeps its name (set to `fail`, then back to the organization id), gains the attribute `something`, gets the
//!   group `child` under it, moves under the group `parent`, becomes a default group, john-doh joins it and the member
//!   leaves it. `removeGroup` publishes its event before any write, so nothing is removed. No exception leaves the
//!   lambda, so its serialized form is not needed.
//! - `OrganizationAuthenticationTest.setAuthenticatorConfig(key, value)`: `FlowUtil.setAuthenticatorConfig` over the
//!   realm's `browser` flow and the `organization` authenticator.
//! - `OrganizationFederationTest.testGetByMember`: `thor` of the `user-password-props-arq` component that
//!   `afterImportTestRealm` adds (`federatedStorage=true`, so an `AbstractUserAdapterFederatedStorage` whose groups
//!   live in `FED_USER_GROUP_MEMBERSHIP`) joins orga, then `getByMember` finds orga alone.
//!
//! Each write commits at once, as in [`super::federated_storage`]; the ported bodies fail only on a test's own
//! assertion or a null the test dereferences.

use std::collections::HashSet;

use serde_json::json;

use super::super::organization_cache;
use super::federated_storage;
use super::{Org, junit4, organization};
use crate::providers::custom_storage::{self, USER_PROPS, USER_STORAGE};
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::Thrown;
use crate::realm::Realm;
use crate::store::{self, Write};

/// `GroupModel.Type.ORGANIZATION.intValue()`.
const ORGANIZATION_GROUP: i64 = 1;

/// `OrganizationModel.ORGANIZATION_ATTRIBUTE`.
const ORGANIZATION_ATTRIBUTE: &str = "kc.org";

/// `OrganizationAuthenticatorFactory.ID`.
const ORGANIZATION_AUTHENTICATOR: &str = "organization";

/// `DefaultAuthenticationFlows.BROWSER_FLOW`.
const BROWSER_FLOW: &str = "browser";

/// `fail("can not manage")`: JUnit 4's `Assert.fail(message)`, an `AssertionError` with the message.
fn cannot_manage() -> Stop {
    Stop::Thrown(Thrown::Assertion("can not manage".into()))
}

async fn commit(realm: &Realm, writes: Vec<Write>) -> Result<(), Stop> {
    if writes.is_empty() {
        return Ok(());
    }
    crate::admin::clients::commit(realm, writes, None)
        .await
        .map_err(|r| Stop::Server(format!("model write failed ({})", r.status)))
}

// ---------------------------------------------------------------------------------------------------------------
// Groups

/// A stored group: the columns the lambdas read.
#[derive(Debug, Clone, PartialEq)]
struct Group {
    id: String,
    /// `None` for a top-level group (`GroupEntity.TOP_PARENT_ID`).
    parent: Option<String>,
    kind: i64,
}

/// `session.groups().getGroupById(realm, id)`.
async fn group(realm: &Realm, id: &str) -> Result<Option<Group>, Stop> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    Ok(rows.first().map(|r| Group {
        id: r.str("id").to_owned(),
        parent: r
            .opt("parent_group")
            .filter(|p| *p != crate::admin::groups::TOP_PARENT)
            .map(str::to_owned),
        kind: r.get("type").as_i64().unwrap_or(0),
    }))
}

/// `Organizations.canManageOrganizationGroup(session, group)` with no organization resolvable: only a group outside
/// the `ORGANIZATION` type, or the feature disabled.
fn can_manage(group: &Group) -> bool {
    group.kind != ORGANIZATION_GROUP || !crate::realm::features::enabled("organization")
}

/// The event every group write publishes last: `Err` with the test's failure when the write was allowed (the test's
/// `fail` follows the call), `Ok` when it was refused (`ModelValidationException`, caught by the test).
fn refused(group: &Group) -> Result<(), Stop> {
    if can_manage(group) {
        Err(cannot_manage())
    } else {
        Ok(())
    }
}

/// `GroupAdapter.setName(name)`'s write.
fn set_name(group: &Group, name: &str) -> Write {
    Write::Update {
        table: "keycloak_group",
        key: vec![("id", json!(group.id))],
        set: vec![("name", json!(name))],
    }
}

/// `GroupAdapter.setSingleAttribute(name, value)`'s writes: the first attribute of that name takes the value, the
/// others go; none is a new attribute.
async fn set_single_attribute(group: &Group, name: &str, value: &str) -> Result<Vec<Write>, Stop> {
    let rows = store::backend()
        .select(
            "group_attribute",
            &[("group_id", json!(group.id)), ("name", json!(name))],
        )
        .await?;
    let ids: Vec<String> = rows.iter().map(|r| r.str("id").to_owned()).collect();
    let Some((first, rest)) = ids.split_first() else {
        return Ok(vec![Write::Insert {
            table: "group_attribute",
            values: vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name)),
                ("value", json!(value)),
                ("group_id", json!(group.id)),
            ],
        }]);
    };
    let mut writes = vec![Write::Update {
        table: "group_attribute",
        key: vec![("id", json!(first))],
        set: vec![("value", json!(value))],
    }];
    writes.extend(rest.iter().map(|id| Write::Delete {
        table: "group_attribute",
        key: vec![("id", json!(id))],
    }));
    Ok(writes)
}

/// `GroupAdapter.setParent(parent)`'s write (`addChild` and `moveGroup` both end in it).
fn set_parent(child: &str, parent: &str) -> Write {
    Write::Update {
        table: "keycloak_group",
        key: vec![("id", json!(child))],
        set: vec![("parent_group", json!(parent))],
    }
}

/// The local user's direct group ids (`UserAdapter.getGroupsStream`).
async fn direct_groups(user_id: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select("user_group_membership", &[("user_id", json!(user_id))])
        .await?;
    Ok(rows.iter().map(|r| r.str("group_id").to_owned()).collect())
}

/// A local user of the session realm by id (`session.users().getUserById(realm, id)`).
async fn local_user_by_id(realm: &Realm, id: &str) -> Result<Option<String>, Stop> {
    if custom_storage::storage_id(id).is_some() {
        return Err(Stop::Server(format!(
            "a federated user ({id}) in OrganizationGroupTest is not ported"
        )));
    }
    Ok(crate::users::by_id_in(&realm.id, id).await?.map(|u| u.id))
}

/// `OrganizationGroupTest.testManagingOrganizationGroupNotInOrganizationScope`'s lambda, on the captured
/// organization id and member id.
pub(super) async fn group_not_in_scope(
    realm: &Realm,
    org_id: &str,
    member_id: &str,
) -> Result<(), Stop> {
    // `session.getProvider(OrganizationProvider.class, "jpa")` is null with the feature disabled.
    if !crate::realm::features::enabled("organization") {
        return Err(Thrown::NullPointer.into());
    }
    // `(OrganizationAdapter) provider.getById(id)`, then `organization.getGroupId()`.
    let org: Org = organization(realm, org_id)
        .await?
        .ok_or(Thrown::NullPointer)?;
    let found = group(realm, &org.group_id).await?;
    junit4::assert_not_null(found.is_some())?;
    let org_group = found.ok_or(Thrown::NullPointer)?;

    // setName("fail"), then setName(organization.getId()) in the catch.
    commit(realm, vec![set_name(&org_group, "fail")]).await?;
    refused(&org_group)?;
    commit(realm, vec![set_name(&org_group, &org.id)]).await?;

    // setSingleAttribute(kc.org, "fail"), then back to the organization id in the catch.
    commit(
        realm,
        set_single_attribute(&org_group, ORGANIZATION_ATTRIBUTE, "fail").await?,
    )
    .await?;
    refused(&org_group)?;
    commit(
        realm,
        set_single_attribute(&org_group, ORGANIZATION_ATTRIBUTE, &org.id).await?,
    )
    .await?;

    commit(
        realm,
        set_single_attribute(&org_group, "something", "fail").await?,
    )
    .await?;
    refused(&org_group)?;

    // realm.createGroup("child"); orgGroup.addChild(child): the child's own event passes (a realm group), the
    // organization group's is refused.
    let child = federated_storage::create_group(realm, "child").await?;
    commit(realm, vec![set_parent(&child, &org_group.id)]).await?;
    refused(&org_group)?;

    // realm.moveGroup(orgGroup, parent): a top-level group has no previous parent to leave; `setParent` writes, then
    // its event is refused before the path change event and the flush.
    let parent = federated_storage::create_group(realm, "parent").await?;
    if let Some(previous) = &org_group.parent {
        return Err(Stop::Server(format!(
            "moving an organization group out of its parent ({previous}) is not ported"
        )));
    }
    commit(realm, vec![set_parent(&org_group.id, &parent)]).await?;
    refused(&org_group)?;

    // realm.removeGroup(orgGroup): `GroupRemovedEvent` is published before any write.
    if can_manage(&org_group) {
        return Err(Stop::Server(
            "removing a manageable group in OrganizationGroupTest is not ported".into(),
        ));
    }

    // realm.addDefaultGroup(orgGroup): an existing default group returns before the event.
    let defaults = store::backend()
        .select(
            "realm_default_groups",
            &[
                ("realm_id", json!(realm.id)),
                ("group_id", json!(org_group.id)),
            ],
        )
        .await?;
    if !defaults.is_empty() {
        return Err(cannot_manage());
    }
    commit(
        realm,
        vec![Write::Insert {
            table: "realm_default_groups",
            values: vec![
                ("realm_id", json!(realm.id)),
                ("group_id", json!(org_group.id)),
            ],
        }],
    )
    .await?;
    refused(&org_group)?;

    // john-doh joins: a direct member already returns before the event.
    let john = crate::users::by_username(&realm.id, "john-doh@localhost").await?;
    junit4::assert_not_null(john.is_some())?;
    let john = john.ok_or(Thrown::NullPointer)?.id;
    if custom_storage::storage_id(&john).is_some() {
        return Err(Stop::Server(
            "a federated john-doh in OrganizationGroupTest is not ported".into(),
        ));
    }
    if direct_groups(&john).await?.contains(&org_group.id) {
        return Err(cannot_manage());
    }
    commit(
        realm,
        vec![Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(org_group.id)),
                ("user_id", json!(john)),
                ("membership_type", json!("UNMANAGED")),
            ],
        }],
    )
    .await?;
    refused(&org_group)?;

    // The member leaves: `assertNotNull(user)` checks john again; no membership returns before the event.
    let member = local_user_by_id(realm, member_id)
        .await?
        .ok_or(Thrown::NullPointer)?;
    if !direct_groups(&member).await?.contains(&org_group.id) {
        return Err(cannot_manage());
    }
    commit(
        realm,
        vec![Write::Delete {
            table: "user_group_membership",
            key: vec![
                ("group_id", json!(org_group.id)),
                ("user_id", json!(member)),
            ],
        }],
    )
    .await?;
    refused(&org_group)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// FlowUtil.setAuthenticatorConfig

/// One stored execution, as `RealmAdapter.entityToModel` reads it.
#[derive(Debug, Clone, PartialEq)]
struct Execution {
    id: String,
    priority: i64,
    authenticator: Option<String>,
    authenticator_flow: bool,
    flow_id: Option<String>,
    config: Option<String>,
}

/// `realm.getAuthenticationExecutionsStream(flowId)`: the flow's executions of this realm, by priority (stable).
async fn executions(realm: &Realm, flow_id: &str) -> Result<Vec<Execution>, Stop> {
    let rows = store::backend()
        .select(
            "authentication_execution",
            &[("flow_id", json!(flow_id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    let mut out: Vec<Execution> = rows
        .iter()
        .map(|r| Execution {
            id: r.str("id").to_owned(),
            priority: r.get("priority").as_i64().unwrap_or(0),
            authenticator: r.opt("authenticator").map(str::to_owned),
            authenticator_flow: r.get("authenticator_flow").as_bool().unwrap_or(false),
            flow_id: r.opt("auth_flow_id").map(str::to_owned),
            config: r.opt("auth_config").map(str::to_owned),
        })
        .collect();
    out.sort_by_key(|e| e.priority);
    Ok(out)
}

/// The writes of `FlowUtil.setAuthenticatorConfig(session, flowId, authenticatorId, key, value)`, depth first.
async fn authenticator_config_writes(
    realm: &Realm,
    flow_id: &str,
    authenticator: &str,
    key: &str,
    value: &str,
    writes: &mut Vec<Write>,
) -> Result<(), Stop> {
    for execution in executions(realm, flow_id).await? {
        if execution.authenticator_flow {
            // `realm.getAuthenticationExecutionsStream(null)` is the entity manager's `IllegalArgumentException`.
            let sub = execution.flow_id.as_deref().ok_or_else(|| {
                Stop::Server(format!("flow execution {} names no flow", execution.id))
            })?;
            Box::pin(authenticator_config_writes(
                realm,
                sub,
                authenticator,
                key,
                value,
                writes,
            ))
            .await?;
            continue;
        }
        if execution.authenticator.as_deref() != Some(authenticator) {
            continue;
        }
        let config_id = match &execution.config {
            None => {
                // `new AuthenticatorConfigModel()` aliased `<authenticator><flowId>`, added, then linked.
                let id = crate::crypto::uuid_v4();
                writes.push(Write::Insert {
                    table: "authenticator_config",
                    values: vec![
                        ("id", json!(id)),
                        ("alias", json!(format!("{authenticator}{flow_id}"))),
                        ("realm_id", json!(realm.id)),
                    ],
                });
                writes.push(Write::Update {
                    table: "authentication_execution",
                    key: vec![("id", json!(execution.id))],
                    set: vec![("auth_config", json!(id))],
                });
                id
            }
            Some(id) => {
                // `getAuthenticatorConfigById`: null for a missing or another realm's config, then dereferenced.
                let rows = store::backend()
                    .select(
                        "authenticator_config",
                        &[("id", json!(id)), ("realm_id", json!(realm.id))],
                    )
                    .await?;
                if rows.is_empty() {
                    return Err(Thrown::NullPointer.into());
                }
                id.clone()
            }
        };
        // `config.put(key, value)` on a copy, then `updateAuthenticatorConfig`: the other entries stay.
        writes.push(Write::Delete {
            table: "authenticator_config_entry",
            key: vec![("authenticator_id", json!(config_id)), ("name", json!(key))],
        });
        writes.push(Write::Insert {
            table: "authenticator_config_entry",
            values: vec![
                ("authenticator_id", json!(config_id)),
                ("value", json!(value)),
                ("name", json!(key)),
            ],
        });
    }
    Ok(())
}

/// `OrganizationAuthenticationTest.setAuthenticatorConfig(key, value)`'s lambda.
pub(super) async fn set_authenticator_config(
    realm: &Realm,
    key: &str,
    value: &str,
) -> Result<(), Stop> {
    // `realm.getFlowByAlias("browser").getId()`.
    let flows = store::backend()
        .select(
            "authentication_flow",
            &[
                ("realm_id", json!(realm.id)),
                ("alias", json!(BROWSER_FLOW)),
            ],
        )
        .await?;
    let flow = flows
        .first()
        .map(|r| r.str("id").to_owned())
        .ok_or(Thrown::NullPointer)?;
    let mut writes = Vec::new();
    authenticator_config_writes(
        realm,
        &flow,
        ORGANIZATION_AUTHENTICATOR,
        key,
        value,
        &mut writes,
    )
    .await?;
    commit(realm, writes).await
}

// ---------------------------------------------------------------------------------------------------------------
// `user-password-props-arq` (`UserPropertyFileStorage`) users

/// `UserPropertyFileStorageFactory.create`: the component's property file as `Properties.load(InputStream)` reads
/// it (ISO-8859-1). Boundary: the path is taken as given, without `EnvUtil.replace`; an unreadable file is the
/// factory's `RuntimeException(IOException)`, a server failure here.
fn property_names(component: &custom_storage::StorageComponent) -> Result<HashSet<String>, Stop> {
    let path = component.first("propertyFile").unwrap_or_default();
    let bytes = std::fs::read(path)
        .map_err(|e| Stop::Server(format!("java.lang.RuntimeException: {path}: {e}")))?;
    Ok(latin1_property_names(&bytes))
}

fn latin1_property_names(bytes: &[u8]) -> HashSet<String> {
    let text: String = bytes.iter().map(|&b| b as char).collect();
    crate::config::properties::parse(&text)
        .into_keys()
        .collect()
}

/// `federatedStorage` of a `user-password-props-arq` component: present and `Boolean.valueOf`.
fn federated_storage_enabled(component: &custom_storage::StorageComponent) -> bool {
    component
        .first("federatedStorage")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `UserStorageManager.getUserByUsername(realm, username)`'s id: the local (or `user-password-map-arq`) user first,
/// then the realm's enabled `user-password-props-arq` components by priority.
pub(in crate::providers::testsuite) async fn user_id_by_username(
    realm: &Realm,
    username: &str,
) -> Result<Option<String>, Stop> {
    if let Some(u) = crate::users::by_username(&realm.id, username).await? {
        return Ok(Some(u.id));
    }
    for c in custom_storage::enabled(&realm.id, USER_STORAGE, USER_PROPS).await? {
        if property_names(&c)?.contains(username) {
            if !federated_storage_enabled(&c) {
                return Err(Stop::Server(
                    "a user-password-props-arq user without federated storage is not ported".into(),
                ));
            }
            return Ok(Some(custom_storage::keycloak_id(&c.id, username)));
        }
    }
    Ok(None)
}

/// `UserStorageManager.getUserById(realm, id)` for a `user-password-props-arq` id: the realm's enabled component
/// whose file holds the name (`UserPropertyFileStorage.getUserById` lower-cases `uppercase`). `None` for any other
/// id (a local one, or another factory's: `user-password-map-arq` keeps its users' groups in its own map).
pub(in crate::providers::testsuite) async fn props_user_exists(
    realm_id: &str,
    id: &str,
) -> Result<Option<bool>, Stop> {
    let Some((provider, external)) = custom_storage::storage_id(id) else {
        return Ok(None);
    };
    let Some(c) = custom_storage::component(provider).await? else {
        return Ok(None);
    };
    if c.provider_id != USER_PROPS {
        return Ok(None);
    }
    if c.realm_id != realm_id || c.provider_type != USER_STORAGE || !c.enabled() {
        return Ok(Some(false));
    }
    let name = if external.eq_ignore_ascii_case("uppercase") {
        external.to_lowercase()
    } else {
        external.to_owned()
    };
    Ok(Some(property_names(&c)?.contains(&name)))
}

/// Whether a user id names a `user-password-props-arq` component (`f:<component>:<name>`).
pub(in crate::providers::testsuite) async fn is_props_id(id: &str) -> Result<bool, Stop> {
    let Some((provider, _)) = custom_storage::storage_id(id) else {
        return Ok(false);
    };
    Ok(custom_storage::component(provider)
        .await?
        .is_some_and(|c| c.provider_id == USER_PROPS))
}

/// `AbstractUserAdapterFederatedStorage.isMemberOf(group)`: `RoleUtils.isMember` over the federated groups plus the
/// realm's default groups, ancestors included.
pub(in crate::providers::testsuite) async fn federated_member_of(
    realm: &Realm,
    user_id: &str,
    group_id: &str,
) -> Result<bool, Stop> {
    let mut groups = federated_storage::groups(user_id).await?;
    for r in store::backend()
        .select("realm_default_groups", &[("realm_id", json!(realm.id))])
        .await?
        .iter()
    {
        groups.push(r.str("group_id").to_owned());
    }
    for g in groups {
        let mut current = Some(g);
        let mut seen = HashSet::new();
        while let Some(id) = current {
            if id == group_id {
                return Ok(true);
            }
            if !seen.insert(id.clone()) {
                break;
            }
            current = group(realm, &id).await?.and_then(|g| g.parent);
        }
    }
    Ok(false)
}

/// `AbstractUserAdapterFederatedStorage.joinGroup(group)`: `JpaUserFederatedStorageProvider.joinGroup`.
pub(in crate::providers::testsuite) async fn federated_join(
    realm: &Realm,
    user_id: &str,
    group_id: &str,
) -> Result<(), Stop> {
    federated_storage::join_group(realm, user_id, group_id).await
}

/// `getGroupsByFederatedMember`: the federated user's group ids.
pub(in crate::providers::testsuite) async fn federated_groups(
    user_id: &str,
) -> Result<Vec<String>, Stop> {
    federated_storage::groups(user_id).await
}

// ---------------------------------------------------------------------------------------------------------------
// OrganizationFederationTest.testGetByMember

/// `testGetByMember`'s lambda `$step`: 1 adds thor to orga, 2 finds orga alone by member.
pub(super) async fn federation_get_by_member(realm: &Realm, step: u8) -> Result<(), Stop> {
    let thor = user_id_by_username(realm, "thor").await?;
    if step == 1 {
        let orga = organization_cache::by_domain_name(realm, "orga.org").await?;
        organization_cache::add_member_committed(realm, orga.as_ref(), thor.as_deref()).await?;
        return Ok(());
    }
    // `getByMember(null)`: the cache key dereferences the member.
    let thor = thor.ok_or(Thrown::NullPointer)?;
    let orgs = organization_cache::by_member_ids(realm, &thor).await?;
    junit4::assert_equals(1, orgs.len() as i64)?;
    let alias = alias(&orgs[0]).await?;
    if alias.as_deref() != Some("orga") {
        // `assertEquals(Object, Object)` on strings: JUnit's `ComparisonFailure`, an `AssertionError` here.
        return Err(Thrown::Assertion(format!(
            "expected:<orga> but was:<{}>",
            alias.as_deref().unwrap_or("null")
        ))
        .into());
    }
    Ok(())
}

async fn alias(org_id: &str) -> Result<Option<String>, Stop> {
    let rows = store::backend()
        .select("org", &[("id", json!(org_id))])
        .await?;
    Ok(rows.first().and_then(|r| r.opt("alias").map(str::to_owned)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(kind: i64) -> Group {
        Group {
            id: "g".into(),
            parent: None,
            kind,
        }
    }

    #[test]
    fn organization_groups_are_refused_outside_an_organization_scope() {
        assert!(refused(&g(ORGANIZATION_GROUP)).is_ok());
        match refused(&g(0)) {
            Err(Stop::Thrown(Thrown::Assertion(m))) => assert_eq!(m, "can not manage"),
            Err(Stop::Thrown(other)) => panic!("{other:?}"),
            Err(Stop::Server(e)) => panic!("{e}"),
            Ok(()) => panic!("allowed"),
        }
    }

    #[test]
    fn property_files_are_read_as_iso_8859_1() {
        let names = latin1_property_names(b"# c\nthor=hammer\nzeus=pw\nsp\xe9cial=pw\n");
        assert!(names.contains("thor"));
        assert!(names.contains("zeus"));
        assert!(names.contains("sp\u{e9}cial"));
        assert!(!names.contains("hammer"));
    }
}
