//! `testing/ldap/{realm}/...` of the old suite's testing providers JAR
//! (`TestingResourceProvider.ldap`, `rest/resource/TestLDAPResource.java`): the sub-resource for the realm named in the
//! path (`getRealmByName`, null when absent). `create-ldap-provider` is served. The others (`configure-groups`,
//! `configure-roles`, `configure-hardcoded-roles`, `configure-hardcoded-groups`, `remove-ldap-user`) write to and read
//! from the directory through the LDAP provider, which keyclaw does not have yet; they answer 404 with
//! a warning naming what is missing.
//!
//! RESTEasy's matching inside the sub-resource, as the oracle answers it:
//! `OPTIONS` anywhere lists the class's methods; a method no resource method has (`GET`, `PUT`, `HEAD`) is 405 on any
//! path; `POST`/`DELETE` on a path no method has is 404, on a method's path with the other verb 405.

use super::{JSON, admits, consumes_json, json, not_acceptable, uncaught, unsupported};
use crate::admin::components::{NullableConfig, add_ldap_provider};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::security_headers;
use crate::realm::rows::Staging;
use crate::store::Write;
use serde_json::{Value, json};

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// `TestLDAPResource`'s methods: path and verb.
const METHODS: &[(&str, &str)] = &[
    ("create-ldap-provider", "POST"),
    ("configure-groups", "POST"),
    ("configure-roles", "POST"),
    ("configure-hardcoded-roles", "POST"),
    ("configure-hardcoded-groups", "POST"),
    ("remove-ldap-user", "DELETE"),
];

/// `UserStorageProviderModel.setMaxLifespan(600000)` in `createLDAPProvider`.
const MAX_LIFESPAN: &str = "600000";

/// `/realms/{path realm}/testing/ldap/{rest}`; `rest` is `{realm}` or `{realm}/{sub}`.
pub(super) async fn handle(request: &Request, realm: &Realm, rest: &str) -> Response {
    let (target, sub) = rest.split_once('/').unwrap_or((rest, ""));
    let method = request.method.as_str();
    if method == "OPTIONS" {
        return crate::admin::automatic_options(
            request,
            Some(realm),
            "HEAD, DELETE, POST, OPTIONS",
        );
    }
    if !matches!(method, "POST" | "DELETE") {
        return method_not_allowed(request, realm);
    }
    let Some(&(_, verb)) = METHODS.iter().find(|(p, _)| *p == sub) else {
        return json(Some(realm), 404, NOT_FOUND);
    };
    if verb != method {
        return method_not_allowed(request, realm);
    }
    if !consumes_json(request) {
        return unsupported(realm);
    }
    // `@Produces(APPLICATION_JSON)` on `createLDAPProvider` (`String`): the oracle negotiates after the method ran
    // and ignores `q`, and the 406 rolls the transaction back, so the provider is not stored
    // (`tests/scenarios/testsuite_providers_present_accept.json`); refusing before creating it answers the same.
    if sub != "remove-ldap-user" && !admits(request, JSON) {
        return not_acceptable(request, realm);
    }
    let target = crate::realm::realm(&crate::realm::http::percent_decode(target));
    match sub {
        "create-ldap-provider" => create(request, realm, target.as_deref()).await,
        "remove-ldap-user" => remove_user(request, realm, target.as_deref()).await,
        "configure-roles" => configure_roles(realm, target.as_deref()).await,
        "configure-hardcoded-roles" => hardcoded(realm, target.as_deref(), Hardcoded::Roles).await,
        "configure-hardcoded-groups" => {
            hardcoded(realm, target.as_deref(), Hardcoded::Groups).await
        }
        "configure-groups" => configure_groups(realm, target.as_deref()).await,
        _ => json(Some(realm), 404, NOT_FOUND),
    }
}

fn method_not_allowed(request: &Request, realm: &Realm) -> Response {
    if request.method == "HEAD" {
        return security_headers(
            Response::new(405).header("Content-Type", "application/json"),
            Some(realm),
            true,
        );
    }
    json(Some(realm), 405, METHOD_NOT_ALLOWED)
}

/// `Boolean.parseBoolean` of `@QueryParam("import") boolean` (absent: false).
fn import_enabled(request: &Request) -> bool {
    super::Params::of(request)
        .one("import")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// The configuration `createLDAPProvider` stores: the posted map (`toComponentConfig`; a `HashMap`, so a repeated key
/// keeps its last value), `syncRegistrations` and `editMode` forced, then `setConfig` replaces what the model's
/// setters had written (`lastSync`, the sync periods, `priority` are lost), and `importEnabled`, `cachePolicy`,
/// `maxLifespan` are set after it.
fn provider_config(posted: Vec<(String, Option<String>)>, import: bool) -> NullableConfig {
    let mut config: NullableConfig = Vec::new();
    let mut put = |k: &str, v: Option<String>| match config.iter_mut().find(|(n, _)| n == k) {
        Some((_, slot)) => *slot = vec![v],
        None => config.push((k.to_owned(), vec![v])),
    };
    for (k, v) in posted {
        put(&k, v);
    }
    put("syncRegistrations", Some("true".to_owned()));
    put("editMode", Some("WRITABLE".to_owned()));
    put("importEnabled", Some(import.to_string()));
    put("cachePolicy", Some("MAX_LIFESPAN".to_owned()));
    put("maxLifespan", Some(MAX_LIFESPAN.to_owned()));
    config
}

/// `createLDAPProvider(Map<String,String> ldapCfg, @QueryParam("import") boolean)`: the new provider's id as the
/// JSON body (a bare string, unquoted).
async fn create(request: &Request, realm: &Realm, target: Option<&Realm>) -> Response {
    let posted = match super::bind(&request.body) {
        Err(body) => return json(Some(realm), 400, body),
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "java.util.Map.entrySet()" because "ldapConfig" is null"#,
            );
        }
        Ok(Some(posted)) => posted,
    };
    let Some(target) = target else {
        return uncaught(
            realm,
            r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.models.RealmModel.addComponentModel(org.keycloak.component.ComponentModel)" because "this.realm" is null"#,
        );
    };
    let config = provider_config(posted, import_enabled(request));
    match add_ldap_provider(target, "test-ldap", config).await {
        Err(e) => uncaught(realm, &e),
        Ok(id) => {
            let r = Response::new(200)
                .header("content-length", id.len().to_string())
                .header("Content-Type", "application/json;charset=UTF-8");
            security_headers(r, Some(realm), true).body(id)
        }
    }
}

const NO_REALM: &str = r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.models.RealmModel.getId()" because "this.realm" is null"#;
const NO_PROVIDER: &str = r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.component.ComponentModel.getId()" because "ldapFedModel" is null"#;

fn no_content(realm: &Realm) -> Response {
    security_headers(Response::new(204), Some(realm), true)
}

/// `removeLDAPUser(@QueryParam("username"))`: the user's entry removed from the directory, whatever the realm
/// holds of it.
async fn remove_user(request: &Request, realm: &Realm, target: Option<&Realm>) -> Response {
    let Some(target) = target else {
        return uncaught(realm, NO_REALM);
    };
    let Some(p) = crate::ldap::first_provider(target) else {
        return uncaught(realm, NO_PROVIDER);
    };
    let username = super::Params::of(request).one("username");
    let removed = p
        .remove_users(crate::ldap::Removal::Named(username.as_deref()))
        .await;
    crate::ldap::session::clear();
    match removed {
        Ok(()) => no_content(realm),
        Err(e) => uncaught(realm, &e),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hardcoded {
    Roles,
    Groups,
}

/// `prepareHardcodedRolesLDAPTest` and `prepareHardcodedGroupsLDAPTest`.
async fn hardcoded(realm: &Realm, target: Option<&Realm>, kind: Hardcoded) -> Response {
    let Some(target) = target else {
        return uncaught(realm, NO_REALM);
    };
    match hardcoded_setup(target, kind).await {
        Ok(()) => no_content(realm),
        Err(Failed::Conflict) => json(Some(realm), 409, CONFLICT),
        Err(Failed::Server(e)) => uncaught(realm, &e),
    }
}

enum Failed {
    Conflict,
    Server(String),
}

impl From<String> for Failed {
    fn from(e: String) -> Failed {
        Failed::Server(e)
    }
}

impl From<crate::realm::import::Failure> for Failed {
    fn from(f: crate::realm::import::Failure) -> Failed {
        match f {
            crate::realm::import::Failure::Conflict(_) => Failed::Conflict,
            other => Failed::Server(format!("{other:?}")),
        }
    }
}

/// The rows of a component and its configuration values.
pub(super) fn component_rows(
    realm: &Realm,
    id: &str,
    name: &str,
    parent: &str,
    provider_id: &str,
    config: &[(&str, &str)],
) -> Vec<Write> {
    let mut writes = vec![Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_id", json!(parent)),
            ("provider_id", json!(provider_id)),
            (
                "provider_type",
                json!(crate::admin::components::ldap::MAPPER_TYPE),
            ),
            ("realm_id", json!(realm.id)),
            ("sub_type", Value::Null),
        ],
    }];
    for (k, v) in config {
        writes.push(Write::Insert {
            table: "component_config",
            values: vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("component_id", json!(id)),
                ("name", json!(k)),
                ("value", json!(v)),
            ],
        });
    }
    writes
}

async fn hardcoded_setup(target: &Realm, kind: Hardcoded) -> Result<(), Failed> {
    use crate::realm::import::{groups, roles};
    let Some(p) = crate::ldap::first_provider(target) else {
        return Err(Failed::Server(NO_PROVIDER.to_owned()));
    };
    let realm_id = target.id.clone();
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("client", by_realm()),
        ("keycloak_role", by_realm()),
        ("keycloak_group", by_realm()),
    ])
    .await?;
    let mut st = Staging::stored(tables);
    // `ldapModel.setCachePolicy(NO_CACHE)`, `setImportEnabled(false)`, `EDIT_MODE` `READ_ONLY`, `updateComponent`.
    let mut config = p.component.config.clone();
    crate::realm::keys::put(&mut config, "cachePolicy", "NO_CACHE".to_owned());
    crate::realm::keys::put(&mut config, "importEnabled", "false".to_owned());
    crate::realm::keys::put(&mut config, "editMode", "READ_ONLY".to_owned());
    let mut writes = vec![Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(p.component.id))],
    }];
    for (k, values) in &config {
        for v in values {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(p.component.id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            });
        }
    }
    let Some(client) = roles::client_by_client_id(&st, &realm_id, "admin-cli") else {
        return Err(Failed::Server(
            r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.models.ClientModel.addRole(String)" because the return value of "org.keycloak.models.RealmModel.getClientByClientId(String)" is null"#
                .to_owned(),
        ));
    };
    let client_role = roles::add_client_role(&mut st, &realm_id, &client, None, "client_role")?;
    let (mapper, mapper_provider, mapper_config) = match kind {
        Hardcoded::Roles => {
            let hardcoded = roles::add_realm_role(&mut st, &realm_id, None, "hardcoded_role")?;
            roles::add_composite(&mut st, &hardcoded, &client_role);
            (
                "hardcodedRolesMapper",
                "hardcoded-ldap-role-mapper",
                ("role", "hardcoded_role"),
            )
        }
        Hardcoded::Groups => {
            let parent = groups::create_group(&mut st, &realm_id, None, "parent_group", None)?;
            groups::grant_role(&mut st, &parent, &client_role);
            groups::create_group(&mut st, &realm_id, None, "hardcoded_group", Some(&parent))?;
            (
                "hardcodedGroupsMapper",
                "hardcoded-ldap-group-mapper",
                ("group", "parent_group/hardcoded_group"),
            )
        }
    };
    let exists = target.components.iter().any(|c| {
        c.parent_id.as_deref() == Some(p.component.id.as_str())
            && c.provider_type.as_deref() == Some(crate::admin::components::ldap::MAPPER_TYPE)
            && c.name.as_deref() == Some(mapper)
    });
    if !exists {
        writes.extend(component_rows(
            target,
            &crate::admin::components::ldap::short_id(),
            mapper,
            &p.component.id,
            mapper_provider,
            &[mapper_config],
        ));
    }
    // The directory: every user removed, `johnkeycloak` added with his password.
    let wiped = p.remove_users(crate::ldap::Removal::All).await;
    crate::ldap::session::clear();
    wiped?;
    p.add_test_user(
        "johnkeycloak",
        "John",
        "Doe",
        "john@email.org",
        "1234",
        "Password1",
    )
    .await?;
    let (_, mut staged) = st.finish();
    staged.extend(writes);
    crate::store::backend().execute(&staged).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// `prepareRolesLDAPTest`.
async fn configure_roles(realm: &Realm, target: Option<&Realm>) -> Response {
    let Some(target) = target else {
        return uncaught(realm, NO_REALM);
    };
    match roles_setup(target).await {
        Ok(()) => no_content(realm),
        Err(Failed::Conflict) => json(Some(realm), 409, CONFLICT),
        Err(Failed::Server(e)) => uncaught(realm, &e),
    }
}

/// A mapper's config value split as `CommonLDAPGroupMapperConfig.getConfigValues` does (`,`, trimmed).
fn classes(config: &crate::realm::keys::Config, key: &str, default: &str) -> Vec<String> {
    crate::realm::keys::get(config, key)
        .unwrap_or(default)
        .split(',')
        .map(|c| c.trim().to_owned())
        .collect()
}

async fn roles_setup(target: &Realm) -> Result<(), Failed> {
    use crate::realm::import::roles;
    use crate::realm::keys;
    let Some(p) = crate::ldap::first_provider(target) else {
        return Err(Failed::Server(NO_PROVIDER.to_owned()));
    };
    let realm_id = target.id.clone();
    let tables =
        crate::admin::clients::stored(&[("keycloak_role", vec![("realm_id", json!(realm_id))])])
            .await?;
    let mut st = Staging::stored(tables);
    let mut writes: Vec<Write> = Vec::new();
    // `addOrUpdateRoleMapper(realm, ldapModel, LDAP_ONLY)`.
    let existing = target.components.iter().find(|c| {
        c.parent_id.as_deref() == Some(p.component.id.as_str())
            && c.provider_type.as_deref() == Some(crate::admin::components::ldap::MAPPER_TYPE)
            && c.name.as_deref() == Some("rolesMapper")
    });
    let mapper_config: keys::Config = match existing {
        Some(m) => {
            let mut config = m.config.clone();
            keys::put(&mut config, "mode", "LDAP_ONLY".to_owned());
            writes.push(Write::Delete {
                table: "component_config",
                key: vec![("component_id", json!(m.id))],
            });
            for (k, values) in &config {
                for v in values {
                    writes.push(Write::Insert {
                        table: "component_config",
                        values: vec![
                            ("id", json!(crate::crypto::uuid_v4())),
                            ("component_id", json!(m.id)),
                            ("name", json!(k)),
                            ("value", json!(v)),
                        ],
                    });
                }
            }
            config
        }
        None => {
            let base_dn = p.get("baseDn").unwrap_or("null");
            let roles_dn = format!("ou=Groups,{base_dn}");
            let pairs = [
                ("roles.dn", roles_dn.as_str()),
                ("use.realm.roles.mapping", "true"),
                ("mode", "LDAP_ONLY"),
            ];
            writes.extend(component_rows(
                target,
                &crate::admin::components::ldap::short_id(),
                "rolesMapper",
                &p.component.id,
                "role-ldap-mapper",
                &pairs,
            ));
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
                .collect()
        }
    };
    let roles_dn = keys::get(&mapper_config, "roles.dn")
        .ok_or_else(|| {
            Failed::Server(
                "org.keycloak.models.ModelException: Roles DN is null! Check your configuration"
                    .to_owned(),
            )
        })?
        .to_owned();
    let classes_of = classes(
        &mapper_config,
        "role.object.classes",
        if p.get("vendor") == Some("ad") {
            "group"
        } else {
            "groupOfNames"
        },
    );
    let name_attribute = keys::get(&mapper_config, "role.name.ldap.attribute")
        .unwrap_or("cn")
        .to_owned();
    let member_attribute = keys::get(&mapper_config, "membership.ldap.attribute")
        .unwrap_or("member")
        .to_owned();
    let filter = keys::get(&mapper_config, "roles.ldap.filter");
    let relative = match keys::get(&mapper_config, "roles.relative.create.dn").map(str::trim) {
        Some(r) if r.ends_with(',') => r.to_owned(),
        Some(r) => format!("{r},"),
        None => String::new(),
    };
    // `removeAllLDAPGroups`, `removeAllLDAPUsers`.
    let found = p.search_groups(&roles_dn, &classes_of, filter).await?;
    p.remove_entries(&found.iter().map(|e| e.dn.clone()).collect::<Vec<_>>())
        .await?;
    let wiped = p.remove_users(crate::ldap::Removal::All).await;
    crate::ldap::session::clear();
    wiped?;
    let mut dns = Vec::new();
    for (username, first, last, email, postal) in [
        ("johnkeycloak", "John", "Doe", "john@email.org", "1234"),
        ("marykeycloak", "Mary", "Kelly", "mary@email.org", "5678"),
        ("robkeycloak", "Rob", "Brown", "rob@email.org", "8910"),
        ("jameskeycloak", "James", "Brown", "james@email.org", "8910"),
    ] {
        dns.push(
            p.add_test_user(username, first, last, email, postal, "Password1")
                .await?,
        );
    }
    let parent = format!("{relative}{roles_dn}");
    let mut group_dns = Vec::new();
    for name in ["group1", "group2", "group3"] {
        group_dns.push(
            p.add_group(
                &name_attribute,
                name,
                &classes_of,
                &parent,
                &member_attribute,
            )
            .await?,
        );
    }
    for (group, members) in [(0, &dns[0..3]), (1, &dns[0..2])] {
        for dn in members {
            p.add_member(&group_dns[group], &member_attribute, dn)
                .await?;
        }
    }
    // `syncDataFromFederationProviderToKeycloak`: each directory role the realm lacks is added.
    let found = p.search_groups(&roles_dn, &classes_of, filter).await?;
    for entry in found {
        if let Some(name) = entry.first(&name_attribute)
            && roles::realm_role(&st, &realm_id, name).is_none()
        {
            roles::add_realm_role(&mut st, &realm_id, None, name)?;
        }
    }
    let (_, mut staged) = st.finish();
    staged.extend(writes);
    crate::store::backend().execute(&staged).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// `prepareGroupsLDAPTest`.
async fn configure_groups(realm: &Realm, target: Option<&Realm>) -> Response {
    let Some(target) = target else {
        return uncaught(realm, NO_REALM);
    };
    match groups_setup(target).await {
        Ok(()) => no_content(realm),
        Err(Failed::Conflict) => json(Some(realm), 409, CONFLICT_USER),
        Err(Failed::Server(e)) => uncaught(realm, &e),
    }
}

/// A duplicate role or group (`ModelDuplicateException` thrown by the hardcoded mappers' setup).
const CONFLICT: &str = r#"{"error":"conflict"}"#;
/// A duplicate user (`addLocalUser` in `configure-groups`).
const CONFLICT_USER: &str =
    r#"{"error":"conflict","error_description":"Duplicate resource error"}"#;
const NO_PROVIDER_GROUPS: &str = NO_PROVIDER;

/// `GroupTreeResolver`: the groups of an LDAP directory (name and the names of the groups listed as its members)
/// resolved to a forest. Roots, and the children of a group, come in name order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TreeEntry {
    pub name: String,
    pub children: Vec<TreeEntry>,
}

pub(crate) fn resolve_group_tree(
    groups: &[(String, Vec<String>)],
    ignore_missing: bool,
) -> Result<Vec<TreeEntry>, String> {
    use std::collections::{BTreeMap, BTreeSet};
    // `getParentsTree`
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, kids) in groups {
        children.insert(name, kids.iter().map(String::as_str).collect());
    }
    let mut parents: BTreeMap<&str, Vec<&str>> = groups
        .iter()
        .map(|(n, _)| (n.as_str(), Vec::new()))
        .collect();
    let names: Vec<&str> = children.keys().copied().collect();
    for name in &names {
        let kids = children.get_mut(name).expect("listed above");
        let mut kept = Vec::new();
        for kid in kids.iter() {
            if let Some(list) = parents.get_mut(kid) {
                list.push(name);
                kept.push(*kid);
            } else if !ignore_missing {
                return Err(format!(
                    "Group '{kid}' referenced as member of group '{name}' doesn't exist"
                ));
            }
        }
        *kids = kept;
    }
    let mut roots = Vec::new();
    for (name, list) in &parents {
        match list.len() {
            0 => roots.push(*name),
            1 => {}
            _ => {
                return Err(format!(
                    "Group '{name}' detected to have multiple parents. This is not allowed in Keycloak. Parents \
                     are: [{}]",
                    list.join(", ")
                ));
            }
        }
    }
    fn resolve<'a>(
        name: &'a str,
        children: &BTreeMap<&'a str, Vec<&'a str>>,
        visited: &mut BTreeSet<&'a str>,
        path: &[&'a str],
    ) -> Result<TreeEntry, String> {
        if visited.contains(name) {
            return Err(format!(
                "Recursion detected when trying to resolve group '{name}'. Whole recursion path: [{}]",
                path.join(", ")
            ));
        }
        visited.insert(name);
        let mut out = Vec::new();
        for kid in &children[name] {
            let mut deeper = path.to_vec();
            deeper.push(kid);
            out.push(resolve(kid, children, visited, &deeper)?);
        }
        Ok(TreeEntry {
            name: name.to_owned(),
            children: out,
        })
    }
    let mut visited = BTreeSet::new();
    let mut forest = Vec::new();
    for root in &roots {
        forest.push(resolve(root, &children, &mut visited, &[root])?);
    }
    if visited.len() != children.len() {
        for name in &names {
            if !visited.contains(name) {
                let mut again = BTreeSet::new();
                resolve(name, &children, &mut again, &[name])?;
                visited.extend(again);
            }
        }
        return Err("Illegal state: Recursion detected, but wasn't able to find it".to_owned());
    }
    Ok(forest)
}

/// The group mapper's configuration the endpoint reads (`GroupMapperConfig`).
struct GroupMapper {
    groups_dn: String,
    name_attribute: String,
    classes: Vec<String>,
    mapped: Vec<String>,
    member_attribute: String,
    filter: Option<String>,
    relative: String,
    preserve: bool,
    ignore_missing: bool,
    drop_missing: bool,
}

impl GroupMapper {
    fn read(config: &crate::realm::keys::Config, ad: bool) -> Result<GroupMapper, Failed> {
        use crate::realm::keys::get;
        let flag = |key: &str, default: bool| {
            get(config, key).map_or(default, |v| v.trim().eq_ignore_ascii_case("true"))
        };
        let groups_dn = get(config, "groups.dn")
            .ok_or_else(|| {
                Failed::Server(
                    "org.keycloak.models.ModelException: Groups DN is null! Check your configuration".to_owned(),
                )
            })?
            .to_owned();
        let relative = match get(config, "groups.relative.create.dn").map(str::trim) {
            Some(r) if r.ends_with(',') => r.to_owned(),
            Some(r) => format!("{r},"),
            None => String::new(),
        };
        Ok(GroupMapper {
            groups_dn,
            name_attribute: get(config, "group.name.ldap.attribute")
                .unwrap_or("cn")
                .to_owned(),
            classes: classes(
                config,
                "group.object.classes",
                if ad { "group" } else { "groupOfNames" },
            ),
            mapped: get(config, "mapped.group.attributes")
                .map(|v| v.split(',').map(|c| c.trim().to_owned()).collect())
                .unwrap_or_default(),
            member_attribute: get(config, "membership.ldap.attribute")
                .unwrap_or("member")
                .to_owned(),
            filter: get(config, "groups.ldap.filter").map(str::to_owned),
            relative,
            preserve: flag("preserve.group.inheritance", true),
            ignore_missing: flag("ignore.missing.groups", false),
            drop_missing: flag("drop.non.existing.groups.during.sync", false),
        })
    }

    /// `createGroupQuery(true)`'s attributes.
    fn returning(&self) -> Vec<String> {
        let mut r = vec![self.name_attribute.clone(), self.member_attribute.clone()];
        r.extend(self.mapped.iter().cloned());
        r
    }
}

async fn groups_setup(target: &Realm) -> Result<(), Failed> {
    use crate::realm::import::groups;
    use crate::realm::keys;
    let realm_id = target.id.clone();
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("keycloak_role", by_realm()),
        ("keycloak_group", by_realm()),
        ("group_attribute", vec![]),
        ("user_entity", by_realm()),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
    ])
    .await?;
    let mut st = Staging::stored(tables);
    // `addLocalUser(session, realm, "mary", "mary@test.com", "password-app")` and "john".
    for (username, email) in [("mary", "mary@test.com"), ("john", "john@test.com")] {
        add_local_user(&mut st, target, username, email, "password-app")?;
    }
    let Some(p) = crate::ldap::first_provider(target) else {
        return Err(Failed::Server(NO_PROVIDER_GROUPS.to_owned()));
    };
    let description = if p.get("vendor") == Some("ad") {
        "displayName"
    } else {
        "description"
    };
    let mut writes: Vec<Write> = Vec::new();
    // `addOrUpdateGroupMapper(realm, ldapModel, LDAP_ONLY, descriptionAttrName)`.
    let existing = target.components.iter().find(|c| {
        c.parent_id.as_deref() == Some(p.component.id.as_str())
            && c.provider_type.as_deref() == Some(crate::admin::components::ldap::MAPPER_TYPE)
            && c.name.as_deref() == Some("groupsMapper")
    });
    let config: keys::Config = match existing {
        Some(m) => {
            let mut config = m.config.clone();
            keys::put(&mut config, "mode", "LDAP_ONLY".to_owned());
            writes.push(Write::Delete {
                table: "component_config",
                key: vec![("component_id", json!(m.id))],
            });
            for (k, values) in &config {
                for v in values {
                    writes.push(Write::Insert {
                        table: "component_config",
                        values: vec![
                            ("id", json!(crate::crypto::uuid_v4())),
                            ("component_id", json!(m.id)),
                            ("name", json!(k)),
                            ("value", json!(v)),
                        ],
                    });
                }
            }
            config
        }
        None => {
            let base_dn = p.get("baseDn").unwrap_or("null");
            let groups_dn = format!("ou=Groups,{base_dn}");
            let pairs = [
                ("groups.dn", groups_dn.as_str()),
                ("mapped.group.attributes", description),
                ("preserve.group.inheritance", "true"),
                ("mode", "LDAP_ONLY"),
                ("groups.path", "/"),
            ];
            writes.extend(component_rows(
                target,
                &crate::admin::components::ldap::short_id(),
                "groupsMapper",
                &p.component.id,
                "group-ldap-mapper",
                &pairs,
            ));
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
                .collect()
        }
    };
    let mapper = GroupMapper::read(&config, p.get("vendor") == Some("ad"))?;
    // `removeAllLDAPGroups`.
    let returning = mapper.returning();
    let found = p
        .search_groups_returning(
            &mapper.groups_dn,
            &mapper.classes,
            mapper.filter.as_deref(),
            &returning,
        )
        .await?;
    p.remove_entries(&found.iter().map(|e| e.dn.clone()).collect::<Vec<_>>())
        .await?;
    // The groups, then their memberships.
    let parent = format!("{}{}", mapper.relative, mapper.groups_dn);
    let described = |text: &str| vec![(description.to_owned(), text.to_owned())];
    let plain: Vec<(String, String)> = Vec::new();
    let specs: [(&str, Option<&str>); 15] = [
        ("group1", Some("group1 - description")),
        ("group11", None),
        ("group12", Some("group12 - description")),
        ("defaultGroup1", Some("Default Group1 - description")),
        ("defaultGroup11", None),
        ("defaultGroup12", Some("Default Group12 - description")),
        ("Team 2016/2017", Some("A group with slashes in the name")),
        (
            "Team Child 2018/2019",
            Some("A child group with slashes in the name"),
        ),
        (
            "Team SubChild 2020/2021",
            Some("A sub child group with slashes in the name"),
        ),
        ("defaultGroup13", Some("Default Group13 - description")),
        (
            "Team SubChild 2022/2023/A/B/C/D/E",
            Some("A sub child group with slashes in the name"),
        ),
        ("defaultGroup14", Some("Default Group14 - description")),
        (
            "Team Root 2024/2025/A/B/C/D",
            Some("A sub child group with slashes in the name"),
        ),
        ("defaultGroup15", Some("Default Group15 - description")),
        (
            "Team SubChild 2026/2027",
            Some("A sub child group with slashes in the name"),
        ),
    ];
    let mut dn_of = std::collections::BTreeMap::new();
    for (name, text) in specs.iter() {
        let extra = text.map_or_else(|| plain.clone(), described);
        let dn = p
            .add_group_with(
                &mapper.name_attribute,
                name,
                &mapper.classes,
                &parent,
                &mapper.member_attribute,
                &extra,
            )
            .await?;
        dn_of.insert(*name, dn);
    }
    for (group, member) in [
        ("group1", "group11"),
        ("group1", "group12"),
        ("defaultGroup1", "defaultGroup11"),
        ("defaultGroup1", "defaultGroup12"),
        ("defaultGroup1", "Team Child 2018/2019"),
        ("Team Child 2018/2019", "Team SubChild 2020/2021"),
        ("defaultGroup13", "Team SubChild 2022/2023/A/B/C/D/E"),
        ("Team SubChild 2022/2023/A/B/C/D/E", "defaultGroup14"),
        ("Team Root 2024/2025/A/B/C/D", "defaultGroup15"),
        ("defaultGroup15", "Team SubChild 2026/2027"),
    ] {
        p.add_member(&dn_of[group], &mapper.member_attribute, &dn_of[member])
            .await?;
    }
    // `syncDataFromFederationProviderToKeycloak`.
    let found = p
        .search_groups_returning(
            &mapper.groups_dn,
            &mapper.classes,
            mapper.filter.as_deref(),
            &returning,
        )
        .await?;
    sync_groups(&mut st, &realm_id, &mapper, &found)?;
    for path in [
        "/defaultGroup1/defaultGroup11",
        "/defaultGroup1/defaultGroup12",
    ] {
        groups::set_default_groups(&mut st, &realm_id, &[path.to_owned()])?;
    }
    // `removeAllLDAPUsers`, then the four users.
    let wiped = p.remove_users(crate::ldap::Removal::All).await;
    crate::ldap::session::clear();
    wiped?;
    for (username, first, last, email, postal) in [
        ("johnkeycloak", "John", "Doe", "john@email.org", "1234"),
        ("marykeycloak", "Mary", "Kelly", "mary@email.org", "5678"),
        ("robkeycloak", "Rob", "Brown", "rob@email.org", "8910"),
        ("jameskeycloak", "James", "Brown", "james@email.org", "8910"),
    ] {
        p.add_test_user(username, first, last, email, postal, "Password1")
            .await?;
    }
    let (_, mut staged) = st.finish();
    staged.extend(writes);
    crate::store::backend().execute(&staged).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// `UserProvider.addUser(realm, username)` with an email, `setEnabled(true)` and a password; a name the realm has is
/// the adapter's duplicate error.
fn add_local_user(
    st: &mut Staging,
    realm: &Realm,
    username: &str,
    email: &str,
    password: &str,
) -> Result<(), Failed> {
    let lower = username.to_lowercase();
    if st
        .find(
            "user_entity",
            &[("realm_id", &realm.id), ("username", &lower)],
        )
        .is_some()
    {
        return Err(Failed::Conflict);
    }
    let id = crate::realm::import::users::add_user(st, &realm.id, None, username, true);
    let i = st
        .position("user_entity", |r| r.str("id") == id)
        .expect("just added");
    let email = email.to_lowercase();
    let constraint = if realm.column_bool("duplicate_emails_allowed") {
        crate::crypto::uuid_v4()
    } else {
        email.clone()
    };
    st.set("user_entity", i, "email", json!(email));
    st.set("user_entity", i, "email_constraint", json!(constraint));
    st.set("user_entity", i, "enabled", json!(true));
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    st.insert(
        "credential",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(id)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(10)),
            ("version", json!(0)),
        ],
    );
    Ok(())
}

/// `LDAPTestUtils.addLocalUser(session, realm, username, email, password)` on its own: the local user
/// stored at once. A name the realm has is the adapter's `ModelDuplicateException`.
pub(super) async fn add_local_user_now(
    realm: &Realm,
    username: &str,
    email: &str,
    password: &str,
) -> Result<(), String> {
    let realm_id = realm.id.clone();
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("user_entity", by_realm()),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
    ])
    .await?;
    let mut st = Staging::stored(tables);
    match add_local_user(&mut st, realm, username, email, password) {
        Ok(()) => {}
        Err(Failed::Conflict) => {
            return Err(format!(
                "org.keycloak.models.ModelDuplicateException: User with username '{username}' already exists"
            ));
        }
        Err(Failed::Server(e)) => return Err(e),
    }
    let (_, staged) = st.finish();
    crate::store::backend()
        .execute(&staged)
        .await
        .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

/// `session.users().addUser(realm, username)` / `userLocalStorage(session).addUser(realm, username)`: a
/// local user with the realm's defaults (default groups, roles and required actions), stored at once.
pub(super) async fn add_bare_user_now(realm: &Realm, username: &str) -> Result<(), String> {
    add_user_now(realm, username, None).await
}

/// [`add_bare_user_now`] of `LDAPStorageProvider.addUser` with import: the local user linked to the
/// component `link` (`setFederationLink`) and holding the entry's `LDAP_ID` and `LDAP_ENTRY_DN` (`attributes`).
pub(super) async fn add_linked_user_now(
    realm: &Realm,
    username: &str,
    link: &str,
    attributes: &[(&str, &str)],
) -> Result<(), String> {
    add_user_now(realm, username, Some((link, attributes))).await
}

async fn add_user_now(
    realm: &Realm,
    username: &str,
    linked: Option<(&str, &[(&str, &str)])>,
) -> Result<(), String> {
    let realm_id = realm.id.clone();
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("user_entity", by_realm()),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
    ])
    .await?;
    let mut st = Staging::stored(tables);
    let id = crate::realm::import::users::add_user(&mut st, &realm.id, None, username, true);
    let (_, mut staged) = st.finish();
    if let Some((link, attributes)) = linked {
        staged.push(Write::Update {
            table: "user_entity",
            key: vec![("id", json!(id))],
            set: vec![("federation_link", json!(link))],
        });
        for (name, value) in attributes {
            staged.push(Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(&id, name, value),
            });
        }
    }
    crate::store::backend()
        .execute(&staged)
        .await
        .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

/// The group mapper's `syncDataFromFederationProviderToKeycloak` for groups at the top level: the LDAP groups as a
/// tree (`preserve.group.inheritance`) or flat, created or updated in the realm with their mapped attributes, and
/// with `drop.non.existing.groups.during.sync` the realm groups the directory lacks removed.
fn sync_groups(
    st: &mut Staging,
    realm_id: &str,
    mapper: &GroupMapper,
    found: &[crate::ldap::directory::Entry],
) -> Result<(), Failed> {
    use std::collections::BTreeMap;
    let groups_dn = mapper.groups_dn.to_lowercase();
    let mut entries: BTreeMap<String, &crate::ldap::directory::Entry> = BTreeMap::new();
    let mut reps: Vec<(String, Vec<String>)> = Vec::new();
    for e in found {
        let Some(name) = e.first(&mapper.name_attribute) else {
            continue;
        };
        let mut kids = Vec::new();
        if mapper.preserve {
            // `MembershipType.DN.getLDAPSubgroups`: the members below the groups DN with the name attribute as RDN.
            for member in e.values(&mapper.member_attribute).unwrap_or_default() {
                if let Some(kid) = member_group_name(member, &groups_dn, &mapper.name_attribute)
                    && !kids.contains(&kid)
                {
                    kids.push(kid);
                }
            }
            kids.sort();
        }
        reps.push((name.to_owned(), kids));
        entries.insert(name.to_owned(), e);
    }
    let mut visited: Vec<String> = Vec::new();
    if mapper.preserve {
        let forest = resolve_group_tree(&reps, mapper.ignore_missing).map_err(|d| {
            Failed::Server(format!(
                "org.keycloak.models.ModelException: Couldn't resolve groups from LDAP. Fix LDAP or skip preserve \
                 inheritance. Details: {d}"
            ))
        })?;
        for entry in &forest {
            sync_entry(st, realm_id, mapper, &entries, entry, None, &mut visited)?;
        }
    } else {
        for name in entries.keys() {
            let flat = TreeEntry {
                name: name.clone(),
                children: Vec::new(),
            };
            sync_entry(st, realm_id, mapper, &entries, &flat, None, &mut visited)?;
        }
    }
    if mapper.drop_missing {
        let all: Vec<String> = st
            .rows("keycloak_group")
            .iter()
            .filter(|g| g.str("realm_id") == realm_id)
            .map(|g| g.str("id").to_owned())
            .filter(|id| !visited.contains(id))
            .collect();
        for id in all {
            if let Some(i) = st.position("keycloak_group", |r| r.str("id") == id) {
                st.remove("keycloak_group", i);
            }
        }
    }
    Ok(())
}

/// The name a member DN stands for: its first RDN's value, when the DN lies below `groups_dn` (lower-cased) and
/// that RDN is the group name attribute.
fn member_group_name(member: &str, groups_dn: &str, name_attribute: &str) -> Option<String> {
    let lower = member.to_lowercase();
    if !lower.ends_with(&format!(",{groups_dn}")) {
        return None;
    }
    let first = split_rdn(member)?;
    let (attr, value) = first.split_once('=')?;
    if !attr.trim().eq_ignore_ascii_case(name_attribute) {
        return None;
    }
    Some(unescape_rdn(value.trim()))
}

/// The first RDN of a DN, up to the first unescaped comma.
fn split_rdn(dn: &str) -> Option<&str> {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            ',' if !escaped => return Some(&dn[..i]),
            _ => escaped = false,
        }
    }
    None
}

fn unescape_rdn(value: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for c in value.chars() {
        if c == '\\' && !escaped {
            escaped = true;
        } else {
            escaped = false;
            out.push(c);
        }
    }
    out
}

fn sync_entry(
    st: &mut Staging,
    realm_id: &str,
    mapper: &GroupMapper,
    entries: &std::collections::BTreeMap<String, &crate::ldap::directory::Entry>,
    entry: &TreeEntry,
    parent: Option<&str>,
    visited: &mut Vec<String>,
) -> Result<(), Failed> {
    use crate::realm::import::groups;
    let parent_key = parent.unwrap_or(groups::TOP_PARENT);
    let id = match st
        .find(
            "keycloak_group",
            &[
                ("realm_id", realm_id),
                ("parent_group", parent_key),
                ("name", &entry.name),
            ],
        )
        .map(|r| r.str("id").to_owned())
    {
        Some(id) => id,
        None => groups::create_group(st, realm_id, None, &entry.name, parent)?,
    };
    // `updateAttributesOfKCGroup`: each mapped attribute replaced by the directory's values, or removed.
    for attribute in &mapper.mapped {
        while let Some(i) = st.position("group_attribute", |r| {
            r.str("group_id") == id && r.str("name") == attribute
        }) {
            st.remove("group_attribute", i);
        }
        if let Some(values) = entries[&entry.name].values(attribute) {
            for v in values {
                st.insert(
                    "group_attribute",
                    vec![
                        ("id", json!(crate::crypto::uuid_v4())),
                        ("name", json!(attribute)),
                        ("value", json!(v)),
                        ("group_id", json!(id)),
                    ],
                );
            }
        }
    }
    visited.push(id.clone());
    for child in &entry.children {
        sync_entry(st, realm_id, mapper, entries, child, Some(&id), visited)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Option<String> {
        Some(v.to_owned())
    }

    #[test]
    fn provider_config_forces_mode_and_cache_and_keeps_nulls() {
        let posted = vec![
            ("editMode".to_owned(), s("READ_ONLY")),
            ("usernameLDAPAttribute".to_owned(), None),
            ("vendor".to_owned(), s("other")),
            ("vendor".to_owned(), s("ad")),
        ];
        let config = provider_config(posted, true);
        let get = |k: &str| config.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("editMode"), Some(vec![s("WRITABLE")]));
        assert_eq!(get("syncRegistrations"), Some(vec![s("true")]));
        assert_eq!(get("usernameLDAPAttribute"), Some(vec![None]));
        assert_eq!(get("vendor"), Some(vec![s("ad")]));
        assert_eq!(get("importEnabled"), Some(vec![s("true")]));
        assert_eq!(get("cachePolicy"), Some(vec![s("MAX_LIFESPAN")]));
        assert_eq!(get("maxLifespan"), Some(vec![s("600000")]));
        for gone in [
            "priority",
            "lastSync",
            "fullSyncPeriod",
            "changedSyncPeriod",
        ] {
            assert_eq!(get(gone), None, "{gone}");
        }
    }

    fn g(name: &str, kids: &[&str]) -> (String, Vec<String>) {
        (
            name.to_owned(),
            kids.iter().map(|k| (*k).to_owned()).collect(),
        )
    }

    #[test]
    fn group_tree_resolves_roots_children_and_errors() {
        let forest =
            resolve_group_tree(&[g("b", &[]), g("a", &["b", "c"]), g("c", &[])], false).unwrap();
        assert_eq!(forest.len(), 1);
        assert_eq!(forest[0].name, "a");
        assert_eq!(forest[0].children.len(), 2);
        assert_eq!(
            resolve_group_tree(&[g("a", &["x"])], false).unwrap_err(),
            "Group 'x' referenced as member of group 'a' doesn't exist"
        );
        assert!(resolve_group_tree(&[g("a", &["x"])], true).is_ok());
        assert!(
            resolve_group_tree(&[g("a", &["c"]), g("b", &["c"]), g("c", &[])], false)
                .unwrap_err()
                .contains("multiple parents. This is not allowed in Keycloak. Parents are: [a, b]")
        );
        assert!(
            resolve_group_tree(&[g("r", &[]), g("a", &["b"]), g("b", &["a"])], false)
                .unwrap_err()
                .starts_with("Recursion detected when trying to resolve group 'a'")
        );
    }

    #[test]
    fn member_dn_names_a_group_below_the_groups_dn() {
        let dn = "cn=Team Child 2018/2019,ou=Groups,dc=keycloak,dc=org";
        assert_eq!(
            member_group_name(dn, "ou=groups,dc=keycloak,dc=org", "cn").as_deref(),
            Some("Team Child 2018/2019")
        );
        assert_eq!(
            member_group_name(dn, "ou=other,dc=keycloak,dc=org", "cn"),
            None
        );
        assert_eq!(
            member_group_name(
                "uid=x,ou=Groups,dc=keycloak,dc=org",
                "ou=groups,dc=keycloak,dc=org",
                "cn"
            ),
            None
        );
    }
}

/// The realm's LDAP group mapper component named `name` (`LDAPTestUtils.getSubcomponentByName(realm, ldapModel, name)`
/// over the realm's first `ldap` provider).
fn group_mapper<'a>(
    realm: &'a Realm,
    name: &str,
) -> Option<(
    &'a crate::realm::model::Component,
    crate::ldap::Provider<'a>,
)> {
    let p = crate::ldap::first_provider(realm)?;
    let mapper = realm.components.iter().find(|c| {
        c.parent_id.as_deref() == Some(p.component.id.as_str())
            && c.provider_type.as_deref() == Some(crate::admin::components::ldap::MAPPER_TYPE)
            && c.name.as_deref() == Some(name)
    })?;
    Some((mapper, p))
}

/// `OrganizationMemberWithLdapTest`'s first lambda, the mapper half: `LDAPTestUtils.updateConfigOptions(mapperModel,
/// GroupMapperConfig.MODE, "LDAP_ONLY")` and `realm.updateComponent(mapperModel)`.
pub(super) async fn set_mapper_mode_ldap_only(realm: &Realm, name: &str) -> Result<(), String> {
    use crate::realm::keys;
    let Some((m, _)) = group_mapper(realm, name) else {
        return Err(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.component.ComponentModel.getConfig()\" \
             because \"mapperModel\" is null"
                .to_owned(),
        );
    };
    let mut config = m.config.clone();
    keys::put(&mut config, "mode", "LDAP_ONLY".to_owned());
    let mut writes = vec![Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(m.id))],
    }];
    for (k, values) in &config {
        for v in values {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(m.id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            });
        }
    }
    crate::store::backend()
        .execute(&writes)
        .await
        .map_err(|e| format!("{e:?}"))?;
    crate::realm::reload().await.map_err(|e| format!("{e:?}"))?;
    Ok(())
}

/// Whether the realm has the group mapper `name` under its first LDAP provider (`LDAPTestUtils.getSubcomponentByName`
/// is non-null; without it `LDAPTestContext.init` and the lambdas that use it throw a `NullPointerException`).
pub(super) fn has_group_mapper(realm: &Realm, name: &str) -> bool {
    group_mapper(realm, name).is_some()
}

/// `KeycloakModelUtils.findGroupByPath(session, realm, path)` for the lambda of `OrganizationMemberWithLdapTest`: the realm's stored groups first. The groups mapper's sync stores each directory group as a realm group, and the
/// oracle finds `/group1` that way also with the mapper in `READ_ONLY` mode and with a `groups.dn` that holds no such
/// group (`run_on_server_org_member_ldap` step 14). A path the realm does not store falls back to the directory
/// ([`ldap_group_present`]): the mapper's own group provider answers for it in `LDAP_ONLY` mode, a state the scenario
/// does not reach.
pub(super) async fn group_path_present(
    realm: &Realm,
    mapper: &str,
    path: &str,
) -> Result<bool, String> {
    let rows = crate::store::backend()
        .select("keycloak_group", &[("realm_id", json!(realm.id))])
        .await?;
    let stored = crate::admin::groups::find_id_by_path(path, |parent, name| {
        let parent = parent.unwrap_or(" ");
        rows.iter()
            .find(|g| {
                g.value("type").as_i64().unwrap_or(0) == 0
                    && g.str("parent_group") == parent
                    && g.str("name") == name
            })
            .map(|g| g.str("id").to_owned())
    });
    if stored.is_some() {
        return Ok(true);
    }
    match path.strip_prefix('/') {
        Some(name) if !name.contains('/') => ldap_group_present(realm, mapper, name).await,
        _ => Ok(false),
    }
}

/// Whether the mapper `name`'s `groups.dn` holds a group whose name attribute is `group` (`LDAPTestUtils
/// .getLdapGroupByName` is non-null).
pub(super) async fn ldap_group_present(
    realm: &Realm,
    name: &str,
    group: &str,
) -> Result<bool, String> {
    let Some((m, p)) = group_mapper(realm, name) else {
        return Err("java.lang.NullPointerException: mapper is null".to_owned());
    };
    let mapper =
        GroupMapper::read(&m.config, p.get("vendor") == Some("ad")).map_err(|f| match f {
            Failed::Server(e) => e,
            Failed::Conflict => "conflict".to_owned(),
        })?;
    let filter = format!(
        "({}={})",
        mapper.name_attribute,
        crate::ldap::directory::escape(group)
    );
    let found = p
        .search_groups_returning(
            &mapper.groups_dn,
            &mapper.classes,
            Some(&filter),
            &mapper.returning(),
        )
        .await?;
    Ok(!found.is_empty())
}

/// `LDAPTestUtils.removeAllLDAPGroups(session, realm, ldapModel, name)` for a group mapper: every entry
/// of the mapper's group query (`createGroupQuery(false)`: `groups.dn`, its object classes and filter) removed.
pub(super) async fn remove_all_ldap_groups(realm: &Realm, name: &str) -> Result<(), String> {
    let Some((m, p)) = group_mapper(realm, name) else {
        return Err(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.component.ComponentModel.getProviderId()\" \
             because \"mapperModel\" is null"
                .to_owned(),
        );
    };
    let mapper =
        GroupMapper::read(&m.config, p.get("vendor") == Some("ad")).map_err(|f| match f {
            Failed::Server(e) => e,
            Failed::Conflict => "conflict".to_owned(),
        })?;
    let found = p
        .search_groups_returning(
            &mapper.groups_dn,
            &mapper.classes,
            mapper.filter.as_deref(),
            &mapper.returning(),
        )
        .await?;
    p.remove_entries(&found.iter().map(|e| e.dn.clone()).collect::<Vec<_>>())
        .await
}
