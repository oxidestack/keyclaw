//! Fine-grained admin permissions v2 setup: `AdminPermissionsSchema.SCHEMA.init`
//! (`server-spi-private/.../authorization/fgap/AdminPermissionsSchema.java`), the rows it writes for a realm whose
//! `adminPermissionsEnabled` is turned on.
//!
//! `init` adds the `admin-permissions` client (`JpaRealmProvider.addClient`, then `setProtocol("openid-connect")`, whose
//! protocol-updated event attaches the realm's default client scopes), names it in the realm attribute
//! `adminPermissionsClientId`, and creates its resource server (`RepresentationToModel.createResourceServer`, which also
//! sets `serviceAccountsEnabled` without creating a service account user) with every scope of the schema's resource
//! types and one resource per type. Callers: realm update (`RealmAdapter.setAdminPermissionsEnabled` publishes the
//! event `JpaClientProviderFactory` answers with `init`) and realm import (`RealmManager.importRealm`).

use crate::authz::RowExt;
use serde_json::{Value, json};

use crate::realm::import::clients as model_clients;
use crate::realm::rows::Staging;

/// `Constants.ADMIN_PERMISSIONS_CLIENT_ID`.
pub const CLIENT_ID: &str = "admin-permissions";
/// `RealmAttributes.ADMIN_PERMISSIONS_ENABLED`.
pub const ENABLED_ATTRIBUTE: &str = "adminPermissionsEnabled";
/// `RealmAttributes.ADMIN_PERMISSIONS_CLIENT_ID`.
pub const CLIENT_ATTRIBUTE: &str = "adminPermissionsClientId";

/// `AdminPermissionsSchema`'s resource types and their scopes (`Set.of`, so the order is not contract).
pub const RESOURCE_TYPES: [(&str, &[&str]); 4] = [
    (
        "Clients",
        &[
            "manage",
            "map-roles",
            "map-roles-client-scope",
            "map-roles-composite",
            "view",
        ],
    ),
    (
        "Groups",
        &[
            "manage",
            "view",
            "manage-membership",
            "manage-members",
            "view-members",
            "impersonate-members",
        ],
    ),
    (
        "Roles",
        &["map-role", "map-role-client-scope", "map-role-composite"],
    ),
    (
        "Users",
        &[
            "manage",
            "view",
            "impersonate",
            "map-roles",
            "manage-group-membership",
            "reset-password",
        ],
    ),
];

/// `PolicyEnforcementMode.ENFORCING` and the `DecisionStrategy` ordinal the oracle stores for this resource server.
const POLICY_ENFORCE_MODE: i64 = 0;
const DECISION_STRATEGY: i64 = 1;

/// `Profile.isFeatureEnabled(ADMIN_FINE_GRAINED_AUTHZ_V2)`: on by default and with `admin-fine-grained-authz` or
/// `admin-fine-grained-authz:v2`; off when the feature is disabled or `admin-fine-grained-authz:v1` is enabled.
pub fn v2_enabled() -> bool {
    crate::realm::features::enabled_version("admin-fine-grained-authz", 2)
}

/// `RealmAdapter.getAdminPermissionsClient`: the client the realm attribute names, when it exists.
pub fn client(st: &Staging, realm_id: &str) -> Option<String> {
    let id = st
        .find(
            "realm_attribute",
            &[("realm_id", realm_id), ("name", CLIENT_ATTRIBUTE)],
        )
        .and_then(|r| r.o("value").map(str::to_owned))?;
    st.find("client", &[("id", &id), ("realm_id", realm_id)])
        .map(|_| id)
}

/// `RealmAdapter.setAttribute` on the staged rows.
fn set_realm_attribute(st: &mut Staging, realm_id: &str, name: &'static str, value: &str) {
    match st.position("realm_attribute", |r| {
        r.s("realm_id") == realm_id && r.s("name") == name
    }) {
        Some(i) => st.set("realm_attribute", i, "value", json!(value)),
        None => {
            st.insert(
                "realm_attribute",
                vec![
                    ("name", json!(name)),
                    ("realm_id", json!(realm_id)),
                    ("value", json!(value)),
                ],
            );
        }
    }
}

/// `AdminPermissionsSchema.init`: nothing when the realm already has its admin permissions client; otherwise the
/// client's, the realm attribute's and the resource server's rows, staged on `st` (which must hold the realm's
/// `realm_attribute`, `client`, `client_scope` and `default_client_scope` rows). Returns the new client's id.
pub fn init(st: &mut Staging, realm_id: &str) -> Option<String> {
    if client(st, realm_id).is_some() {
        return None;
    }
    let id = crate::crypto::uuid_v4();
    // `JpaRealmProvider.addClient` (the entity's defaults), then `setProtocol`, then `createResourceServer`'s
    // `setServiceAccountsEnabled(true)`.
    st.insert(
        "client",
        vec![
            ("id", json!(id)),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(CLIENT_ID)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("base_url", Value::Null),
            ("bearer_only", json!(false)),
            ("management_url", Value::Null),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm_id)),
            ("protocol", json!("openid-connect")),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", Value::Null),
            ("service_accounts_enabled", json!(true)),
            ("client_authenticator_type", Value::Null),
            ("root_url", Value::Null),
            ("description", Value::Null),
            ("registration_token", Value::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    );
    model_clients::add_default_client_scopes(st, realm_id, &id, "openid-connect");
    set_realm_attribute(st, realm_id, CLIENT_ATTRIBUTE, &id);
    st.insert(
        "resource_server",
        vec![
            ("id", json!(id)),
            ("allow_rs_remote_mgmt", json!(true)),
            ("policy_enforce_mode", json!(POLICY_ENFORCE_MODE)),
            ("decision_strategy", json!(DECISION_STRATEGY)),
        ],
    );
    // Every scope of every resource type, once.
    let mut scopes: Vec<(&str, String)> = Vec::new();
    for (_, names) in RESOURCE_TYPES {
        for name in names {
            if scopes.iter().any(|(n, _)| n == name) {
                continue;
            }
            let scope_id = crate::crypto::uuid_v4();
            st.insert(
                "resource_server_scope",
                vec![
                    ("id", json!(scope_id)),
                    ("name", json!(name)),
                    ("resource_server_id", json!(id)),
                ],
            );
            scopes.push((name, scope_id));
        }
    }
    // One "all resources" resource per type, owned by the resource server's client.
    for (kind, names) in RESOURCE_TYPES {
        let resource_id = crate::crypto::uuid_v4();
        st.insert(
            "resource_server_resource",
            vec![
                ("id", json!(resource_id)),
                ("name", json!(kind)),
                ("type", json!(kind)),
                ("owner", json!(id)),
                ("resource_server_id", json!(id)),
                ("owner_managed_access", json!(false)),
            ],
        );
        for name in names {
            let scope_id = &scopes.iter().find(|(n, _)| n == name).unwrap().1;
            st.insert(
                "resource_scope",
                vec![
                    ("resource_id", json!(resource_id)),
                    ("scope_id", json!(scope_id)),
                ],
            );
        }
    }
    Some(id)
}

/// `RealmAdapter.setAdminPermissionsClient`: the realm attribute naming the client.
pub fn set_client(st: &mut Staging, realm_id: &str, client: &str) {
    set_realm_attribute(st, realm_id, CLIENT_ATTRIBUTE, client);
}

/// `RealmAdapter.setAdminPermissionsEnabled` with the v2 listener: the attribute, then `init` when enabling a realm
/// without its client yet (and the feature is on).
pub fn set_enabled(st: &mut Staging, realm_id: &str, enabled: bool) {
    let already = client(st, realm_id).is_some();
    set_realm_attribute(st, realm_id, ENABLED_ATTRIBUTE, &enabled.to_string());
    if enabled && !already && v2_enabled() {
        init(st, realm_id);
    }
}

/// `resolveClient` / `resolveGroup` / `resolveRole` / `resolveUser`: the id of the object a resource type names by id
/// (or `clientId`, username), from the staged realm rows.
fn resolve(
    st: &Staging,
    realm_id: &str,
    resource_type: &str,
    id: &str,
) -> Option<(String, String)> {
    let by = |table: &str, key: &[(&str, &str)], name: &str| {
        st.find(table, key)
            .map(|r| (r.s("id").to_owned(), r.s(name).to_owned()))
    };
    match resource_type {
        "Clients" => {
            by("client", &[("realm_id", realm_id), ("id", id)], "client_id").or_else(|| {
                by(
                    "client",
                    &[("realm_id", realm_id), ("client_id", id)],
                    "client_id",
                )
            })
        }
        "Groups" => by(
            "keycloak_group",
            &[("realm_id", realm_id), ("id", id)],
            "name",
        ),
        "Roles" => by(
            "keycloak_role",
            &[("realm_id", realm_id), ("id", id)],
            "name",
        ),
        "Users" => by(
            "user_entity",
            &[("realm_id", realm_id), ("id", id)],
            "username",
        )
        .or_else(|| {
            by(
                "user_entity",
                &[("realm_id", realm_id), ("username", &id.to_lowercase())],
                "username",
            )
        }),
        _ => None,
    }
}

/// `AdminPermissionsSchema.getOrCreateResource` on the admin permissions client's resource server `rs`: the resource
/// by id, else the one named after the object's id (the type's own resource when the object does not resolve),
/// created with the type's scopes when missing. `None` for an unknown resource type.
pub fn get_or_create_resource(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    resource_type: &str,
    id: &str,
) -> Option<String> {
    if let Some(r) = st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("id", id)],
    ) {
        return Some(r.s("id").to_owned());
    }
    let (_, scopes) = RESOURCE_TYPES.iter().find(|(t, _)| *t == resource_type)?;
    let name = resolve(st, realm_id, resource_type, id)
        .map_or_else(|| resource_type.to_owned(), |(id, _)| id);
    if let Some(r) = st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("name", &name), ("owner", rs)],
    ) {
        return Some(r.s("id").to_owned());
    }
    let resource = crate::crypto::uuid_v4();
    st.insert(
        "resource_server_resource",
        vec![
            ("id", json!(resource)),
            ("name", json!(name)),
            ("owner", json!(rs)),
            ("resource_server_id", json!(rs)),
            ("owner_managed_access", json!(false)),
        ],
    );
    let scope_ids: Vec<String> = scopes
        .iter()
        .filter_map(|n| {
            st.find(
                "resource_server_scope",
                &[("resource_server_id", rs), ("name", n)],
            )
        })
        .map(|r| r.s("id").to_owned())
        .collect();
    crate::authz::resource_server::update_resource_scopes(st, &resource, &scope_ids);
    Some(resource)
}

/// `AdminPermissionsSchema.addUResourceTypeResource`: a permission without resources applies to its type's resource;
/// one with several drops it.
pub fn add_resource_type_resource(
    st: &mut Staging,
    rs: &str,
    policy: &str,
    resource_type: Option<&str>,
) {
    let Some(t) = resource_type.filter(|t| RESOURCE_TYPES.iter().any(|(n, _)| n == t)) else {
        return;
    };
    let Some(type_resource) = st
        .find(
            "resource_server_resource",
            &[("resource_server_id", rs), ("name", t), ("owner", rs)],
        )
        .map(|r| r.s("id").to_owned())
    else {
        return;
    };
    let linked: Vec<String> = st
        .rows("resource_policy")
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .map(|r| r.s("resource_id").to_owned())
        .collect();
    if linked.is_empty() {
        st.insert(
            "resource_policy",
            vec![
                ("resource_id", json!(type_resource)),
                ("policy_id", json!(policy)),
            ],
        );
    } else if linked.len() > 1 {
        crate::authz::resource_server::remove_where(st, "resource_policy", |r| {
            r.s("policy_id") == policy && r.s("resource_id") == type_resource
        });
    }
}

/// `AdminPermissionsSchema.removeOrphanResources`: the object resources only this permission used go with it.
pub fn remove_orphan_resources(st: &mut Staging, rs: &str, policy: &str) {
    let linked: Vec<(String, String)> = st
        .rows("resource_policy")
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .filter_map(|r| {
            st.find(
                "resource_server_resource",
                &[("id", r.s("resource_id")), ("resource_server_id", rs)],
            )
            .map(|x| (x.s("id").to_owned(), x.s("name").to_owned()))
        })
        .collect();
    for (id, name) in linked {
        if RESOURCE_TYPES.iter().any(|(t, _)| *t == name) {
            continue;
        }
        let users = st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("resource_id") == id)
            .count();
        if users == 1 {
            crate::authz::resource_server::delete_resource(st, rs, &id, false);
        }
    }
}

/// `AdminPermissionsSchema.getResourceName(session, policy, resource)`: with the schema, the object's name for the
/// policy's resource type (the resource's name without one); otherwise the resource's display name.
pub fn resource_display_name(
    st: &Staging,
    realm_id: &str,
    policy_resource_type: Option<&str>,
    name: &str,
    display_name: Option<&str>,
    schema: bool,
) -> Option<String> {
    if !schema {
        return display_name.map(str::to_owned);
    }
    let Some(t) = policy_resource_type else {
        return Some(name.to_owned());
    };
    Some(resolve(st, realm_id, t, name).map_or_else(|| t.to_owned(), |(_, n)| n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{Table, Tables};

    fn realm_rows() -> Staging {
        let t = |name: &str, columns: &[&str], rows: Vec<Vec<Value>>| Table {
            name: name.into(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows,
        };
        Staging::new(Tables(vec![
            t("realm_attribute", &["name", "realm_id", "value"], vec![]),
            t("client", &["id", "realm_id", "client_id"], vec![]),
            t(
                "client_scope",
                &["id", "name", "realm_id", "protocol"],
                vec![
                    vec![
                        json!("s1"),
                        json!("profile"),
                        json!("r"),
                        json!("openid-connect"),
                    ],
                    vec![
                        json!("s2"),
                        json!("phone"),
                        json!("r"),
                        json!("openid-connect"),
                    ],
                    vec![
                        json!("s3"),
                        json!("saml_organization"),
                        json!("r"),
                        json!("saml"),
                    ],
                ],
            ),
            t(
                "default_client_scope",
                &["realm_id", "scope_id", "default_scope"],
                vec![
                    vec![json!("r"), json!("s1"), json!(true)],
                    vec![json!("r"), json!("s2"), json!(false)],
                    vec![json!("r"), json!("s3"), json!(true)],
                ],
            ),
        ]))
    }

    #[test]
    fn init_writes_the_client_resource_server_twenty_scope_links_and_names_the_client() {
        let mut st = realm_rows();
        let id = init(&mut st, "r").unwrap();
        assert_eq!(client(&st, "r").as_deref(), Some(id.as_str()));
        assert_eq!(st.rows("resource_server").len(), 1);
        assert_eq!(st.rows("resource_server_scope").len(), 15);
        assert_eq!(st.rows("resource_server_resource").len(), 4);
        assert_eq!(st.rows("resource_scope").len(), 20);
        // The realm's openid-connect default and optional scopes, not the SAML one.
        let links: Vec<(String, bool)> = model_clients::attached(&st, &id);
        assert_eq!(links, [("s1".to_owned(), true), ("s2".to_owned(), false)]);
        // A second init finds the client.
        assert_eq!(init(&mut st, "r"), None);
        assert_eq!(st.rows("client").len(), 1);
    }

    #[test]
    fn disabling_keeps_the_client_and_re_enabling_adds_nothing() {
        let mut st = realm_rows();
        set_enabled(&mut st, "r", true);
        set_enabled(&mut st, "r", false);
        set_enabled(&mut st, "r", true);
        assert_eq!(st.rows("client").len(), 1);
        let attrs: Vec<(String, String)> = st
            .rows("realm_attribute")
            .iter()
            .map(|r| (r.s("name").to_owned(), r.s("value").to_owned()))
            .collect();
        assert_eq!(attrs[0], (ENABLED_ATTRIBUTE.to_owned(), "true".to_owned()));
        assert_eq!(attrs[1].0, CLIENT_ATTRIBUTE);
    }
}

/// `AdminPermissionsSchema.getResourceName(session, server, resourceType, name)`: the object an admin permissions
/// resource names, by its display name (username, group name, client id, role name); the type name when there is none.
/// `st` must hold the realm's `user_entity`, `keycloak_group`, `client` and `keycloak_role` rows.
pub fn resource_name(
    st: &Staging,
    realm: &crate::realm::Realm,
    resource_type: &str,
    name: &str,
) -> Option<String> {
    let realm_id = realm.id.as_str();
    let found = match resource_type {
        "Users" => st
            .find("user_entity", &[("realm_id", realm_id), ("id", name)])
            .or_else(|| st.find("user_entity", &[("realm_id", realm_id), ("username", name)]))
            .map(|r| r.s("username").to_owned()),
        "Groups" => st
            .find("keycloak_group", &[("realm_id", realm_id), ("id", name)])
            .map(|r| r.s("name").to_owned()),
        "Clients" => realm
            .client_by_id(name)
            .or_else(|| realm.client_by_client_id(name))
            .map(|c| c.client_id.clone()),
        "Roles" => realm.roles.get(name).map(|r| r.name.clone()),
        _ => return Some(name.to_owned()),
    };
    Some(found.unwrap_or_else(|| resource_type.to_owned()))
}
