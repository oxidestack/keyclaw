//! Fine-grained admin permissions v1 management (`MgmtPermissions` with `GroupPermissions`, `RolePermissions`,
//! `ClientPermissions` and `IdentityProviderPermissions`, `org.keycloak.services.resources.admin.fgap`): what `setPermissionsEnabled` and
//! `getPermissions` store on the realm's permissions client resource server (`realm-management`, `master-realm` in the
//! master realm), and the `ManagementPermissionReference` the `management/permissions` endpoints answer.
//!
//! Enabling an object creates, when missing, the resource server (`ResourceServerStore.create`: remote management
//! off, `ENFORCING`, `UNANIMOUS`), the object type's scopes, the object's typed resource (owned by the resource
//! server) and one empty scope permission per scope (`Helper.addEmptyScopePermission`: `UNANIMOUS`, `POSITIVE`, no
//! policies; a role's are then set `AFFIRMATIVE`). Disabling deletes those permissions and the resource; the scopes and
//! the resource server stay.

use serde_json::json;

use crate::authz::RowExt;
use crate::realm::Realm;
use crate::realm::rows::Staging;
use crate::store::Write;

/// `Profile.Feature.ADMIN_FINE_GRAINED_AUTHZ` (v1): disabled by default, enabled as `admin-fine-grained-authz:v1`.
pub const FEATURE: &str = "admin-fine-grained-authz";

/// `ProfileHelper.requireFeature`'s `WebApplicationException("Feature not enabled", NOT_IMPLEMENTED)` as
/// `KeycloakErrorHandler` answers it (status 501).
pub const FEATURE_NOT_ENABLED: &str = r#"{"error":"Feature not enabled","error_description":"For more on this error consult the server log."}"#;

/// The message `KeycloakErrorHandler` logs for [`FEATURE_NOT_ENABLED`] (a 5xx is an uncaught server error).
pub const FEATURE_NOT_ENABLED_LOG: &str =
    "Uncaught server error: jakarta.ws.rs.WebApplicationException: Feature not enabled";

/// `Profile.isFeatureEnabled(ADMIN_FINE_GRAINED_AUTHZ)`.
pub fn enabled() -> bool {
    crate::realm::features::enabled_version(FEATURE, 1)
}

/// `new ManagementPermissionReference()`: nothing but `enabled: false`.
pub const DISABLED_REFERENCE: &str = r#"{"enabled":false}"#;

/// `DecisionStrategy` ordinals.
const AFFIRMATIVE: i64 = 0;
const UNANIMOUS: i64 = 1;

/// An object whose admin permissions v1 manages.
#[derive(Debug, Clone, Copy)]
pub enum Object<'a> {
    /// A group, by id.
    Group(&'a str),
    /// A realm or client role, by id.
    Role(&'a str),
    /// A client, by id.
    Client(&'a str),
    /// An identity provider, by internal id.
    IdentityProvider(&'a str),
    /// The realm's users (`UserPermissions`: the `Users` resource), the `users-management-permissions` endpoints.
    Users,
}

/// One scope permission of an object type: the scope's name and the permission's name prefix (the object id follows).
struct Permission {
    scope: &'static str,
    name: &'static str,
}

const fn p(scope: &'static str, name: &'static str) -> Permission {
    Permission { scope, name }
}

/// `GroupPermissions.getPermissions` order; `initialize` creates the scopes `manage`, `view`, `manage-members`,
/// `view-members`, `manage-membership`.
const GROUP: [Permission; 5] = [
    p("view", "view.permission.group."),
    p("manage", "manage.permission.group."),
    p("view-members", "view.members.permission.group."),
    p("manage-members", "manage.members.permission.group."),
    p("manage-membership", "manage.membership.permission.group."),
];
const GROUP_SCOPES: [&str; 5] = [
    "manage",
    "view",
    "manage-members",
    "view-members",
    "manage-membership",
];

/// `RolePermissions.getPermissions` order; `initialize` creates `map-role`, `map-role-client-scope`,
/// `map-role-composite`.
const ROLE: [Permission; 3] = [
    p("map-role", "map-role.permission."),
    p("map-role-client-scope", "map-role-client-scope.permission."),
    p("map-role-composite", "map-role-composite.permission."),
];
const ROLE_SCOPES: [&str; 3] = ["map-role", "map-role-client-scope", "map-role-composite"];

/// `ClientPermissions.getPermissions` order; `initialize` creates `manage`, `view`, `map-roles`,
/// `map-roles-client-scope`, `map-roles-composite`, `configure`, `token-exchange`.
const CLIENT: [Permission; 7] = [
    p("view", "view.permission.client."),
    p("manage", "manage.permission.client."),
    p("configure", "configure.permission.client."),
    p("map-roles", "map-roles.permission.client."),
    p(
        "map-roles-client-scope",
        "map-roles-client-scope.permission.client.",
    ),
    p(
        "map-roles-composite",
        "map-roles-composite.permission.client.",
    ),
    p("token-exchange", "token-exchange.permission.client."),
];
/// `IdentityProviderPermissions.getPermissions`: the one `token-exchange` scope.
const IDENTITY_PROVIDER: [Permission; 1] = [p("token-exchange", "token-exchange.permission.idp.")];
const IDENTITY_PROVIDER_SCOPES: [&str; 1] = ["token-exchange"];

/// `UserPermissions.getPermissions` order; `initialize` creates `manage`, `view` (`initializeRealmDefaultScopes`),
/// `map-roles`, `impersonate`, `user-impersonated`, `manage-group-membership`. The names carry no object id.
const USERS: [Permission; 6] = [
    p("view", "view.permission.users"),
    p("manage", "manage.permission.users"),
    p("map-roles", "map-roles.permission.users"),
    p(
        "manage-group-membership",
        "manage-group-membership.permission.users",
    ),
    p("impersonate", "admin-impersonating.permission.users"),
    p("user-impersonated", "user-impersonated.permission.users"),
];
const USERS_SCOPES: [&str; 6] = [
    "manage",
    "view",
    "map-roles",
    "impersonate",
    "user-impersonated",
    "manage-group-membership",
];

const CLIENT_SCOPES: [&str; 7] = [
    "manage",
    "view",
    "map-roles",
    "map-roles-client-scope",
    "map-roles-composite",
    "configure",
    "token-exchange",
];

impl Object<'_> {
    fn id(&self) -> &str {
        match self {
            Object::Group(id)
            | Object::Role(id)
            | Object::Client(id)
            | Object::IdentityProvider(id) => id,
            Object::Users => "",
        }
    }

    fn permissions(&self) -> &'static [Permission] {
        match self {
            Object::Group(_) => &GROUP,
            Object::Role(_) => &ROLE,
            Object::Client(_) => &CLIENT,
            Object::IdentityProvider(_) => &IDENTITY_PROVIDER,
            Object::Users => &USERS,
        }
    }

    fn scopes(&self) -> &'static [&'static str] {
        match self {
            Object::Group(_) => &GROUP_SCOPES,
            Object::Role(_) => &ROLE_SCOPES,
            Object::Client(_) => &CLIENT_SCOPES,
            Object::IdentityProvider(_) => &IDENTITY_PROVIDER_SCOPES,
            Object::Users => &USERS_SCOPES,
        }
    }

    /// The resource's name and type (`group.resource.<id>` `Group`, ...; the `Users` resource has none).
    fn resource(&self) -> (String, Option<&'static str>) {
        match self {
            Object::Group(id) => (format!("group.resource.{id}"), Some("Group")),
            Object::Role(id) => (format!("role.resource.{id}"), Some("Role")),
            Object::Client(id) => (format!("client.resource.{id}"), Some("Client")),
            Object::IdentityProvider(id) => {
                (format!("idp.resource.{id}"), Some("IdentityProvider"))
            }
            Object::Users => ("Users".to_owned(), None),
        }
    }

    /// `RolePermissions.initialize`: its permissions are set `AFFIRMATIVE` after `addEmptyScopePermission`.
    fn decision_strategy(&self) -> i64 {
        match self {
            Object::Role(_) => AFFIRMATIVE,
            _ => UNANIMOUS,
        }
    }

    /// `IdentityProviderPermissions` reaches the resource server through `initializeRealmResourceServer` in
    /// `isPermissionsEnabled` and `deletePermissions` too: reading or disabling creates it (oracle).
    fn initializes_server(&self) -> bool {
        matches!(self, Object::IdentityProvider(_))
    }

    /// `isPermissionsEnabled`: a role's map-role permission, a group's, client's or identity provider's resource;
    /// for users the `Users` resource and its manage permission.
    fn is_enabled(&self, st: &Staging, rs: &str) -> bool {
        match self {
            Object::Role(id) => policy_by_name(st, rs, &format!("{}{id}", ROLE[0].name)).is_some(),
            Object::Users => {
                resource_by_name(st, rs, &self.resource().0).is_some()
                    && policy_by_name(st, rs, USERS[1].name).is_some()
            }
            _ => resource_by_name(st, rs, &self.resource().0).is_some(),
        }
    }
}

/// `MgmtPermissions.getRealmPermissionsClient`: `master-realm` in the admin realm, `realm-management` elsewhere.
pub fn permissions_client(realm: &Realm) -> Option<String> {
    let client_id = if realm.name == crate::realm::seed::ADMIN_REALM {
        format!("{}-realm", crate::realm::seed::ADMIN_REALM)
    } else {
        "realm-management".to_owned()
    };
    realm.client_by_client_id(&client_id).map(|c| c.id.clone())
}

pub fn resource_by_name(st: &Staging, rs: &str, name: &str) -> Option<String> {
    st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("name", name)],
    )
    .map(|r| r.s("id").to_owned())
}

pub fn policy_by_name(st: &Staging, rs: &str, name: &str) -> Option<String> {
    st.find(
        "resource_server_policy",
        &[("resource_server_id", rs), ("name", name)],
    )
    .map(|r| r.s("id").to_owned())
}

fn has_server(st: &Staging, rs: &str) -> bool {
    st.find("resource_server", &[("id", rs)]).is_some()
}

/// `ScopeStore.findByName` or `create`.
fn scope(st: &mut Staging, rs: &str, name: &str) -> String {
    if let Some(r) = st.find(
        "resource_server_scope",
        &[("resource_server_id", rs), ("name", name)],
    ) {
        return r.s("id").to_owned();
    }
    let id = crate::crypto::uuid_v4();
    st.insert(
        "resource_server_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("icon_uri", serde_json::Value::Null),
            ("resource_server_id", json!(rs)),
            ("display_name", serde_json::Value::Null),
        ],
    );
    id
}

/// `MgmtPermissions.initializeRealmResourceServer` (`JPAResourceServerStore.create`: the entity's defaults).
fn ensure_server(st: &mut Staging, rs: &str) {
    if !has_server(st, rs) {
        st.insert(
            "resource_server",
            vec![
                ("id", json!(rs)),
                ("allow_rs_remote_mgmt", json!(false)),
                ("policy_enforce_mode", json!(0)),
                ("decision_strategy", json!(UNANIMOUS)),
            ],
        );
    }
}

/// `initialize(object)`: the resource server, scopes, resource and permissions that are missing.
pub fn initialize(st: &mut Staging, rs: &str, object: Object) {
    ensure_server(st, rs);
    let scopes: Vec<(&str, String)> = object
        .scopes()
        .iter()
        .map(|s| (*s, scope(st, rs, s)))
        .collect();
    let scope_id = |name: &str| {
        scopes
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, id)| id.clone())
            .unwrap_or_default()
    };
    let (resource_name, resource_type) = object.resource();
    let resource = match resource_by_name(st, rs, &resource_name) {
        Some(id) => id,
        None => {
            let id = crate::crypto::uuid_v4();
            st.insert(
                "resource_server_resource",
                vec![
                    ("id", json!(id)),
                    ("name", json!(resource_name)),
                    ("type", json!(resource_type)),
                    ("icon_uri", serde_json::Value::Null),
                    ("owner", json!(rs)),
                    ("resource_server_id", json!(rs)),
                    ("owner_managed_access", json!(false)),
                    ("display_name", serde_json::Value::Null),
                ],
            );
            let ids: Vec<String> = scopes.iter().map(|(_, id)| id.clone()).collect();
            super::resource_server::update_resource_scopes(st, &id, &ids);
            id
        }
    };
    for perm in object.permissions() {
        let name = format!("{}{}", perm.name, object.id());
        if policy_by_name(st, rs, &name).is_some() {
            continue;
        }
        // `JPAPolicyStore.create`, then `toModel` (no description, `POSITIVE`).
        let id = crate::crypto::uuid_v4();
        st.insert(
            "resource_server_policy",
            vec![
                ("id", json!(id)),
                ("name", json!(name)),
                ("type", json!("scope")),
                ("resource_server_id", json!(rs)),
                ("description", serde_json::Value::Null),
                ("decision_strategy", json!(object.decision_strategy())),
                ("logic", json!(0)),
            ],
        );
        st.insert(
            "resource_policy",
            vec![("resource_id", json!(resource)), ("policy_id", json!(id))],
        );
        st.insert(
            "scope_policy",
            vec![
                ("scope_id", json!(scope_id(perm.scope))),
                ("policy_id", json!(id)),
            ],
        );
    }
}

/// `deletePermissions` / `disablePermissions`: the object's permissions by name, then its resource (through the
/// resource store wrapper: a policy left with only this resource goes with it).
fn delete_permissions(st: &mut Staging, rs: &str, object: Object) {
    if !has_server(st, rs) {
        return;
    }
    for perm in object.permissions() {
        if let Some(id) = policy_by_name(st, rs, &format!("{}{}", perm.name, object.id())) {
            super::resource_server::delete_policy(st, rs, &id);
        }
    }
    if let Some(id) = resource_by_name(st, rs, &object.resource().0) {
        super::resource_server::delete_resource(st, rs, &id, true);
    }
}

/// `toMgmtRef`: `enabled`, the resource's id and `getPermissions` (which initializes what is missing first).
fn reference(st: &mut Staging, rs: &str, object: Object) -> String {
    initialize(st, rs, object);
    let resource = resource_by_name(st, rs, &object.resource().0).unwrap_or_default();
    let mut scopes = serde_json::Map::new();
    for perm in object.permissions() {
        let id =
            policy_by_name(st, rs, &format!("{}{}", perm.name, object.id())).unwrap_or_default();
        scopes.insert(perm.scope.to_owned(), json!(id));
    }
    json!({"enabled": true, "resource": resource, "scopePermissions": scopes}).to_string()
}

async fn staging(rs: &str) -> Result<Staging, String> {
    Ok(Staging::stored(
        super::stored::resource_server_rows(rs).await?,
    ))
}

/// `MgmtPermissions.initializeRealmResourceServer`: the realm permissions client's resource server, created when it is
/// missing; the writes that made it (`IdentityProviderPermissions.canExchangeTo` starts with it).
pub async fn initialize_server(realm: &Realm) -> Result<Vec<Write>, String> {
    let Some(rs) = permissions_client(realm) else {
        return Ok(Vec::new());
    };
    let mut st = staging(&rs).await?;
    ensure_server(&mut st, &rs);
    Ok(st.finish().1)
}

/// `GET .../management/permissions` (feature on, access checked): the reference and the writes `getPermissions` made.
pub async fn get(realm: &Realm, object: Object<'_>) -> Result<(String, Vec<Write>), String> {
    let Some(rs) = permissions_client(realm) else {
        return Ok((DISABLED_REFERENCE.to_owned(), Vec::new()));
    };
    let mut st = staging(&rs).await?;
    if object.initializes_server() {
        ensure_server(&mut st, &rs);
    }
    if !object.is_enabled(&st, &rs) {
        return Ok((DISABLED_REFERENCE.to_owned(), st.finish().1));
    }
    let body = reference(&mut st, &rs, object);
    Ok((body, st.finish().1))
}

/// `PUT .../management/permissions` (feature on, access checked): `setPermissionsEnabled` and the answer.
pub async fn set(
    realm: &Realm,
    object: Object<'_>,
    enable: bool,
) -> Result<(String, Vec<Write>), String> {
    let Some(rs) = permissions_client(realm) else {
        return Ok((DISABLED_REFERENCE.to_owned(), Vec::new()));
    };
    let mut st = staging(&rs).await?;
    let body = if enable {
        initialize(&mut st, &rs, object);
        reference(&mut st, &rs, object)
    } else {
        if object.initializes_server() {
            ensure_server(&mut st, &rs);
        }
        delete_permissions(&mut st, &rs, object);
        DISABLED_REFERENCE.to_owned()
    };
    Ok((body, st.finish().1))
}

/// The id of `object`'s permission for `scope` (`mapRolePermission`, `viewPermission`, `managePermission`, ...: the
/// policy store's `findByName` of the permission's name), when the permission exists.
pub fn permission(st: &Staging, rs: &str, object: Object, scope: &str) -> Option<String> {
    let perm = object.permissions().iter().find(|p| p.scope == scope)?;
    policy_by_name(st, rs, &format!("{}{}", perm.name, object.id()))
}

/// `AdminPermissions.registerListener` (feature on): a removed role, client or group has its permissions disabled on
/// `st`, the staged rows of the realm's permissions client resource server `rs`.
pub fn remove_object(st: &mut Staging, rs: &str, object: Object) {
    delete_permissions(st, rs, object);
}
