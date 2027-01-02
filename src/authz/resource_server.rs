//! A client's resource server and what it holds, as rows on a [`Staging`]: `RepresentationToModel.createResourceServer`,
//! `importAuthorizationSettings` and `toModel(ResourceServerRepresentation)` (scopes, resources, policies with their
//! provider's `onImport`), the stores' `create`/`delete` (`JPAResourceServerStore`, `JPAScopeStore`,
//! `JPAResourceStore`, `JPAPolicyStore`), and `ModelToRepresentation`'s representations of them.
//!
//! The staging must hold the realm's `client`, `keycloak_role`, `keycloak_group` and `user_entity` rows (the lookups
//! policies and resource owners resolve names with) and the resource server's own rows: `resource_server`,
//! `resource_server_scope`, `resource_server_resource` (with `resource_scope`, `resource_uris`, `resource_attribute`),
//! `resource_server_policy` (with `policy_config`, `resource_policy`, `scope_policy`, `associated_policy`).
//! Policy evaluation is not here (milestone M6).

use crate::authz::RowExt;
use serde_json::{Value, json};

use crate::json::Json;
use crate::realm::import::{boolean, field, string_lists, text};
use crate::realm::rows::Staging;

/// A `RuntimeException` (500) or a `PolicyValidationException`/`ErrorResponseException` the admin API answers 400.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Server(String),
    BadRequest(String),
    /// `ModelValidationException` (`AdminPermissionsSchema.getScope`): the admin API answers 400
    /// `{"error":"unknown_error"}`, an import logs it and answers the same.
    Validation(String),
}

/// The message of an [`Error::Server`] that stands for a Jackson `JsonProcessingException`: the admin API answers it
/// as a JSON that cannot be parsed.
pub const JSON_PROCESSING: &str = "Cannot parse the JSON";

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::Server(m) | Error::BadRequest(m) | Error::Validation(m) => m,
        }
    }
}

pub(super) type Result<T> = std::result::Result<T, Error>;

fn server(message: impl Into<String>) -> Error {
    Error::Server(message.into())
}

/// The tables a resource server's rows live in, children before parents (the order a removal deletes them in).
pub const TABLES: [&str; 12] = [
    "associated_policy",
    "policy_config",
    "resource_policy",
    "scope_policy",
    "resource_server_perm_ticket",
    "resource_server_policy",
    "resource_attribute",
    "resource_uris",
    "resource_scope",
    "resource_server_resource",
    "resource_server_scope",
    "resource_server",
];

// -----------------------------------------------------------------------------------------------------------------
// Enums as stored (`EnumWithStableIndex`) and as written
// -----------------------------------------------------------------------------------------------------------------

/// `PolicyEnforcementMode`: ENFORCING(0), PERMISSIVE(1), DISABLED(2).
pub const ENFORCEMENT_MODES: [&str; 3] = ["ENFORCING", "PERMISSIVE", "DISABLED"];
/// `DecisionStrategy`: AFFIRMATIVE(0), UNANIMOUS(1), CONSENSUS(2).
pub const DECISION_STRATEGIES: [&str; 3] = ["AFFIRMATIVE", "UNANIMOUS", "CONSENSUS"];
/// `Logic`: POSITIVE(0), NEGATIVE(1).
pub const LOGICS: [&str; 2] = ["POSITIVE", "NEGATIVE"];

/// Jackson's enum binding of a representation property (`null`/absent is `None`); an unknown name is a bind error the
/// admin API answers 400 before this code runs, so here it falls back to `None`.
fn enum_index(v: Option<&Value>, names: &[&str]) -> Option<i64> {
    match v? {
        Value::String(s) => names.iter().position(|n| *n == s).map(|i| i as i64),
        Value::Number(n) => n.as_i64().filter(|i| (*i as usize) < names.len()),
        _ => None,
    }
}

pub fn enum_name(names: &[&'static str], index: i64) -> &'static str {
    names.get(index as usize).copied().unwrap_or(names[0])
}

// -----------------------------------------------------------------------------------------------------------------
// Lookups
// -----------------------------------------------------------------------------------------------------------------

/// `ResourceServerStore.findByClient`: the resource server's id is its client's id.
pub fn exists(st: &Staging, client: &str) -> bool {
    st.find("resource_server", &[("id", client)]).is_some()
}

fn client_row_str(st: &Staging, client: &str, column: &str) -> Option<String> {
    st.find("client", &[("id", client)])
        .and_then(|r| r.o(column).map(str::to_owned))
}

fn client_bool(st: &Staging, client: &str, column: &str) -> bool {
    st.find("client", &[("id", client)])
        .is_some_and(|r| r.value(column).as_bool() == Some(true))
}

fn set_client(st: &mut Staging, client: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("client", |r| r.s("id") == client) {
        if *st.rows("client")[i].value(column) != value {
            st.set("client", i, column, value);
        }
    }
}

/// `UserProvider.getServiceAccount`.
pub fn service_account(st: &Staging, client: &str) -> Option<String> {
    st.rows("user_entity")
        .into_iter()
        .find(|r| r.value("service_account_client_link").as_str() == Some(client))
        .map(|r| r.s("id").to_owned())
}

/// `UserProvider.getUserById` (exact id in the realm).
fn user_by_id(st: &Staging, realm_id: &str, id: &str) -> Option<String> {
    st.find("user_entity", &[("realm_id", realm_id), ("id", id)])
        .map(|r| r.s("id").to_owned())
}

/// `UserProvider.getUserByUsername` (usernames are stored lower-cased).
fn user_by_username(st: &Staging, realm_id: &str, username: &str) -> Option<String> {
    let lower = username.to_lowercase();
    st.find(
        "user_entity",
        &[("realm_id", realm_id), ("username", &lower)],
    )
    .map(|r| r.s("id").to_owned())
}

pub fn username(st: &Staging, id: &str) -> Option<String> {
    st.find("user_entity", &[("id", id)])
        .map(|r| r.s("username").to_owned())
}

fn client_by_client_id(st: &Staging, realm_id: &str, client_id: &str) -> Option<String> {
    st.find(
        "client",
        &[("realm_id", realm_id), ("client_id", client_id)],
    )
    .map(|r| r.s("id").to_owned())
}

fn client_by_id(st: &Staging, realm_id: &str, id: &str) -> Option<String> {
    st.find("client", &[("realm_id", realm_id), ("id", id)])
        .map(|r| r.s("id").to_owned())
}

pub fn client_id_of(st: &Staging, id: &str) -> Option<String> {
    client_row_str(st, id, "client_id")
}

fn role_by_id(st: &Staging, realm_id: &str, id: &str) -> Option<String> {
    st.find("keycloak_role", &[("realm_id", realm_id), ("id", id)])
        .map(|r| r.s("id").to_owned())
}

/// `ResourceServerStore`'s scope by id, then (when `by_name`) by name.
pub fn scope_id(st: &Staging, rs: &str, id_or_name: &str, by_name: bool) -> Option<String> {
    st.find(
        "resource_server_scope",
        &[("resource_server_id", rs), ("id", id_or_name)],
    )
    .or_else(|| {
        by_name
            .then(|| {
                st.find(
                    "resource_server_scope",
                    &[("resource_server_id", rs), ("name", id_or_name)],
                )
            })
            .flatten()
    })
    .map(|r| r.s("id").to_owned())
}

/// `ResourceStore.findByName(resourceServer, name, owner)`.
fn resource_by_name(st: &Staging, rs: &str, name: &str, owner: &str) -> Option<String> {
    st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("name", name), ("owner", owner)],
    )
    .map(|r| r.s("id").to_owned())
}

fn resource_by_id(st: &Staging, rs: &str, id: &str) -> Option<String> {
    st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("id", id)],
    )
    .map(|r| r.s("id").to_owned())
}

pub fn policy_by_id(st: &Staging, rs: &str, id: &str) -> Option<String> {
    st.find(
        "resource_server_policy",
        &[("resource_server_id", rs), ("id", id)],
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

/// `JsonSerialization.readValue(text, Set.class / List.class)` of a JSON array of strings.
fn json_strings(text: &str) -> Option<Vec<String>> {
    match serde_json::from_str::<Value>(text).ok()? {
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|i| match i {
                    Value::String(s) => Some(s.clone()),
                    Value::Null => None,
                    other => Some(other.to_string()),
                })
                .collect(),
        ),
        _ => None,
    }
}

/// A `HashSet<String>` written by `JsonSerialization.writeValueAsString` (its order is not contract).
fn write_strings(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

fn dedup(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

// -----------------------------------------------------------------------------------------------------------------
// The resource server
// -----------------------------------------------------------------------------------------------------------------

/// `JPAResourceServerStore.create`, then `toModel`'s `setAllowRemoteResourceManagement(true)` /
/// `setPolicyEnforcementMode(ENFORCING)` on the new entity.
fn insert_resource_server(st: &mut Staging, client: &str) {
    st.insert(
        "resource_server",
        vec![
            ("id", json!(client)),
            ("allow_rs_remote_mgmt", json!(true)),
            ("policy_enforce_mode", json!(0)),
            ("decision_strategy", json!(1)),
        ],
    );
}

fn set_resource_server(st: &mut Staging, client: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("resource_server", |r| r.s("id") == client)
        && *st.rows("resource_server")[i].value(column) != value
    {
        st.set("resource_server", i, column, value);
    }
}

/// `ResourceServerService.update`: the three settings of a `ResourceServerRepresentation` (Jackson's defaults for the
/// absent ones: remote management allowed, `ENFORCING`, and a null decision strategy stored as `UNANIMOUS`... by
/// `toModel` only; `update` stores what it is given).
pub fn update_settings(st: &mut Staging, client: &str, rep: &Value) {
    let allow = boolean(field(rep, "allowRemoteResourceManagement")).unwrap_or(true);
    let mode = enum_index(field(rep, "policyEnforcementMode"), &ENFORCEMENT_MODES).unwrap_or(0);
    let strategy = enum_index(field(rep, "decisionStrategy"), &DECISION_STRATEGIES).unwrap_or(1);
    set_resource_server(st, client, "policy_enforce_mode", json!(mode));
    set_resource_server(st, client, "allow_rs_remote_mgmt", json!(allow));
    set_resource_server(st, client, "decision_strategy", json!(strategy));
}

/// `RepresentationToModel.toModel(ResourceServerRepresentation, authorization, client)`: the resource server (created
/// when missing), its settings, scopes, resources and policies.
pub fn to_model(st: &mut Staging, realm_id: &str, client: &str, rep: &Value) -> Result<()> {
    to_model_mut(st, realm_id, client, &mut rep.clone())
}

/// [`to_model`] leaving in `rep` what upstream's import writes into the representation it is given (client
/// registration answers with it): each scope's `id`, each resource's `owner` (the resource server when absent; a
/// named owner's user id) and `_id`, and each policy's `id`, its `applyPolicies` as ids and, when absent, its
/// `resources` / `scopes` / `policies` read from its config.
pub fn to_model_mut(st: &mut Staging, realm_id: &str, client: &str, rep: &mut Value) -> Result<()> {
    if !exists(st, client) {
        insert_resource_server(st, client);
    }
    update_settings(st, client, rep);
    if let Some(scopes) = rep.get_mut("scopes").and_then(Value::as_array_mut) {
        for scope in scopes {
            let id = scope_to_model(st, client, scope, true)?;
            if scope.is_object() {
                scope["id"] = json!(id);
            }
        }
    }
    if let Some(resources) = rep.get_mut("resources").and_then(Value::as_array_mut) {
        for resource in resources {
            if !resource.is_object() {
                continue;
            }
            match field(resource, "owner").filter(|o| o.is_object()) {
                None => resource["owner"] = json!({"id": client}),
                Some(owner) => {
                    // An owner given by name is resolved to the user's id first.
                    if let Some(name) = text(field(owner, "name"))
                        && let Some(user) = user_by_username(st, realm_id, &name)
                    {
                        resource["owner"]["id"] = json!(user);
                    }
                }
            }
            let id = resource_to_model(st, realm_id, client, resource)?;
            resource["_id"] = json!(id);
        }
    }
    let policies: Vec<Value> = field(rep, "policies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    import_policies(st, realm_id, client, &policies, None)?;
    if let Some(policies) = rep.get_mut("policies").and_then(Value::as_array_mut) {
        for policy in policies.iter_mut().filter(|p| p.is_object()) {
            imported_policy_rep(st, client, policy);
        }
    }
    Ok(())
}

/// What `importPolicies` and `toModel(AbstractPolicyRepresentation, ...)` leave in an imported policy's
/// representation: `applyPolicies` as the ids it resolved to, `resources` / `scopes` / `policies` from the config when
/// the representation has none (`JsonSerialization.readValue(..., Set.class)`), and the policy's `id`.
fn imported_policy_rep(st: &Staging, rs: &str, policy: &mut Value) {
    let name = text(field(policy, "name")).unwrap_or_default();
    let config_text = |p: &Value, key: &str| field(p, "config").and_then(|c| text(field(c, key)));
    if let Some(apply) = config_text(policy, "applyPolicies").filter(|a| !a.is_empty())
        && let Some(names) = json_strings(&apply)
    {
        let ids: Vec<String> = names
            .iter()
            .filter_map(|n| policy_by_name(st, rs, n).or_else(|| policy_by_id(st, rs, n)))
            .collect();
        policy["config"]["applyPolicies"] = json!(write_strings(&dedup(ids)));
    }
    for (member, key) in [
        ("resources", "resources"),
        ("scopes", "scopes"),
        ("policies", "applyPolicies"),
    ] {
        if field(policy, member).is_some() {
            continue;
        }
        if let Some(items) = config_text(policy, key).and_then(|t| json_strings(&t)) {
            policy[member] = json!(dedup(items));
        }
    }
    let id = text(field(policy, "id"))
        .and_then(|id| policy_by_id(st, rs, &id))
        .or_else(|| policy_by_name(st, rs, &name));
    if let Some(id) = id {
        policy["id"] = json!(id);
    }
}

/// `RepresentationToModel.createResourceServer`: a confidential client (or a realm's admin client) only; a client
/// without a service account user gets `serviceAccountsEnabled`; with `add_default_roles` the `uma_protection` client
/// role, granted to the service account user when there is one; then `toModel` with remote management allowed.
pub fn create_resource_server(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    add_default_roles: bool,
) -> Result<()> {
    let client_id = client_id_of(st, client).unwrap_or_default();
    let admin_realm = crate::realm::seed::ADMIN_REALM;
    if (client_bool(st, client, "bearer_only") || client_bool(st, client, "public_client"))
        && !(client_id == format!("{admin_realm}-realm") || client_id == "realm-management")
    {
        return Err(server(
            "Only confidential clients are allowed to set authorization settings",
        ));
    }
    let account = service_account(st, client);
    if account.is_none() {
        set_client(st, client, "service_accounts_enabled", json!(true));
    }
    if add_default_roles {
        let role =
            crate::realm::import::roles::client_role_or_add(st, realm_id, client, "uma_protection")
                .map_err(|f| server(format!("{f:?}")))?;
        if let Some(user) = &account {
            crate::realm::import::users::grant_role(st, user, &role);
        }
    }
    to_model(
        st,
        realm_id,
        client,
        &json!({"allowRemoteResourceManagement": true}),
    )
}

/// `ClientRepresentation.getAuthorizationServicesEnabled()`: true whenever the representation has
/// `authorizationSettings` (non-null), else the `authorizationServicesEnabled` flag as given.
pub fn authorization_services_enabled(client_rep: &Value) -> bool {
    field(client_rep, "authorizationSettings").is_some_and(|s| !s.is_null())
        || boolean(field(client_rep, "authorizationServicesEnabled")) == Some(true)
}

/// `RepresentationToModel.importAuthorizationSettings` for a client representation whose
/// [`authorization_services_enabled`] is true: service accounts on, neither bearer-only nor public, then its
/// `authorizationSettings` (or an empty representation) through `toModel`.
pub fn import_authorization_settings(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    client_rep: &Value,
) -> Result<()> {
    if !authorization_services_enabled(client_rep) {
        return Ok(());
    }
    set_client(st, client, "service_accounts_enabled", json!(true));
    set_client(st, client, "bearer_only", json!(false));
    set_client(st, client, "public_client", json!(false));
    let settings = field(client_rep, "authorizationSettings")
        .cloned()
        .unwrap_or_else(|| json!({}));
    to_model(st, realm_id, client, &settings)
}

/// `JPAResourceServerStore.delete`: every row of the resource server, children first.
pub fn delete(st: &mut Staging, client: &str) {
    let policies = ids(st, "resource_server_policy", client);
    let resources = ids(st, "resource_server_resource", client);
    let scopes = ids(st, "resource_server_scope", client);
    remove_where(st, "associated_policy", |r| {
        policies.contains(&r.s("policy_id").to_owned())
            || policies.contains(&r.s("associated_policy_id").to_owned())
    });
    remove_where(st, "policy_config", |r| {
        policies.contains(&r.s("policy_id").to_owned())
    });
    remove_where(st, "resource_policy", |r| {
        policies.contains(&r.s("policy_id").to_owned())
    });
    remove_where(st, "scope_policy", |r| {
        policies.contains(&r.s("policy_id").to_owned())
    });
    remove_where(st, "resource_server_perm_ticket", |r| {
        r.s("resource_server_id") == client
    });
    remove_where(st, "resource_server_policy", |r| {
        r.s("resource_server_id") == client
    });
    remove_where(st, "resource_attribute", |r| {
        resources.contains(&r.s("resource_id").to_owned())
    });
    remove_where(st, "resource_uris", |r| {
        resources.contains(&r.s("resource_id").to_owned())
    });
    remove_where(st, "resource_scope", |r| {
        resources.contains(&r.s("resource_id").to_owned())
            || scopes.contains(&r.s("scope_id").to_owned())
    });
    remove_where(st, "resource_server_resource", |r| {
        r.s("resource_server_id") == client
    });
    remove_where(st, "resource_server_scope", |r| {
        r.s("resource_server_id") == client
    });
    remove_where(st, "resource_server", |r| r.s("id") == client);
}

fn ids(st: &Staging, table: &str, rs: &str) -> Vec<String> {
    st.rows(table)
        .iter()
        .filter(|r| r.s("resource_server_id") == rs)
        .map(|r| r.s("id").to_owned())
        .collect()
}

pub fn remove_where(
    st: &mut Staging,
    table: &'static str,
    matches: impl Fn(&crate::realm::Row) -> bool,
) {
    while let Some(i) = st.position(table, &matches) {
        st.remove(table, i);
    }
}

// -----------------------------------------------------------------------------------------------------------------
// Scopes
// -----------------------------------------------------------------------------------------------------------------

/// `RepresentationToModel.toModel(ScopeRepresentation, resourceServer, authorization, updateIfExists)`: the existing
/// scope by id (or by name without an id), updated when asked; else a new one. Returns its id.
pub fn scope_to_model(
    st: &mut Staging,
    rs: &str,
    rep: &Value,
    update_if_exists: bool,
) -> Result<String> {
    // A bare string is `ScopeRepresentation(String name)`, the creator Jackson uses for one (2.x-4.x exports give a
    // resource's `scopes` as names).
    let named;
    let rep = match rep {
        Value::String(name) => {
            named = json!({ "name": name });
            &named
        }
        _ => rep,
    };
    let name = text(field(rep, "name"));
    let existing = match text(field(rep, "id")) {
        Some(id) => scope_id(st, rs, &id, false),
        None => name.as_deref().and_then(|n| {
            st.find(
                "resource_server_scope",
                &[("resource_server_id", rs), ("name", n)],
            )
            .map(|r| r.s("id").to_owned())
        }),
    };
    let display = text(field(rep, "displayName")).map_or(Value::Null, Value::String);
    let icon = text(field(rep, "iconUri")).map_or(Value::Null, Value::String);
    if let Some(id) = existing {
        if update_if_exists
            && let Some(i) = st.position("resource_server_scope", |r| r.s("id") == id)
        {
            for (column, value) in [
                ("name", name.clone().map_or(Value::Null, Value::String)),
                ("display_name", display),
                ("icon_uri", icon),
            ] {
                if *st.rows("resource_server_scope")[i].value(column) != value {
                    st.set("resource_server_scope", i, column, value);
                }
            }
        }
        return Ok(id);
    }
    let Some(name) = name else {
        return Err(server("Scope name must not be null"));
    };
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "resource_server_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("icon_uri", icon),
            ("resource_server_id", json!(rs)),
            ("display_name", display),
        ],
    );
    Ok(id)
}

/// `ModelToRepresentation.toRepresentation(Scope)`.
pub fn scope_rep(st: &Staging, id: &str) -> Json {
    let Some(r) = st.find("resource_server_scope", &[("id", id)]) else {
        return Json::Null;
    };
    let mut m = vec![
        ("id".to_owned(), Json::String(r.s("id").to_owned())),
        ("name".to_owned(), Json::String(r.s("name").to_owned())),
    ];
    if let Some(v) = r.o("icon_uri") {
        m.push(("iconUri".into(), Json::String(v.to_owned())));
    }
    if let Some(v) = r.o("display_name") {
        m.push(("displayName".into(), Json::String(v.to_owned())));
    }
    Json::Object(m)
}

// -----------------------------------------------------------------------------------------------------------------
// Resources
// -----------------------------------------------------------------------------------------------------------------

fn set_resource(st: &mut Staging, id: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("resource_server_resource", |r| r.s("id") == id)
        && *st.rows("resource_server_resource")[i].value(column) != value
    {
        st.set("resource_server_resource", i, column, value);
    }
}

/// `ResourceAdapter.updateUris`: the stored set becomes the given one (null leaves it).
fn update_uris(st: &mut Staging, resource: &str, uris: Option<Vec<String>>) {
    let Some(uris) = uris else {
        return;
    };
    let uris = dedup(uris);
    remove_where(st, "resource_uris", |r| {
        r.s("resource_id") == resource && !uris.contains(&r.s("value").to_owned())
    });
    for u in uris {
        if st
            .find("resource_uris", &[("resource_id", resource), ("value", &u)])
            .is_none()
        {
            st.insert(
                "resource_uris",
                vec![("resource_id", json!(resource)), ("value", json!(u))],
            );
        }
    }
}

/// `ResourceAdapter.updateScopes`: the linked scopes become exactly `scopes`.
///
/// A scope that leaves the resource takes the server's permission tickets for that scope with it, and
/// is removed from the policies attached to the resource (the cache layer's `ResourceAdapter.updateScopes`).
pub fn update_resource_scopes(st: &mut Staging, resource: &str, scopes: &[String]) {
    let dropped: Vec<String> = st
        .rows("resource_scope")
        .iter()
        .filter(|r| r.s("resource_id") == resource && !scopes.contains(&r.s("scope_id").to_owned()))
        .map(|r| r.s("scope_id").to_owned())
        .collect();
    if !dropped.is_empty() {
        let server = st
            .find("resource_server_resource", &[("id", resource)])
            .map(|r| r.s("resource_server_id").to_owned())
            .unwrap_or_default();
        let attached: Vec<String> = st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("resource_id") == resource)
            .map(|r| r.s("policy_id").to_owned())
            .collect();
        remove_where(st, "resource_server_perm_ticket", |r| {
            r.s("resource_server_id") == server && dropped.contains(&r.s("scope_id").to_owned())
        });
        remove_where(st, "scope_policy", |r| {
            attached.contains(&r.s("policy_id").to_owned())
                && dropped.contains(&r.s("scope_id").to_owned())
        });
    }
    remove_where(st, "resource_scope", |r| {
        r.s("resource_id") == resource && !scopes.contains(&r.s("scope_id").to_owned())
    });
    for s in scopes {
        if st
            .find(
                "resource_scope",
                &[("resource_id", resource), ("scope_id", s)],
            )
            .is_none()
        {
            st.insert(
                "resource_scope",
                vec![("resource_id", json!(resource)), ("scope_id", json!(s))],
            );
        }
    }
}

/// `ResourceAdapter.setAttribute(name, values)`: the attribute's rows replaced.
fn set_resource_attribute(st: &mut Staging, resource: &str, name: &str, values: &[String]) {
    remove_where(st, "resource_attribute", |r| {
        r.s("resource_id") == resource && r.s("name") == name
    });
    for v in values {
        st.insert(
            "resource_attribute",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name)),
                ("value", json!(v)),
                ("resource_id", json!(resource)),
            ],
        );
    }
}

/// `RepresentationToModel.toModel(ResourceRepresentation, resourceServer, authorization)`. Returns the resource's id.
pub fn resource_to_model(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    rep: &Value,
) -> Result<String> {
    let owner_id = field(rep, "owner")
        .and_then(|o| text(field(o, "id")))
        .unwrap_or_else(|| rs.to_owned());
    let owner = if owner_id == rs {
        owner_id
    } else {
        user_by_id(st, realm_id, &owner_id)
            .or_else(|| user_by_username(st, realm_id, &owner_id))
            .ok_or_else(|| server("Owner must be a valid username or user identifier. If the resource server, the client id or null."))?
    };
    let name = text(field(rep, "name"));
    let existing = match text(field(rep, "id")) {
        Some(id) => resource_by_id(st, rs, &id),
        None => name
            .as_deref()
            .and_then(|n| resource_by_name(st, rs, n, &owner)),
    };
    let s = |k: &str| text(field(rep, k)).map_or(Value::Null, Value::String);
    let uris = field(rep, "uris").map(|v| crate::realm::import::strings(Some(v)));
    let uris = uris.or_else(|| text(field(rep, "uri")).map(|u| vec![u]));
    let oma = boolean(field(rep, "ownerManagedAccess")) == Some(true);
    let scopes: Option<Vec<Value>> = field(rep, "scopes").and_then(Value::as_array).cloned();
    let attributes = field(rep, "attributes").map(|a| string_lists(Some(a)));
    let id = match existing {
        Some(id) => {
            set_resource(
                st,
                &id,
                "name",
                name.clone().map_or(Value::Null, Value::String),
            );
            set_resource(st, &id, "display_name", s("displayName"));
            set_resource(st, &id, "type", s("type"));
            update_uris(st, &id, Some(uris.unwrap_or_default()));
            set_resource(st, &id, "icon_uri", s("icon_uri"));
            set_resource(st, &id, "owner_managed_access", json!(oma));
            let mut ids = Vec::new();
            for scope in scopes.unwrap_or_default() {
                ids.push(scope_to_model(st, rs, &scope, false)?);
            }
            update_resource_scopes(st, &id, &dedup(ids));
            if let Some(attributes) = attributes {
                let stored: Vec<String> = dedup(
                    st.rows("resource_attribute")
                        .iter()
                        .filter(|r| r.s("resource_id") == id)
                        .map(|r| r.s("name").to_owned())
                        .collect(),
                );
                for name in stored {
                    if !attributes.iter().any(|(k, _)| *k == name) {
                        remove_where(st, "resource_attribute", |r| {
                            r.s("resource_id") == id && r.s("name") == name
                        });
                    }
                }
                for (k, v) in &attributes {
                    set_resource_attribute(st, &id, k, v);
                }
            }
            id
        }
        None => {
            let Some(name) = name else {
                return Err(server("Resource name must not be null"));
            };
            let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
            st.insert(
                "resource_server_resource",
                vec![
                    ("id", json!(id)),
                    ("name", json!(name)),
                    ("type", s("type")),
                    ("icon_uri", s("icon_uri")),
                    ("owner", json!(owner)),
                    ("resource_server_id", json!(rs)),
                    ("owner_managed_access", json!(oma)),
                    ("display_name", s("displayName")),
                ],
            );
            update_uris(st, &id, uris);
            if let Some(scopes) = scopes {
                let mut ids = Vec::new();
                for scope in scopes {
                    ids.push(scope_to_model(st, rs, &scope, false)?);
                }
                update_resource_scopes(st, &id, &dedup(ids));
            }
            for (k, v) in attributes.unwrap_or_default() {
                set_resource_attribute(st, &id, &k, &v);
            }
            id
        }
    };
    Ok(id)
}

/// The scopes linked to a resource, in stored order.
pub fn resource_scopes(st: &Staging, resource: &str) -> Vec<String> {
    st.rows("resource_scope")
        .iter()
        .filter(|r| r.s("resource_id") == resource)
        .map(|r| r.s("scope_id").to_owned())
        .collect()
}

/// `ModelToRepresentation.toRepresentation(Resource, resourceServer, authorization, deep)`.
pub fn resource_rep(st: &Staging, rs: &str, id: &str, deep: bool) -> Result<Json> {
    let Some(r) = st.find("resource_server_resource", &[("id", id)]) else {
        return Ok(Json::Null);
    };
    let mut m: Vec<(String, Json)> = Vec::new();
    let opt = |c: &str| r.o(c).map(|v| Json::String(v.to_owned()));
    m.push(("name".into(), Json::String(r.s("name").to_owned())));
    if let Some(v) = opt("type") {
        m.push(("type".into(), v));
    }
    let owner_id = r.s("owner").to_owned();
    let owner_name = if owner_id == rs {
        client_id_of(st, rs).unwrap_or_default()
    } else {
        username(st, &owner_id).ok_or_else(|| {
            server(format!(
                "Could not find the user [{owner_id}] who owns the Resource [{}].",
                r.s("id")
            ))
        })?
    };
    m.push((
        "owner".into(),
        Json::Object(vec![
            ("id".into(), Json::String(owner_id)),
            ("name".into(), Json::String(owner_name)),
        ]),
    ));
    m.push((
        "ownerManagedAccess".into(),
        Json::Bool(r.value("owner_managed_access").as_bool() == Some(true)),
    ));
    if let Some(v) = opt("display_name") {
        m.push(("displayName".into(), v));
    }
    if deep {
        let mut attributes: Vec<(String, Json)> = Vec::new();
        for a in st
            .rows("resource_attribute")
            .iter()
            .filter(|a| a.s("resource_id") == id)
        {
            let name = a.s("name").to_owned();
            let value = Json::String(a.s("value").to_owned());
            match attributes.iter_mut().find(|(k, _)| *k == name) {
                Some((_, Json::Array(items))) => items.push(value),
                _ => attributes.push((name, Json::Array(vec![value]))),
            }
        }
        m.push(("attributes".into(), Json::Object(attributes)));
    }
    m.push(("_id".into(), Json::String(r.s("id").to_owned())));
    let uris: Vec<Json> = st
        .rows("resource_uris")
        .iter()
        .filter(|u| u.s("resource_id") == id)
        .map(|u| Json::String(u.s("value").to_owned()))
        .collect();
    m.push(("uris".into(), Json::Array(uris)));
    if deep {
        let scopes: Vec<Json> = resource_scopes(st, id)
            .iter()
            .filter_map(|s| st.find("resource_server_scope", &[("id", s)]))
            .map(|s| {
                let mut o = vec![
                    ("id".to_owned(), Json::String(s.s("id").to_owned())),
                    ("name".to_owned(), Json::String(s.s("name").to_owned())),
                ];
                if let Some(icon) = s.o("icon_uri") {
                    o.push(("iconUri".into(), Json::String(icon.to_owned())));
                }
                Json::Object(o)
            })
            .collect();
        // `@JsonInclude(NON_EMPTY)`.
        if !scopes.is_empty() {
            m.push(("scopes".into(), Json::Array(scopes)));
        }
    }
    if let Some(v) = opt("icon_uri") {
        m.push(("icon_uri".into(), v));
    }
    Ok(Json::Object(m))
}

// -----------------------------------------------------------------------------------------------------------------
// Policies
// -----------------------------------------------------------------------------------------------------------------

/// A policy's stored configuration, in stored order.
pub fn policy_config(st: &Staging, policy: &str) -> Vec<(String, String)> {
    st.rows("policy_config")
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .map(|r| {
            (
                r.s("name").to_owned(),
                r.o("value").unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// `PolicyAdapter.putConfig` (a null value stores nothing and removes nothing).
pub fn put_config(st: &mut Staging, policy: &str, name: &str, value: Option<&str>) {
    let Some(value) = value else {
        return;
    };
    match st.position("policy_config", |r| {
        r.s("policy_id") == policy && r.s("name") == name
    }) {
        Some(i) => {
            if st.rows("policy_config")[i].value("value").as_str() != Some(value) {
                st.set("policy_config", i, "value", json!(value));
            }
        }
        None => {
            st.insert(
                "policy_config",
                vec![
                    ("policy_id", json!(policy)),
                    ("name", json!(name)),
                    ("value", json!(value)),
                ],
            );
        }
    }
}

/// `PolicyAdapter.removeConfig`.
pub fn remove_config(st: &mut Staging, policy: &str, name: &str) {
    remove_where(st, "policy_config", |r| {
        r.s("policy_id") == policy && r.s("name") == name
    });
}

/// `PolicyAdapter.setConfig`: the stored map becomes `config` (null values left out).
pub fn set_config(st: &mut Staging, policy: &str, config: &[(String, Option<String>)]) {
    remove_where(st, "policy_config", |r| {
        r.s("policy_id") == policy && !config.iter().any(|(k, v)| k == r.s("name") && v.is_some())
    });
    for (k, v) in config {
        put_config(st, policy, k, v.as_deref());
    }
}

pub(super) fn set_policy(st: &mut Staging, id: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("resource_server_policy", |r| r.s("id") == id)
        && *st.rows("resource_server_policy")[i].value(column) != value
    {
        st.set("resource_server_policy", i, column, value);
    }
}

/// `JPAPolicyStore.create`: the entity with its id, type, name and resource server.
pub fn insert_policy(
    st: &mut Staging,
    rs: &str,
    id: Option<String>,
    kind: &str,
    name: &str,
    owner: Option<&str>,
) -> String {
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    let mut values = vec![
        ("id", json!(id)),
        ("name", json!(name)),
        ("type", json!(kind)),
        ("resource_server_id", json!(rs)),
    ];
    if let Some(o) = owner {
        values.push(("owner", json!(o)));
    }
    st.insert("resource_server_policy", values);
    id
}

/// `SimpleDateFormat("yyyy-MM-dd HH:mm:ss").parse(TimePolicyProvider.format(text))`: a date alone gets
/// ` 00:00:00`; the six numbers are read from the start of the text (trailing text is ignored, as `parse` does).
fn parse_policy_date(text: &str) -> Option<[i64; 6]> {
    let trimmed = text.trim();
    let text = if trimmed.chars().count() == 10 {
        format!("{trimmed} 00:00:00")
    } else {
        text.to_owned()
    };
    let mut out = [0i64; 6];
    let seps = ['-', '-', ' ', ':', ':'];
    let mut rest = text.as_str();
    for (i, slot) in out.iter_mut().enumerate() {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        *slot = digits.parse().ok()?;
        rest = &rest[digits.len()..];
        if i < seps.len() {
            rest = rest.strip_prefix(seps[i])?;
        }
    }
    Some(out)
}

/// `TimePolicyProviderFactory.validateFormat`.
fn validate_time_format(not_before: &str, not_on_or_after: &str) -> Result<()> {
    let bad = |t: &str| Error::BadRequest(format!("Unable not parse a date using format [{t}]"));
    let nbf = parse_policy_date(not_before).ok_or_else(|| bad(not_before))?;
    let noa = parse_policy_date(not_on_or_after).ok_or_else(|| bad(not_on_or_after))?;
    if noa < nbf {
        return Err(Error::BadRequest(
            "Expire time can't be set to a date before start time".into(),
        ));
    }
    Ok(())
}

/// The policy types keyclaw stores (`PolicyProviderFactory` ids).
pub const POLICY_TYPES: [&str; 11] = [
    "aggregate",
    "client",
    "client-scope",
    "group",
    "js",
    "regex",
    "resource",
    "role",
    "scope",
    "time",
    "user",
];

/// `RepresentationToModel.importPolicies`: each policy (or only `parent` when resolving a reference), its
/// `applyPolicies` names resolved first (importing a policy named later in the list when needed).
fn import_policies(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    policies: &[Value],
    parent: Option<&str>,
) -> Result<Option<String>> {
    for rep in policies {
        let name = text(field(rep, "name")).unwrap_or_default();
        if parent.is_some_and(|p| p != name) {
            continue;
        }
        let mut rep = rep.clone();
        let apply = field(&rep, "config").and_then(|c| text(field(c, "applyPolicies")));
        if let Some(apply) = apply.filter(|a| !a.is_empty()) {
            let wrap = |e: Error| {
                server(format!(
                    "Error while importing policy [{name}]. ({})",
                    e.message()
                ))
            };
            let names = json_strings(&apply)
                .ok_or_else(|| server(format!("Error while importing policy [{name}].")))?;
            let mut ids: Vec<String> = Vec::new();
            for n in names {
                let id = match policy_by_name(st, rs, &n).or_else(|| policy_by_id(st, rs, &n)) {
                    Some(id) => id,
                    None => {
                        match import_policies(st, realm_id, rs, policies, Some(&n)).map_err(wrap)? {
                            Some(id) => id,
                            None => {
                                return Err(server(format!(
                                    "Error while importing policy [{name}]. (Policy with name [{n}] not defined.)"
                                )));
                            }
                        }
                    }
                };
                ids.push(id);
            }
            rep["config"]["applyPolicies"] = json!(write_strings(&dedup(ids)));
        }
        let existing = text(field(&rep, "id"))
            .and_then(|id| policy_by_id(st, rs, &id))
            .or_else(|| policy_by_name(st, rs, &name));
        let id = match existing {
            Some(id) => id,
            None => {
                resolve_for_create(st, rs, &mut rep)?;
                let kind = text(field(&rep, "type")).unwrap_or_default();
                insert_policy(
                    st,
                    rs,
                    text(field(&rep, "id")),
                    &kind,
                    &name,
                    text(field(&rep, "owner")).as_deref(),
                )
            }
        };
        policy_to_model(st, realm_id, rs, &id, &rep, Mode::Import)?;
        if parent.is_some() {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// `AuthorizationProvider`'s policy store wrapper (`create`): the representation's `resources`, `scopes` and
/// `policies` become ids before the policy is created, each unknown one throwing there (before `toModel`'s own
/// lookups, which a policy's `config` goes through instead).
fn resolve_for_create(st: &Staging, rs: &str, rep: &mut Value) -> Result<()> {
    if let Some(wanted) = rep_set(rep, "resources").filter(|r| !r.is_empty()) {
        let mut ids: Vec<String> = Vec::new();
        for id in wanted {
            let found = resource_by_id(st, rs, &id)
                .or_else(|| resource_by_name(st, rs, &id, rs))
                .ok_or_else(|| {
                    server(format!(
                        "Resource [{id}] does not exist or is not owned by the resource server."
                    ))
                })?;
            if !ids.contains(&found) {
                ids.push(found);
            }
        }
        rep["resources"] = json!(ids);
    }
    if let Some(wanted) = rep_set(rep, "scopes") {
        let mut ids: Vec<String> = Vec::new();
        for id in wanted {
            let found = scope_id(st, rs, &id, true)
                .ok_or_else(|| Error::Validation(format!("Scope [{id}] does not exist.")))?;
            if !ids.contains(&found) {
                ids.push(found);
            }
        }
        rep["scopes"] = json!(ids);
    }
    if let Some(wanted) = rep_set(rep, "policies") {
        let mut ids: Vec<String> = Vec::new();
        for id in wanted {
            let found = policy_by_id(st, rs, &id)
                .or_else(|| policy_by_name(st, rs, &id))
                .ok_or_else(|| server(format!("Policy [{id}] does not exist")))?;
            if !ids.contains(&found) {
                ids.push(found);
            }
        }
        rep["policies"] = json!(ids);
    }
    Ok(())
}

/// Which representation a policy is written from: an import's generic `PolicyRepresentation` (its `config` carries
/// `resources`, `scopes`, `applyPolicies`), or a typed one created or updated through the admin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Import,
    Create,
    Update,
}

/// A `Set<String>` property of a typed representation (`null` when absent).
pub fn rep_set(rep: &Value, name: &str) -> Option<Vec<String>> {
    match field(rep, name) {
        Some(Value::Array(_)) => Some(crate::realm::import::strings(field(rep, name))),
        _ => None,
    }
}

/// `RepresentationToModel.toModel(AbstractPolicyRepresentation, authorization, policy)` and the provider's
/// `onImport` / `onCreate` / `onUpdate`.
pub fn policy_to_model(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    id: &str,
    rep: &Value,
    mode: Mode,
) -> Result<()> {
    policy_to_model_in(st, realm_id, rs, id, rep, mode, false)
}

/// [`policy_to_model`] on a resource server that may be the fine-grained admin permissions client's (`schema`: the
/// realm has them enabled and `rs` is their client), whose permissions name objects (`getOrCreateResource`), drop
/// orphaned object resources (`removeResource`) and fall back to the type's resource (`addUResourceTypeResource`).
pub fn policy_to_model_in(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    id: &str,
    rep: &Value,
    mode: Mode,
    schema: bool,
) -> Result<()> {
    let name = text(field(rep, "name"));
    set_policy(
        st,
        id,
        "name",
        name.clone().map_or(Value::Null, Value::String),
    );
    set_policy(
        st,
        id,
        "description",
        text(field(rep, "description")).map_or(Value::Null, Value::String),
    );
    let strategy = enum_index(field(rep, "decisionStrategy"), &DECISION_STRATEGIES).unwrap_or(1);
    set_policy(st, id, "decision_strategy", json!(strategy));
    let logic = enum_index(field(rep, "logic"), &LOGICS).unwrap_or(0);
    set_policy(st, id, "logic", json!(logic));
    let resource_type = text(field(rep, "resourceType"));
    if let Some(t) = &resource_type {
        put_config(st, id, "defaultResourceType", Some(t));
    }
    let mut resources = rep_set(rep, "resources");
    let mut scopes = rep_set(rep, "scopes");
    let mut policies = rep_set(rep, "policies");
    let config: Vec<(String, Option<String>)> =
        crate::realm::import::string_map(field(rep, "config"));
    if mode == Mode::Import {
        let from = |key: &str| -> Result<Option<Vec<String>>> {
            match config
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.clone())
            {
                Some(v) => json_strings(&v)
                    .map(Some)
                    .ok_or_else(|| server(format!("Could not parse {key} [{v}]"))),
                None => Ok(None),
            }
        };
        if resources.is_none() {
            resources = from("resources")?;
        }
        if scopes.is_none() {
            scopes = from("scopes")?;
        }
        if policies.is_none() {
            policies = from("applyPolicies")?;
        }
        set_config(st, id, &config);
    }
    let kind = st
        .find("resource_server_policy", &[("id", id)])
        .map(|r| r.s("type").to_owned())
        .unwrap_or_default();
    let schema = schema.then_some((realm_id, resource_type.as_deref()));
    update_resources(st, rs, id, resources, schema)?;
    update_scopes(st, rs, id, scopes)?;
    // `validateSingleResourceForUmaPolicy`, on the stored type.
    if kind == "uma"
        && st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("policy_id") == id)
            .count()
            > 1
    {
        return Err(Error::Validation(
            "A user-managed permission can only be associated with a single resource".into(),
        ));
    }
    update_associated_policies(st, rs, id, policies)?;
    // A deployed script policy (`DeployedScriptPolicyFactory`, from a provider JAR's `keycloak-scripts.json`) is a
    // policy type too; its `onImport` does not throw (`isDeployed`).
    // `uma` is an internal provider: it has no place among the types an import or `policy/providers` names.
    if kind != "uma" && !POLICY_TYPES.contains(&kind.as_str()) && !is_deployed_script(&kind) {
        return Err(server(format!(
            "Couldn't find policy provider with type [{kind}]"
        )));
    }
    let policy_name = name.unwrap_or_default();
    match mode {
        Mode::Import => on_import(st, realm_id, rs, id, &kind, &policy_name, &config),
        Mode::Create | Mode::Update => {
            on_change(st, realm_id, rs, id, &kind, &policy_name, rep, mode)
        }
    }
}

/// Whether `kind` is the type of a deployed script policy.
pub(super) fn is_deployed_script(kind: &str) -> bool {
    crate::providers::scripts::policy(kind).is_some()
}

/// `RepresentationToModel.updateResources` (without fine-grained admin permissions' typed resources).
fn update_resources(
    st: &mut Staging,
    rs: &str,
    policy: &str,
    ids: Option<Vec<String>>,
    schema: Option<(&str, Option<&str>)>,
) -> Result<()> {
    let Some(ids) = ids else {
        return Ok(());
    };
    // `AdminPermissionsSchema.removeResource`: an object resource no other permission uses goes; a type's resource
    // stays linked.
    let remove = |st: &mut Staging, rid: &str| match schema {
        Some(_) => {
            let name = st
                .find("resource_server_resource", &[("id", rid)])
                .map(|r| r.s("name").to_owned())
                .unwrap_or_default();
            if crate::authz::admin_permissions::RESOURCE_TYPES
                .iter()
                .any(|(t, _)| *t == name)
            {
                return;
            }
            let users: Vec<String> = st
                .rows("resource_policy")
                .iter()
                .filter(|r| r.s("resource_id") == rid)
                .map(|r| r.s("policy_id").to_owned())
                .collect();
            if users.len() == 1 && users[0] == policy {
                delete_resource(st, rs, rid, false);
            } else {
                remove_where(st, "resource_policy", |r| {
                    r.s("policy_id") == policy && r.s("resource_id") == rid
                });
            }
        }
        None => remove_where(st, "resource_policy", |r| {
            r.s("policy_id") == policy && r.s("resource_id") == rid
        }),
    };
    if ids.is_empty() {
        let linked: Vec<String> = st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("policy_id") == policy)
            .map(|r| r.s("resource_id").to_owned())
            .collect();
        for rid in linked {
            remove(st, &rid);
        }
    }
    // `getOrCreateResource` for the admin permissions client: an object's id becomes its resource's id.
    let ids: Vec<String> = match schema {
        Some((realm_id, resource_type)) => ids
            .into_iter()
            .map(|i| {
                crate::authz::admin_permissions::get_or_create_resource(
                    st,
                    realm_id,
                    rs,
                    resource_type.unwrap_or(""),
                    &i,
                )
                .unwrap_or(i)
            })
            .collect(),
        None => ids,
    };
    let linked = |st: &Staging| -> Vec<(String, String)> {
        st.rows("resource_policy")
            .iter()
            .filter(|r| r.s("policy_id") == policy)
            .filter_map(|r| {
                let rid = r.s("resource_id").to_owned();
                st.find("resource_server_resource", &[("id", &rid)])
                    .map(|res| (rid, res.s("name").to_owned()))
            })
            .collect()
    };
    for wanted in &ids {
        if wanted.is_empty() || linked(st).iter().any(|(i, n)| i == wanted || n == wanted) {
            continue;
        }
        let resource = resource_by_id(st, rs, wanted)
            .or_else(|| resource_by_name(st, rs, wanted, rs))
            .ok_or_else(|| {
                server(format!(
                    "Resource with id or name [{wanted}] does not exist or is not owned by the resource server"
                ))
            })?;
        st.insert(
            "resource_policy",
            vec![
                ("resource_id", json!(resource)),
                ("policy_id", json!(policy)),
            ],
        );
    }
    for (rid, name) in linked(st) {
        if !ids.iter().any(|w| *w == rid || *w == name) {
            remove(st, &rid);
        }
    }
    if let Some((_, resource_type)) = schema {
        crate::authz::admin_permissions::add_resource_type_resource(st, rs, policy, resource_type);
    }
    remove_config(st, policy, "resources");
    Ok(())
}

/// `RepresentationToModel.updateScopes`.
fn update_scopes(st: &mut Staging, rs: &str, policy: &str, ids: Option<Vec<String>>) -> Result<()> {
    let Some(ids) = ids else {
        return Ok(());
    };
    let linked = |st: &Staging| -> Vec<(String, String)> {
        st.rows("scope_policy")
            .iter()
            .filter(|r| r.s("policy_id") == policy)
            .filter_map(|r| {
                let sid = r.s("scope_id").to_owned();
                st.find("resource_server_scope", &[("id", &sid)])
                    .map(|s| (sid, s.s("name").to_owned()))
            })
            .collect()
    };
    if ids.is_empty() {
        remove_where(st, "scope_policy", |r| r.s("policy_id") == policy);
        return Ok(());
    }
    for wanted in &ids {
        if linked(st).iter().any(|(i, n)| i == wanted || n == wanted) {
            continue;
        }
        let scope = scope_id(st, rs, wanted, true)
            .ok_or_else(|| server(format!("Scope with id or name [{wanted}] does not exist")))?;
        st.insert(
            "scope_policy",
            vec![("scope_id", json!(scope)), ("policy_id", json!(policy))],
        );
    }
    for (sid, name) in linked(st) {
        if !ids.iter().any(|w| *w == sid || *w == name) {
            remove_where(st, "scope_policy", |r| {
                r.s("policy_id") == policy && r.s("scope_id") == sid
            });
        }
    }
    remove_config(st, policy, "scopes");
    Ok(())
}

/// `RepresentationToModel.updateAssociatedPolicies`.
fn update_associated_policies(
    st: &mut Staging,
    rs: &str,
    policy: &str,
    ids: Option<Vec<String>>,
) -> Result<()> {
    let Some(ids) = ids else {
        return Ok(());
    };
    let linked = |st: &Staging| -> Vec<(String, String)> {
        st.rows("associated_policy")
            .iter()
            .filter(|r| r.s("policy_id") == policy)
            .filter_map(|r| {
                let pid = r.s("associated_policy_id").to_owned();
                st.find("resource_server_policy", &[("id", &pid)])
                    .map(|p| (pid, p.s("name").to_owned()))
            })
            .collect()
    };
    if ids.is_empty() {
        remove_where(st, "associated_policy", |r| r.s("policy_id") == policy);
        return Ok(());
    }
    for wanted in &ids {
        if linked(st).iter().any(|(i, n)| i == wanted || n == wanted) {
            continue;
        }
        let associated = policy_by_id(st, rs, wanted)
            .or_else(|| policy_by_name(st, rs, wanted))
            .ok_or_else(|| server(format!("Policy with id or name [{wanted}] does not exist")))?;
        st.insert(
            "associated_policy",
            vec![
                ("policy_id", json!(policy)),
                ("associated_policy_id", json!(associated)),
            ],
        );
    }
    for (pid, name) in linked(st) {
        if !ids.iter().any(|w| *w == pid || *w == name) {
            remove_where(st, "associated_policy", |r| {
                r.s("policy_id") == policy && r.s("associated_policy_id") == pid
            });
        }
    }
    remove_config(st, policy, "applyPolicies");
    Ok(())
}

/// `AggregatePolicyProviderFactory.verifyCircularReference`.
fn verify_circular(st: &Staging, policy: &str, seen: &mut Vec<String>) -> Result<()> {
    let Some(p) = st.find("resource_server_policy", &[("id", policy)]) else {
        return Ok(());
    };
    if p.s("type") != "aggregate" {
        return Ok(());
    }
    if seen.iter().any(|s| s == policy) {
        return Err(server(format!(
            "Circular reference found [{}].",
            p.s("name")
        )));
    }
    seen.push(policy.to_owned());
    let associated: Vec<String> = st
        .rows("associated_policy")
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .map(|r| r.s("associated_policy_id").to_owned())
        .collect();
    for a in associated {
        verify_circular(st, &a, seen)?;
    }
    Ok(())
}

const UUID_LEN: usize = 36;

fn looks_like_uuid(s: &str) -> bool {
    s.len() == UUID_LEN
        && s.char_indices().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// `RolePolicyProviderFactory.getRole`: `clientId/name`, else a realm role by name or id (id first when it looks
/// like a UUID).
fn role_of(st: &Staging, realm_id: &str, id: &str) -> Result<Option<String>> {
    if let Some((client_id, name)) = id.split_once('/') {
        let client = client_by_client_id(st, realm_id, client_id)
            .ok_or_else(|| server(format!("Client with id [{client_id}] not found.")))?;
        return Ok(crate::realm::import::roles::client_role(st, &client, name));
    }
    let by_name = |st: &Staging| crate::realm::import::roles::realm_role(st, realm_id, id);
    Ok(if looks_like_uuid(id) {
        role_by_id(st, realm_id, id).or_else(|| by_name(st))
    } else {
        by_name(st).or_else(|| role_by_id(st, realm_id, id))
    })
}

/// A role / client scope definition (`{"id","required"}`) list.
fn definitions(text: Option<&str>, what: &str) -> Result<Option<Vec<(String, bool)>>> {
    let Some(text) = text else {
        return Ok(None);
    };
    let v: Value = serde_json::from_str(text)
        .map_err(|_| server(format!("Could not parse {what} from config: [{text}]")))?;
    Ok(Some(
        v.as_array()
            .into_iter()
            .flatten()
            .map(|d| {
                (
                    crate::realm::import::text(field(d, "id")).unwrap_or_default(),
                    boolean(field(d, "required")) == Some(true),
                )
            })
            .collect(),
    ))
}

fn write_definitions(defs: &[(String, bool)]) -> String {
    let items: Vec<String> = defs
        .iter()
        .map(|(id, required)| {
            format!(
                "{{\"id\":{},\"required\":{required}}}",
                serde_json::to_string(id).unwrap()
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// `RolePolicyProviderFactory.updateRoles`: each role once, by id.
fn update_roles(
    st: &mut Staging,
    realm_id: &str,
    policy: &str,
    roles: Option<Vec<(String, bool)>>,
) -> Result<()> {
    let mut updated: Vec<(String, bool)> = Vec::new();
    for (id, required) in roles.unwrap_or_default() {
        let Some(role) = role_of(st, realm_id, &id)? else {
            continue;
        };
        if updated.iter().any(|(r, _)| *r == role) {
            let name = st
                .find("keycloak_role", &[("id", &role)])
                .map(|r| r.s("name").to_owned())
                .unwrap_or_default();
            return Err(Error::BadRequest(format!(
                "Role can't be specified multiple times - {name}"
            )));
        }
        updated.push((role, required));
    }
    put_config(st, policy, "roles", Some(&write_definitions(&updated)));
    Ok(())
}

/// `ClientScopePolicyProviderFactory.updateClientScopes`: each definition names a client scope by name (else id);
/// the policy stores the scope ids.
fn update_client_scopes(
    st: &mut Staging,
    realm_id: &str,
    policy: &str,
    name: &str,
    scopes: Option<Vec<(String, bool)>>,
) -> Result<()> {
    let mut updated: Vec<(String, bool)> = Vec::new();
    for (key, required) in scopes.unwrap_or_default() {
        let rows = st.rows("client_scope");
        let found = rows
            .iter()
            .find(|r| r.s("realm_id") == realm_id && r.s("name") == key)
            .or_else(|| {
                rows.iter()
                    .find(|r| r.s("realm_id") == realm_id && r.s("id") == key)
            })
            .map(|r| r.s("id").to_owned());
        let Some(id) = found else {
            return Err(server(format!(
                "Error while updating policy [{name}]. Client Scope [] could not be found."
            )));
        };
        if !updated.iter().any(|(i, _)| *i == id) {
            updated.push((id, required));
        }
    }
    put_config(
        st,
        policy,
        "clientScopes",
        Some(&write_definitions(&updated)),
    );
    Ok(())
}

/// `UserPolicyProviderFactory.updateUsers`.
fn update_users(
    st: &mut Staging,
    realm_id: &str,
    policy: &str,
    name: &str,
    users: Option<Vec<String>>,
) -> Result<()> {
    let mut ids = Vec::new();
    for u in users.unwrap_or_default() {
        let user = user_by_id(st, realm_id, &u)
            .or_else(|| user_by_username(st, realm_id, &u))
            .ok_or_else(|| {
                server(format!(
                    "Error while updating policy [{name}]. User [{u}] could not be found."
                ))
            })?;
        ids.push(user);
    }
    put_config(st, policy, "users", Some(&write_strings(&dedup(ids))));
    Ok(())
}

/// `ClientPolicyProviderFactory.updateClients`.
fn update_clients(
    st: &mut Staging,
    realm_id: &str,
    policy: &str,
    name: &str,
    clients: Option<Vec<String>>,
) -> Result<()> {
    let Some(clients) = clients else {
        return Err(server("No client provided."));
    };
    let mut ids = Vec::new();
    for c in clients {
        let client = client_by_client_id(st, realm_id, &c)
            .or_else(|| client_by_id(st, realm_id, &c))
            .ok_or_else(|| {
                server(format!(
                    "Error while updating policy [{name}]. Client [{c}] could not be found."
                ))
            })?;
        ids.push(client);
    }
    put_config(st, policy, "clients", Some(&write_strings(&dedup(ids))));
    Ok(())
}

/// `GroupPolicyProviderFactory.getGroup`: by id, else by path.
fn group_of(st: &Staging, realm_id: &str, id: Option<&str>, path: Option<&str>) -> Option<String> {
    if let Some(id) = id {
        return st
            .find("keycloak_group", &[("realm_id", realm_id), ("id", id)])
            .map(|r| r.s("id").to_owned());
    }
    let path = path?;
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    crate::realm::import::users::group_by_path(st, realm_id, &path)
}

/// `GroupPolicyProviderFactory.updatePolicy`: the groups by id (unknown ones kept as given), `groupsClaim` when given.
fn update_groups(
    st: &mut Staging,
    realm_id: &str,
    policy: &str,
    claim: Option<String>,
    groups: Option<Vec<Value>>,
) -> Result<()> {
    let Some(groups) = groups else {
        return Err(server("You must provide at least one group"));
    };
    if let Some(c) = claim {
        put_config(st, policy, "groupsClaim", Some(&c));
    }
    let mut out: Vec<String> = Vec::new();
    for g in groups {
        let id = text(field(&g, "id"));
        let path = text(field(&g, "path"));
        let extend = boolean(field(&g, "extendChildren")) == Some(true);
        let (id, path) = match group_of(st, realm_id, id.as_deref(), path.as_deref()) {
            Some(found) => (Some(found), None),
            None => (id, path),
        };
        let mut members = Vec::new();
        if let Some(id) = id {
            members.push(format!("\"id\":{}", serde_json::to_string(&id).unwrap()));
        }
        if let Some(path) = path {
            members.push(format!(
                "\"path\":{}",
                serde_json::to_string(&path).unwrap()
            ));
        }
        members.push(format!("\"extendChildren\":{extend}"));
        let item = format!("{{{}}}", members.join(","));
        if !out.contains(&item) {
            out.push(item);
        }
    }
    put_config(st, policy, "groups", Some(&format!("[{}]", out.join(","))));
    Ok(())
}

fn config_get<'a>(config: &'a [(String, Option<String>)], key: &str) -> Option<&'a str> {
    config
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.as_deref())
}

/// The provider's `onImport` for a generic `PolicyRepresentation` (its `config`).
fn on_import(
    st: &mut Staging,
    realm_id: &str,
    _rs: &str,
    id: &str,
    kind: &str,
    name: &str,
    config: &[(String, Option<String>)],
) -> Result<()> {
    match kind {
        "role" => {
            let mut roles = definitions(config_get(config, "roles"), "roles")?.unwrap_or_default();
            roles.retain(|(r, _)| matches!(role_of(st, realm_id, r), Ok(Some(_))));
            update_roles(st, realm_id, id, Some(roles))?;
            if let Some(f) = config_get(config, "fetchRoles").filter(|f| !f.trim().is_empty()) {
                put_config(st, id, "fetchRoles", Some(f));
            }
            Ok(())
        }
        "client-scope" => {
            let scopes = definitions(config_get(config, "clientScopes"), "clientScopes")?;
            update_client_scopes(st, realm_id, id, name, scopes)
        }
        "user" => {
            // `UserPolicyProviderFactory.onImport`: `JsonSerialization.readValue(config.get("users"), String[].class)`.
            // An absent `users` is an `IllegalArgumentException` (a 500), a value that is no JSON array a
            // `JsonProcessingException` (`""` included: no content to map).
            let users = match config_get(config, "users") {
                None => return Err(server("Failed to deserialize users during import")),
                Some(u) => json_strings(u).ok_or_else(|| server(JSON_PROCESSING))?,
            };
            update_users(st, realm_id, id, name, Some(users))
        }
        "client" => {
            let stored = policy_config(st, id);
            let clients = match stored.iter().find(|(k, _)| k == "clients") {
                Some((_, v)) => Some(json_strings(v).ok_or_else(|| {
                    server(format!(
                        "Could not parse clients [{v}] from policy config [{name}]."
                    ))
                })?),
                None => Some(Vec::new()),
            };
            update_clients(st, realm_id, id, name, clients)
        }
        "group" => {
            let groups: Vec<Value> = match config_get(config, "groups") {
                Some(g) => serde_json::from_str::<Value>(g)
                    .ok()
                    .and_then(|v| v.as_array().cloned())
                    .ok_or_else(|| server("Failed to deserialize groups"))?
                    .into_iter()
                    .filter(|d| {
                        group_of(
                            st,
                            realm_id,
                            text(field(d, "id")).as_deref(),
                            text(field(d, "path")).as_deref(),
                        )
                        .is_some()
                    })
                    .collect(),
                None => Vec::new(),
            };
            update_groups(
                st,
                realm_id,
                id,
                config_get(config, "groupsClaim").map(str::to_owned),
                Some(groups),
            )
        }
        "time" | "regex" => {
            set_config(st, id, config);
            Ok(())
        }
        "aggregate" => verify_circular(st, id, &mut Vec::new()),
        "js" => Err(server("Script upload is disabled")),
        _ => Ok(()),
    }
}

/// The provider's `onCreate` / `onUpdate` for a typed representation.
#[allow(clippy::too_many_arguments)]
fn on_change(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    id: &str,
    kind: &str,
    name: &str,
    rep: &Value,
    mode: Mode,
) -> Result<()> {
    match kind {
        "role" => {
            if let Some(f) = boolean(field(rep, "fetchRoles")) {
                put_config(st, id, "fetchRoles", Some(&f.to_string()));
            }
            let roles: Option<Vec<(String, bool)>> =
                field(rep, "roles").and_then(Value::as_array).map(|items| {
                    items
                        .iter()
                        .map(|d| {
                            (
                                text(field(d, "id")).unwrap_or_default(),
                                boolean(field(d, "required")) == Some(true),
                            )
                        })
                        .collect()
                });
            update_roles(st, realm_id, id, roles)
        }
        "client-scope" => {
            let scopes: Option<Vec<(String, bool)>> = field(rep, "clientScopes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|d| {
                            (
                                text(field(d, "id")).unwrap_or_default(),
                                boolean(field(d, "required")) == Some(true),
                            )
                        })
                        .collect()
                });
            update_client_scopes(st, realm_id, id, name, scopes)
        }
        "user" => update_users(st, realm_id, id, name, rep_set(rep, "users")),
        "client" => update_clients(st, realm_id, id, name, rep_set(rep, "clients")),
        "group" => update_groups(
            st,
            realm_id,
            id,
            text(field(rep, "groupsClaim")),
            field(rep, "groups").and_then(Value::as_array).cloned(),
        ),
        "time" => {
            // `TimePolicyProviderFactory.updatePolicy`: the dates are checked when both are given, then every time
            // key takes the representation's value or is removed (`config.compute(key, … null)`).
            let (nbf, noa) = (
                text(field(rep, "notBefore")),
                text(field(rep, "notOnOrAfter")),
            );
            if let (Some(nbf), Some(noa)) = (&nbf, &noa) {
                validate_time_format(nbf, noa)?;
            }
            let mut config: Vec<(String, Option<String>)> = policy_config(st, id)
                .into_iter()
                .map(|(k, v)| (k, Some(v)))
                .collect();
            for (prop, key) in [
                ("dayMonth", "dayMonth"),
                ("dayMonthEnd", "dayMonthEnd"),
                ("month", "month"),
                ("monthEnd", "monthEnd"),
                ("year", "year"),
                ("yearEnd", "yearEnd"),
                ("hour", "hour"),
                ("hourEnd", "hourEnd"),
                ("minute", "minute"),
                ("minuteEnd", "minuteEnd"),
                ("notBefore", "nbf"),
                ("notOnOrAfter", "noa"),
            ] {
                let v = text(field(rep, prop));
                match config.iter_mut().find(|(k, _)| k == key) {
                    Some(e) => e.1 = v,
                    None if v.is_some() => config.push((key.to_owned(), v)),
                    None => {}
                }
            }
            set_config(st, id, &config);
            Ok(())
        }
        "regex" => {
            let mut config: Vec<(String, Option<String>)> = policy_config(st, id)
                .into_iter()
                .map(|(k, v)| (k, Some(v)))
                .collect();
            for (k, v) in [
                ("targetClaim", text(field(rep, "targetClaim"))),
                ("pattern", text(field(rep, "pattern"))),
                (
                    "targetContextAttributes",
                    Some(
                        (boolean(field(rep, "targetContextAttributes")) == Some(true)).to_string(),
                    ),
                ),
            ] {
                match config.iter_mut().find(|(c, _)| c == k) {
                    Some(e) => e.1 = v,
                    None => config.push((k.to_owned(), v)),
                }
            }
            set_config(st, id, &config);
            Ok(())
        }
        "resource" | "scope" => {
            // `updateResourceType`: `defaultResourceType` follows the representation.
            match text(field(rep, "resourceType")) {
                Some(t) => put_config(st, id, "defaultResourceType", Some(&t)),
                None => remove_config(st, id, "defaultResourceType"),
            }
            Ok(())
        }
        "aggregate" => verify_circular(st, id, &mut Vec::new()),
        "uma" => match mode {
            Mode::Create => super::uma_permission::on_create(st, realm_id, rs, id, rep),
            _ => super::uma_permission::on_update(st, realm_id, rs, id, rep),
        },
        "js" => {
            if mode == Mode::Create {
                Err(Error::BadRequest("Script upload is disabled".into()))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

/// `onUpdate` of one associated policy of a user-managed permission: its type's set from the representation.
pub(super) fn set_members(
    st: &mut Staging,
    realm_id: &str,
    id: &str,
    kind: &str,
    name: &str,
    rep: &Value,
) -> Result<()> {
    match kind {
        "role" => {
            let roles = rep_set(rep, "roles").unwrap_or_default();
            let roles = field(rep, "roles")
                .and_then(Value::as_array)
                .map_or(roles, |items| {
                    items.iter().filter_map(|d| text(field(d, "id"))).collect()
                });
            let roles = roles.into_iter().map(|r| (r, false)).collect();
            update_roles(st, realm_id, id, Some(roles))
        }
        "user" => update_users(st, realm_id, id, name, rep_set(rep, "users")),
        "client" => update_clients(st, realm_id, id, name, rep_set(rep, "clients")),
        "group" => update_groups(
            st,
            realm_id,
            id,
            None,
            field(rep, "groups").and_then(Value::as_array).cloned(),
        ),
        _ => Ok(()),
    }
}

/// The rows of one policy and its links.
fn remove_policy(st: &mut Staging, id: &str) {
    remove_where(st, "associated_policy", |r| {
        r.s("policy_id") == id || r.s("associated_policy_id") == id
    });
    remove_where(st, "policy_config", |r| r.s("policy_id") == id);
    remove_where(st, "resource_policy", |r| r.s("policy_id") == id);
    remove_where(st, "scope_policy", |r| r.s("policy_id") == id);
    remove_where(st, "resource_server_policy", |r| r.s("id") == id);
}

/// The policies associated with `policy` that are its own, the ones its change or removal may touch: of the same
/// owner, associated with no other policy, and no permission of a resource or scope themselves.
pub fn own_associated(st: &Staging, policy: &str) -> Vec<String> {
    let owner = |id: &str| {
        st.find("resource_server_policy", &[("id", id)])
            .map(|p| p.o("owner").map(str::to_owned))
    };
    let Some(wanted) = owner(policy) else {
        return Vec::new();
    };
    let links = st.rows("associated_policy");
    links
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .map(|r| r.s("associated_policy_id"))
        .filter(|child| {
            owner(child).as_ref() == Some(&wanted)
                && !links
                    .iter()
                    .any(|r| r.s("associated_policy_id") == *child && r.s("policy_id") != policy)
                && st
                    .find("resource_policy", &[("policy_id", child)])
                    .is_none()
                && st.find("scope_policy", &[("policy_id", child)]).is_none()
        })
        .map(str::to_owned)
        .collect()
}

/// `PolicyStore.delete` as the authorization provider's wrapper does it: an owned (UMA) policy takes its own associated
/// policies along, then dependent policies lose the association (and are deleted when it was their last), then the
/// policy and its links.
pub fn delete_policy(st: &mut Staging, rs: &str, id: &str) {
    let owned = st
        .find("resource_server_policy", &[("id", id)])
        .is_some_and(|p| p.o("owner").is_some());
    if owned {
        for child in own_associated(st, id) {
            remove_policy(st, &child);
        }
    }
    let dependents: Vec<String> = st
        .rows("associated_policy")
        .iter()
        .filter(|r| r.s("associated_policy_id") == id)
        .map(|r| r.s("policy_id").to_owned())
        .collect();
    for d in dependents {
        remove_where(st, "associated_policy", |r| {
            r.s("policy_id") == d && r.s("associated_policy_id") == id
        });
        let left = st
            .rows("associated_policy")
            .iter()
            .any(|r| r.s("policy_id") == d);
        if !left {
            delete_policy(st, rs, &d);
        }
    }
    remove_policy(st, id);
}

/// `ResourceStore.delete` as the authorization provider's wrapper does it: permission tickets, then each policy on the
/// resource is deleted when it was its only resource (`delete_lone_policies`, false for the admin permissions client)
/// or loses the link, then the resource with its uris, attributes and scopes.
pub fn delete_resource(st: &mut Staging, rs: &str, id: &str, delete_lone_policies: bool) {
    remove_where(st, "resource_server_perm_ticket", |r| {
        r.s("resource_id") == id
    });
    let policies: Vec<String> = st
        .rows("resource_policy")
        .iter()
        .filter(|r| r.s("resource_id") == id)
        .map(|r| r.s("policy_id").to_owned())
        .collect();
    for p in policies {
        let count = st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("policy_id") == p)
            .count();
        if count == 1 && delete_lone_policies {
            delete_policy(st, rs, &p);
        }
    }
    remove_where(st, "resource_policy", |r| r.s("resource_id") == id);
    remove_where(st, "resource_attribute", |r| r.s("resource_id") == id);
    remove_where(st, "resource_uris", |r| r.s("resource_id") == id);
    remove_where(st, "resource_scope", |r| r.s("resource_id") == id);
    remove_where(st, "resource_server_resource", |r| r.s("id") == id);
}

/// `ScopeStore.delete`: the scope and its links.
pub fn delete_scope(st: &mut Staging, id: &str) {
    remove_where(st, "resource_server_perm_ticket", |r| r.s("scope_id") == id);
    remove_where(st, "scope_policy", |r| r.s("scope_id") == id);
    remove_where(st, "resource_scope", |r| r.s("scope_id") == id);
    remove_where(st, "resource_server_scope", |r| r.s("id") == id);
}

// -----------------------------------------------------------------------------------------------------------------
// Representations
// -----------------------------------------------------------------------------------------------------------------

/// `ModelToRepresentation.toRepresentation(ResourceServer, client)`, with the fine-grained admin permissions schema
/// for that realm's admin permissions client (`authorization_schema`, already serialized).
pub fn server_rep(st: &Staging, client: &str, authorization_schema: Option<Json>) -> Json {
    let r = st.find("resource_server", &[("id", client)]);
    let get = |c: &str| {
        r.as_ref()
            .map(|r| r.value(c).clone())
            .unwrap_or(Value::Null)
    };
    let mut m = vec![
        ("id".to_owned(), Json::String(client.to_owned())),
        ("clientId".to_owned(), Json::String(client.to_owned())),
        (
            "name".to_owned(),
            Json::String(client_id_of(st, client).unwrap_or_default()),
        ),
        (
            "allowRemoteResourceManagement".to_owned(),
            Json::Bool(get("allow_rs_remote_mgmt").as_bool() == Some(true)),
        ),
        (
            "policyEnforcementMode".to_owned(),
            Json::String(
                enum_name(
                    &ENFORCEMENT_MODES,
                    get("policy_enforce_mode").as_i64().unwrap_or(0),
                )
                .into(),
            ),
        ),
        ("resources".to_owned(), Json::Array(vec![])),
        ("policies".to_owned(), Json::Array(vec![])),
        ("scopes".to_owned(), Json::Array(vec![])),
        (
            "decisionStrategy".to_owned(),
            Json::String(
                enum_name(
                    &DECISION_STRATEGIES,
                    get("decision_strategy").as_i64().unwrap_or(1),
                )
                .into(),
            ),
        ),
    ];
    if let Some(schema) = authorization_schema {
        m.push(("authorizationSchema".into(), schema));
    }
    Json::Object(m)
}

/// The policy's common fields as `ModelToRepresentation.toRepresentation(policy, ...)` sets them after the typed part.
pub fn policy_common(st: &Staging, id: &str) -> Vec<(String, Json)> {
    let Some(p) = st.find("resource_server_policy", &[("id", id)]) else {
        return Vec::new();
    };
    let mut m = vec![
        ("id".to_owned(), Json::String(p.s("id").to_owned())),
        ("name".to_owned(), Json::String(p.s("name").to_owned())),
    ];
    if let Some(d) = p.o("description") {
        m.push(("description".into(), Json::String(d.to_owned())));
    }
    m.push(("type".into(), Json::String(p.s("type").to_owned())));
    m.push((
        "logic".into(),
        Json::String(enum_name(&LOGICS, p.value("logic").as_i64().unwrap_or(0)).into()),
    ));
    m.push((
        "decisionStrategy".into(),
        Json::String(
            enum_name(
                &DECISION_STRATEGIES,
                p.value("decision_strategy").as_i64().unwrap_or(1),
            )
            .into(),
        ),
    ));
    m
}

/// A typed user, role or group policy representation's `users` / `roles` / `groups`: the stored definitions whose
/// object still resolves (`UserPolicyProviderFactory.toRepresentation`, `RolePolicyProviderFactory.getRoles`,
/// `GroupPolicyProviderFactory.getGroupsDefinition`); roles and groups sorted by id. The stored config is never
/// rewritten, so objects removed after the policy was written are left out here only.
pub fn typed_identities(st: &Staging, policy: &str, kind: &str, raw: Option<&str>) -> Json {
    let Some(items) = raw.and_then(crate::json::parse) else {
        return Json::Array(vec![]);
    };
    let Json::Array(items) = items else {
        return Json::Array(vec![]);
    };
    let realm_id = st
        .find("resource_server_policy", &[("id", policy)])
        .and_then(|p| st.find("client", &[("id", p.s("resource_server_id"))]))
        .map(|c| c.s("realm_id").to_owned())
        .unwrap_or_default();
    let member = |item: &Json, name: &str| match item {
        Json::Object(m) => m
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| match v {
                Json::String(s) => Some(s.clone()),
                _ => None,
            }),
        _ => None,
    };
    let mut kept: Vec<Json> = items
        .into_iter()
        .filter(|item| match kind {
            "user" => match item {
                Json::String(u) => user_by_id(st, &realm_id, u)
                    .or_else(|| user_by_username(st, &realm_id, u))
                    .is_some(),
                _ => false,
            },
            // A `clientId/role` naming a missing client fails upstream; such a definition is left out here.
            "role" => member(item, "id")
                .is_some_and(|id| role_of(st, &realm_id, &id).ok().flatten().is_some()),
            "group" => group_of(
                st,
                &realm_id,
                member(item, "id").as_deref(),
                member(item, "path").as_deref(),
            )
            .is_some(),
            _ => true,
        })
        .collect();
    if kind != "user" {
        // `compareTo` on the definition's id (a definition without one sorts after).
        kept.sort_by(|a, b| match (member(a, "id"), member(b, "id")) {
            (Some(x), Some(y)) => x.encode_utf16().cmp(y.encode_utf16()),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
    }
    Json::Array(kept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{Table, Tables};

    fn realm() -> Staging {
        let t = |name: &str, columns: &[&str], rows: Vec<Vec<Value>>| Table {
            name: name.into(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows,
        };
        Staging::new(Tables(vec![
            t(
                "client",
                &[
                    "id",
                    "realm_id",
                    "client_id",
                    "public_client",
                    "bearer_only",
                    "service_accounts_enabled",
                ],
                vec![
                    vec![
                        json!("c"),
                        json!("r"),
                        json!("app"),
                        json!(false),
                        json!(false),
                        json!(false),
                    ],
                    vec![
                        json!("p"),
                        json!("r"),
                        json!("pub"),
                        json!(true),
                        json!(false),
                        json!(false),
                    ],
                ],
            ),
            t(
                "keycloak_role",
                &["id", "realm_id", "name", "client_role", "client"],
                vec![vec![
                    json!("role-1"),
                    json!("r"),
                    json!("r1"),
                    json!(false),
                    Value::Null,
                ]],
            ),
            t(
                "user_entity",
                &["id", "realm_id", "username", "service_account_client_link"],
                vec![vec![json!("u-1"), json!("r"), json!("alice"), Value::Null]],
            ),
            t(
                "keycloak_group",
                &["id", "realm_id", "name", "parent_group", "type"],
                vec![],
            ),
        ]))
    }

    #[test]
    fn settings_import_resolves_names_to_ids_and_links() {
        let mut st = realm();
        let settings = json!({
            "policyEnforcementMode": "PERMISSIVE",
            "decisionStrategy": "AFFIRMATIVE",
            "scopes": [{"name": "read"}],
            "resources": [{"name": "res", "uris": ["/a"], "scopes": [{"name": "read"}, {"name": "delete"}],
                           "attributes": {"k": ["1", "2"]}}, {"name": "mine", "owner": {"name": "alice"}}],
            "policies": [
                {"name": "perm", "type": "scope", "config": {"resources": "[\"res\"]", "scopes": "[\"read\"]",
                 "applyPolicies": "[\"up\"]"}},
                {"name": "up", "type": "user", "config": {"users": "[\"alice\"]"}},
                {"name": "rp", "type": "role", "config": {"roles": "[{\"id\":\"r1\",\"required\":true},{\"id\":\"gone\"}]"}}
            ]
        });
        to_model(&mut st, "r", "c", &settings).unwrap();
        let rs = st.find("resource_server", &[("id", "c")]).unwrap();
        assert_eq!(rs.value("policy_enforce_mode"), &json!(1));
        assert_eq!(rs.value("decision_strategy"), &json!(0));
        assert_eq!(st.rows("resource_server_scope").len(), 2);
        assert_eq!(st.rows("resource_scope").len(), 2);
        assert_eq!(st.rows("resource_attribute").len(), 2);
        assert_eq!(
            st.find("resource_server_resource", &[("name", "mine")])
                .unwrap()
                .s("owner"),
            "u-1"
        );
        // `up` was imported ahead of `perm`, which then found it by name.
        assert_eq!(st.rows("resource_server_policy").len(), 3);
        assert_eq!(st.rows("associated_policy").len(), 1);
        let perm = policy_by_name(&st, "c", "perm").unwrap();
        assert!(policy_config(&st, &perm).is_empty());
        let up = policy_by_name(&st, "c", "up").unwrap();
        assert_eq!(
            policy_config(&st, &up),
            [("users".to_owned(), "[\"u-1\"]".to_owned())]
        );
        let rp = policy_by_name(&st, "c", "rp").unwrap();
        assert_eq!(
            policy_config(&st, &rp),
            [(
                "roles".to_owned(),
                "[{\"id\":\"role-1\",\"required\":true}]".to_owned()
            )]
        );
        // A second import changes nothing.
        let before = st.tables.clone();
        to_model(&mut st, "r", "c", &settings).unwrap();
        for t in [
            "resource_server_policy",
            "policy_config",
            "associated_policy",
            "resource_scope",
            "scope_policy",
        ] {
            assert_eq!(st.rows(t).len(), before.rows(t).len(), "{t}");
        }
        delete(&mut st, "c");
        for t in TABLES {
            assert!(st.rows(t).is_empty(), "{t}");
        }
    }

    #[test]
    fn a_public_client_cannot_have_a_resource_server_and_a_missing_reference_fails() {
        let mut st = realm();
        assert!(matches!(
            create_resource_server(&mut st, "r", "p", true),
            Err(Error::Server(_))
        ));
        create_resource_server(&mut st, "r", "c", true).unwrap();
        assert!(client_bool(&st, "c", "service_accounts_enabled"));
        assert!(crate::realm::import::roles::client_role(&st, "c", "uma_protection").is_some());
        let bad = json!({"policies": [{"name": "p", "type": "aggregate", "config": {"applyPolicies": "[\"none\"]"}}]});
        assert!(to_model(&mut st, "r", "c", &bad).is_err());
    }

    #[test]
    fn a_uma_policy_takes_one_resource() {
        let mut st = realm();
        to_model(
            &mut st,
            "r",
            "c",
            &json!({"resources": [{"name": "a"}, {"name": "b"}]}),
        )
        .unwrap();
        let ids: Vec<String> = st
            .rows("resource_server_resource")
            .iter()
            .map(|r| r.s("id").to_owned())
            .collect();
        let id = insert_policy(&mut st, "c", None, "uma", "p", None);
        let one = json!({"name": "p", "resources": [ids[0]]});
        policy_to_model(&mut st, "r", "c", &id, &one, Mode::Create).unwrap();
        // The stored type counts, not the representation's.
        let two = json!({"name": "p", "resources": ids});
        let refused = policy_to_model(&mut st, "r", "c", &id, &two, Mode::Update).unwrap_err();
        assert_eq!(
            refused.message(),
            "A user-managed permission can only be associated with a single resource"
        );
    }
}
