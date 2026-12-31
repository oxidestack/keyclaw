//! Roles in the admin API: `RoleContainerResource` (realm roles under `roles`, a client's roles under
//! `clients/{id}/roles`) and `RoleByIdResource` (`roles-by-id`), over `RoleResource`'s shared operations; plus the
//! role reads the role mapping resources build on.
//!
//! Role lists that Keycloak serves from its realm cache (`RoleListQuery.roles`, a `HashSet`; `CachedRole.composites`,
//! a `HashSet`) have no order; keyclaw writes them ordered by name, the order of the JPA queries
//! (`getRealmRoles`, `getClientRoles`: `order by role.name`) that the paged and searched forms keep.

use serde_json::{Value, json};
use std::collections::HashSet;

use super::auth::{AdminAuth, Permissions};
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::users::{bool_param, int_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Class, Json, Shape};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::{self, Write};

/// `Constants.DEFAULT_MAX_RESULTS`.
pub const DEFAULT_MAX_RESULTS: i64 = 100;

static STRINGS: Shape = Shape::Str;
static STRING_LIST: Shape = Shape::List(&STRINGS);

/// `RoleRepresentation.Composites`.
static COMPOSITES_REP: Class = Class {
    name: "Composites",
    properties: &[
        ("realm", Shape::List(&STRINGS)),
        ("client", Shape::Map(&STRING_LIST)),
        ("application", Shape::Map(&STRING_LIST)),
    ],
};

/// `RoleRepresentation`, its properties in declaration order. `scopeParamRequired` (deprecated, `Boolean`) is written
/// only when set: a bound request body keeps it (so the admin events of role bodies carry it), while every read builds
/// the representation from the model (`ModelToRepresentation.toRepresentation`), which never sets it.
pub static ROLE_REP: Class = Class {
    name: "RoleRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("scopeParamRequired", Shape::Bool),
        ("composite", Shape::Bool),
        ("composites", Shape::Class(&COMPOSITES_REP)),
        ("clientRole", Shape::Bool),
        ("containerId", Shape::Str),
        ("attributes", Shape::Map(&STRING_LIST)),
    ],
};

static ROLE: Shape = Shape::Class(&ROLE_REP);
pub static ROLE_LIST: Shape = Shape::List(&ROLE);

/// One stored role (`RoleEntity`).
#[derive(Debug, Clone)]
pub struct RoleData {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    /// The owning client's internal id for a client role.
    pub client: Option<String>,
    /// Child role ids.
    pub composites: Vec<String>,
}

impl RoleData {
    /// `RoleAdapter.getContainerId`.
    pub fn container_id<'a>(&'a self, target: &'a Realm) -> &'a str {
        self.client.as_deref().unwrap_or(&target.id)
    }
}

/// Java `String.compareTo`: UTF-16 code units.
pub fn java_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// A `KEYCLOAK_ROLE` row of `target`, its composites from the realm model.
fn role_data(target: &Realm, r: crate::realm::Row<'_>) -> RoleData {
    let id = r.str("id").to_owned();
    let client = if r.value("client_role").as_bool() == Some(true) {
        r.opt("client").map(str::to_owned)
    } else {
        None
    };
    RoleData {
        composites: target
            .roles
            .get(&id)
            .map(|m| m.composites.clone())
            .unwrap_or_default(),
        id,
        name: r.str("name").to_owned(),
        description: r.opt("description").map(str::to_owned),
        client,
    }
}

/// Every role of the realm (realm and client roles), ordered by name. `KEYCLOAK_ROLE.REALM_ID` has no index in
/// Keycloak's schema: this reads the whole realm's roles (a sequential scan on PostgreSQL), so request paths that need
/// one role use [`named`] or [`with_id`] instead.
pub async fn load(target: &Realm) -> Result<Vec<RoleData>, String> {
    let rows = store::backend()
        .select("keycloak_role", &[("realm_id", json!(target.id))])
        .await?;
    let mut roles: Vec<RoleData> = rows.iter().map(|r| role_data(target, r)).collect();
    roles.sort_by(|a, b| java_cmp(&a.name, &b.name));
    Ok(roles)
}

/// `RealmModel.getRole(name)` (`client` none) / `ClientModel.getRole(name)`: through the unique key (`NAME`,
/// `CLIENT_REALM_CONSTRAINT`), an index lookup on PostgreSQL and on the dev stores (`NAME`). A client role
/// also names its `CLIENT`. `REALM_ID` is checked on the row found rather than keyed: as a key the dev stores would
/// read (and, in debug builds, cross-check) the realm's every role.
pub async fn named(
    target: &Realm,
    client: Option<&str>,
    name: &str,
) -> Result<Option<RoleData>, String> {
    let mut key = vec![
        ("name", json!(name)),
        (
            "client_realm_constraint",
            json!(client.unwrap_or(&target.id)),
        ),
    ];
    if let Some(c) = client {
        key.push(("client", json!(c)));
    }
    let rows = crate::stack::debug_boxed(|| store::backend().select("keycloak_role", &key)).await?;
    Ok(rows
        .iter()
        .find(|r| r.opt("realm_id") == Some(target.id.as_str()))
        .map(|r| role_data(target, r)))
}

/// `RealmModel.getRoleById`: the role with that id when it belongs to `target`. Keyed by the primary key alone and the
/// realm checked on the row, like [`named`].
pub async fn with_id(target: &Realm, id: &str) -> Result<Option<RoleData>, String> {
    let rows = store::backend()
        .select("keycloak_role", &[("id", json!(id))])
        .await?;
    Ok(rows
        .iter()
        .find(|r| r.opt("realm_id") == Some(target.id.as_str()))
        .map(|r| role_data(target, r)))
}

/// The roles of `target` with the given ids, in that order, skipping unknown ones.
pub async fn with_ids(target: &Realm, ids: &[String]) -> Result<Vec<RoleData>, String> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(r) = crate::stack::debug_boxed(|| with_id(target, id)).await? {
            out.push(r);
        }
    }
    Ok(out)
}

/// The roles of `target` among `ids` (each once, in the order first listed), ordered by name: what a mapping list
/// shows of its stored role ids. Read by primary key, never the realm's every role.
pub async fn resolved(target: &Realm, ids: &[String]) -> Result<Vec<RoleData>, String> {
    let mut seen = HashSet::new();
    let ids: Vec<String> = ids
        .iter()
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect();
    let mut out = crate::stack::debug_boxed(|| with_ids(target, &ids)).await?;
    out.sort_by(|a, b| java_cmp(&a.name, &b.name));
    Ok(out)
}

/// The ids among `ids` whose role in the realm model is of the level `client` (a client's internal id, or `None` for
/// the realm level), each once, in the order first listed: narrows what [`resolved`] reads by id.
pub fn of_level(
    target: &Realm,
    ids: impl IntoIterator<Item = String>,
    client: Option<&str>,
) -> Vec<String> {
    let mut seen = HashSet::new();
    ids.into_iter()
        .filter(|id| {
            target
                .roles
                .get(id)
                .is_some_and(|r| r.client.as_deref() == client)
        })
        .filter(|id| seen.insert(id.clone()))
        .collect()
}

/// Every role id `ids` reach through composites in the realm model, `ids` included (`RoleModel.hasRole` /
/// `KeycloakModelUtils.searchFor` for each role at once): the effective roles of a mapping.
pub fn closure(target: &Realm, ids: &[String]) -> HashSet<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut stack: Vec<&str> = ids.iter().map(String::as_str).collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.to_owned()) {
            continue;
        }
        if let Some(r) = target.roles.get(id) {
            stack.extend(r.composites.iter().map(String::as_str));
        }
    }
    seen
}

/// A role of the realm model as [`RoleData`], without its description (the model has none; [`with_ids`] reads the
/// stored row).
pub fn modeled(r: &crate::realm::model::Role) -> RoleData {
    RoleData {
        id: r.id.clone(),
        name: r.name.clone(),
        description: None,
        client: r.client.clone(),
        composites: r.composites.clone(),
    }
}

/// A client's roles (`ClientModel.getRolesStream`, `getClientRoles`), through `CLIENT` (`IDX_KEYCLOAK_ROLE_CLIENT`
/// in Keycloak's schema, indexed on the dev stores), ordered by name.
pub async fn of_client(target: &Realm, client: &str) -> Result<Vec<RoleData>, String> {
    let rows = store::backend()
        .select("keycloak_role", &[("client", json!(client))])
        .await?;
    let mut out: Vec<RoleData> = rows
        .iter()
        .filter(|r| {
            r.opt("realm_id") == Some(target.id.as_str())
                && r.value("client_role").as_bool() == Some(true)
        })
        .map(|r| role_data(target, r))
        .collect();
    out.sort_by(|a, b| java_cmp(&a.name, &b.name));
    Ok(out)
}

pub fn by_id<'a>(roles: &'a [RoleData], id: &str) -> Option<&'a RoleData> {
    roles.iter().find(|r| r.id == id)
}

/// `RealmModel.getRole(name)`.
pub fn realm_role<'a>(roles: &'a [RoleData], name: &str) -> Option<&'a RoleData> {
    roles.iter().find(|r| r.client.is_none() && r.name == name)
}

/// `ClientModel.getRole(name)`.
pub fn client_role<'a>(roles: &'a [RoleData], client: &str, name: &str) -> Option<&'a RoleData> {
    roles
        .iter()
        .find(|r| r.client.as_deref() == Some(client) && r.name == name)
}

/// The members of `container` (realm roles, or one client's roles), ordered by name.
fn of_container<'a>(roles: &'a [RoleData], container: &Container) -> Vec<&'a RoleData> {
    roles.iter().filter(|r| container.holds(r)).collect()
}

/// `ModelToRepresentation.toBriefRepresentation(RoleModel)`.
pub fn brief(target: &Realm, r: &RoleData) -> String {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&r.id)),
        format!("\"name\":{}", json_string(&r.name)),
    ];
    if let Some(d) = &r.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    parts.push(format!("\"composite\":{}", !r.composites.is_empty()));
    parts.push(format!("\"clientRole\":{}", r.client.is_some()));
    parts.push(format!(
        "\"containerId\":{}",
        json_string(r.container_id(target))
    ));
    format!("{{{}}}", parts.join(","))
}

/// `RoleAdapter.getAttributes`: name to values, in stored order.
pub async fn attributes(role: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    let rows = store::backend()
        .select("role_attribute", &[("role_id", json!(role))])
        .await?;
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
    Ok(out)
}

/// `ModelToRepresentation.toRepresentation(RoleModel)`: the brief form plus the attributes.
pub async fn full(target: &Realm, r: &RoleData) -> Result<String, String> {
    let attrs = crate::stack::debug_boxed(|| attributes(&r.id)).await?;
    let items: Vec<String> = attrs
        .iter()
        .map(|(k, vs)| {
            let vs: Vec<String> = vs.iter().map(|v| json_string(v)).collect();
            format!("{}:[{}]", json_string(k), vs.join(","))
        })
        .collect();
    let b = brief(target, r);
    Ok(format!(
        "{},\"attributes\":{{{}}}}}",
        &b[..b.len() - 1],
        items.join(",")
    ))
}

/// `KeycloakModelUtils.searchFor` / `RoleModel.hasRole`: `role` is `of` or reachable through its composites.
pub fn reaches(roles: &[RoleData], of: &str, role: &str) -> bool {
    let mut seen = HashSet::new();
    let mut stack = vec![of.to_owned()];
    while let Some(id) = stack.pop() {
        if id == role {
            return true;
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(r) = by_id(roles, &id) {
            stack.extend(r.composites.iter().cloned());
        }
    }
    false
}

/// `RoleUtils.hasRole(Stream<RoleModel>, role)`: one of `mapped` reaches `role`.
pub fn any_reaches(roles: &[RoleData], mapped: &[String], role: &str) -> bool {
    mapped.iter().any(|m| reaches(roles, m, role))
}

/// SQL `LIKE` over an already lower-cased value, `%` and `_` as wildcards (no escape character).
pub fn like(value: &str, pattern: &str) -> bool {
    let v: Vec<char> = value.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    fn m(v: &[char], p: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some('%') => (0..=v.len()).any(|i| m(&v[i..], &p[1..])),
            Some('_') => !v.is_empty() && m(&v[1..], &p[1..]),
            Some(c) => v.first() == Some(c) && m(&v[1..], &p[1..]),
        }
    }
    m(&v, &p)
}

/// `PaginationUtils.paginateQuery`: a non-negative `first` skips (and brings a default `max`), a non-negative `max`
/// limits.
pub fn paginate<T>(items: Vec<T>, first: Option<i64>, max: Option<i64>) -> Vec<T> {
    let mut max = max;
    let skip = match first {
        Some(f) if f >= 0 => {
            if max.is_none_or(|m| m < 0) {
                max = Some(DEFAULT_MAX_RESULTS);
            }
            f as usize
        }
        _ => 0,
    };
    let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
    items.into_iter().skip(skip).take(take).collect()
}

/// A bound role body, or the answer for one that does not bind (`None`: no content or `null`).
pub fn bind_role(request: &Request) -> Result<Option<Json>, Response> {
    super::clients::bind(request, &ROLE_REP)
}

/// A bound `List<RoleRepresentation>` body (`None`: no content or `null`).
pub fn bind_roles(request: &Request) -> Result<Option<Vec<Json>>, Response> {
    match crate::json::bind_shape(&request.body, ROLE_LIST, "RoleRepresentation") {
        Ok(Json::Array(items)) => Ok(Some(items)),
        Ok(_) => Ok(None),
        Err((crate::json::BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

/// A member's text (`null` and absent are `None`).
pub fn text_of(members: &[(String, Json)], name: &str) -> Option<String> {
    match super::clients::member(members, name)?.value() {
        Value::String(s) => Some(s),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn bool_of(members: &[(String, Json)], name: &str) -> bool {
    match super::clients::member(members, name).map(Json::value) {
        Some(Value::Bool(b)) => b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        _ => false,
    }
}

/// `Map<String, List<String>>` member as (key, values): a repeated key keeps its first position and last value.
fn string_lists(members: &[(String, Json)], name: &str) -> Option<Vec<(String, Vec<String>)>> {
    let Json::Object(entries) = super::clients::member(members, name)? else {
        return None;
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (k, v) in entries {
        let values: Vec<String> = match v {
            Json::Array(items) => items
                .iter()
                .map(|i| match i.value() {
                    Value::String(s) => s,
                    Value::Null => "null".into(),
                    other => other.to_string(),
                })
                .collect(),
            _ => Vec::new(),
        };
        match out.iter_mut().find(|(x, _)| x == k) {
            Some((_, vs)) => *vs = values,
            None => out.push((k.clone(), values)),
        }
    }
    Some(out)
}

/// The event representation of a role body (`JsonSerialization` of the bound `RoleRepresentation`, the primitive
/// `composite` always written), with `id` set when given.
pub fn role_event_json(body: &Json, id: Option<&str>) -> String {
    let mut members: Vec<(String, Json)> = body.members().map(<[_]>::to_vec).unwrap_or_default();
    if let Some(id) = id {
        members.retain(|(k, _)| k != "id");
        members.insert(0, ("id".into(), Json::String(id.to_owned())));
    }
    if super::clients::member(&members, "composite").is_none() {
        members.push(("composite".into(), Json::Bool(false)));
    }
    super::clients::serialize(&Json::Object(members), ROLE, &|_, _, t| Some(t)).unwrap_or_default()
}

/// The event representation of a `List<RoleRepresentation>` body.
pub fn roles_event_json(items: &[Json]) -> String {
    let parts: Vec<String> = items.iter().map(|i| role_event_json(i, None)).collect();
    format!("[{}]", parts.join(","))
}

/// `ResourceType` of a role's events.
fn resource_type(r: &RoleData) -> &'static str {
    if r.client.is_some() {
        "CLIENT_ROLE"
    } else {
        "REALM_ROLE"
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Permissions (`RolePermissions`, the default checks)
// ---------------------------------------------------------------------------------------------------------------

/// A role container: the realm or one of its clients.
pub enum Container<'a> {
    Realm,
    Client(&'a Client),
}

impl Container<'_> {
    fn holds(&self, r: &RoleData) -> bool {
        match self {
            Container::Realm => r.client.is_none(),
            Container::Client(c) => r.client.as_deref() == Some(c.id.as_str()),
        }
    }
}

/// `RolePermissions.canView(container)`: a client container through `ClientPermissions.canView(client)`.
fn can_view_container(p: &Permissions, c: &Container) -> bool {
    p.roles();
    match c {
        Container::Realm => p.can_view_realm(),
        Container::Client(c) => p.can_view_client(&c.id),
    }
}

/// `RolePermissions.canList(container)`: a client container through `ClientPermissions.canList(client)`.
fn can_list_container(p: &Permissions, c: &Container) -> bool {
    p.roles();
    can_view_container(p, c)
        || match c {
            Container::Realm => p.can_list_realm_roles(),
            Container::Client(_) => p.has_admin_role(&["query-clients"]),
        }
}

/// `RolePermissions.canManage(container)`: a client container through `ClientPermissions.canConfigure(client)`.
fn can_manage_container(p: &Permissions, c: &Container) -> bool {
    p.roles();
    match c {
        Container::Realm => p.can_manage_realm(),
        Container::Client(c) => p.can_configure_client(&c.id),
    }
}

/// `RolePermissions.canView(role)`.
pub fn can_view(p: &Permissions, r: &RoleData) -> bool {
    p.roles();
    match &r.client {
        Some(c) => p.can_view_client(c),
        None => p.can_view_realm(),
    }
}

/// `RolePermissions.canManage(role)`: a client role through `ClientPermissions.canConfigure(client)`.
pub fn can_manage(p: &Permissions, r: &RoleData) -> bool {
    p.roles();
    match &r.client {
        Some(c) => p.can_configure_client(c),
        None => p.can_manage_realm(),
    }
}

/// `AdminRoles.ALL_ROLES`.
const ADMIN_ROLES: [&str; 21] = [
    "create-realm",
    "admin",
    "realm-admin",
    "create-client",
    "manage-realm",
    "manage-users",
    "manage-clients",
    "manage-events",
    "manage-identity-providers",
    "manage-authorization",
    "view-realm",
    "view-users",
    "view-clients",
    "view-events",
    "view-identity-providers",
    "view-authorization",
    "query-realms",
    "query-users",
    "query-clients",
    "query-groups",
    "impersonation",
];

/// `RolePermissions.checkAdminRoles`: an admin role may be granted only by an admin holding it, or the equivalent
/// permission on the realm being managed.
fn check_admin_roles(auth: &AdminAuth, p: &Permissions, target: &Realm, r: &RoleData) -> bool {
    if !ADMIN_ROLES.contains(&r.name.as_str()) {
        return true;
    }
    if admin_holds(auth, target, r) {
        return true;
    }
    let management = target.client_by_client_id("realm-management");
    if let (Some(c), Some(m)) = (r.client.as_deref(), management)
        && c == m.id
    {
        return match r.name.as_str() {
            "manage-clients" | "create-client" => p.can_manage_clients(),
            "view-clients" => p.can_view_clients(),
            "query-realms" | "query-clients" | "query-users" | "query-groups" => true,
            "manage-authorization" => p.can_manage_authorization(),
            "view-authorization" => p.can_view_authorization(),
            "manage-events" => p.can_manage_events(),
            "view-events" => p.can_view_events(),
            "manage-users" => p.can_manage_users(),
            "view-users" => p.can_view_users(),
            "manage-identity-providers" => p.can_manage_identity_providers(),
            "view-identity-providers" => p.can_view_identity_providers(),
            "manage-realm" => p.can_manage_realm(),
            "view-realm" => p.can_view_realm(),
            "impersonation" => p.can_impersonate(),
            "realm-admin" => auth.is_master() && auth.identity.has_realm_role("admin"),
            _ => false,
        };
    }
    match r.client.as_deref() {
        None => target.name != crate::realm::seed::ADMIN_REALM,
        Some(c) => {
            !(target.name == crate::realm::seed::ADMIN_REALM
                && target
                    .client_by_id(c)
                    .is_some_and(|c| c.client_id.ends_with("-realm")))
        }
    }
}

/// `root.admin().hasRole(role)`: the admin user holds `r` (a role of the realm the admin authenticated in).
fn admin_holds(auth: &AdminAuth, target: &Realm, r: &RoleData) -> bool {
    if auth.realm.id != target.id {
        return false;
    }
    match &r.client {
        None => auth.identity.has_realm_role(&r.name),
        Some(c) => target.client_by_id(c).is_some_and(|c| {
            auth.identity
                .has_one_client_role(&c.client_id, &[r.name.as_str()])
        }),
    }
}

/// `RolePermissionsV2.isRealmAdminRole`: one of `AdminRoles.ALL_ROLES` of the master realm, of the realm's admin
/// client, or of a master realm `*-realm` client.
fn is_realm_admin_role(target: &Realm, r: &RoleData) -> bool {
    let master = target.name == crate::realm::seed::ADMIN_REALM;
    let management = if master {
        "master-realm"
    } else {
        "realm-management"
    };
    let admin_container = match r.client.as_deref() {
        None => master,
        Some(c) => target.client_by_id(c).is_some_and(|c| {
            c.client_id == management || (master && c.client_id.ends_with("-realm"))
        }),
    };
    admin_container && ADMIN_ROLES.contains(&r.name.as_str())
}

/// `RolePermissionsV2.isRealmAdmin`: the admin holds the master realm's `admin` role or the realm's `realm-admin`.
fn is_realm_admin(auth: &AdminAuth, target: &Realm) -> bool {
    if auth.is_master() && auth.identity.has_realm_role("admin") {
        return true;
    }
    if auth.realm.id != target.id {
        return false;
    }
    let realm_admin = target
        .client_by_client_id("realm-management")
        .and_then(|c| {
            target
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(c.id.as_str()) && r.name == "realm-admin")
        });
    match (realm_admin, auth.fgap.as_ref()) {
        (Some(role), Some(f)) => f.subject.effective_roles.contains(&role.id),
        (Some(_), None) => auth
            .identity
            .has_one_client_role("realm-management", &["realm-admin"]),
        (None, _) => false,
    }
}

/// `RolePermissions.canMapRole`; with v2, `RolePermissionsV2.canMapRole`.
pub fn can_map_role(auth: &AdminAuth, target: &Realm, r: &RoleData) -> bool {
    let p = auth.on(target);
    if !crate::authz::admin_permissions::v2_enabled() {
        if p.has_admin_role(&["manage-users"]) {
            return check_admin_roles(auth, &p, target, r);
        }
        // v1: past `isAdminSameRealm`, the client's map-roles permission, then the role's map-role permission.
        if !crate::authz::admin_permissions_v1::enabled() || !p.admin_same_realm() {
            return false;
        }
        if let Some(c) = &r.client
            && p.can_map_client_roles(c)
        {
            return true;
        }
        return p.v1_role(&r.id, "map-role.permission.", "map-role")
            && check_admin_roles(auth, &p, target, r);
    }
    if is_realm_admin_role(target, r) {
        if super::users::admin_permissions_enabled(target) {
            return is_realm_admin(auth, target);
        }
        return p.has_admin_role(&["manage-users"]) && check_admin_roles(auth, &p, target, r);
    }
    if p.has_admin_role(&["manage-users"]) {
        return true;
    }
    if let Some(c) = &r.client
        && p.can_map_client_roles(c)
    {
        return true;
    }
    p.can_on_role(&r.id, "map-role")
}

/// `RolePermissions.canManageDefault(role)`.
fn can_manage_default(p: &Permissions, r: &RoleData) -> bool {
    p.roles();
    if r.client.is_some() {
        p.has_admin_role(&["manage-clients"])
    } else {
        p.has_admin_role(&["manage-realm"])
    }
}

/// `RolePermissions.canMapComposite`; with v2, `RolePermissionsV2.canMapComposite`.
fn can_map_composite(auth: &AdminAuth, target: &Realm, r: &RoleData) -> bool {
    let p = auth.on(target);
    if !crate::authz::admin_permissions::v2_enabled() {
        if can_manage_default(&p, r) {
            return check_admin_roles(auth, &p, target, r);
        }
        // v1: past `isAdminSameRealm`, the client's map-roles-composite permission, then the role's
        // map-role-composite permission.
        if !crate::authz::admin_permissions_v1::enabled() || !p.admin_same_realm() {
            return false;
        }
        if let Some(c) = &r.client
            && p.can_map_client_composite_roles(c)
        {
            return true;
        }
        return p.v1_role(
            &r.id,
            "map-role-composite.permission.",
            "map-role-composite",
        ) && check_admin_roles(auth, &p, target, r);
    }
    if is_realm_admin_role(target, r) {
        if super::users::admin_permissions_enabled(target) {
            return is_realm_admin(auth, target);
        }
        return can_manage_default(&p, r) && check_admin_roles(auth, &p, target, r);
    }
    if can_manage_default(&p, r) {
        return check_admin_roles(auth, &p, target, r);
    }
    match &r.client {
        Some(c) => {
            if p.has_admin_role(&["manage-clients"]) || p.can_map_client_composite_roles(c) {
                return true;
            }
        }
        None => {
            if p.has_admin_role(&["manage-realm"]) {
                return true;
            }
        }
    }
    p.can_on_role(&r.id, "map-role-composite")
}

/// `RolePermissions.canMapClientScope(role)` (fine-grained admin permissions v1 or none): `manage-clients`, else for
/// an admin of the realm the client's map-roles-client-scope permission or the role's map-role-client-scope
/// permission. `ScopeMappedResource` filters its available listings with it.
pub fn can_map_client_scope_v1(p: &Permissions, r: &RoleData) -> bool {
    p.roles();
    if p.has_admin_role(&["manage-clients"]) {
        return true;
    }
    if !crate::authz::admin_permissions_v1::enabled() || !p.admin_same_realm() {
        return false;
    }
    if let Some(c) = &r.client
        && p.can_map_client_scope_roles(c)
    {
        return true;
    }
    p.v1_role(
        &r.id,
        "map-role-client-scope.permission.",
        "map-role-client-scope",
    )
}

// ---------------------------------------------------------------------------------------------------------------
// RoleContainerResource
// ---------------------------------------------------------------------------------------------------------------

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// A path some method serves with another method: 404 for the methods JAX-RS knows a resource for, 405 otherwise.
fn mismatch(target: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        error(Some(target), 404, NOT_FOUND)
    } else {
        error(Some(target), 405, METHOD_NOT_ALLOWED)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `management/permissions` (fine-grained admin permissions v1), shared with groups
// ---------------------------------------------------------------------------------------------------------------

/// `ManagementPermissionReference`, properties in declaration order.
pub static MANAGEMENT_PERMISSION_REFERENCE: Class = Class {
    name: "ManagementPermissionReference",
    properties: &[
        ("enabled", Shape::Bool),
        ("resource", Shape::Str),
        ("scopePermissions", Shape::Map(&STRINGS)),
    ],
};

/// A `management/permissions` request after JAX-RS bound its body: a GET, or a PUT with the reference's `enabled`
/// (`None`: a null body, whose `ref.isEnabled()` is a `NullPointerException`).
pub enum ManagementRequest {
    Get,
    Put(Option<bool>),
}

/// The body of a `management/permissions` request, bound before the method runs.
pub fn bind_management(request: &Request, method: &str) -> Result<ManagementRequest, Response> {
    if method != "PUT" {
        return Ok(ManagementRequest::Get);
    }
    match super::clients::bind(request, &MANAGEMENT_PERMISSION_REFERENCE)? {
        Some(Json::Object(members)) => {
            Ok(ManagementRequest::Put(Some(bool_of(&members, "enabled"))))
        }
        _ => Ok(ManagementRequest::Put(None)),
    }
}

/// `ProfileHelper.requireFeature(ADMIN_FINE_GRAINED_AUTHZ)`: 501 (logged as an uncaught server error) when v1 is off.
pub fn require_management_feature(target: &Realm) -> Result<(), Response> {
    use crate::authz::admin_permissions_v1 as v1;
    if v1::enabled() {
        return Ok(());
    }
    super::log_uncaught(super::FEATURE_NOT_ENABLED_EXCEPTION);
    Err(error(Some(target), 501, v1::FEATURE_NOT_ENABLED).reason("Not Implemented"))
}

/// `getManagementPermissions` / `setManagementPermissionsEnabled` once the feature and the access checks passed.
pub async fn management_answer(
    target: &Realm,
    object: crate::authz::admin_permissions_v1::Object<'_>,
    req: ManagementRequest,
) -> Response {
    use crate::authz::admin_permissions_v1 as v1;
    let result = match req {
        ManagementRequest::Get => crate::stack::debug_boxed(|| v1::get(target, object)).await,
        ManagementRequest::Put(Some(enabled)) => {
            crate::stack::debug_boxed(|| v1::set(target, object, enabled)).await
        }
        ManagementRequest::Put(None) => {
            super::log_uncaught("java.lang.NullPointerException");
            return error(None, 500, SERVER_ERROR);
        }
    };
    let (body, writes) = match result {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    if !writes.is_empty()
        && let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, None)).await
    {
        return r;
    }
    entity(Some(target), body)
}

/// `RealmAdminResource.getUserMgmtPermissions` / `setUsersManagementPermissionsEnabled` (`users-management-permissions`,
/// `rest` the path below it): the body bound, the feature required, then `requireViewRealm` / `requireManageRealm`
/// and the `UserPermissions` setup's reference.
pub async fn users_management_permissions(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rest: &str,
) -> Response {
    let method = if request.method == "HEAD" {
        "GET"
    } else {
        request.method.as_str()
    };
    if !rest.is_empty() || !matches!(method, "GET" | "PUT") {
        return mismatch(target, method);
    }
    let req = match bind_management(request, method) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = require_management_feature(target) {
        return r;
    }
    let p = auth.on(target);
    let allowed = match req {
        ManagementRequest::Get => p.can_view_realm(),
        ManagementRequest::Put(_) => p.can_manage_realm(),
    };
    if let Err(r) = p.require(allowed) {
        return r;
    }
    crate::stack::debug_boxed(|| {
        management_answer(
            target,
            crate::authz::admin_permissions_v1::Object::Users,
            req,
        )
    })
    .await
}

/// Everything under a role container (`roles`, `clients/{id}/roles`); `segs` are the decoded segments after it.
pub async fn container(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    c: Container<'_>,
    segs: &[&str],
    method: &str,
) -> Response {
    // The locators (`RealmAdminResource.getRoleContainerResource`, `ClientResource.getRoleContainerResource`) pass
    // `session.getContext().getUri()` on: a realm `frontendUrl` that does not build is a 500 for every method and
    // sub-path (oracle).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    let p = auth.on(target);
    match (segs, method) {
        ([], "GET") => crate::stack::debug_boxed(|| list(request, &p, target, &c)).await,
        ([], "POST") => crate::stack::debug_boxed(|| create(request, auth, target, &c)).await,
        ([], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        ([name, tail @ ..], _) => {
            let client = match c {
                Container::Realm => None,
                Container::Client(cl) => Some(cl.id.as_str()),
            };
            let found = match crate::stack::debug_boxed(|| named(target, client, name)).await {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            let find = || found.as_ref();
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    match crate::stack::debug_boxed(|| full(target, role)).await {
                        Ok(j) => entity(Some(target), j),
                        Err(e) => server_error(&e),
                    }
                }
                ([], "PUT") => {
                    let body = match bind_role(request) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = p.require(can_manage_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    let Some(body) = body else { return null_role() };
                    crate::stack::debug_boxed(|| update(request, auth, target, role, &body)).await
                }
                ([], "DELETE") => {
                    if let Err(r) = p.require(can_manage_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    if target.column_str("default_role") == Some(role.id.as_str()) {
                        return error_message_in(
                            Some(target),
                            400,
                            &format!("{name} is default role of the realm and cannot be removed."),
                        );
                    }
                    let rep = format!(
                        "{{\"id\":{},\"name\":{},\"composite\":false}}",
                        json_string(&role.id),
                        json_string(&role.name)
                    );
                    let ev = event(
                        request,
                        auth,
                        target,
                        resource_type(role),
                        Operation::Delete,
                        &relative_path(request, target),
                    )
                    .representation(rep);
                    // `UserStorageManager.preRemove(realm, role)`.
                    crate::users::pre_remove(&target.id, crate::users::Removal::Role);
                    let mut writes = removal_writes(role);
                    match crate::authz::stored::object_removal_writes(
                        target,
                        &[crate::authz::stored::Removed::Role(&role.id)],
                    )
                    .await
                    {
                        Ok(w) => writes.extend(w),
                        Err(e) => return server_error(&e),
                    }
                    if let Err(r) =
                        crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await
                    {
                        return r;
                    }
                    super::no_content_with(request, Some(target), true)
                }
                ([], _) => mismatch(target, method),
                (["composites"], "POST") => {
                    let body = match bind_roles(request) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = p.require(can_manage_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| add_composites(request, auth, target, role, body))
                        .await
                }
                (["composites"], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| composites_json(target, role, |_| true)).await
                }
                (["composites"], "DELETE") => {
                    let body = match bind_roles(request) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = p.require(can_manage_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| {
                        delete_composites(request, auth, target, role, body)
                    })
                    .await
                }
                (["composites"], _) => mismatch(target, method),
                (["composites", "realm"], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| {
                        composites_json(target, role, |r| r.client.is_none())
                    })
                    .await
                }
                (["composites", "clients", client], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    if target.client_by_id(client).is_none() {
                        return not_found(target, "Could not find client");
                    }
                    crate::stack::debug_boxed(|| {
                        composites_json(target, role, |r| r.client.as_deref() == Some(*client))
                    })
                    .await
                }
                (["composites", "realm"] | ["composites", "clients", _], _) => {
                    mismatch(target, method)
                }
                (["users"], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    if let Err(r) = p.require(p.can_query_users()) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| users_in_role(request, auth, target, role)).await
                }
                (["groups"], "GET") => {
                    if let Err(r) = p.require(can_view_container(&p, &c)) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| groups_in_role(request, target, role)).await
                }
                (["users" | "groups"], _) => mismatch(target, method),
                (["management", "permissions"], "GET" | "PUT") => {
                    let req = match bind_management(request, method) {
                        Ok(r) => r,
                        Err(r) => return r,
                    };
                    if let Err(r) = require_management_feature(target) {
                        return r;
                    }
                    let allowed = match req {
                        ManagementRequest::Get => can_view_container(&p, &c),
                        ManagementRequest::Put(_) => can_manage_container(&p, &c),
                    };
                    if let Err(r) = p.require(allowed) {
                        return r;
                    }
                    let Some(role) = find() else {
                        return not_found(target, "Could not find role");
                    };
                    crate::stack::debug_boxed(|| {
                        management_answer(
                            target,
                            crate::authz::admin_permissions_v1::Object::Role(&role.id),
                            req,
                        )
                    })
                    .await
                }
                (["management", "permissions"], _) => mismatch(target, method),
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// `GET roles`: everything, a name/description search, or a page.
async fn list(
    request: &Request,
    p: &Permissions<'_>,
    target: &Realm,
    c: &Container<'_>,
) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    if let Err(r) = p.require(can_list_container(p, c)) {
        return r;
    }
    // A client's roles by `CLIENT` (indexed); the realm's roles still from the realm's every role (`REALM_ID` has no
    // index in Keycloak's schema, and the answer lists or searches them all anyway).
    let roles = match c {
        Container::Client(client) => {
            crate::stack::debug_boxed(|| of_client(target, &client.id)).await
        }
        Container::Realm => crate::stack::debug_boxed(|| load(target)).await,
    };
    let roles = match roles {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    // `getRealmRoles` / `getClientRoles` / `searchFor...Roles`: `order by role.name` in the database collation; the
    // unpaged list comes from the role cache's `HashSet`, so any order is the oracle's there.
    let mut members = of_container(&roles, c);
    if let Err(e) = crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut members, |r| r.name.as_str())
    })
    .await
    {
        return server_error(&e);
    }
    let search = super::realms::query_param(request, "search").unwrap_or_default();
    let selected: Vec<&RoleData> = if !search.trim().is_empty() {
        let pattern = format!("%{}%", search.trim().to_lowercase());
        let found = members
            .into_iter()
            .filter(|r| {
                like(&r.name.to_lowercase(), &pattern)
                    || r.description
                        .as_ref()
                        .is_some_and(|d| like(&d.to_lowercase(), &pattern))
            })
            .collect();
        paginate(found, first, max)
    } else if let (Some(_), Some(_)) = (first, max) {
        paginate(members, first, max)
    } else {
        members
    };
    // `@DefaultValue("true") boolean`: `Boolean.valueOf`.
    let brief_rep = bool_param(request, "briefRepresentation").unwrap_or(true)
        || super::realms::query_param(request, "briefRepresentation").is_some_and(|v| v.is_empty());
    let mut items = Vec::with_capacity(selected.len());
    for r in selected {
        if brief_rep {
            items.push(brief(target, r));
        } else {
            match crate::stack::debug_boxed(|| full(target, r)).await {
                Ok(j) => items.push(j),
                Err(e) => return server_error(&e),
            }
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// Brief representations of the composites of `role` that pass `keep`.
async fn composites_json(
    target: &Realm,
    role: &RoleData,
    keep: impl Fn(&RoleData) -> bool,
) -> Response {
    let children = match crate::stack::debug_boxed(|| with_ids(target, &role.composites)).await {
        Ok(c) => c,
        Err(e) => return server_error(&e),
    };
    let mut children: Vec<&RoleData> = children.iter().filter(|r| keep(r)).collect();
    children.sort_by(|a, b| java_cmp(&a.name, &b.name));
    let items: Vec<String> = children.iter().map(|r| brief(target, r)).collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// The row of a new role (`JpaRealmProvider.addRealmRole` / `addClientRole`).
fn role_insert(
    target: &Realm,
    id: &str,
    name: &str,
    description: Option<&str>,
    client: Option<&str>,
) -> Write {
    Write::Insert {
        table: "keycloak_role",
        values: vec![
            ("id", json!(id)),
            (
                "client_realm_constraint",
                json!(client.unwrap_or(&target.id)),
            ),
            ("client_role", json!(client.is_some())),
            ("description", description.map_or(Value::Null, |d| json!(d))),
            ("name", json!(name)),
            ("realm_id", json!(target.id)),
            ("client", client.map_or(Value::Null, |c| json!(c))),
            ("realm", Value::Null),
        ],
    }
}

fn attribute_insert(role: &str, name: &str, value: &str) -> Write {
    Write::Insert {
        table: "role_attribute",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("role_id", json!(role)),
            ("name", json!(name)),
            ("value", json!(value)),
        ],
    }
}

fn composite_insert(parent: &str, child: &str) -> Write {
    Write::Insert {
        table: "composite_role",
        values: vec![("composite", json!(parent)), ("child_role", json!(child))],
    }
}

fn conflict(target: &Realm, name: &str) -> Response {
    error_message_in(
        Some(target),
        409,
        &format!("Role with name {name} already exists"),
    )
}

/// `rep.getName()` of a JSON `null` role (`createRole`, `updateRole`).
fn null_role() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.idm.RoleRepresentation.getName()",
        "rep",
    )
}

/// `POST roles`: `RoleContainerResource.createRole`.
async fn create(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    c: &Container<'_>,
) -> Response {
    let body = match bind_role(request) {
        Ok(Some(b)) => b,
        Ok(None) => return null_role(),
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(can_manage_container(&p, c)) {
        return r;
    }
    let members = body.members().unwrap_or_default();
    let Some(name) = text_of(members, "name") else {
        return error(Some(target), 400, r#"{"error":"role has no name"}"#);
    };
    let client = match c {
        Container::Realm => None,
        Container::Client(cl) => Some(cl.id.as_str()),
    };
    let duplicate = match crate::stack::debug_boxed(|| named(target, client, &name)).await {
        Ok(r) => r.is_some(),
        Err(e) => return server_error(&e),
    };
    if duplicate {
        return conflict(target, &name);
    }
    let id = crate::crypto::uuid_v4();
    let description = text_of(members, "description");
    let mut writes = vec![role_insert(
        target,
        &id,
        &name,
        description.as_deref(),
        client,
    )];
    if let Some(attrs) = string_lists(members, "attributes") {
        for (k, vs) in attrs {
            for v in vs {
                writes.push(attribute_insert(&id, &k, &v));
            }
        }
    }
    let new_role = RoleData {
        id: id.clone(),
        name: name.clone(),
        description: description.clone(),
        client: client.map(str::to_owned),
        composites: Vec::new(),
    };
    // Nested composites (KEYCLOAK-12754).
    if bool_of(members, "composite")
        && let Some(Json::Object(comp)) = super::clients::member(members, "composites")
    {
        let mut children: Vec<String> = Vec::new();
        if let Some(Json::Array(names)) = super::clients::member(comp, "realm") {
            let mut found: Vec<RoleData> = Vec::new();
            for n in names {
                let Some(n) = json_text(n) else { continue };
                let stored = match crate::stack::debug_boxed(|| named(target, None, &n)).await {
                    Ok(r) => r,
                    Err(e) => return server_error(&e),
                };
                let Some(r) =
                    stored.or_else(|| (n == name && client.is_none()).then(|| new_role.clone()))
                else {
                    return error_message_in(
                        Some(target),
                        404,
                        &format!("Realm Role with name {n} does not exist"),
                    );
                };
                if !found.iter().any(|f| f.id == r.id) {
                    found.push(r);
                }
            }
            for r in &found {
                if !can_map_composite(auth, target, r) {
                    return error(Some(target), 403, super::FORBIDDEN);
                }
                if !children.contains(&r.id) {
                    children.push(r.id.clone());
                }
            }
        }
        if let Some(Json::Object(by_client)) = super::clients::member(comp, "client") {
            for (client_id, names) in by_client {
                let Some(cl) = target.client_by_client_id(client_id) else {
                    continue;
                };
                let mut found: Vec<RoleData> = Vec::new();
                if let Json::Array(names) = names {
                    for n in names {
                        let Some(n) = json_text(n) else { continue };
                        let stored =
                            match crate::stack::debug_boxed(|| named(target, Some(&cl.id), &n))
                                .await
                            {
                                Ok(r) => r,
                                Err(e) => return server_error(&e),
                            };
                        let Some(r) = stored else {
                            return error_message_in(
                                Some(target),
                                404,
                                &format!("Client Role with name {n} does not exist"),
                            );
                        };
                        if !found.iter().any(|f| f.id == r.id) {
                            found.push(r);
                        }
                    }
                }
                for r in &found {
                    if !can_map_composite(auth, target, r) {
                        return error(Some(target), 403, super::FORBIDDEN);
                    }
                    if !children.contains(&r.id) {
                        children.push(r.id.clone());
                    }
                }
            }
        }
        for child in children {
            writes.push(composite_insert(&id, &child));
        }
    }
    let path = format!("{}/{}", relative_path(request, target), name);
    let ev = event(
        request,
        auth,
        target,
        resource_type(&new_role),
        Operation::Create,
        &path,
    )
    .representation(role_event_json(&body, Some(&id)));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    let location = super::location::below(request, &encode_path_segment_as_is(&name));
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

fn json_text(v: &Json) -> Option<String> {
    match v.value() {
        Value::String(s) => Some(s),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// `Encode.encodePathSegmentAsIs`: RESTEasy's path segment encoding, which leaves `%XX` escapes as they are.
pub fn encode_path_segment_as_is(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            out.push_str(&s[i..i + 3]);
            i += 3;
            continue;
        }
        if c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
        i += 1;
    }
    out
}

/// `RoleResource.updateRole`: name (a duplicate is a conflict), description, and the attributes when given.
async fn update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    role: &RoleData,
    body: &Json,
) -> Response {
    let members = body.members().unwrap_or_default();
    let name = text_of(members, "name");
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    if name.as_deref() != Some(role.name.as_str()) {
        if let Some(n) = &name {
            let taken = match crate::stack::debug_boxed(|| named(target, role.client.as_deref(), n))
                .await
            {
                Ok(r) => r.is_some(),
                Err(e) => return server_error(&e),
            };
            if taken {
                // The unique key (`NAME`, `CLIENT_REALM_CONSTRAINT`) fails at the commit's flush, outside the
                // `ModelDuplicateException` catch: `KeycloakErrorHandler`'s generic duplicate answer.
                crate::stack::debug_boxed(|| {
                    crate::storage::h2::flush_violation(
                        crate::storage::h2::statements::ROLE_UPDATE,
                        vec![("id", serde_json::json!(role.id))],
                        vec![("name", serde_json::json!(n))],
                    )
                })
                .await;
                return error(
                    Some(target),
                    409,
                    r#"{"error":"conflict","error_description":"Duplicate resource error"}"#,
                );
            }
        }
        set.push(("name", name.clone().map_or(Value::Null, Value::String)));
    }
    set.push((
        "description",
        text_of(members, "description").map_or(Value::Null, Value::String),
    ));
    let mut writes = vec![Write::Update {
        table: "keycloak_role",
        key: vec![("id", json!(role.id))],
        set,
    }];
    if name.as_deref() != Some(role.name.as_str()) {
        // A missing name is `role.setName(null)`, whose cache invalidation (`RoleUpdatedEvent`) throws: a 500, and the
        // role is kept.
        let Some(n) = &name else {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.services.error.KeycloakErrorHandler",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: "Uncaught server error: java.lang.NullPointerException",
            });
            return error(Some(target), 500, SERVER_ERROR);
        };
        // `RoleNameChangeEvent` → `RoleConfigPropertyByRoleNameSynchronizer`.
        let client_id = role.client.as_deref().map(|c| {
            target
                .clients
                .iter()
                .find(|x| x.id == c)
                .map_or(c, |x| x.client_id.as_str())
        });
        writes.extend(crate::mappersync::role_renamed(
            crate::mappersync::Vendor::current(),
            &target.name,
            &target.idp_mappers,
            client_id,
            &role.name,
            n,
        ));
    }
    if let Some(attrs) = string_lists(members, "attributes") {
        let current = match crate::stack::debug_boxed(|| attributes(&role.id)).await {
            Ok(a) => a,
            Err(e) => return server_error(&e),
        };
        for (k, vs) in &attrs {
            writes.push(Write::Delete {
                table: "role_attribute",
                key: vec![("role_id", json!(role.id)), ("name", json!(k))],
            });
            for v in vs {
                writes.push(attribute_insert(&role.id, k, v));
            }
        }
        for (k, _) in current
            .iter()
            .filter(|(k, _)| !attrs.iter().any(|(a, _)| a == k))
        {
            writes.push(Write::Delete {
                table: "role_attribute",
                key: vec![("role_id", json!(role.id)), ("name", json!(k))],
            });
        }
    }
    let ev = event(
        request,
        auth,
        target,
        resource_type(role),
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(role_event_json(body, None));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `JpaRealmProvider.removeRole` with the `preRemove` listeners: mappings to users (local and federated), groups,
/// client scope mappings of clients and client scopes, composites either way, attributes, the role.
pub fn removal_writes(role: &RoleData) -> Vec<Write> {
    let by = |table: &'static str, column: &'static str| Write::Delete {
        table,
        key: vec![(column, json!(role.id))],
    };
    vec![
        by("user_role_mapping", "role_id"),
        by("fed_user_role_mapping", "role_id"),
        by("group_role_mapping", "role_id"),
        by("scope_mapping", "role_id"),
        by("composite_role", "child_role"),
        by("composite_role", "composite"),
        by("client_scope_role_mapping", "role_id"),
        by("role_attribute", "role_id"),
        by("keycloak_role", "id"),
    ]
}

/// `RoleResource.addComposites`.
async fn add_composites(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    role: &RoleData,
    body: Option<Vec<Json>>,
) -> Response {
    let Some(items) = body else {
        return super::uncaught_null(None, "java.util.List.iterator()", "roles");
    };
    let mut writes = Vec::new();
    let mut added: Vec<String> = role.composites.clone();
    for item in &items {
        let members = item.members().unwrap_or_default();
        let Some(id) = text_of(members, "id") else {
            return not_found(target, "Could not find composite role");
        };
        let child = match crate::stack::debug_boxed(|| with_id(target, &id)).await {
            Ok(r) => r,
            Err(e) => return server_error(&e),
        };
        let Some(child) = child else {
            return not_found(target, "Could not find composite role");
        };
        if !can_map_composite(auth, target, &child) {
            return error(Some(target), 403, super::FORBIDDEN);
        }
        if !added.contains(&child.id) {
            added.push(child.id.clone());
            writes.push(composite_insert(&role.id, &child.id));
        }
    }
    let ev = event(
        request,
        auth,
        target,
        resource_type(role),
        Operation::Create,
        &relative_path(request, target),
    )
    .representation(roles_event_json(&items));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `RoleResource.deleteComposites`.
async fn delete_composites(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    role: &RoleData,
    body: Option<Vec<Json>>,
) -> Response {
    let Some(items) = body else {
        return super::uncaught_null(None, "java.util.List.iterator()", "roles");
    };
    let mut writes = Vec::new();
    for item in &items {
        let members = item.members().unwrap_or_default();
        let child = match text_of(members, "id") {
            Some(id) => match crate::stack::debug_boxed(|| with_id(target, &id)).await {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            },
            None => None,
        };
        let Some(child) = child else {
            return not_found(target, "Could not find composite role");
        };
        writes.push(Write::Delete {
            table: "composite_role",
            key: vec![
                ("composite", json!(role.id)),
                ("child_role", json!(child.id)),
            ],
        });
    }
    let ev = event(
        request,
        auth,
        target,
        resource_type(role),
        Operation::Delete,
        &relative_path(request, target),
    )
    .representation(roles_event_json(&items));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `GET roles/{name}/users`: the users mapped to the role directly, ordered by username.
async fn users_in_role(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    role: &RoleData,
) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let first = first.unwrap_or(0);
    let max = max.unwrap_or(DEFAULT_MAX_RESULTS);
    let brief_rep = bool_param(request, "briefRepresentation").unwrap_or(false);
    let rows = match store::backend()
        .select("user_role_mapping", &[("role_id", json!(role.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let mut users = Vec::new();
    for m in rows.iter() {
        // The local storage's members, unvalidated: `importValidation` runs over the page (`members_json`).
        match crate::stack::debug_boxed(|| crate::users::stored_in(&target.id, m.str("user_id")))
            .await
        {
            Ok(Some(u)) => users.push(u),
            Ok(_) => {}
            Err(e) => return server_error(&e),
        }
    }
    // `ORDER BY username` (`JpaUserProvider.java:776`), in the store's collation.
    if let Err(e) = crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut users, |u| u.username.as_str())
    })
    .await
    {
        return server_error(&e);
    }
    // `UserStorageManager.getRoleMembersStream`: the local members, then each `ldap` component's mappers'.
    match crate::stack::debug_boxed(|| crate::ldap::mapper_members(target, &role.name, None, true))
        .await
    {
        Ok(more) => users.extend(more),
        Err(e) => return server_error(&e),
    }
    // Then the federated storage's (`JpaUserFederatedStorageProvider.getRoleMembersStream`): users of a storage
    // provider mapped through `fed_user_role_mapping`, each loaded by its `f:` id (a provider that no longer
    // answers drops the member, as `importValidation` does).
    let fed = match store::backend()
        .select("fed_user_role_mapping", &[("role_id", json!(role.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    for m in fed.iter() {
        // `UserStorageManager.getUserById` for the `f:` id (through `users`, as every by-id caller).
        let id = m.str("user_id");
        if !id.starts_with("f:") {
            continue;
        }
        match crate::stack::debug_boxed(|| crate::users::by_id(id)).await {
            Ok(Some(u)) => users.push(u),
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
    }
    let p = auth.on(target);
    // `getRoleMembersStream`: the users query's partial evaluation predicates.
    if let Some(f) = p.users_filter() {
        users.retain(|u| {
            let groups: Vec<String> = u.groups.iter().map(|g| g.id.clone()).collect();
            f.allows(&u.id, &groups)
        });
    }
    let users = paginate(users, Some(first), Some(max));
    let items = match crate::stack::debug_boxed(|| {
        super::users::members_json(target, &p, &users, brief_rep)
    })
    .await
    {
        Ok(items) => items,
        Err(e) => return super::users::server_error(&e),
    };
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET roles/{name}/groups`: the groups mapped to the role, a page of them in stored order, sorted by name.
async fn groups_in_role(request: &Request, target: &Realm, role: &RoleData) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let first = first.unwrap_or(0);
    let max = max.unwrap_or(DEFAULT_MAX_RESULTS);
    let brief_rep = bool_param(request, "briefRepresentation").unwrap_or(true);
    let rows = match store::backend()
        .select("group_role_mapping", &[("role_id", json!(role.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let ids: Vec<String> = rows.iter().map(|m| m.str("group_id").to_owned()).collect();
    let mut groups = Vec::new();
    for id in paginate(ids, Some(first), Some(max)) {
        match crate::stack::debug_boxed(|| super::groups::load_group(target, &id)).await {
            Ok(Some(g)) => groups.push(g),
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
    }
    groups.sort_by(|a, b| java_cmp(&a.name, &b.name));
    let mut items = Vec::new();
    for g in &groups {
        match crate::stack::debug_boxed(|| super::groups::representation(target, g, !brief_rep))
            .await
        {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

// ---------------------------------------------------------------------------------------------------------------
// RoleByIdResource
// ---------------------------------------------------------------------------------------------------------------

/// Everything under `roles-by-id`.
pub async fn by_id_resource(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rest: &str,
) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    let [id, tail @ ..] = segs.as_slice() else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let role = match crate::stack::debug_boxed(|| with_id(target, id)).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let role = role.as_ref();
    let missing = || not_found(target, "Could not find role with id");
    match (tail, method) {
        ([], "GET") => {
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_view(&p, role)) {
                return r;
            }
            match crate::stack::debug_boxed(|| full(target, role)).await {
                Ok(j) => entity(Some(target), j),
                Err(e) => server_error(&e),
            }
        }
        ([], "DELETE") => {
            if let Some(d) = target.rows.default_role.as_ref()
                && d.id == *id
            {
                return error_message_in(
                    Some(target),
                    400,
                    &format!(
                        "{} is default role of the realm and cannot be removed.",
                        d.name
                    ),
                );
            }
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_manage(&p, role)) {
                return r;
            }
            let ev = event(
                request,
                auth,
                target,
                resource_type(role),
                Operation::Delete,
                &relative_path(request, target),
            );
            // `UserStorageManager.preRemove(realm, role)`.
            crate::users::pre_remove(&target.id, crate::users::Removal::Role);
            let mut writes = removal_writes(role);
            match crate::authz::stored::object_removal_writes(
                target,
                &[crate::authz::stored::Removed::Role(&role.id)],
            )
            .await
            {
                Ok(w) => writes.extend(w),
                Err(e) => return server_error(&e),
            }
            if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
                return r;
            }
            super::no_content_with(request, Some(target), true)
        }
        ([], "PUT") => {
            let body = match bind_role(request) {
                Ok(Some(b)) => b,
                Ok(None) => return null_role(),
                Err(r) => return r,
            };
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_manage(&p, role)) {
                return r;
            }
            crate::stack::debug_boxed(|| update(request, auth, target, role, &body)).await
        }
        ([], _) => mismatch(target, method),
        (["composites"], "GET") => {
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_view(&p, role)) {
                return r;
            }
            let search = super::realms::query_param(request, "search");
            let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max"))
            else {
                return error(Some(target), 404, NOT_FOUND);
            };
            if search.is_none() && first.is_none() && max.is_none() {
                return crate::stack::debug_boxed(|| composites_json(target, role, |_| true)).await;
            }
            // `getRoleIdsFromIdList` / `getRoleIdsByNameContainingFromIdList`: ordered by name, then paged.
            let children =
                match crate::stack::debug_boxed(|| with_ids(target, &role.composites)).await {
                    Ok(c) => c,
                    Err(e) => return server_error(&e),
                };
            let mut children: Vec<&RoleData> = children.iter().collect();
            if let Some(s) = &search {
                let pattern = format!("%{}%", s.to_lowercase());
                children.retain(|r| like(&r.name.to_lowercase(), &pattern));
            }
            if let Err(e) = crate::stack::debug_boxed(|| {
                crate::storage::collation::sort_by_key(&mut children, |r| r.name.as_str())
            })
            .await
            {
                return server_error(&e);
            }
            let items: Vec<String> = paginate(children, first, max)
                .iter()
                .map(|r| brief(target, r))
                .collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        (["composites"], "POST") => {
            let body = match bind_roles(request) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_manage(&p, role)) {
                return r;
            }
            crate::stack::debug_boxed(|| add_composites(request, auth, target, role, body)).await
        }
        (["composites"], "DELETE") => {
            let body = match bind_roles(request) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_manage(&p, role)) {
                return r;
            }
            crate::stack::debug_boxed(|| delete_composites(request, auth, target, role, body)).await
        }
        (["composites"], _) => mismatch(target, method),
        (["composites", "realm"], "GET") => {
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_view(&p, role)) {
                return r;
            }
            crate::stack::debug_boxed(|| composites_json(target, role, |r| r.client.is_none()))
                .await
        }
        (["composites", "clients", client], "GET") => {
            let Some(role) = role else { return missing() };
            if let Err(r) = p.require(can_view(&p, role)) {
                return r;
            }
            if target.client_by_id(client).is_none() {
                return not_found(target, "Could not find client");
            }
            crate::stack::debug_boxed(|| {
                composites_json(target, role, |r| r.client.as_deref() == Some(*client))
            })
            .await
        }
        (["composites", "realm"] | ["composites", "clients", _], _) => mismatch(target, method),
        (["management", "permissions"], "GET" | "PUT") => {
            let req = match bind_management(request, method) {
                Ok(r) => r,
                Err(r) => return r,
            };
            if let Err(r) = require_management_feature(target) {
                return r;
            }
            let Some(role) = role else { return missing() };
            let allowed = match req {
                ManagementRequest::Get => can_view(&p, role),
                ManagementRequest::Put(_) => can_manage(&p, role),
            };
            if let Err(r) = p.require(allowed) {
                return r;
            }
            crate::stack::debug_boxed(|| {
                management_answer(
                    target,
                    crate::authz::admin_permissions_v1::Object::Role(&role.id),
                    req,
                )
            })
            .await
        }
        (["management", "permissions"], _) => mismatch(target, method),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_treats_percent_and_underscore_as_wildcards() {
        assert!(like("default-roles-t", "%r%"));
        assert!(like("abc", "%%"));
        assert!(like("abc", "a_c"));
        assert!(!like("abc", "%d%"));
    }

    #[test]
    fn paginate_follows_paginate_query() {
        let v: Vec<i32> = (0..150).collect();
        assert_eq!(paginate(v.clone(), Some(1), None).len(), 100);
        assert_eq!(paginate(v.clone(), None, Some(0)).len(), 0);
        assert_eq!(paginate(v.clone(), Some(1), Some(1)), vec![1]);
        assert_eq!(paginate(v.clone(), None, Some(-1)).len(), 150);
    }

    #[test]
    fn location_segments_are_encoded_as_is() {
        assert_eq!(encode_path_segment_as_is("a b/c"), "a%20b%2Fc");
        assert_eq!(encode_path_segment_as_is("x%20y"), "x%20y");
    }
}
