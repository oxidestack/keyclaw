//! `AvailableRoleMappingResource` (`ui-ext/available-roles/...`) and `EffectiveRoleMappingResource`
//! (`ui-ext/effective-roles/...`): client roles as `ClientRole` (`RoleMapper.convertToModel`) for the admin console's
//! role mapping dialogs, over client scopes, clients, groups, users and composite roles.

use std::collections::HashSet;

use serde_json::json;

use super::super::auth::{AdminAuth, Permissions};
use super::super::realms::query_param;
use super::super::roles::{self as admin_roles, RoleData, java_cmp};
use super::super::users::int_param;
use super::super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity_with, error};
use super::server_error;
use crate::authz::evaluation::{self as fgap, Target};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::store;

/// Which resource: `available-roles` or `effective-roles`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Available,
    Effective,
}

/// The routes: `GET {clientScopes|clients|groups|users|roles}/{id}`; another method is a 405, other paths a 404.
pub(super) async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    kind: Kind,
    rest: &str,
) -> Response {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let Some((owner, id)) = rest.split_once('/') else {
        return error(Some(target), 404, NOT_FOUND);
    };
    if id.is_empty()
        || id.contains('/')
        || !matches!(
            owner,
            "clientScopes" | "clients" | "groups" | "users" | "roles"
        )
    {
        return error(Some(target), 404, NOT_FOUND);
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    let id = percent_decode(id);
    let result = match kind {
        Kind::Available => {
            // Both resources list client roles only. The candidates come from the realm model, not the realm's every
            // stored role; only the page answered is read by id, for the descriptions.
            let roles: Vec<RoleData> = target
                .roles
                .values()
                .filter(|r| r.client.is_some())
                .map(admin_roles::modeled)
                .collect();
            available(request, auth, target, &roles, owner, &id).await
        }
        Kind::Effective => effective(auth, target, owner, &id).await,
    };
    let result = match result {
        Ok(items) => {
            let ids: Vec<String> = items.into_iter().map(|r| r.id).collect();
            admin_roles::with_ids(target, &ids)
                .await
                .map_err(|e| server_error(&e))
        }
        Err(r) => Err(r),
    };
    match result {
        Ok(items) => {
            let items: Vec<String> = items.iter().map(|r| client_role(target, r)).collect();
            entity_with(Some(target), format!("[{}]", items.join(",")), false)
        }
        Err(r) => r,
    }
}

/// `RoleMapper.convertToModel`: `id`, `role`, `client` (the clientId), `clientId` (the client's id), `description`
/// when set.
fn client_role(target: &Realm, r: &RoleData) -> String {
    let client = r.client.as_deref().and_then(|c| target.client_by_id(c));
    let mut out = format!(
        r#"{{"id":{},"role":{},"client":{},"clientId":{}"#,
        json_string(&r.id),
        json_string(&r.name),
        client.map_or_else(|| "null".to_owned(), |c| json_string(&c.client_id)),
        client.map_or_else(|| "null".to_owned(), |c| json_string(&c.id)),
    );
    if let Some(d) = &r.description {
        out.push_str(&format!(r#","description":{}"#, json_string(d)));
    }
    out.push('}');
    out
}

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

fn forbidden(p: &Permissions) -> Response {
    p.require(false).unwrap_err()
}

/// The role ids mapped in `table` to `key` (`user_role_mapping`, `group_role_mapping`, `scope_mapping`,
/// `client_scope_role_mapping`), in stored order.
async fn mapped(table: &str, column: &str, key: &str) -> Result<Vec<String>, String> {
    let rows = store::backend()
        .select(table, &[(column, json!(key))])
        .await?;
    Ok(rows.iter().map(|r| r.str("role_id").to_owned()).collect())
}

/// A group's role mappings followed by its ancestors' (`addParents(group).flatMap(getRoleMappingsStream)`).
async fn group_lineage_roles(target: &Realm, group: &str) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let mut next = Some(group.to_owned());
    let mut depth = 0;
    while let Some(g) = next.take() {
        ids.extend(mapped("group_role_mapping", "group_id", &g).await?);
        next = super::super::groups::load_group(target, &g)
            .await?
            .and_then(|g| g.parent);
        depth += 1;
        if depth > 100 {
            break;
        }
    }
    Ok(ids)
}

fn client_owned<'a>(roles: &'a [RoleData], client: &str) -> impl Iterator<Item = &'a RoleData> {
    roles
        .iter()
        .filter(move |r| r.client.as_deref() == Some(client))
}

// ---------------------------------------------------------------------------------------------------------------
// available-roles
// ---------------------------------------------------------------------------------------------------------------

/// The parsed `first` (0), `max` (10) and `search` ("").
struct Page {
    first: i64,
    max: i64,
    search: String,
}

async fn available(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    roles: &[RoleData],
    owner: &str,
    id: &str,
) -> Result<Vec<RoleData>, Response> {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return Err(error(Some(target), 404, NOT_FOUND));
    };
    let page = Page {
        first: first.unwrap_or(0),
        max: max.unwrap_or(10),
        search: query_param(request, "search").unwrap_or_default(),
    };
    let p = auth.on(target);
    // `isAdminPermissionsEnabled(realm) || Profile.isFeatureEnabled(ADMIN_FINE_GRAINED_AUTHZ)` (v1).
    let fgap_enabled = super::super::users::admin_permissions_enabled(target)
        || crate::realm::features::enabled_version("admin-fine-grained-authz", 1);
    let fail = |e: String| server_error(&e);
    match owner {
        "clientScopes" => {
            let Some(scope) = target.client_scope(id) else {
                return Err(if p.can_list_client_scopes() {
                    not_found(target, "Could not find client scope")
                } else {
                    forbidden(&p)
                });
            };
            let mappings = mapped("client_scope_role_mapping", "scope_id", &scope.id)
                .await
                .map_err(fail)?;
            if p.has_admin_role(&["manage-clients"]) {
                return excluding(roles, target, &page, &client_roles_of(roles, &mappings))
                    .await
                    .map_err(fail);
            }
            if fgap_enabled {
                if !p.can_view_clients() {
                    return Err(forbidden(&p));
                }
                let mut ids = role_ids_with_permissions(
                    &p,
                    roles,
                    "map-role-client-scope",
                    "map-roles-client-scope",
                );
                for m in &mappings {
                    ids.remove(m);
                }
                return including(roles, target, &page, &ids).await.map_err(fail);
            }
            Ok(Vec::new())
        }
        "clients" => {
            let Some(client) = target.client_by_id(id) else {
                return Err(if p.can_list_clients() {
                    not_found(target, "Could not find client")
                } else {
                    forbidden(&p)
                });
            };
            let mut own = mapped("scope_mapping", "client_id", &client.id)
                .await
                .map_err(fail)?;
            own.extend(client_owned(roles, &client.id).map(|r| r.id.clone()));
            if p.has_admin_role(&["manage-clients"]) {
                return excluding(roles, target, &page, &client_roles_of(roles, &own))
                    .await
                    .map_err(fail);
            }
            if fgap_enabled {
                if !p.can_view_client(&client.id) {
                    return Err(forbidden(&p));
                }
                let mut ids = role_ids_with_permissions(
                    &p,
                    roles,
                    "map-role-client-scope",
                    "map-roles-client-scope",
                );
                for m in &own {
                    ids.remove(m);
                }
                return including(roles, target, &page, &ids).await.map_err(fail);
            }
            Ok(Vec::new())
        }
        "groups" => {
            let Some(group) = super::super::groups::load_group(target, id)
                .await
                .map_err(fail)?
            else {
                return Err(if p.can_list_groups() {
                    not_found(target, "Could not find group")
                } else {
                    forbidden(&p)
                });
            };
            let mappings = mapped("group_role_mapping", "group_id", &group.id)
                .await
                .map_err(fail)?;
            if p.has_admin_role(&["manage-users"]) {
                return excluding(roles, target, &page, &client_roles_of(roles, &mappings))
                    .await
                    .map_err(fail);
            }
            if fgap_enabled {
                if !p.can_view_group(&group.id) {
                    return Err(forbidden(&p));
                }
                let mut ids = role_ids_with_permissions(&p, roles, "map-role", "map-roles");
                for m in &mappings {
                    ids.remove(m);
                }
                return including(roles, target, &page, &ids).await.map_err(fail);
            }
            Ok(Vec::new())
        }
        "users" => {
            let user = match crate::users::by_id_in(&target.id, id).await.map_err(fail)? {
                Some(u) => u,
                _ => {
                    return Err(if p.can_query_users() {
                        not_found(target, "User not found")
                    } else {
                        forbidden(&p)
                    });
                }
            };
            let mappings = mapped("user_role_mapping", "user_id", &user.id)
                .await
                .map_err(fail)?;
            if p.has_admin_role(&["manage-users"]) {
                return excluding(roles, target, &page, &client_roles_of(roles, &mappings))
                    .await
                    .map_err(fail);
            }
            if fgap_enabled {
                if !p.can_view_user(&user) {
                    return Err(forbidden(&p));
                }
                if !p.can_map_user_roles(&user) {
                    return Ok(Vec::new());
                }
                let mut ids = role_ids_with_permissions(&p, roles, "map-role", "map-roles");
                for m in &mappings {
                    ids.remove(m);
                }
                return including(roles, target, &page, &ids).await.map_err(fail);
            }
            Ok(Vec::new())
        }
        _ => {
            // `roles/{id}`: the id is not looked up.
            if p.has_admin_role(&["manage-users"]) {
                return excluding(roles, target, &page, &[id.to_owned()])
                    .await
                    .map_err(fail);
            }
            if fgap_enabled {
                let mut ids = role_ids_with_permissions(
                    &p,
                    roles,
                    "map-role-composite",
                    "map-roles-composite",
                );
                ids.remove(id);
                return including(roles, target, &page, &ids).await.map_err(fail);
            }
            Ok(Vec::new())
        }
    }
}

/// The client roles among `ids` (`filter(RoleModel::isClientRole)`).
fn client_roles_of(roles: &[RoleData], ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| admin_roles::by_id(roles, id).is_some_and(|r| r.client.is_some()))
        .cloned()
        .collect()
}

/// `getRoleIdsWithPermissions`: every client role when the admin may perform `client_scope` on all clients, else
/// the roles granted `role_scope` and the roles of the clients granted `client_scope` (v2 `getIdsByScope`; a resource
/// that names no client is skipped). Under v1 (`isAdminPermissionsEnabled` false) always the latter, through
/// `RolePermissions.getRoleIdsByScope` and `ClientPermissions.getClientIdsByScope`.
fn role_ids_with_permissions(
    p: &Permissions,
    roles: &[RoleData],
    role_scope: &str,
    client_scope: &str,
) -> HashSet<String> {
    let Some(e) = p.fgap() else {
        let mut ids = p.role_ids_by_scope(role_scope);
        for client in p.client_ids_by_scope(client_scope) {
            ids.extend(client_owned(roles, &client).map(|r| r.id.clone()));
        }
        return ids;
    };
    if e.has_permission(&Target::all(fgap::CLIENTS), client_scope, None) {
        return roles
            .iter()
            .filter(|r| r.client.is_some())
            .map(|r| r.id.clone())
            .collect();
    }
    let mut ids = e.ids_by_scope(fgap::ROLES, role_scope);
    for client in e.ids_by_scope(fgap::CLIENTS, client_scope) {
        ids.extend(client_owned(roles, &client).map(|r| r.id.clone()));
    }
    ids
}

/// `searchForClientRolesStream`: the realm's client roles whose name or client's clientId matches `search`
/// (`LIKE %search%`, lower-cased), ordered by clientId then name, then paged.
async fn search(
    roles: &[RoleData],
    target: &Realm,
    page: &Page,
    keep: impl Fn(&RoleData) -> bool,
) -> Result<Vec<RoleData>, String> {
    let pattern =
        (!page.search.is_empty()).then(|| format!("%{}%", page.search.trim().to_lowercase()));
    let mut found: Vec<(&str, &RoleData)> = roles
        .iter()
        .filter_map(|r| {
            let client = target.client_by_id(r.client.as_deref()?)?;
            Some((client.client_id.as_str(), r))
        })
        .filter(|(c, r)| {
            pattern.as_deref().is_none_or(|p| {
                admin_roles::like(&r.name.to_lowercase(), p)
                    || admin_roles::like(&c.to_lowercase(), p)
            })
        })
        .filter(|(_, r)| keep(r))
        .collect();
    // `ORDER BY clientId, name` in the database collation, then the page (`JpaRealmProvider.java:396`).
    crate::storage::collation::sort_by_keys(&mut found, |f| f.0, |f| f.1.name.as_str()).await?;
    let found: Vec<RoleData> = found.into_iter().map(|(_, r)| r.clone()).collect();
    Ok(admin_roles::paginate(
        found,
        Some(page.first),
        Some(page.max),
    ))
}

async fn excluding(
    roles: &[RoleData],
    target: &Realm,
    page: &Page,
    excluded: &[String],
) -> Result<Vec<RoleData>, String> {
    search(roles, target, page, |r| !excluded.contains(&r.id)).await
}

/// `searchForClientRolesStream(realm, ids, ...)`: nothing for an empty id set.
async fn including(
    roles: &[RoleData],
    target: &Realm,
    page: &Page,
    ids: &HashSet<String>,
) -> Result<Vec<RoleData>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    search(roles, target, page, |r| ids.contains(&r.id)).await
}

// ---------------------------------------------------------------------------------------------------------------
// effective-roles
// ---------------------------------------------------------------------------------------------------------------

async fn effective(
    auth: &AdminAuth,
    target: &Realm,
    owner: &str,
    id: &str,
) -> Result<Vec<RoleData>, Response> {
    let p = auth.on(target);
    let fail = |e: String| server_error(&e);
    let start: Vec<String> = match owner {
        "clientScopes" => {
            let Some(scope) = target.client_scope(id) else {
                return Err(not_found(target, "Could not find client scope"));
            };
            if !p.can_view_clients() {
                return Err(forbidden(&p));
            }
            mapped("client_scope_role_mapping", "scope_id", &scope.id)
                .await
                .map_err(fail)?
        }
        "clients" => {
            let Some(client) = target.client_by_id(id) else {
                return Err(not_found(target, "Could not find client"));
            };
            if !p.can_view_client(&client.id) {
                return Err(forbidden(&p));
            }
            mapped("scope_mapping", "client_id", &client.id)
                .await
                .map_err(fail)?
        }
        "groups" => {
            let Some(group) = super::super::groups::load_group(target, id)
                .await
                .map_err(fail)?
            else {
                return Err(not_found(target, "Could not find group"));
            };
            if !p.can_view_group(&group.id) {
                return Err(forbidden(&p));
            }
            group_lineage_roles(target, &group.id).await.map_err(fail)?
        }
        "users" => {
            let user = match crate::users::by_id_in(&target.id, id).await.map_err(fail)? {
                Some(u) => u,
                _ => {
                    return Err(if p.can_query_users() {
                        not_found(target, "User not found")
                    } else {
                        forbidden(&p)
                    });
                }
            };
            if !p.can_view_user(&user) {
                return Err(forbidden(&p));
            }
            let mut ids = mapped("user_role_mapping", "user_id", &user.id)
                .await
                .map_err(fail)?;
            for g in &user.groups {
                ids.extend(group_lineage_roles(target, &g.id).await.map_err(fail)?);
            }
            ids
        }
        _ => {
            // `roles/{id}`: the realm's default role, whatever the id.
            if !p.can_list_realm_roles() {
                return Err(forbidden(&p));
            }
            target
                .column_str("default_role")
                .map(str::to_owned)
                .into_iter()
                .collect()
        }
    };
    let mut found: Vec<RoleData> = with_sub_roles(target, &start)
        .into_iter()
        .filter(|r| r.client.is_some())
        .collect();
    // `toSortedClientRoles`: by clientId, then role name.
    let client_id = |r: &RoleData| {
        r.client
            .as_deref()
            .and_then(|c| target.client_by_id(c))
            .map(|c| c.client_id.clone())
            .unwrap_or_default()
    };
    found.sort_by(|a, b| {
        java_cmp(&client_id(a), &client_id(b)).then_with(|| java_cmp(&a.name, &b.name))
    });
    Ok(found)
}

/// `addSubRoles`: the given roles (repeats kept), then, depth first, every composite child not met before; walked in
/// the realm model (descriptions are read for the answer afterwards).
fn with_sub_roles(target: &Realm, start: &[String]) -> Vec<RoleData> {
    use crate::realm::model::Role;
    let mut visited: HashSet<String> = HashSet::new();
    let level: Vec<&Role> = start.iter().filter_map(|id| target.roles.get(id)).collect();
    let mut out = Vec::new();
    fn walk<'a>(
        target: &'a Realm,
        level: Vec<&'a Role>,
        visited: &mut HashSet<String>,
        out: &mut Vec<RoleData>,
    ) {
        visited.extend(level.iter().map(|r| r.id.clone()));
        out.extend(level.iter().map(|r| admin_roles::modeled(r)));
        for r in level {
            let children: Vec<&Role> = r
                .composites
                .iter()
                .filter(|c| !visited.contains(*c))
                .filter_map(|c| target.roles.get(c))
                .collect();
            walk(target, children, visited, out);
        }
    }
    walk(target, level, &mut visited, &mut out);
    out
}
