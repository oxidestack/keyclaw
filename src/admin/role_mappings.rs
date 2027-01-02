//! `RoleMapperResource` and `ClientRoleMappingsResource`: the role mappings of a user (`users/{id}/role-mappings`) or
//! a group (`groups/{id}/role-mappings`): all of them, the realm level and one client's level, each direct, effective
//! (`composite`) and `available`; granting and revoking.
//!
//! The mapping lists Keycloak serves (`getRoleMappingsStream` of the cached user or group, a `HashSet` of role ids)
//! have no order; keyclaw writes them ordered by name, like the realm's and the client's role lists
//! the effective and available forms filter.

use serde_json::json;

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::groups::GroupData;
use super::roles::{self, RoleData, brief, roles_event_json, text_of};
use super::users::{bool_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error};
use crate::http1::{Request, Response};
use crate::json::Json;
use crate::json::json_string;
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::users::User;

/// Whose mappings.
pub enum Owner {
    User(Box<User>),
    Group(GroupData),
}

impl Owner {
    fn table(&self) -> &'static str {
        match self {
            Owner::User(_) => "user_role_mapping",
            Owner::Group(_) => "group_role_mapping",
        }
    }

    fn key_column(&self) -> &'static str {
        match self {
            Owner::User(_) => "user_id",
            Owner::Group(_) => "group_id",
        }
    }

    fn id(&self) -> &str {
        match self {
            Owner::User(u) => &u.id,
            Owner::Group(g) => &g.id,
        }
    }
}

/// Role ids mapped directly to the owner, in stored order.
async fn direct(owner: &Owner) -> Result<Vec<String>, String> {
    // A federated user (`AbstractUserAdapterFederatedStorage.getRoleMappingsStream`): its `fed_user_role_mapping`
    // rows, then the default role's composites, as the user was loaded.
    if let Owner::User(u) = owner
        && (crate::providers::custom_storage::storage_id(&u.id).is_some()
            // A transient user's mappings are in its model (its user session's note).
            || crate::lightweight::is_id(&u.id)
            // The group and role mappers' proxy: the mappings the user was loaded with, the directory's merged in.
            || crate::ldap::proxied(&u.realm_id, u))
    {
        // The role mappers' lazy proxy raises the directory's error when the mappings are read.
        if let Some(e) = &u.proxy_roles_error {
            return Err(e.clone());
        }
        return Ok(u.role_ids.clone());
    }
    let rows = store::backend()
        .select(owner.table(), &[(owner.key_column(), json!(owner.id()))])
        .await?;
    Ok(rows.iter().map(|r| r.str("role_id").to_owned()).collect())
}

/// Role ids the owner holds through its groups (`hasRoleFromGroup(..., true)`): a user's groups and their ancestors,
/// a group's ancestors.
async fn inherited(target: &Realm, owner: &Owner) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let mut parents: Vec<String> = Vec::new();
    match owner {
        Owner::User(u) => {
            for g in &u.groups {
                ids.extend(
                    crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g))
                        .await?,
                );
            }
        }
        Owner::Group(g) => parents.extend(g.parent.clone()),
    }
    let mut depth = 0;
    while let Some(pid) = parents.pop() {
        let rows = store::backend()
            .select("group_role_mapping", &[("group_id", json!(pid))])
            .await?;
        ids.extend(rows.iter().map(|r| r.str("role_id").to_owned()));
        if let Some(p) = crate::stack::debug_boxed(|| super::groups::load_group(target, &pid))
            .await?
            .and_then(|p| p.parent)
        {
            parents.push(p);
        }
        depth += 1;
        if depth > 100 {
            break;
        }
    }
    Ok(ids)
}

fn list_json(target: &Realm, items: &[&RoleData]) -> Response {
    let items: Vec<String> = items.iter().map(|r| brief(target, r)).collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// The roles of `ids` of the level `client` (`None`: the realm's) that exist, ordered by name: the level picked in the
/// realm model, the roles read by id.
async fn resolve_level(
    target: &Realm,
    ids: &[String],
    client: Option<&str>,
) -> Result<Vec<RoleData>, String> {
    // Reading the mappings may have created a directory role the request's realm does not hold yet.
    let now = crate::realm::realm_by_id(&target.id);
    let model = now.as_deref().unwrap_or(target);
    roles::resolved(target, &roles::of_level(model, ids.iter().cloned(), client)).await
}

/// The owner's effective roles of the level `client` (`None`: the realm's), ordered by name: every role its direct and
/// inherited mappings reach through composites (`hasRole`), found in the realm model and read by id.
async fn effective_level(
    target: &Realm,
    direct: &[String],
    inherited: &[String],
    client: Option<&str>,
) -> Result<Vec<RoleData>, String> {
    let mut start = direct.to_vec();
    start.extend(inherited.iter().cloned());
    let held = roles::closure(target, &start);
    roles::resolved(target, &roles::of_level(target, held, client)).await
}

fn mismatch(target: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        error(Some(target), 404, NOT_FOUND)
    } else {
        error(Some(target), 405, METHOD_NOT_ALLOWED)
    }
}

/// Everything under `.../role-mappings`; `segs` are the decoded segments after it.
pub async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: Owner,
    segs: &[&str],
    method: &str,
) -> Response {
    let p = auth.on(target);
    // `UserResource.getRoleMappings` (`requireView(user)`, `requireMapRoles(user)`) and `GroupResource`'s
    // (`requireView(group)`, `requireManage(group)`).
    let (can_view, can_manage) = match &owner {
        Owner::User(u) => (p.can_view_user(u), p.can_map_user_roles(u)),
        Owner::Group(g) => (p.can_view_group(&g.id), p.can_manage_group(&g.id)),
    };
    let direct_ids = match crate::stack::debug_boxed(|| direct(&owner)).await {
        Ok(d) => d,
        Err(e) => return server_error(&e),
    };
    match (segs, method) {
        ([], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            let mapped =
                match crate::stack::debug_boxed(|| roles::resolved(target, &direct_ids)).await {
                    Ok(m) => m,
                    Err(e) => return server_error(&e),
                };
            let realm: Vec<String> = mapped
                .iter()
                .filter(|r| r.client.is_none())
                .map(|r| brief(target, r))
                .collect();
            let mut by_client: Vec<(String, String, Vec<String>)> = Vec::new();
            for r in mapped.iter().filter(|r| r.client.is_some()) {
                let cid = r.client.clone().unwrap_or_default();
                let client_id = target
                    .client_by_id(&cid)
                    .map(|c| c.client_id.clone())
                    .unwrap_or_default();
                match by_client.iter_mut().find(|(k, _, _)| *k == client_id) {
                    Some((_, _, v)) => v.push(brief(target, r)),
                    None => by_client.push((client_id, cid, vec![brief(target, r)])),
                }
            }
            let mut parts = Vec::new();
            if !realm.is_empty() {
                parts.push(format!("\"realmMappings\":[{}]", realm.join(",")));
            }
            if !by_client.is_empty() {
                let clients: Vec<String> = by_client
                    .iter()
                    .map(|(client_id, id, items)| {
                        format!(
                            "{}:{{\"id\":{},\"client\":{},\"mappings\":[{}]}}",
                            json_string(client_id),
                            json_string(id),
                            json_string(client_id),
                            items.join(",")
                        )
                    })
                    .collect();
                parts.push(format!("\"clientMappings\":{{{}}}", clients.join(",")));
            }
            entity(Some(target), format!("{{{}}}", parts.join(",")))
        }
        ([], _) => mismatch(target, method),
        (["realm"], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            match crate::stack::debug_boxed(|| resolve_level(target, &direct_ids, None)).await {
                Ok(mapped) => list_json(target, &mapped.iter().collect::<Vec<_>>()),
                Err(e) => server_error(&e),
            }
        }
        (["realm"], "POST" | "DELETE") => {
            let body = match roles::bind_roles(request) {
                Ok(b) => b,
                Err(r) => return r,
            };
            if let Err(r) = p.require(can_manage) {
                return r;
            }
            let read_only = match crate::stack::debug_boxed(|| read_only_user(target, &owner)).await
            {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            crate::stack::debug_boxed(|| {
                change(
                    request,
                    auth,
                    target,
                    &owner,
                    &direct_ids,
                    None,
                    body,
                    method == "POST",
                    read_only,
                )
            })
            .await
        }
        (["realm"], _) => mismatch(target, method),
        (["realm", "composite"], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            let inherited = match crate::stack::debug_boxed(|| inherited(target, &owner)).await {
                Ok(i) => i,
                Err(e) => return server_error(&e),
            };
            match crate::stack::debug_boxed(|| {
                effective_level(target, &direct_ids, &inherited, None)
            })
            .await
            {
                Ok(held) => full_or_brief(request, target, &held.iter().collect::<Vec<_>>()).await,
                Err(e) => server_error(&e),
            }
        }
        (["realm", "available"], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            // Every realm role is a candidate: the realm's every role, as the answer lists them.
            let roles = match crate::stack::debug_boxed(|| roles::load(target)).await {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            let free: Vec<&RoleData> = roles
                .iter()
                .filter(|r| {
                    r.client.is_none()
                        && roles::can_map_role(auth, target, r)
                        && !direct_ids.contains(&r.id)
                })
                .collect();
            list_json(target, &free)
        }
        (["realm", "composite" | "available"], _) => mismatch(target, method),
        (["clients", client, tail @ ..], _) => {
            let Some(client) = target.client_by_id(client) else {
                return error(Some(target), 404, r#"{"error":"Client not found"}"#)
                    .thrown_by("RoleMapperResource", "clients/{client-id}");
            };
            // `RoleMapperResource.getUserClientRoleMappingsResource` hands `session.getContext().getUri()` to the
            // client role mappings resource: a 500 for any method where the realm `frontendUrl` does not build.
            if let Err(r) = super::location::require_context_uri(request, target) {
                return r;
            }
            if let Some(r) = super::consumes::refused(
                request,
                Some(target),
                super::consumes::Scope::ClientRoleMappings,
                tail,
            ) {
                return r;
            }
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    match crate::stack::debug_boxed(|| {
                        resolve_level(target, &direct_ids, Some(&client.id))
                    })
                    .await
                    {
                        Ok(mapped) => list_json(target, &mapped.iter().collect::<Vec<_>>()),
                        Err(e) => server_error(&e),
                    }
                }
                ([], "POST" | "DELETE") => {
                    let body = match roles::bind_roles(request) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = p.require(can_manage) {
                        return r;
                    }
                    let read_only =
                        match crate::stack::debug_boxed(|| read_only_user(target, &owner)).await {
                            Ok(r) => r,
                            Err(e) => return server_error(&e),
                        };
                    crate::stack::debug_boxed(|| {
                        change(
                            request,
                            auth,
                            target,
                            &owner,
                            &direct_ids,
                            Some(&client.id),
                            body,
                            method == "POST",
                            read_only,
                        )
                    })
                    .await
                }
                ([], _) => mismatch(target, method),
                (["composite"], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    let inherited =
                        match crate::stack::debug_boxed(|| inherited(target, &owner)).await {
                            Ok(i) => i,
                            Err(e) => return server_error(&e),
                        };
                    match crate::stack::debug_boxed(|| {
                        effective_level(target, &direct_ids, &inherited, Some(&client.id))
                    })
                    .await
                    {
                        Ok(held) => {
                            full_or_brief(request, target, &held.iter().collect::<Vec<_>>()).await
                        }
                        Err(e) => server_error(&e),
                    }
                }
                (["available"], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    let roles =
                        match crate::stack::debug_boxed(|| roles::of_client(target, &client.id))
                            .await
                        {
                            Ok(r) => r,
                            Err(e) => return server_error(&e),
                        };
                    let free: Vec<&RoleData> = roles
                        .iter()
                        .filter(|r| {
                            roles::can_map_role(auth, target, r) && !direct_ids.contains(&r.id)
                        })
                        .collect();
                    list_json(target, &free)
                }
                (["composite" | "available"], _) => mismatch(target, method),
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `briefRepresentation` (`@DefaultValue("true") boolean`): brief, or with the attributes.
async fn full_or_brief(request: &Request, target: &Realm, items: &[&RoleData]) -> Response {
    if bool_param(request, "briefRepresentation").unwrap_or(true) {
        return list_json(target, items);
    }
    let mut out = Vec::new();
    for r in items {
        match crate::stack::debug_boxed(|| roles::full(target, r)).await {
            Ok(j) => out.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", out.join(",")))
}

/// The user whose mappings these are is answered as `ReadOnlyUserModelDelegate(user, false)`
/// (`UserStorageManager.validateFederatedUser`): its federation link names a disabled user storage provider.
async fn read_only_user(target: &Realm, owner: &Owner) -> Result<bool, String> {
    match owner {
        // A federated user of an `ldap` component without import refuses in every edit mode.
        Owner::User(u) => crate::stack::debug_boxed(|| super::users::read_only(target, u))
            .await
            .map(|r| r || crate::ldap::in_memory(target, u)),
        Owner::Group(_) => Ok(false),
    }
}

/// The `ReadOnlyException` `grantRole` / `deleteRoleMapping` of a read-only user throws for `role`.
fn read_only_detail(owner: &Owner, role: &RoleData) -> String {
    match owner {
        Owner::User(u) => {
            super::users::read_only_message(&format!("role mapping for role {}", role.name), u)
        }
        Owner::Group(_) => String::new(),
    }
}

/// `addRealmRoleMappings` / `deleteRealmRoleMappings` and the client forms (`client` set): every listed role must
/// exist in the container under that name with that id; a delete without a body revokes every mapping of the level.
#[allow(clippy::too_many_arguments)]
async fn change(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner,
    direct_ids: &[String],
    client: Option<&str>,
    body: Option<Vec<Json>>,
    grant: bool,
    read_only: bool,
) -> Response {
    let resource = if client.is_some() {
        "CLIENT_ROLE_MAPPING"
    } else {
        "REALM_ROLE_MAPPING"
    };
    let in_level = |r: &RoleData| r.client.as_deref() == client;
    let mut writes = Vec::new();
    let representation = match body {
        // `for (RoleRepresentation role : roles)` over null.
        None if grant => return super::uncaught_null(None, "java.util.List.iterator()", "roles"),
        None => {
            let mapped =
                match crate::stack::debug_boxed(|| resolve_level(target, direct_ids, client)).await
                {
                    Ok(m) => m,
                    Err(e) => return server_error(&e),
                };
            for r in &mapped {
                if !roles::can_map_role(auth, target, r) {
                    return error(Some(target), 403, super::FORBIDDEN);
                }
                // The LDAP mappers' proxy: `LDAP_ONLY` removes the mapping in the directory, a `READ_ONLY` mapper
                // refuses one the directory holds (a `ModelException` outside the resource's `try`: the 500).
                if let Owner::User(u) = owner
                    && let Some(routed) = crate::stack::debug_boxed(|| {
                        crate::ldap::route_role(target, u, &r.name, r.client.as_deref(), false)
                    })
                    .await
                {
                    match routed {
                        Ok(crate::ldap::Routed::Database) => {}
                        Ok(crate::ldap::Routed::Done) => continue,
                        Ok(crate::ldap::Routed::Refused(m)) => {
                            return server_error(&format!(
                                "org.keycloak.models.ModelException: {m}"
                            ));
                        }
                        Err(e) => return server_error(&e),
                    }
                }
                // `deleteRoleMapping` outside the resource's `try`: `KeycloakErrorHandler`'s 500.
                if read_only {
                    return server_error(&format!(
                        "org.keycloak.storage.ReadOnlyException: {}",
                        read_only_detail(owner, r)
                    ));
                }
                writes.push(Write::Delete {
                    table: owner.table(),
                    key: vec![
                        (owner.key_column(), json!(owner.id())),
                        ("role_id", json!(r.id)),
                    ],
                });
            }
            let items: Vec<String> = mapped.iter().map(|r| brief(target, r)).collect();
            format!("[{}]", items.join(","))
        }
        Some(items) => {
            let mut granted: Vec<String> = direct_ids.to_vec();
            for item in &items {
                let members = item.members().unwrap_or_default();
                let name = text_of(members, "name");
                let id = text_of(members, "id");
                // `realm.getRole(name)` / `client.getRole(name)`, by the unique key.
                let role = match &name {
                    Some(n) => {
                        match crate::stack::debug_boxed(|| roles::named(target, client, n)).await {
                            Ok(r) => r.filter(|r| in_level(r)),
                            Err(e) => return server_error(&e),
                        }
                    }
                    None => None,
                };
                let Some(role) = role.filter(|r| Some(&r.id) == id.as_ref()) else {
                    return error(Some(target), 404, r#"{"error":"Role not found"}"#);
                };
                if !roles::can_map_role(auth, target, &role) {
                    return error(Some(target), 403, super::FORBIDDEN);
                }
                // The LDAP mappers' proxy (a user they proxy only): `LDAP_ONLY` grants and deletes in the directory,
                // `READ_ONLY` refuses to delete a mapping the directory holds (a `ModelException`).
                let mut refused_by_mapper: Option<String> = None;
                if let Owner::User(u) = owner
                    && let Some(routed) = crate::stack::debug_boxed(|| {
                        crate::ldap::route_role(
                            target,
                            u,
                            &role.name,
                            role.client.as_deref(),
                            grant,
                        )
                    })
                    .await
                {
                    match routed {
                        Ok(crate::ldap::Routed::Database) => {}
                        Ok(crate::ldap::Routed::Done) => continue,
                        Ok(crate::ldap::Routed::Refused(m)) => refused_by_mapper = Some(m),
                        Err(e) => return server_error(&e),
                    }
                }
                // `catch (ModelException | ReadOnlyException me)`: WARN and 400, whether or not the role is mapped.
                // An in-memory user answers the revoke of a role it does not hold with 204; the grant,
                // or the revoke of a held role, is refused.
                let unmapped_revoke = !grant
                    && !granted.contains(&role.id)
                    && matches!(owner, Owner::User(u) if crate::ldap::in_memory(target, u));
                if (read_only && !unmapped_revoke) || refused_by_mapper.is_some() {
                    let (detail, exception) = match &refused_by_mapper {
                        Some(m) => (m.clone(), "org.keycloak.models.ModelException"),
                        None => (
                            read_only_detail(owner, &role),
                            "org.keycloak.storage.ReadOnlyException",
                        ),
                    };
                    super::warn(&format!("{detail}: {exception}: {detail}"));
                    let message = match (client.is_some(), grant) {
                        (false, true) => "Could not add user role mappings!",
                        (false, false) => "Could not remove user role mappings!",
                        (true, true) => "Could not add user role or group mappings!",
                        (true, false) => "Could not remove user or group role mappings!",
                    };
                    return error(
                        Some(target),
                        400,
                        format!(
                            r#"{{"error":"invalid_request","error_description":{}}}"#,
                            json_string(message)
                        ),
                    );
                }
                if grant {
                    if !granted.contains(&role.id) {
                        granted.push(role.id.clone());
                        let mut values = vec![("role_id", json!(role.id))];
                        values.push((owner.key_column(), json!(owner.id())));
                        writes.push(Write::Insert {
                            table: owner.table(),
                            values,
                        });
                    }
                } else if granted.contains(&role.id) {
                    granted.retain(|g| *g != role.id);
                    writes.push(Write::Delete {
                        table: owner.table(),
                        key: vec![
                            (owner.key_column(), json!(owner.id())),
                            ("role_id", json!(role.id)),
                        ],
                    });
                }
            }
            if grant && items.is_empty() {
                return super::no_content(request, Some(target));
            }
            roles_event_json(&items)
        }
    };
    let op = if grant {
        Operation::Create
    } else {
        Operation::Delete
    };
    let ev = event(
        request,
        auth,
        target,
        resource,
        op,
        &relative_path(request, target),
    )
    .representation(representation);
    // A federated user's mappings live in `fed_user_role_mapping` (`JpaUserFederatedStorageProvider`).
    if let Owner::User(u) = owner
        && crate::providers::custom_storage::storage_id(&u.id).is_some()
    {
        writes = crate::providers::custom_storage::federate(&target.id, &u.id, writes);
    }
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(target, &writes, Vec::new())
    })
    .await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    if let Err(r) = crate::workflows::engine::submit_or_timeout(&target.id, workflow_events).await {
        return r;
    }
    super::no_content(request, Some(target))
}
