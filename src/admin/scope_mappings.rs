//! `ScopeMappedResource` and `ScopeMappedClientResource`: the role scope mappings of a client
//! (`clients/{id}/scope-mappings`, rows of `SCOPE_MAPPING`) or a client scope (`client-scopes/{id}/scope-mappings`,
//! rows of `CLIENT_SCOPE_ROLE_MAPPING`): all of them, the realm level and one client's level, each direct, effective
//! (`composite`) and `available`; adding and removing. Also `ClientScopeEvaluateScopeMappingsResource`
//! (`clients/{id}/evaluate-scopes/scope-mappings/{container}/granted|not-granted`).
//!
//! The mapping lists Keycloak serves (`getScopeMappingsStream`, a `Set` of role ids on the JPA entity) have no order
//! ; keyclaw writes them ordered by name, like the role lists the effective and available forms filter.

use serde_json::json;
use std::collections::HashSet;

use super::auth::{AdminAuth, Permissions};
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::roles::{self, RoleData, brief, java_cmp, roles_event_json, text_of};
use super::users::{bool_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error};
use crate::http1::{Request, Response};
use crate::json::Json;
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::{self, Write};

/// Whose scope mappings (`ScopeContainerModel`).
pub enum Owner<'a> {
    Client(&'a Client),
    Scope(&'a str),
}

impl Owner<'_> {
    fn table(&self) -> &'static str {
        match self {
            Owner::Client(_) => "scope_mapping",
            Owner::Scope(_) => "client_scope_role_mapping",
        }
    }

    fn key_column(&self) -> &'static str {
        match self {
            Owner::Client(_) => "client_id",
            Owner::Scope(_) => "scope_id",
        }
    }

    fn id(&self) -> &str {
        match self {
            Owner::Client(c) => &c.id,
            Owner::Scope(id) => id,
        }
    }

    /// The role ids in scope (`hasScope`), `None` for every role: a client with full scope allowed has every role in
    /// scope; otherwise a role its scope mappings `direct` reach, or (for a client) one its own roles reach
    /// (`ClientAdapter.hasScope`, `ClientScopeAdapter.hasScope`). Reached through the realm model's composites; a
    /// client's own roles read by `CLIENT`.
    async fn in_scope(
        &self,
        target: &Realm,
        direct: &[String],
    ) -> Result<Option<HashSet<String>>, String> {
        let mut start = direct.to_vec();
        if let Owner::Client(c) = self {
            if c.full_scope_allowed {
                return Ok(None);
            }
            start.extend(
                roles::of_client(target, &c.id)
                    .await?
                    .into_iter()
                    .map(|r| r.id),
            );
        }
        Ok(Some(roles::closure(target, &start)))
    }
}

/// Role ids mapped directly to the owner, in stored order.
async fn direct(owner: &Owner<'_>) -> Result<Vec<String>, String> {
    // A storage client's adapter answers its own `getScopeMappingsStream`; it stores no rows.
    if let Owner::Client(c) = owner
        && crate::providers::custom_storage::storage_id(&c.id).is_some()
    {
        return Ok(c.scope_mappings.clone());
    }
    let rows = store::backend()
        .select(owner.table(), &[(owner.key_column(), json!(owner.id()))])
        .await?;
    Ok(rows.iter().map(|r| r.str("role_id").to_owned()).collect())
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
    roles::resolved(
        target,
        &roles::of_level(target, ids.iter().cloned(), client),
    )
    .await
}

/// The roles of the level `client` (`None`: the realm's) in the owner's scope (`hasScope`), ordered by name.
async fn scoped_level(
    target: &Realm,
    owner: &Owner<'_>,
    direct: &[String],
    client: Option<&str>,
) -> Result<Vec<RoleData>, String> {
    match owner.in_scope(target, direct).await? {
        Some(ids) => roles::resolved(target, &roles::of_level(target, ids, client)).await,
        None => level_roles(target, client).await,
    }
}

/// Every role of the level `client` (`None`: the realm's), ordered by name: a client's by `CLIENT`, the realm's from
/// the realm's every role.
async fn level_roles(target: &Realm, client: Option<&str>) -> Result<Vec<RoleData>, String> {
    match client {
        Some(c) => roles::of_client(target, c).await,
        None => Ok(roles::load(target)
            .await?
            .into_iter()
            .filter(|r| r.client.is_none())
            .collect()),
    }
}

/// A path these sub-resource-locator resources serve with another method: 405 whatever the method (oracle-checked:
/// `PUT .../scope-mappings/realm`).
fn mismatch(target: &Realm, _method: &str) -> Response {
    error(Some(target), 405, METHOD_NOT_ALLOWED)
}

/// `RolePermissions.canMapClientScope` (fine-grained admin permissions v1 are not evaluated) and, with v2,
/// `RolePermissionsV2.canMapClientScope`.
fn can_map_client_scope(p: &Permissions, r: &RoleData) -> bool {
    if !crate::authz::admin_permissions::v2_enabled() {
        return super::roles::can_map_client_scope_v1(p, r);
    }
    match &r.client {
        Some(c) => {
            if p.has_admin_role(&["manage-clients"]) || p.can_map_client_scope_roles(c) {
                return true;
            }
        }
        None => {
            if p.has_admin_role(&["manage-realm"]) {
                return true;
            }
        }
    }
    p.can_on_role(&r.id, "map-role-client-scope")
}

/// Everything under `.../scope-mappings`; `segs` are the decoded segments after it. The view and manage checks are
/// `auth.clients().requireView/requireManage` of the client or client scope.
pub async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: Owner<'_>,
    segs: &[&str],
    method: &str,
) -> Response {
    let p = auth.on(target);
    // `auth.clients().requireView/requireManage(client)` or, for a client scope, `(clientScope)`.
    let (can_view, can_manage) = match &owner {
        Owner::Client(c) => (p.can_view_client(&c.id), p.can_manage_client(&c.id)),
        Owner::Scope(_) => (p.can_view_clients(), p.can_manage_clients()),
    };
    let direct_ids = match direct(&owner).await {
        Ok(d) => d,
        Err(e) => return server_error(&e),
    };
    match (segs, method) {
        ([], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            let mapped = match roles::resolved(target, &direct_ids).await {
                Ok(m) => m,
                Err(e) => return server_error(&e),
            };
            let realm: Vec<String> = mapped
                .iter()
                .filter(|r| r.client.is_none())
                .map(|r| brief(target, r))
                .collect();
            // `ScopeMappedUtil.toClientMappingsRepresentation` per client of the realm (a `Map` by clientId).
            let mut by_client: Vec<(String, String, Vec<String>)> = Vec::new();
            for r in mapped.iter().filter(|r| r.client.is_some()) {
                let cid = r.client.clone().unwrap_or_default();
                let Some(client_id) = target.client_by_id(&cid).map(|c| c.client_id.clone()) else {
                    continue;
                };
                match by_client.iter_mut().find(|(k, _, _)| *k == client_id) {
                    Some((_, _, v)) => v.push(brief(target, r)),
                    None => by_client.push((client_id, cid, vec![brief(target, r)])),
                }
            }
            by_client.sort_by(|a, b| java_cmp(&a.0, &b.0));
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
            match resolve_level(target, &direct_ids, None).await {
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
            change(
                request,
                auth,
                target,
                &owner,
                &direct_ids,
                None,
                body,
                method == "POST",
            )
            .await
        }
        (["realm"], _) => mismatch(target, method),
        (["realm", "available"], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            let roles = match level_roles(target, None).await {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            let free: Vec<&RoleData> = roles
                .iter()
                .filter(|r| !direct_ids.contains(&r.id) && can_map_client_scope(&p, r))
                .collect();
            list_json(target, &free)
        }
        (["realm", "composite"], "GET") => {
            if let Err(r) = p.require(can_view) {
                return r;
            }
            match scoped_level(target, &owner, &direct_ids, None).await {
                Ok(held) => full_or_brief(request, target, &held.iter().collect::<Vec<_>>()).await,
                Err(e) => server_error(&e),
            }
        }
        (["realm", "composite" | "available"], _) => mismatch(target, method),
        (["clients", client, tail @ ..], _) => {
            // `getClientByIdScopeMappings`: resolved before the method is matched.
            let Some(client) = target.client_by_id(client) else {
                return error(Some(target), 404, r#"{"error":"Could not find client"}"#)
                    .thrown_by("ScopeMappedResource", "clients/{client}");
            };
            if let Some(r) = super::consumes::refused(
                request,
                Some(target),
                super::consumes::Scope::ScopeMappedClient,
                tail,
            ) {
                return r;
            }
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    match resolve_level(target, &direct_ids, Some(&client.id)).await {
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
                    change(
                        request,
                        auth,
                        target,
                        &owner,
                        &direct_ids,
                        Some(&client.id),
                        body,
                        method == "POST",
                    )
                    .await
                }
                ([], _) => mismatch(target, method),
                (["available"], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    let roles = match level_roles(target, Some(&client.id)).await {
                        Ok(r) => r,
                        Err(e) => return server_error(&e),
                    };
                    let free: Vec<&RoleData> = roles
                        .iter()
                        .filter(|r| !direct_ids.contains(&r.id) && can_map_client_scope(&p, r))
                        .collect();
                    list_json(target, &free)
                }
                (["composite"], "GET") => {
                    if let Err(r) = p.require(can_view) {
                        return r;
                    }
                    match scoped_level(target, &owner, &direct_ids, Some(&client.id)).await {
                        Ok(held) => {
                            full_or_brief(request, target, &held.iter().collect::<Vec<_>>()).await
                        }
                        Err(e) => server_error(&e),
                    }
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
        match roles::full(target, r).await {
            Ok(j) => out.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", out.join(",")))
}

/// `addRealmScopeMappings` / `deleteRealmScopeMappings` (`client` unset: each role found by id anywhere in the realm,
/// `REALM_SCOPE_MAPPING`) and `addClientScopeMapping` / `deleteClientScopeMapping` (`client` set: each role found by
/// name among that client's roles, `CLIENT_SCOPE_MAPPING`); a delete without a body removes every mapping of the
/// level.
#[allow(clippy::too_many_arguments)]
async fn change(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner<'_>,
    direct_ids: &[String],
    client: Option<&str>,
    body: Option<Vec<Json>>,
    add: bool,
) -> Response {
    let resource = if client.is_some() {
        "CLIENT_SCOPE_MAPPING"
    } else {
        "REALM_SCOPE_MAPPING"
    };
    let mut writes = Vec::new();
    let remove = |id: &str| Write::Delete {
        table: owner.table(),
        key: vec![
            (owner.key_column(), json!(owner.id())),
            ("role_id", json!(id)),
        ],
    };
    let representation = match body {
        // `for (RoleRepresentation role : roles)` over null.
        None if add => return super::uncaught_null(None, "java.util.List.iterator()", "roles"),
        None => {
            let mapped = match resolve_level(target, direct_ids, client).await {
                Ok(m) => m,
                Err(e) => return server_error(&e),
            };
            for r in &mapped {
                writes.push(remove(&r.id));
            }
            let items: Vec<String> = mapped.iter().map(|r| brief(target, r)).collect();
            format!("[{}]", items.join(","))
        }
        Some(items) => {
            let mut mapped: Vec<String> = direct_ids.to_vec();
            for item in &items {
                let members = item.members().unwrap_or_default();
                let role = match (client, text_of(members, "id"), text_of(members, "name")) {
                    (None, Some(id), _) => roles::with_id(target, &id).await,
                    (Some(c), _, Some(n)) => roles::named(target, Some(c), &n).await,
                    _ => Ok(None),
                };
                let role = match role {
                    Ok(r) => r,
                    Err(e) => return server_error(&e),
                };
                let Some(role) = role else {
                    return error(Some(target), 404, r#"{"error":"Role not found"}"#);
                };
                if add {
                    if !mapped.contains(&role.id) {
                        mapped.push(role.id.clone());
                        writes.push(Write::Insert {
                            table: owner.table(),
                            values: vec![
                                (owner.key_column(), json!(owner.id())),
                                ("role_id", json!(role.id)),
                            ],
                        });
                    }
                } else if mapped.contains(&role.id) {
                    mapped.retain(|m| *m != role.id);
                    writes.push(remove(&role.id));
                }
            }
            roles_event_json(&items)
        }
    };
    let op = if add {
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
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `ClientScopeEvaluateScopeMappingsResource.getGrantedScopeMappings` / `getNotGrantedScopeMappings`: the roles of
/// the container (`roleContainerId` is the realm's name or a client's id) the client's tokens may carry for `scope`.
pub async fn evaluate(
    target: &Realm,
    auth: &AdminAuth,
    client: &Client,
    scope: Option<&str>,
    container: &str,
    granted: bool,
) -> Response {
    let p = auth.on(target);
    // The client id of a client container, `None` for the realm.
    let level: Option<String> = if container == target.name {
        None
    } else if let Some(c) = target.client_by_id(container) {
        Some(c.id.clone())
    } else {
        return error(Some(target), 404, r#"{"error":"Role Container not found"}"#).thrown_by(
            "ClientScopeEvaluateResource",
            "scope-mappings/{roleContainerId}",
        );
    };
    let roles = match level_roles(target, level.as_deref()).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let members: Vec<&RoleData> = roles.iter().collect();
    let is_granted: Vec<bool> = if client.full_scope_allowed {
        vec![true; members.len()]
    } else {
        // The roles any requested scope has in scope; `None` when one has every role.
        let mut reached: Option<HashSet<String>> = Some(HashSet::new());
        for s in crate::oidc::tokens::requested_client_scopes(target, client, scope) {
            let in_scope = match s {
                crate::oidc::tokens::Scope::Client(c) => {
                    Owner::Client(c).in_scope(target, &c.scope_mappings).await
                }
                crate::oidc::tokens::Scope::Scope(s)
                | crate::oidc::tokens::Scope::Dynamic(s, _) => {
                    Ok(Some(roles::closure(target, &s.scope_mappings)))
                }
            };
            match in_scope {
                Ok(Some(ids)) => {
                    if let Some(r) = reached.as_mut() {
                        r.extend(ids);
                    }
                }
                Ok(None) => reached = None,
                Err(e) => return server_error(&e),
            }
        }
        members
            .iter()
            .map(|r| {
                roles::can_view(&p, r) && reached.as_ref().is_none_or(|ids| ids.contains(&r.id))
            })
            .collect()
    };
    let items: Vec<&RoleData> = members
        .into_iter()
        .zip(is_granted)
        .filter(|(_, g)| *g == granted)
        .map(|(r, _)| r)
        .collect();
    list_json(target, &items)
}
