//! `permission/ticket` (`PermissionTicketService`): permission tickets created by a resource's owner, granted or
//! revoked by the owner or the resource server, deleted by them or the requester, and listed or counted by filters.

use serde_json::Value;

use super::Protection;
use crate::authz::RowExt;
use crate::authz::tickets::{self, Filter};
use crate::http1::Response;
use crate::json::{Class, Shape};

/// `PermissionTicketRepresentation` as Jackson binds it.
static TICKET_REP: Class = Class {
    name: "PermissionTicketRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("owner", Shape::Str),
        ("resource", Shape::Str),
        ("scope", Shape::Str),
        ("granted", Shape::Bool),
        ("scopeName", Shape::Str),
        ("resourceName", Shape::Str),
        ("requester", Shape::Str),
        ("ownerName", Shape::Str),
        ("requesterName", Shape::Str),
    ],
};

fn bind(px: &Protection<'_>) -> Result<Option<Value>, Response> {
    match crate::json::bind(&px.request.body, &TICKET_REP) {
        Ok(j) => Ok(Some(j.value())),
        Err((crate::json::BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// `boolean granted`: Jackson's coercion of the bound value.
fn granted(v: &Value) -> bool {
    match v.get("granted") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        Some(Value::Number(n)) => n.as_i64().is_some_and(|i| i != 0),
        _ => false,
    }
}

fn refuse(px: &Protection<'_>, status: u16, error: &str, description: &str) -> Response {
    super::error_response(px.realm, status, error, description)
}

fn ok_json(px: &Protection<'_>, body: String) -> Response {
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(px.realm), true).body(body)
}

/// `getUserId`: a user by id, then by username, else the text as given.
fn user_id(px: &Protection<'_>, id_or_name: &str) -> String {
    let realm = &px.realm.id;
    px.st
        .find("user_entity", &[("realm_id", realm), ("id", id_or_name)])
        .or_else(|| {
            px.st.find(
                "user_entity",
                &[
                    ("realm_id", realm),
                    ("username", &id_or_name.to_lowercase()),
                ],
            )
        })
        .map_or_else(|| id_or_name.to_owned(), |u| u.s("id").to_owned())
}

/// `getFilters`.
fn filters(px: &Protection<'_>) -> Filter {
    let q = |k: &str| super::query(px.request, k);
    let mut f = Filter {
        resource: q("resourceId"),
        ..Default::default()
    };
    if let Some(scope) = q("scopeId") {
        let rs = px.rs();
        let found = px
            .st
            .find(
                "resource_server_scope",
                &[("resource_server_id", rs), ("id", &scope)],
            )
            .or_else(|| {
                px.st.find(
                    "resource_server_scope",
                    &[("resource_server_id", rs), ("name", &scope)],
                )
            })
            .map(|r| r.s("id").to_owned());
        f.scope = Some(found.unwrap_or(scope));
    }
    if let Some(o) = q("owner") {
        f.owner = Some(user_id(px, &o));
    }
    if let Some(r) = q("requester") {
        f.requester = Some(user_id(px, &r));
    }
    // `@QueryParam Boolean`: `Boolean.valueOf` of anything present.
    if let Some(g) = q("granted") {
        f.granted = Some(g.eq_ignore_ascii_case("true"));
    }
    f
}

pub(super) async fn handle(mut px: Protection<'_>, rest: &[&str]) -> Result<Response, String> {
    let method = px.request.method.clone();
    let realm_id = px.realm.id.clone();
    Ok(match (rest, method.as_str()) {
        ([], "POST") => {
            let rep = match bind(&px) {
                Ok(r) => r,
                Err(r) => return Ok(r),
            };
            let Some(rep) = rep else {
                return Ok(refuse(&px, 400, "invalid_request", "invalid_permission"));
            };
            if s(&rep, "id").is_some() {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "created permissions should not have id",
                ));
            }
            let Some(resource) = s(&rep, "resource") else {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "created permissions should have resource",
                ));
            };
            let (scope_id, scope_name) = (s(&rep, "scope"), s(&rep, "scopeName"));
            if scope_id.is_none() && scope_name.is_none() {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "created permissions should have scope or scopeName",
                ));
            }
            let (requester, requester_name) = (s(&rep, "requester"), s(&rep, "requesterName"));
            if requester.is_none() && requester_name.is_none() {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "created permissions should have requester or requesterName",
                ));
            }
            let rs = px.rs().to_owned();
            let Some(row) = px.st.find(
                "resource_server_resource",
                &[("resource_server_id", &rs), ("id", &resource)],
            ) else {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_resource_id",
                    &format!("Resource set with id [{resource}] does not exists in this server."),
                ));
            };
            let owner_managed = row.value("owner_managed_access").as_bool() == Some(true);
            if row.s("owner") != px.identity.id {
                return Ok(refuse(
                    &px,
                    403,
                    "not_authorised",
                    &format!("permissions for [{resource}] can be only created by the owner"),
                ));
            }
            if !owner_managed {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "permission can only be created for resources with user-managed access enabled",
                ));
            }
            let user = match &requester {
                Some(id) => px
                    .st
                    .find("user_entity", &[("realm_id", &realm_id), ("id", id)]),
                None => px.st.find(
                    "user_entity",
                    &[
                        ("realm_id", &realm_id),
                        (
                            "username",
                            &requester_name.clone().unwrap_or_default().to_lowercase(),
                        ),
                    ],
                ),
            }
            .map(|u| u.s("id").to_owned());
            let Some(user) = user else {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "Requester does not exists in this server as user.",
                ));
            };
            let scope = match &scope_name {
                Some(n) => px.st.find(
                    "resource_server_scope",
                    &[("resource_server_id", &rs), ("name", n)],
                ),
                None => px.st.find(
                    "resource_server_scope",
                    &[
                        ("resource_server_id", &rs),
                        ("id", scope_id.as_deref().unwrap_or_default()),
                    ],
                ),
            }
            .map(|r| (r.s("id").to_owned(), r.s("name").to_owned()));
            let Some((scope, scope_label)) = scope else {
                let named = scope_id.or(scope_name).unwrap_or_default();
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_scope",
                    &format!("Scope [{named}] is invalid"),
                ));
            };
            if !crate::authz::resource_server::resource_scopes(&px.st, &resource).contains(&scope) {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_resource_id",
                    &format!(
                        "Resource set with id [{resource}] does not have Scope [{scope_label}]"
                    ),
                ));
            }
            let existing = Filter {
                resource: Some(resource.clone()),
                scope: Some(scope.clone()),
                requester: Some(user.clone()),
                ..Default::default()
            };
            if !tickets::find(&px.st, Some(&rs), &existing, -1, -1).is_empty() {
                return Ok(refuse(
                    &px,
                    400,
                    "invalid_permission",
                    "Permission already exists",
                ));
            }
            let id = tickets::create(&mut px.st, &rs, &resource, Some(&scope), &user);
            if granted(&rep) {
                if let Err(e) = tickets::grant(&mut px.st, &realm_id, &id) {
                    return Err(e.message().to_owned());
                }
            }
            let body = tickets::representation(&px.st, &realm_id, &id, false).unwrap_or_default();
            let answer = ok_json(&px, body);
            match px.commit().await {
                Ok(()) => answer,
                Err(r) => r,
            }
        }
        ([], "PUT") => {
            let rep = match bind(&px) {
                Ok(r) => r,
                Err(r) => return Ok(r),
            };
            let Some((rep, id)) = rep.and_then(|r| s(&r, "id").map(|id| (r, id))) else {
                return Ok(refuse(&px, 400, "invalid_request", "invalid_ticket"));
            };
            let Some(owner) = px
                .st
                .find("resource_server_perm_ticket", &[("id", &id)])
                .map(|r| r.s("owner").to_owned())
            else {
                return Ok(refuse(&px, 400, "invalid_request", "invalid_ticket"));
            };
            if owner != px.identity.id && !px.identity.resource_server {
                let resource = s(&rep, "resource").unwrap_or_else(|| "null".into());
                return Ok(refuse(
                    &px,
                    403,
                    "not_authorised",
                    &format!(
                        "permissions for [{resource}] can be updated only by the owner or by the resource server"
                    ),
                ));
            }
            // `RepresentationToModel.toModel(PermissionTicketRepresentation)`: grant, or delete when not granted.
            if granted(&rep) {
                if !tickets::is_granted(&px.st, &id)
                    && let Err(e) = tickets::grant(&mut px.st, &realm_id, &id)
                {
                    return Err(e.message().to_owned());
                }
            } else {
                tickets::delete(&mut px.st, &id);
            }
            let (realm, request) = (px.realm, px.request);
            match px.commit().await {
                Ok(()) => crate::admin::no_content(request, Some(realm)),
                Err(r) => r,
            }
        }
        ([id], "DELETE") => {
            let id = id.to_string();
            let Some(row) = px.st.find("resource_server_perm_ticket", &[("id", &id)]) else {
                return Ok(refuse(&px, 400, "invalid_request", "invalid_ticket"));
            };
            let (owner, requester, resource) = (
                row.s("owner").to_owned(),
                row.s("requester").to_owned(),
                row.s("resource_id").to_owned(),
            );
            if owner != px.identity.id
                && !px.identity.resource_server
                && requester != px.identity.id
            {
                return Ok(refuse(
                    &px,
                    403,
                    "not_authorised",
                    &format!(
                        "permissions for [{resource}] can be deleted only by the owner, the requester, or the resource server"
                    ),
                ));
            }
            tickets::delete(&mut px.st, &id);
            let (realm, request) = (px.realm, px.request);
            match px.commit().await {
                Ok(()) => crate::admin::no_content(request, Some(realm)),
                Err(r) => r,
            }
        }
        ([], "GET") => {
            let int =
                |k: &str| super::query(px.request, k).and_then(|v| v.trim().parse::<i64>().ok());
            let first = int("first").unwrap_or(-1);
            let max = int("max").unwrap_or(100);
            let names = super::query(px.request, "returnNames")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let f = filters(&px);
            let items: Vec<String> = tickets::find(&px.st, Some(px.rs()), &f, first, max)
                .iter()
                .filter_map(|id| tickets::representation(&px.st, &realm_id, id, names))
                .collect();
            ok_json(&px, format!("[{}]", items.join(",")))
        }
        (["count"], "GET") => {
            let f = filters(&px);
            let n = tickets::find(&px.st, Some(px.rs()), &f, -1, -1).len();
            ok_json(&px, n.to_string())
        }
        ([] | [_], _) => crate::admin::error(Some(px.realm), 405, crate::admin::METHOD_NOT_ALLOWED),
        _ => crate::admin::error(Some(px.realm), 404, crate::admin::NOT_FOUND),
    })
}
