//! `resource_set` (`ResourceService` over `ResourceSetService` without an admin evaluator): the resource server's
//! resources as `UmaResourceRepresentation`, created with the caller as default owner.

use serde_json::{Value, json};

use super::Protection;
use crate::admin::clients::{OWNER_REP, RESOURCE_REP, SCOPE_REP, serialize};
use crate::admin::events::{AdminEventBuilder, Operation};
use crate::authz::RowExt;
use crate::authz::resource_server::{self as model, Error as ModelError};
use crate::http1::Response;
use crate::json::{Class, Json, Shape, json_string};
use crate::realm::import::{field, text};

/// `Constants.DEFAULT_MAX_RESULTS`.
const DEFAULT_MAX: i64 = 100;

const STRINGS: Shape = Shape::List(&Shape::Str);

/// `UmaResourceRepresentation` as Jackson binds it with scopes and owner as objects (`ScopeRepresentation`,
/// `ResourceOwnerRepresentation`): the unknown properties of nested beans are reported with their own class.
static UMA_RESOURCE_STRICT: Class = Class {
    name: "UmaResourceRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("type", Shape::Str),
        ("owner", Shape::Class(&crate::admin::clients::OWNER_REP)),
        ("ownerManagedAccess", Shape::Bool),
        ("displayName", Shape::Str),
        ("attributes", Shape::Any),
        ("_id", Shape::Str),
        ("uris", STRINGS),
        ("uri", Shape::Str),
        (
            "scopes",
            Shape::List(&Shape::Class(&crate::admin::clients::SCOPE_REP)),
        ),
        (
            "resource_scopes",
            Shape::List(&Shape::Class(&crate::admin::clients::SCOPE_REP)),
        ),
        ("icon_uri", Shape::Str),
    ],
};

/// The same with the single-string creators (`new ScopeRepresentation(name)`, `new ResourceOwnerRepresentation(id)`).
static UMA_RESOURCE_LOOSE: Class = Class {
    name: "UmaResourceRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("type", Shape::Str),
        ("owner", Shape::Any),
        ("ownerManagedAccess", Shape::Bool),
        ("displayName", Shape::Str),
        ("attributes", Shape::Any),
        ("_id", Shape::Str),
        ("uris", STRINGS),
        ("uri", Shape::Str),
        ("scopes", Shape::Any),
        ("resource_scopes", Shape::Any),
        ("icon_uri", Shape::Str),
    ],
};

/// `UmaResourceRepresentation` as `JsonSerialization` writes it: the resource's properties, then `resource_scopes`
/// (always) beside `scopes` (when not empty).
static UMA_EVENT: Class = Class {
    name: "UmaResourceRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("type", Shape::Str),
        ("owner", Shape::Class(&OWNER_REP)),
        ("ownerManagedAccess", Shape::Bool),
        ("displayName", Shape::Str),
        ("attributes", Shape::Map(&STRINGS)),
        ("_id", Shape::Str),
        ("uris", STRINGS),
        ("resource_scopes", Shape::List(&Shape::Class(&SCOPE_REP))),
        ("scopes", Shape::List(&Shape::Class(&SCOPE_REP))),
        ("icon_uri", Shape::Str),
    ],
};

/// `@JsonInclude(NON_EMPTY)` on a resource's `scopes`.
fn non_empty_scopes(class: &str, name: &str, text: String) -> Option<String> {
    if class.ends_with("ResourceRepresentation") && name == "scopes" && text == "[]" {
        return None;
    }
    Some(text)
}

/// The scope names the resource server has: a scope of the request that is not among them is created by `toModel`,
/// which then sets its id on the representation the event carries.
fn scope_names(px: &Protection<'_>) -> Vec<String> {
    px.st
        .rows("resource_server_scope")
        .iter()
        .filter(|r| r.s("resource_server_id") == px.rs())
        .flat_map(|r| [r.s("id").to_owned(), r.s("name").to_owned()])
        .collect()
}

/// The request's representation as the event records it: `_id` for `id`, the ids `toModel` set on the scopes it
/// created. `uma` adds `resource_scopes` (`UmaResourceRepresentation`).
fn event_rep(px: &Protection<'_>, rep: &Value, known: &[String], uma: bool) -> String {
    let mut rep = rep.clone();
    if let Some(Value::Array(scopes)) = rep.get_mut("scopes") {
        for scope in scopes {
            let name = text(field(scope, "name")).unwrap_or_default();
            if field(scope, "id").is_none()
                && !known.contains(&name)
                && let Some(row) = px
                    .st
                    .rows("resource_server_scope")
                    .iter()
                    .find(|r| r.s("resource_server_id") == px.rs() && r.s("name") == name)
            {
                scope["id"] = json!(row.s("id"));
            }
        }
    }
    if let Some(id) = rep.as_object_mut().and_then(|m| m.remove("id")) {
        rep["_id"] = id;
    }
    if uma {
        let scopes = rep.get("scopes").cloned().unwrap_or(json!([]));
        rep["resource_scopes"] = scopes;
    }
    let Some(tree) = crate::json::parse(&rep.to_string()) else {
        return String::new();
    };
    let class = if uma { &UMA_EVENT } else { &RESOURCE_REP };
    serialize(&tree, Shape::Class(class), &non_empty_scopes).unwrap_or_default()
}

/// `ProtectionService.createAdminEventBuilder`: the event's auth is the resource server's client and its service
/// account in the event realm; `ResourceSetService.audit` sets the resource type, the operation and the path.
fn event(px: &Protection<'_>, op: Operation, path: &str, rep: String) -> AdminEventBuilder {
    let account =
        crate::authz::resource_server::service_account(&px.st, px.rs()).unwrap_or_default();
    AdminEventBuilder::of(
        px.realm,
        (&px.realm.id, &px.realm.name),
        px.rs(),
        &account,
        px.request,
    )
    .resource("AUTHORIZATION_RESOURCE")
    .operation(op)
    .resource_path(&[path])
    .representation(rep)
}

/// `resourcePath(session.getContext().getUri())`: the request path below the realm.
fn relative_path(px: &Protection<'_>) -> String {
    let path = px.request.path();
    path.strip_prefix("/realms/")
        .and_then(|p| p.split_once('/'))
        .map_or(path, |(_, rest)| rest)
        .trim_end_matches('/')
        .to_owned()
}

/// The body as a `ResourceRepresentation`-shaped value: `uri` folded into `uris`, `resource_scopes` into `scopes`,
/// string scopes and owners as objects. `Ok(None)` for no content or `null`.
fn bind(px: &Protection<'_>) -> Result<Option<Value>, Response> {
    let bound = match crate::json::bind(&px.request.body, &UMA_RESOURCE_STRICT) {
        Ok(j) => j,
        Err((crate::json::BindError::Null, _)) => return Ok(None),
        Err((crate::json::BindError::Mapping, _)) => {
            match crate::json::bind(&px.request.body, &UMA_RESOURCE_LOOSE) {
                Ok(j) => j,
                Err((crate::json::BindError::Null, _)) => return Ok(None),
                Err((e, class)) => return Err(e.response(class)),
            }
        }
        Err((e, class)) => return Err(e.response(class)),
    };
    let members = bound.members().map(<[_]>::to_vec).unwrap_or_default();
    let mut rep = serde_json::Map::new();
    for (k, v) in members {
        let v = v.value();
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            // `@JsonSetter("uri")`: a single URI replaces the set.
            "uri" => {
                rep.insert("uris".into(), json!([v]));
            }
            // `@JsonSetter("resource_scopes")` and `scopes` set the same field.
            "scopes" | "resource_scopes" => {
                let items: Vec<Value> = v
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| match s {
                        Value::String(name) => json!({ "name": name }),
                        other => other,
                    })
                    .collect();
                rep.insert("scopes".into(), Value::Array(items));
            }
            "owner" => {
                let owner = match v {
                    Value::String(id) => json!({ "id": id }),
                    other => other,
                };
                rep.insert("owner".into(), owner);
            }
            "_id" => {
                rep.insert("id".into(), v);
            }
            _ => {
                rep.insert(k, v);
            }
        }
    }
    Ok(Some(Value::Object(rep)))
}

fn model_error(px: &Protection<'_>, e: &ModelError) -> Response {
    match e {
        ModelError::Server(m) => {
            crate::oidc::log_uncaught(m);
            crate::admin::error(Some(px.realm), 500, crate::admin::SERVER_ERROR)
        }
        ModelError::BadRequest(m) => super::error_response(px.realm, 400, "invalid_request", m),
        ModelError::Validation(_) => {
            crate::admin::error(Some(px.realm), 400, r#"{"error":"unknown_error"}"#)
        }
    }
}

/// `checkResourceServerSettings`.
fn remote_management(px: &Protection<'_>) -> Result<(), Response> {
    let allowed = px
        .st
        .find("resource_server", &[("id", px.rs())])
        .is_some_and(|r| r.value("allow_rs_remote_mgmt").as_bool() == Some(true));
    if allowed {
        Ok(())
    } else {
        Err(super::error_response(
            px.realm,
            400,
            "not_supported",
            "Remote management is disabled.",
        ))
    }
}

fn empty(px: &Protection<'_>, status: u16) -> Response {
    crate::admin::security_headers_by_media_type(Response::new(status), px.request, Some(px.realm))
        .header("content-length", "0")
}

/// A 200/201 JSON entity, without `@NoCache`.
fn entity(px: &Protection<'_>, status: u16, body: String) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(px.realm), true).body(body)
}

fn write(j: &Json) -> String {
    let mut s = String::new();
    j.write(&mut s);
    s
}

/// `new UmaResourceRepresentation(ResourceRepresentation)` of a deep representation: no attributes; the scopes as
/// both `resource_scopes` (always) and `scopes` (when not empty).
fn uma_of_rep(rep: Json) -> Json {
    let Json::Object(members) = rep else {
        return rep;
    };
    let scopes = members
        .iter()
        .find(|(k, _)| k == "scopes")
        .map(|(_, v)| v.clone())
        .unwrap_or(Json::Array(Vec::new()));
    let mut out = Vec::new();
    for (k, v) in members {
        match k.as_str() {
            "attributes" | "scopes" => {}
            "uris" => {
                out.push((k, v));
                out.push(("resource_scopes".into(), scopes.clone()));
                if matches!(&scopes, Json::Array(items) if !items.is_empty()) {
                    out.push(("scopes".into(), scopes.clone()));
                }
            }
            _ => out.push((k, v)),
        }
    }
    Json::Object(out)
}

/// `new UmaResourceRepresentation(Resource)`: the owner by id only, the scopes by name only, the attributes.
fn uma_of_model(px: &Protection<'_>, id: &str) -> Result<Json, ModelError> {
    let rep = model::resource_rep(&px.st, px.rs(), id, true)?;
    let Json::Object(members) = rep else {
        return Ok(rep);
    };
    let names: Vec<Json> = model::resource_scopes(&px.st, id)
        .iter()
        .filter_map(|s| px.st.find("resource_server_scope", &[("id", s)]))
        .map(|s| Json::Object(vec![("name".into(), Json::String(s.s("name").to_owned()))]))
        .collect();
    let mut out = Vec::new();
    for (k, v) in members {
        match k.as_str() {
            "owner" => {
                let id = match &v {
                    Json::Object(o) => o.iter().find(|(k, _)| k == "id").map(|(_, v)| v.clone()),
                    _ => None,
                };
                out.push((
                    k,
                    Json::Object(id.map(|i| vec![("id".to_owned(), i)]).unwrap_or_default()),
                ));
            }
            "scopes" => {}
            "uris" => {
                out.push((k, v));
                out.push(("resource_scopes".into(), Json::Array(names.clone())));
                if !names.is_empty() {
                    out.push(("scopes".into(), Json::Array(names.clone())));
                }
            }
            _ => out.push((k, v)),
        }
    }
    Ok(Json::Object(out))
}

fn exists(px: &Protection<'_>, id: &str) -> bool {
    px.st
        .find(
            "resource_server_resource",
            &[("resource_server_id", px.rs()), ("id", id)],
        )
        .is_some()
}

pub(super) async fn handle(mut px: Protection<'_>, rest: &[&str]) -> Result<Response, String> {
    let method = px.request.method.clone();
    Ok(match (rest, method.as_str()) {
        ([], "POST") => {
            if let Err(r) = remote_management(&px) {
                return Ok(r);
            }
            let mut rep = match bind(&px) {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(empty(&px, 400)),
                Err(r) => return Ok(r),
            };
            // `ResourceService.create`: the owner defaults to the caller.
            let owner = text(field(&rep, "owner").and_then(|o| field(o, "id")))
                .unwrap_or_else(|| px.identity.id.clone());
            rep["owner"] = json!({ "id": owner });
            let realm = px.realm.id.clone();
            let rs = px.rs().to_owned();
            // `ResourceSetService.create`: the resource owner's name must be free.
            let name = text(field(&rep, "name")).unwrap_or_default();
            // `findByName(resourceServer, name, ownerId)` with the owner as given.
            if px
                .st
                .find(
                    "resource_server_resource",
                    &[
                        ("resource_server_id", &rs),
                        ("name", &name),
                        ("owner", &owner),
                    ],
                )
                .is_some()
            {
                return Ok(super::error_response(
                    px.realm,
                    409,
                    "invalid_request",
                    &format!("Resource with name [{name}] already exists."),
                ));
            }
            // `toModel` of a representation with an id updates that resource: the protection API ignores a
            // client-chosen `_id` only in the sense that it creates one when none exists.
            let known = scope_names(&px);
            let id = match model::resource_to_model(&mut px.st, &realm, &rs, &rep) {
                Ok(id) => id,
                Err(e) => return Ok(model_error(&px, &e)),
            };
            let mut event_source = rep.clone();
            event_source["id"] = json!(id);
            let ev = event(
                &px,
                Operation::Create,
                &format!("{}/{id}", relative_path(&px)),
                event_rep(&px, &event_source, &known, true),
            );
            let answer = match model::resource_rep(&px.st, &rs, &id, true) {
                Ok(j) => write(&uma_of_rep(j)),
                Err(e) => return Ok(model_error(&px, &e)),
            };
            let realm = px.realm;
            match px.commit_with(Some(ev)).await {
                Ok(()) => {
                    let r = Response::new(201)
                        .header("content-length", answer.len().to_string())
                        .header("Content-Type", "application/json;charset=UTF-8");
                    crate::realm::http::security_headers(r, Some(realm), true).body(answer)
                }
                Err(r) => r,
            }
        }
        ([], "GET") => find(&px).await?,
        ([id], "GET") => {
            if !exists(&px, id) {
                return Ok(empty(&px, 404));
            }
            match uma_of_model(&px, id) {
                Ok(j) => entity(&px, 200, write(&j)),
                Err(e) => model_error(&px, &e),
            }
        }
        ([id], "PUT") => {
            let id = id.to_string();
            let rep = match bind(&px) {
                Ok(r) => r,
                Err(r) => return Ok(r),
            };
            if !exists(&px, &id) {
                return Ok(empty(&px, 404));
            }
            let Some(mut rep) = rep else {
                crate::oidc::log_uncaught(
                    "NullPointerException: ResourceRepresentation.setId(String) on null",
                );
                return Ok(crate::admin::error(
                    Some(px.realm),
                    500,
                    crate::admin::SERVER_ERROR,
                ));
            };
            rep["id"] = json!(id);
            let realm = px.realm.id.clone();
            let rs = px.rs().to_owned();
            let known = scope_names(&px);
            if let Err(e) = model::resource_to_model(&mut px.st, &realm, &rs, &rep) {
                return Ok(model_error(&px, &e));
            }
            let ev = event(
                &px,
                Operation::Update,
                &relative_path(&px),
                event_rep(&px, &rep, &known, false),
            );
            let (realm, request) = (px.realm, px.request);
            match px.commit_with(Some(ev)).await {
                Ok(()) => crate::admin::no_content(request, Some(realm)),
                Err(r) => r,
            }
        }
        ([id], "DELETE") => {
            if let Err(r) = remote_management(&px) {
                return Ok(r);
            }
            let id = id.to_string();
            if !exists(&px, &id) {
                return Ok(empty(&px, 404));
            }
            let rs = px.rs().to_owned();
            // The representation is taken before the delete, to reach the lazily loaded fields.
            let rep = match model::resource_rep(&px.st, &rs, &id, true) {
                Ok(j) => write(&j),
                Err(e) => return Ok(model_error(&px, &e)),
            };
            model::delete_resource(&mut px.st, &rs, &id, true);
            let ev = event(&px, Operation::Delete, &relative_path(&px), rep);
            let (realm, request) = (px.realm, px.request);
            match px.commit_with(Some(ev)).await {
                Ok(()) => crate::admin::no_content(request, Some(realm)),
                Err(r) => r,
            }
        }
        ([] | [_], _) => crate::admin::error(Some(px.realm), 405, crate::admin::METHOD_NOT_ALLOWED),
        _ => crate::admin::error(Some(px.realm), 404, crate::admin::NOT_FOUND),
    })
}

fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

/// `ResourceSetService.find` (`JPAResourceStore.find`, ordered by name), `deep` answering representations and
/// otherwise ids.
async fn find(px: &Protection<'_>) -> Result<Response, String> {
    let q = |k: &str| super::query(px.request, k).filter(|v| !v.trim().is_empty());
    let flag =
        |k: &str| super::query(px.request, k).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let int = |k: &str| super::query(px.request, k).and_then(|v| v.trim().parse::<i64>().ok());
    let deep = flag("deep");
    let exact = flag("exactName");
    let matching_uri = flag("matchingUri");
    let first = int("first").unwrap_or(-1);
    let max = int("max").unwrap_or(DEFAULT_MAX);
    let rs = px.rs().to_owned();
    let st = &px.st;
    let owner = q("owner").map(|o| {
        px.realm
            .client_by_client_id(&o)
            .map(|c| c.id.clone())
            .or_else(|| {
                st.find(
                    "user_entity",
                    &[("realm_id", &px.realm.id), ("username", &o.to_lowercase())],
                )
                .map(|u| u.s("id").to_owned())
            })
            .unwrap_or(o)
    });
    let scope_ids: Option<Vec<String>> = q("scope").map(|s| {
        st.rows("resource_server_scope")
            .iter()
            .filter(|r| r.s("resource_server_id") == rs && contains_ignore_case(r.s("name"), &s))
            .map(|r| r.s("id").to_owned())
            .collect()
    });
    if scope_ids.as_ref().is_some_and(Vec::is_empty) {
        return Ok(list(px, "[]".into()));
    }
    let (id, name, uri, kind) = (q("_id"), q("name"), q("uri"), q("type"));
    let ordered = by_name(px).await?;
    let window = |ids: Vec<String>, first: i64, max: i64| -> Vec<String> {
        let skip = first.max(0) as usize;
        let it = ids.into_iter().skip(skip);
        if max > -1 {
            it.take(max as usize).collect()
        } else {
            it.collect()
        }
    };
    let found: Vec<String> = ordered
        .iter()
        .filter(|r| {
            let Some(row) = st.find("resource_server_resource", &[("id", r)]) else {
                return false;
            };
            id.as_deref().is_none_or(|i| i == r.as_str())
                && name.as_deref().is_none_or(|n| {
                    if exact {
                        row.s("name") == n
                    } else {
                        contains_ignore_case(row.s("name"), n)
                    }
                })
                && owner.as_deref().is_none_or(|o| row.s("owner") == o)
                && kind
                    .as_deref()
                    .is_none_or(|t| contains_ignore_case(row.o("type").unwrap_or(""), t))
                && uri.as_deref().is_none_or(|u| {
                    st.rows("resource_uris")
                        .iter()
                        .any(|x| x.s("resource_id") == r.as_str() && x.s("value") == u)
                })
                && scope_ids.as_ref().is_none_or(|ids| {
                    st.rows("resource_scope").iter().any(|x| {
                        x.s("resource_id") == r.as_str()
                            && ids.contains(&x.s("scope_id").to_owned())
                    })
                })
        })
        .cloned()
        .collect();
    let mut resources = window(found, first, max);
    if matching_uri && resources.is_empty() {
        // The resource server's own resources with URIs, matched with `PathMatcher`.
        let served: Vec<String> = ordered
            .iter()
            .filter(|r| {
                st.find("resource_server_resource", &[("id", r)])
                    .is_some_and(|row| row.s("owner") == rs)
                    && st
                        .rows("resource_uris")
                        .iter()
                        .any(|x| x.s("resource_id") == r.as_str())
            })
            .cloned()
            .collect();
        let served = window(served, first, if max > -1 { max } else { -1 });
        let mut entries: Vec<(String, String)> = Vec::new();
        for r in &served {
            for u in st
                .rows("resource_uris")
                .iter()
                .filter(|x| x.s("resource_id") == r.as_str())
            {
                entries.push((u.s("value").to_owned(), r.clone()));
            }
        }
        if let Some(m) =
            crate::authz::path_matcher::matches(&entries, uri.as_deref().unwrap_or_default())
        {
            resources = vec![m.clone()];
        }
    }
    let mut items = Vec::new();
    for r in resources {
        if deep {
            match model::resource_rep(st, &rs, &r, true) {
                Ok(j) => items.push(write(&j)),
                Err(e) => return Ok(model_error(px, &e)),
            }
        } else {
            items.push(json_string(&r));
        }
    }
    Ok(list(px, format!("[{}]", items.join(","))))
}

/// A `@NoCache` list answer.
fn list(px: &Protection<'_>, body: String) -> Response {
    crate::admin::entity(Some(px.realm), body)
}

/// The resource server's resources ordered by name in the database's collation.
async fn by_name(px: &Protection<'_>) -> Result<Vec<String>, String> {
    let mut rows: Vec<(String, String)> = px
        .st
        .rows("resource_server_resource")
        .iter()
        .filter(|r| r.s("resource_server_id") == px.rs())
        .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
        .collect();
    crate::storage::collation::sort_by_key(&mut rows, |r| r.0.as_str()).await?;
    Ok(rows.into_iter().map(|(_, id)| id).collect())
}
