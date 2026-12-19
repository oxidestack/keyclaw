//! `permission` (`PermissionService` over `AbstractPermissionService`): a permission ticket for the requested
//! resources and scopes, a `PermissionTicketToken` signed as an internal token (HS512).

use serde_json::Value;

use super::Protection;
use crate::authz::RowExt;
use crate::http1::Response;
use crate::json::{Class, Shape, json_string};

const STRINGS: Shape = Shape::List(&Shape::Str);

/// `PermissionRequest` as Jackson binds it.
static PERMISSION_REQUEST: Class = Class {
    name: "PermissionRequest",
    properties: &[
        ("resource_id", Shape::Str),
        ("resource_scopes", STRINGS),
        ("resource_server_id", Shape::Str),
        ("claims", Shape::Any),
    ],
};

static REQUESTS: Shape = Shape::Class(&PERMISSION_REQUEST);

/// One requested permission: the resource (none for scopes alone) and the scope names, deduplicated.
pub(crate) struct Requested {
    pub resource: Option<String>,
    pub scopes: Vec<String>,
}

/// A refusal of `verifyRequestedResource`: `(error, description)`, answered 400.
pub(crate) type Refusal = (&'static str, String);

/// `AbstractPermissionService.verifyRequestedResource` for the requests' `(resource_id, resource_scopes)`.
pub(crate) fn verify_requested(
    px: &Protection<'_>,
    requests: &[(Option<String>, Option<Vec<String>>)],
) -> Result<Vec<Requested>, Refusal> {
    let st = &px.st;
    let rs = px.rs();
    let mut out = Vec::new();
    for (resource_id, scopes) in requests {
        let mut resources: Vec<String> = Vec::new();
        match resource_id {
            None => {
                if scopes.as_ref().is_none_or(Vec::is_empty) {
                    return Err((
                        "invalid_resource_id",
                        "Resource id or name not provided.".into(),
                    ));
                }
            }
            Some(id) => {
                if st
                    .find(
                        "resource_server_resource",
                        &[("resource_server_id", rs), ("id", id)],
                    )
                    .is_some()
                {
                    resources.push(id.clone());
                } else {
                    if let Some(r) = st.find(
                        "resource_server_resource",
                        &[
                            ("resource_server_id", rs),
                            ("name", id),
                            ("owner", &px.identity.id),
                        ],
                    ) {
                        resources.push(r.s("id").to_owned());
                    }
                    if !px.identity.resource_server
                        && let Some(r) = st.find(
                            "resource_server_resource",
                            &[("resource_server_id", rs), ("name", id), ("owner", rs)],
                        )
                    {
                        resources.push(r.s("id").to_owned());
                    }
                }
                if resources.is_empty() {
                    return Err((
                        "invalid_resource_id",
                        format!("Resource set with id [{id}] does not exists in this server."),
                    ));
                }
            }
        }
        if resources.is_empty() {
            out.push(Requested {
                resource: None,
                scopes: verify_scopes(px, scopes.as_deref(), None)?,
            });
        } else {
            for r in resources {
                let scopes = verify_scopes(px, scopes.as_deref(), Some(&r))?;
                out.push(Requested {
                    resource: Some(r),
                    scopes,
                });
            }
        }
    }
    Ok(out)
}

/// `verifyRequestedScopes`: each name among the resource's scopes (or its type's, from the resource server's own
/// resources of that type), or the resource server's scopes with no resource.
fn verify_scopes(
    px: &Protection<'_>,
    scopes: Option<&[String]>,
    resource: Option<&str>,
) -> Result<Vec<String>, Refusal> {
    let st = &px.st;
    let rs = px.rs();
    let mut out: Vec<String> = Vec::new();
    for name in scopes.unwrap_or_default() {
        let found = match resource {
            Some(r) => {
                let own = crate::authz::resource_server::resource_scopes(st, r)
                    .iter()
                    .filter_map(|s| st.find("resource_server_scope", &[("id", s)]))
                    .any(|s| s.s("name") == name);
                own || st
                    .find("resource_server_resource", &[("id", r)])
                    .and_then(|row| row.o("type").map(str::to_owned))
                    .is_some_and(|t| {
                        st.rows("resource_server_resource")
                            .iter()
                            .filter(|b| {
                                b.s("resource_server_id") == rs
                                    && b.o("type") == Some(t.as_str())
                                    && b.s("owner") == rs
                            })
                            .flat_map(|b| {
                                crate::authz::resource_server::resource_scopes(st, b.s("id"))
                            })
                            .filter_map(|s| st.find("resource_server_scope", &[("id", &s)]))
                            .any(|s| s.s("name") == name)
                    })
            }
            None => st
                .find(
                    "resource_server_scope",
                    &[("resource_server_id", rs), ("name", name)],
                )
                .is_some(),
        };
        if !found {
            return Err(("invalid_scope", format!("Scope [{name}] is invalid")));
        }
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    Ok(out)
}

/// `PermissionTicketToken` of `permissions` for the caller's token, signed.
pub(crate) fn ticket(
    px: &Protection<'_>,
    permissions: &[Requested],
    claims: &[(String, Value)],
) -> Result<String, String> {
    let token = &px.identity.token.claims;
    let mut s = String::from("{");
    let mut sep = "";
    for k in ["exp", "nbf", "iat"] {
        if let Some(v) = token.get(k).filter(|v| !v.is_null()) {
            s.push_str(&format!("{sep}\"{k}\":{v}"));
            sep = ",";
        }
    }
    let perms: Vec<String> = permissions
        .iter()
        .map(|p| {
            let mut m = Vec::new();
            if !p.scopes.is_empty() {
                let items: Vec<String> = p.scopes.iter().map(|x| json_string(x)).collect();
                m.push(format!("\"scopes\":[{}]", items.join(",")));
            }
            if let Some(r) = &p.resource {
                m.push(format!("\"rsid\":{}", json_string(r)));
            }
            format!("{{{}}}", m.join(","))
        })
        .collect();
    s.push_str(&format!("{sep}\"permissions\":[{}]", perms.join(",")));
    if !claims.is_empty() {
        let items: Vec<String> = claims
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), v))
            .collect();
        s.push_str(&format!(",\"claims\":{{{}}}", items.join(",")));
    }
    let jti = format!(
        "{}-{}",
        crate::crypto::secure_uuid(),
        crate::clock::current_time_millis()
    );
    s.push_str(&format!(",\"jti\":{}", json_string(&jti)));
    let aud = crate::oidc::verify::realm_url(px.request, px.realm);
    s.push_str(&format!(",\"aud\":{}", json_string(&aud)));
    if let Some(sub) = token.get("sub").and_then(Value::as_str) {
        s.push_str(&format!(",\"sub\":{}", json_string(sub)));
    }
    if let Some(azp) = token.get("azp").and_then(Value::as_str) {
        s.push_str(&format!(",\"azp\":{}", json_string(azp)));
    }
    s.push('}');
    sign_internal(px.realm, &s)
}

/// Token category `INTERNAL` (`TokenCategory`): the realm's HS512 key, header type `JWT`.
pub(crate) fn sign_internal(realm: &crate::realm::Realm, payload: &str) -> Result<String, String> {
    let key = realm
        .active_key("SIG", "HS512")
        .ok_or_else(|| "no active HS512 key".to_owned())?;
    crate::oidc::jose::sign(key, "HS512", "JWT", payload)
        .ok_or_else(|| "cannot sign HS512".to_owned())
}

/// `StringListMapDeserializer` over a request's `claims`: each value a list of strings (a single value becomes one).
pub(crate) fn claims_of(v: &Value) -> Vec<(String, Value)> {
    let Some(o) = v.as_object() else {
        return Vec::new();
    };
    o.iter()
        .map(|(k, v)| {
            let list: Vec<Value> = match v {
                Value::Array(items) => items
                    .iter()
                    .map(|i| Value::String(i.as_str().map_or_else(|| i.to_string(), str::to_owned)))
                    .collect(),
                Value::Null => Vec::new(),
                other => vec![Value::String(
                    other
                        .as_str()
                        .map_or_else(|| other.to_string(), str::to_owned),
                )],
            };
            (k.clone(), Value::Array(list))
        })
        .collect()
}

/// `POST permission`.
pub(super) async fn handle(px: Protection<'_>, rest: &[&str]) -> Result<Response, String> {
    match (rest, px.request.method.as_str()) {
        ([], "POST") => {}
        ([], _) => {
            return Ok(crate::admin::error(
                Some(px.realm),
                405,
                crate::admin::METHOD_NOT_ALLOWED,
            ));
        }
        _ => {
            return Ok(crate::admin::error(
                Some(px.realm),
                404,
                crate::admin::NOT_FOUND,
            ));
        }
    }
    let bound = match crate::json::bind_shape(
        &px.request.body,
        Shape::List(&REQUESTS),
        "PermissionRequest",
    ) {
        Ok(j) => Some(j.value()),
        Err((crate::json::BindError::Null, _)) => None,
        Err((e, class)) => return Ok(e.response(class)),
    };
    let items = bound
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    if items.is_empty() {
        return Ok(super::error_response(
            px.realm,
            400,
            "invalid_permission_request",
            "Invalid permission request.",
        ));
    }
    let requests: Vec<(Option<String>, Option<Vec<String>>)> = items
        .iter()
        .map(|i| {
            let id = i
                .get("resource_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let scopes = i.get("resource_scopes").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            });
            (id, scopes)
        })
        .collect();
    let permissions = match verify_requested(&px, &requests) {
        Ok(p) => p,
        Err((error, description)) => {
            return Ok(super::error_response(px.realm, 400, error, &description));
        }
    };
    // `claims.putAll` over the requests in order: a later request's claim replaces an earlier one's.
    let mut claims: Vec<(String, Value)> = Vec::new();
    for i in &items {
        if let Some(c) = i.get("claims") {
            for (k, v) in claims_of(c) {
                match claims.iter_mut().find(|(n, _)| *n == k) {
                    Some(slot) => slot.1 = v,
                    None => claims.push((k, v)),
                }
            }
        }
    }
    let ticket = ticket(&px, &permissions, &claims)?;
    let body = format!(r#"{{"ticket":{}}}"#, json_string(&ticket));
    let r = Response::new(201)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    Ok(crate::realm::http::security_headers(r, Some(px.realm), true).body(body))
}
