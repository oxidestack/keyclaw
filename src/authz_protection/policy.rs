//! `uma-policy` (`UserManagedPermissionService`): the permissions the owner of a resource with owner managed access
//! creates, reads, changes, deletes and lists.

use serde_json::{Value, json};

use super::Protection;
use crate::admin::clients::serialize;
use crate::admin::events::Operation;
use crate::authz::RowExt;
use crate::authz::resource_server::{self as model, Error as ModelError, Mode};
use crate::authz::uma_permission;
use crate::http1::{Request, Response};
use crate::json::{BindError, Class, Json, Shape, json_string};
use crate::realm::import::{field, text};
use crate::realm::rows::Staging;

/// `Constants.DEFAULT_MAX_RESULTS`.
const DEFAULT_MAX: i64 = 100;

const STRINGS: Shape = Shape::List(&Shape::Str);

/// `UmaPermissionRepresentation`, in Jackson's write order.
static UMA_PERMISSION: Class = Class {
    name: "UmaPermissionRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("type", Shape::Str),
        ("policies", STRINGS),
        ("resources", STRINGS),
        ("scopes", STRINGS),
        ("logic", Shape::Str),
        ("decisionStrategy", Shape::Str),
        ("owner", Shape::Str),
        ("resourceType", Shape::Str),
        (
            "resourcesData",
            Shape::List(&Shape::Class(&crate::admin::clients::RESOURCE_REP)),
        ),
        (
            "scopesData",
            Shape::List(&Shape::Class(&crate::admin::clients::SCOPE_REP)),
        ),
        ("roles", STRINGS),
        ("groups", STRINGS),
        ("clients", STRINGS),
        ("users", STRINGS),
        ("condition", Shape::Str),
    ],
};

fn refuse(px: &Protection<'_>, status: u16, error: &str, description: &str) -> Response {
    super::error_response(px.realm, status, error, description)
}

fn invalid(px: &Protection<'_>, description: &str) -> Response {
    refuse(px, 400, "invalid_request", description)
}

/// The database refusing the write.
fn duplicate(px: &Protection<'_>) -> Response {
    refuse(px, 409, "conflict", "Duplicate resource error")
}

fn model_error(px: &Protection<'_>, e: &ModelError) -> Response {
    match e {
        ModelError::Server(m) => {
            crate::oidc::log_uncaught(m);
            crate::admin::error(Some(px.realm), 500, crate::admin::SERVER_ERROR)
        }
        ModelError::BadRequest(m) => invalid(px, m),
        ModelError::Validation(_) => {
            crate::admin::error(Some(px.realm), 400, r#"{"error":"unknown_error"}"#)
        }
    }
}

/// The representation the body holds, its null members left out.
fn bind(body: &[u8]) -> Result<Value, (BindError, &'static str)> {
    let mut value = crate::json::bind(body, &UMA_PERMISSION)?.value();
    if let Some(members) = value.as_object_mut() {
        members.retain(|_, v| !v.is_null());
    }
    Ok(value)
}

fn strings(rep: &Value, property: &str) -> Vec<String> {
    model::rep_set(rep, property).unwrap_or_default()
}

/// `checkRequest`: the caller owns the resource, its access is owner managed and the resource server lets it be
/// managed remotely. With a representation, its scopes are the resource's (all of them when it names none).
fn check_request(
    px: &Protection<'_>,
    resource: &str,
    rep: Option<&mut Value>,
) -> Result<(), Response> {
    let rs = px.rs();
    let Some(row) = px.st.find(
        "resource_server_resource",
        &[("resource_server_id", rs), ("id", resource)],
    ) else {
        return Err(invalid(
            px,
            &format!("Resource [{resource}] cannot be found"),
        ));
    };
    if row.s("owner") != px.identity.id {
        return Err(invalid(
            px,
            &format!("Only resource owner can access policies for resource [{resource}]"),
        ));
    }
    if row.value("owner_managed_access").as_bool() != Some(true) {
        return Err(invalid(
            px,
            "Only resources with owner managed accessed can have policies",
        ));
    }
    let remote = px
        .st
        .find("resource_server", &[("id", rs)])
        .is_some_and(|r| r.value("allow_rs_remote_mgmt").as_bool() == Some(true));
    if !remote {
        return Err(refuse(
            px,
            403,
            "request_not_supported",
            &format!("Remote Resource Management not enabled on resource server [{rs}]"),
        ));
    }
    let Some(rep) = rep else {
        return Ok(());
    };
    let known: Vec<String> = model::resource_scopes(&px.st, resource)
        .iter()
        .filter_map(|id| px.st.find("resource_server_scope", &[("id", id)]))
        .map(|s| s.s("name").to_owned())
        .collect();
    check_representation(rep, resource, &known).map_err(|d| invalid(px, &d))
}

/// `checkRequest`'s part on the representation, for a resource with the scopes `known`; a representation naming no
/// scope gets all of them.
fn check_representation(rep: &mut Value, resource: &str, known: &[String]) -> Result<(), String> {
    // An associated policy is one the permission makes for its own sets, never one the representation names.
    if rep.get("policies").is_some_and(|p| !p.is_null()) {
        return Err("Policies cannot be set on a user-managed permission".into());
    }
    if rep.get("resourceType").is_some_and(|t| !t.is_null()) {
        return Err("Resource type cannot be set on a user-managed permission".into());
    }
    let wanted = strings(rep, "scopes");
    if wanted.is_empty() {
        rep["scopes"] = json!(known);
    } else if !wanted.iter().all(|s| known.contains(s)) {
        return Err(format!(
            "Some of the scopes [[{}]] are not valid for resource [{resource}]",
            wanted.join(", ")
        ));
    }
    if strings(rep, "resources").iter().any(|r| r != resource) {
        return Err("Invalid resource".into());
    }
    Ok(())
}

/// The resource of the permission `caller` may read, change and delete through this endpoint: a `uma` policy they
/// own, of one resource.
fn owned_resource(st: &Staging, rs: &str, policy: &str, caller: &str) -> Option<String> {
    let row = st.find(
        "resource_server_policy",
        &[("resource_server_id", rs), ("id", policy)],
    )?;
    if row.s("type") != "uma" || row.o("owner") != Some(caller) {
        return None;
    }
    let mut linked = st
        .rows("resource_policy")
        .into_iter()
        .filter(|r| r.s("policy_id") == policy)
        .map(|r| r.s("resource_id").to_owned());
    linked.next().filter(|_| linked.next().is_none())
}

/// [`owned_resource`], or the 404 of a policy that does not exist.
fn associated_resource(px: &Protection<'_>, policy: &str) -> Result<String, Response> {
    owned_resource(&px.st, px.rs(), policy, &px.identity.id).ok_or_else(|| {
        refuse(
            px,
            404,
            "invalid_request",
            &format!("Policy with [{policy}] does not exist"),
        )
    })
}

fn representation(px: &Protection<'_>, policy: &str) -> String {
    let mut out = String::new();
    uma_permission::representation(&px.st, policy).write(&mut out);
    out
}

fn answer(px: &Protection<'_>, status: u16, body: String) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(px.realm), true).body(body)
}

/// 204 of a resource or scope filter that names nothing (`@NoCache`, no content).
fn nothing_found(px: &Protection<'_>) -> Response {
    let r = Response::new(204).header("Cache-Control", "no-cache");
    crate::realm::http::security_headers(r, Some(px.realm), false)
}

async fn create(mut px: Protection<'_>, resource: &str) -> Result<Response, String> {
    let mut rep = match bind(&px.request.body) {
        Ok(rep) => rep,
        Err((BindError::Null, _)) => {
            return Ok(model_error(
                &px,
                &ModelError::Server("the representation is null".into()),
            ));
        }
        Err((e, class)) => return Ok(e.response(class)),
    };
    if field(&rep, "id").is_some() {
        return Ok(invalid(
            &px,
            "Newly created uma policies should not have an id",
        ));
    }
    if let Err(r) = check_request(&px, resource, Some(&mut rep)) {
        return Ok(r);
    }
    let mut resources = strings(&rep, "resources");
    if !resources.iter().any(|r| r == resource) {
        resources.push(resource.to_owned());
    }
    rep["resources"] = json!(resources);
    rep["owner"] = json!(px.identity.id);
    rep["type"] = json!("uma");
    let rs = px.rs().to_owned();
    let name = text(field(&rep, "name"));
    if let Some(name) = &name
        && model::policy_by_name(&px.st, &rs, name).is_some()
    {
        return Ok(refuse(
            &px,
            409,
            &format!("Policy with name [{name}] already exists"),
            "Conflicting policy",
        ));
    }
    let Some(name) = name else {
        return Ok(duplicate(&px));
    };
    let id = model::insert_policy(&mut px.st, &rs, None, "uma", &name, None);
    if let Err(e) = model::policy_to_model(&mut px.st, &px.realm.id, &rs, &id, &rep, Mode::Create) {
        return Ok(model_error(&px, &e));
    }
    // `findById` of the new permission, before anything is written: a refusal rolls it back.
    let checked = associated_resource(&px, &id).and_then(|r| check_request(&px, &r, None));
    if let Err(r) = checked {
        return Ok(r);
    }
    let response = answer(&px, 200, representation(&px, &id));
    Ok(match px.commit().await {
        Ok(()) => response,
        Err(r) => r,
    })
}

/// The event's representation, written as Jackson writes the class.
fn event_rep(rep: &str) -> String {
    let Some(tree) = crate::json::parse(rep) else {
        return String::new();
    };
    serialize(&tree, Shape::Class(&UMA_PERMISSION), &|_, _, t| Some(t)).unwrap_or_default()
}

async fn update(mut px: Protection<'_>, policy: &str) -> Result<Response, String> {
    let failed = "Failed to parse representation";
    let mut rep = match bind(&px.request.body) {
        Ok(rep) => rep,
        Err((BindError::Null, _)) => {
            let e = ModelError::Server("the representation is null".into());
            return Ok(model_error(&px, &e));
        }
        Err(_) => return Ok(invalid(&px, failed)),
    };
    let resource = match associated_resource(&px, policy) {
        Ok(r) => r,
        Err(r) => return Ok(r),
    };
    let resources = strings(&rep, "resources");
    // An empty list would leave the permission without a resource, and so out of its owner's reach.
    if rep.get("resources").is_some() && resources != [resource.as_str()] {
        return Ok(invalid(&px, "Uma permission resource cannot be changed"));
    }
    // `checkRequest` fills the scopes of its own copy; the update reads the payload again.
    if let Err(r) = check_request(&px, &resource, Some(&mut rep.clone())) {
        return Ok(r);
    }
    rep["id"] = json!(policy);
    rep["type"] = json!("uma");
    // The representation's field defaults.
    for (property, value) in [("logic", "POSITIVE"), ("decisionStrategy", "UNANIMOUS")] {
        if field(&rep, property).is_none() {
            rep[property] = json!(value);
        }
    }
    let rs = px.rs().to_owned();
    let name = text(field(&rep, "name"));
    // The name's unique key, and its column's `NOT NULL`.
    if name.is_none_or(|n| model::policy_by_name(&px.st, &rs, &n).is_some_and(|p| p != policy)) {
        return Ok(duplicate(&px));
    }
    if let Err(e) =
        model::policy_to_model(&mut px.st, &px.realm.id, &rs, policy, &rep, Mode::Update)
    {
        return Ok(model_error(&px, &e));
    }
    let event = super::event(
        &px,
        "AUTHORIZATION_POLICY",
        Operation::Update,
        &super::relative_path(&px),
        event_rep(&rep.to_string()),
    );
    let response = crate::realm::http::security_headers(Response::new(201), Some(px.realm), true)
        .header("content-length", "0");
    Ok(match px.commit_with(Some(event)).await {
        Ok(()) => response,
        Err(r) => r,
    })
}

async fn delete(mut px: Protection<'_>, policy: &str) -> Result<Response, String> {
    let checked = associated_resource(&px, policy).and_then(|r| check_request(&px, &r, None));
    if let Err(r) = checked {
        return Ok(r);
    }
    if crate::authz::tickets::hold(&px.st, policy) {
        return Ok(duplicate(&px));
    }
    let removed = representation(&px, policy);
    let rs = px.rs().to_owned();
    uma_permission::on_remove(&mut px.st, &rs, policy);
    model::delete_policy(&mut px.st, &rs, policy);
    let event = super::event(
        &px,
        "AUTHORIZATION_POLICY",
        Operation::Delete,
        &super::relative_path(&px),
        removed,
    );
    let response = crate::admin::no_content(px.request, Some(px.realm));
    Ok(match px.commit_with(Some(event)).await {
        Ok(()) => response,
        Err(r) => r,
    })
}

fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

/// `find`: the caller's `uma` permissions by name, filtered by name, resource (id, else part of the name of one of
/// the caller's) and scope (id, else part of a name), and paged.
async fn find(px: Protection<'_>) -> Result<Response, String> {
    let filter = |k: &str| super::query(px.request, k).filter(|v| !v.trim().is_empty());
    let mut page = [-1, DEFAULT_MAX];
    for (slot, key) in page.iter_mut().zip(["first", "max"]) {
        if let Some(v) = super::query(px.request, key) {
            let Ok(n) = v.parse::<i32>() else {
                return Ok(crate::admin::error(
                    Some(px.realm),
                    404,
                    crate::admin::NOT_FOUND,
                ));
            };
            *slot = i64::from(n);
        }
    }
    let [first, max] = page;
    let st = &px.st;
    let rs = px.rs();
    let mut by_name: Vec<(String, String)> = st
        .rows("resource_server_policy")
        .iter()
        .filter(|r| {
            r.s("resource_server_id") == rs
                && r.s("type") == "uma"
                && r.o("owner") == Some(px.identity.id.as_str())
        })
        .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
        .collect();
    if let Some(name) = filter("name") {
        by_name.retain(|(n, _)| contains_ignore_case(n, &name));
    }
    if let Some(wanted) = filter("resource") {
        let found = st
            .find(
                "resource_server_resource",
                &[("resource_server_id", rs), ("id", &wanted)],
            )
            .map(|r| r.s("id").to_owned());
        let found = match found {
            Some(id) => Some(id),
            None => {
                let mut named: Vec<(String, String)> = st
                    .rows("resource_server_resource")
                    .iter()
                    .filter(|r| {
                        r.s("resource_server_id") == rs
                            && r.s("owner") == px.identity.id
                            && contains_ignore_case(r.s("name"), &wanted)
                    })
                    .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
                    .collect();
                crate::storage::collation::sort_by_key(&mut named, |r| r.0.as_str()).await?;
                named.into_iter().next().map(|(_, id)| id)
            }
        };
        let Some(resource) = found else {
            return Ok(nothing_found(&px));
        };
        by_name.retain(|(_, id)| {
            st.find(
                "resource_policy",
                &[("policy_id", id), ("resource_id", &resource)],
            )
            .is_some()
        });
    }
    if let Some(wanted) = filter("scope") {
        let found = match model::scope_id(st, rs, &wanted, false) {
            Some(id) => Some(id),
            None => {
                let mut named: Vec<(String, String)> = st
                    .rows("resource_server_scope")
                    .iter()
                    .filter(|r| {
                        r.s("resource_server_id") == rs
                            && contains_ignore_case(r.s("name"), &wanted)
                    })
                    .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
                    .collect();
                crate::storage::collation::sort_by_key(&mut named, |r| r.0.as_str()).await?;
                named.into_iter().next().map(|(_, id)| id)
            }
        };
        let Some(scope) = found else {
            return Ok(nothing_found(&px));
        };
        by_name.retain(|(_, id)| {
            st.find("scope_policy", &[("policy_id", id), ("scope_id", &scope)])
                .is_some()
        });
    }
    crate::storage::collation::sort_by_key(&mut by_name, |r| r.0.as_str()).await?;
    let items: Vec<String> = by_name
        .iter()
        .skip(usize::try_from(first).unwrap_or(0))
        .take(usize::try_from(max).unwrap_or(usize::MAX))
        .map(|(_, id)| representation(&px, id))
        .collect();
    let body = format!("[{}]", items.join(","));
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/json;charset=UTF-8");
    Ok(crate::realm::http::security_headers(r, Some(px.realm), true).body(body))
}

/// `@Consumes("application/json")` of `create` and `update`.
fn consumed(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|v| {
        let media = v.split(';').next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case("application/json")
    })
}

pub(super) async fn handle(px: Protection<'_>, rest: &[&str]) -> Result<Response, String> {
    let method = px.request.method.clone();
    if rest.len() == 1 && matches!(method.as_str(), "POST" | "PUT") && !consumed(px.request) {
        return Ok(crate::admin::error(
            Some(px.realm),
            415,
            r#"{"error":"The content-type header value did not match the value in @Consumes"}"#,
        )
        .reason("Unsupported Media Type"));
    }
    match (rest, method.as_str()) {
        ([], "GET") => find(px).await,
        ([resource], "POST") => create(px, resource).await,
        ([policy], "GET") => Ok(
            match associated_resource(&px, policy).and_then(|r| check_request(&px, &r, None)) {
                Ok(()) => answer(&px, 200, representation(&px, policy)),
                Err(r) => r,
            },
        ),
        ([policy], "PUT") => update(px, policy).await,
        ([policy], "DELETE") => delete(px, policy).await,
        ([_], _) => Ok(crate::admin::error(
            Some(px.realm),
            405,
            crate::admin::METHOD_NOT_ALLOWED,
        )),
        _ => Ok(crate::admin::error(
            Some(px.realm),
            404,
            crate::admin::NOT_FOUND,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{Table, Tables};

    fn known() -> Vec<String> {
        vec!["view".into(), "edit".into()]
    }

    fn checked(rep: Value) -> Result<(), String> {
        check_representation(&mut rep.clone(), "r1", &known())
    }

    #[test]
    fn a_representation_names_only_the_resource_of_the_path() {
        assert_eq!(checked(json!({})), Ok(()));
        assert_eq!(checked(json!({"resources": []})), Ok(()));
        assert_eq!(checked(json!({"resources": ["r1"]})), Ok(()));
        for resources in [json!(["r2"]), json!(["r1", "r2"]), json!(["name-of-r1"])] {
            assert_eq!(
                checked(json!({"resources": resources})),
                Err("Invalid resource".into())
            );
        }
    }

    #[test]
    fn a_representation_names_no_policies() {
        for policies in [json!([]), json!(["a-policy"])] {
            assert_eq!(
                checked(json!({"policies": policies})),
                Err("Policies cannot be set on a user-managed permission".into())
            );
        }
        assert_eq!(checked(json!({"policies": null})), Ok(()));
    }

    #[test]
    fn a_representation_has_no_resource_type() {
        for ty in ["document", ""] {
            assert_eq!(
                checked(json!({"resourceType": ty, "scopes": ["nope"]})),
                Err("Resource type cannot be set on a user-managed permission".into())
            );
        }
    }

    #[test]
    fn only_the_owner_of_a_uma_policy_of_one_resource_reaches_it() {
        let policy =
            |id: &str, kind: &str, owner: Value| vec![json!(id), json!("rs"), json!(kind), owner];
        let link = |policy: &str, resource: &str| vec![json!(resource), json!(policy)];
        let table = |name: &str, columns: &[&str], rows| Table {
            name: name.into(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows,
        };
        let st = Staging::stored(Tables(vec![
            table(
                "resource_server_policy",
                &["id", "resource_server_id", "type", "owner"],
                vec![
                    policy("mine", "uma", json!("alice")),
                    policy("admins", "resource", Value::Null),
                    policy("unowned", "uma", Value::Null),
                    policy("typed", "resource", json!("alice")),
                    policy("wide", "uma", json!("alice")),
                    policy("bare", "uma", json!("alice")),
                ],
            ),
            table(
                "resource_policy",
                &["resource_id", "policy_id"],
                vec![
                    link("mine", "r1"),
                    link("admins", "r1"),
                    link("unowned", "r1"),
                    link("typed", "r1"),
                    link("wide", "r1"),
                    link("wide", "r2"),
                ],
            ),
        ]));
        assert_eq!(
            owned_resource(&st, "rs", "mine", "alice"),
            Some("r1".into())
        );
        assert_eq!(owned_resource(&st, "rs", "mine", "bob"), None);
        for other in ["admins", "unowned", "typed", "wide", "bare", "absent"] {
            assert_eq!(owned_resource(&st, "rs", other, "alice"), None, "{other}");
        }
    }
}
