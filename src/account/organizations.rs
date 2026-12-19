//! `/organizations` (`OrganizationsResource`) and `/resources` (`ResourcesService`, UMA with authorization services
//! off) of the account REST API.

use serde_json::{Value, json};

use super::{Auth, MANAGE_ACCOUNT, METHOD_NOT_ALLOWED, NOT_FOUND, VIEW_PROFILE};
use crate::http1::{Request, Response};
use crate::store;

const RESOURCE_NOT_FOUND: &str = r#"{"error":"resource_not_found"}"#;

/// `AccountRestService.organizations()`: `requireOneOf(manage-account, view-profile)`, then
/// `getOrganizations`: `OrganizationProvider.getByMember(user)` as `OrganizationRepresentation`s (`id`, `name`,
/// `alias`, `enabled`, `description`, `domains`, Jackson's order, nulls left out). The realm's `organizationsEnabled`
/// flag does not matter here (oracle). The domains are a `Set` upstream, written here by name.
pub(super) async fn organizations(
    request: &Request,
    auth: &Auth<'_>,
    rest: &str,
) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    if !rest.is_empty() {
        return Ok(auth.error(404, NOT_FOUND));
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return Ok(auth.error(405, METHOD_NOT_ALLOWED));
    }
    let backend = store::backend();
    let groups: Vec<String> = backend
        .select("user_group_membership", &[("user_id", json!(auth.user.id))])
        .await?
        .iter()
        .map(|m| m.str("group_id").to_owned())
        .collect();
    let mut items = Vec::new();
    for org in backend
        .select("org", &[("realm_id", json!(auth.realm.id))])
        .await?
        .iter()
    {
        if !groups.iter().any(|g| g == org.str("group_id")) {
            continue;
        }
        let mut names: Vec<String> = backend
            .select("org_domain", &[("org_id", json!(org.str("id")))])
            .await?
            .iter()
            .map(|d| d.str("name").to_owned())
            .collect();
        names.sort();
        let mut rep = serde_json::Map::new();
        rep.insert("id".into(), json!(org.str("id")));
        rep.insert("name".into(), json!(org.str("name")));
        rep.insert("alias".into(), json!(org.str("alias")));
        let enabled = org.value("enabled");
        rep.insert(
            "enabled".into(),
            json!(
                enabled
                    .as_bool()
                    .unwrap_or_else(|| matches!(enabled.as_str(), Some("true" | "t" | "1")))
            ),
        );
        if let Some(d) = org.opt("description") {
            rep.insert("description".into(), json!(d));
        }
        rep.insert("domains".into(), json!(names));
        items.push(Value::Object(rep).to_string());
    }
    Ok(auth.entity(request, format!("[{}]", items.join(",")), false))
}

/// `AccountRestService.resources()`: `requireOneOf(manage-account, view-profile)`, then `ResourcesService`. With no
/// authorization services every listing is empty; `{id}` is a sub-resource locator that finds no resource, so every
/// other path or method under it is a 404 `resource_not_found`.
pub(super) async fn resources(
    request: &Request,
    auth: &Auth<'_>,
    rest: &str,
) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    let get = matches!(request.method.as_str(), "GET" | "HEAD");
    match rest {
        "" if get => Ok(auth.entity(request, "[]".into(), false)),
        "" => Ok(auth.error(405, METHOD_NOT_ALLOWED)),
        "shared-with-me" | "shared-with-others" | "pending-requests" if get => {
            Ok(auth.entity(request, "[]".into(), false))
        }
        _ => Ok(auth.error(404, RESOURCE_NOT_FOUND)),
    }
}
