//! User-managed permissions: the `uma` policy type (`UMAPolicyProviderFactory`). A permission owned by a user, whose
//! roles, groups, clients, users and script condition are each one associated policy with a random name and the same
//! owner.

use serde_json::{Value, json};

use super::RowExt;
use super::resource_server::{self as model, Mode, Result};
use crate::json::Json;
use crate::realm::rows::Staging;

/// The representation's sets that become one associated policy each, in the order upstream creates them.
const SETS: [(&str, &str); 4] = [
    ("roles", "role"),
    ("groups", "group"),
    ("clients", "client"),
    ("users", "user"),
];

/// The values a set gives its associated policy, in the shape that policy type's representation takes.
fn values(kind: &str, set: &[String]) -> Value {
    match kind {
        "role" => set
            .iter()
            .map(|r| json!({ "id": r, "required": false }))
            .collect(),
        "group" => set
            .iter()
            .map(|g| json!({ "path": g, "extendChildren": false }))
            .collect(),
        _ => set.iter().map(|v| json!(v)).collect(),
    }
}

fn is_script(kind: &str) -> bool {
    kind == "js" || kind.starts_with("script-")
}

/// `createRolePolicy` and its siblings: a policy of `kind` with a random name, owned by the permission's owner and
/// associated with it.
fn create_child(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    policy: &str,
    owner: Option<&str>,
    kind: &str,
    member: Option<(&str, Value)>,
) -> Result<()> {
    let name = crate::crypto::uuid_v4();
    let id = model::insert_policy(st, rs, None, kind, &name, owner);
    let mut rep = json!({ "name": name, "type": kind });
    if let Some((key, value)) = member {
        rep[key] = value;
    }
    model::policy_to_model(st, realm_id, rs, &id, &rep, Mode::Create)?;
    // An update that emptied every set has removed the permission: its new policies stay unassociated, as upstream
    // leaves them.
    if model::policy_by_id(st, rs, policy).is_some() {
        st.insert(
            "associated_policy",
            vec![
                ("policy_id", json!(policy)),
                ("associated_policy_id", json!(id)),
            ],
        );
    }
    Ok(())
}

/// `createJSPolicy`: the condition is the type of a deployed script policy; upstream fails on any other.
fn create_condition(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    policy: &str,
    owner: Option<&str>,
    condition: &str,
) -> Result<()> {
    if !model::is_deployed_script(condition) {
        return Err(model::Error::Server(format!(
            "Couldn't find a script policy with type [{condition}]"
        )));
    }
    create_child(st, realm_id, rs, policy, owner, condition, None)
}

/// `onCreate`.
pub(super) fn on_create(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    policy: &str,
    rep: &Value,
) -> Result<()> {
    let owner = crate::realm::import::text(crate::realm::import::field(rep, "owner"));
    if let Some(owner) = &owner {
        model::set_policy(st, policy, "owner", json!(owner));
    }
    let owner = owner.as_deref();
    for (property, kind) in SETS {
        for value in model::rep_set(rep, property).unwrap_or_default() {
            let member = (property, values(kind, std::slice::from_ref(&value)));
            create_child(st, realm_id, rs, policy, owner, kind, Some(member))?;
        }
    }
    if let Some(condition) = condition_of(rep) {
        create_condition(st, realm_id, rs, policy, owner, &condition)?;
    }
    Ok(())
}

fn condition_of(rep: &Value) -> Option<String> {
    crate::realm::import::text(crate::realm::import::field(rep, "condition"))
}

/// The policies associated with `policy`, as `(id, type, name)`.
fn children(st: &Staging, policy: &str) -> Vec<(String, String, String)> {
    st.rows("associated_policy")
        .iter()
        .filter(|r| r.s("policy_id") == policy)
        .filter_map(|r| {
            let child = st.find(
                "resource_server_policy",
                &[("id", r.s("associated_policy_id"))],
            )?;
            Some((
                child.s("id").to_owned(),
                child.s("type").to_owned(),
                child.s("name").to_owned(),
            ))
        })
        .collect()
}

/// `onUpdate`: each of the permission's own associated policies takes its set from the representation and is removed when that set is empty
/// (the permission goes with its last one); a set with no policy yet gets one per value.
pub(super) fn on_update(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    policy: &str,
    rep: &Value,
) -> Result<()> {
    let owner = st
        .find("resource_server_policy", &[("id", policy)])
        .and_then(|p| p.o("owner").map(str::to_owned));
    let owner = owner.as_deref();
    // A policy that is not the permission's own is never changed or removed. It is unlinked where the representation
    // sets its type; any other stays linked, as upstream leaves it.
    let own = model::own_associated(st, policy);
    let unlinked: Vec<String> = children(st, policy)
        .into_iter()
        .filter(|(id, kind, _)| {
            !own.contains(id) && (is_script(kind) || SETS.iter().any(|(_, k)| k == kind))
        })
        .map(|(id, _, _)| id)
        .collect();
    model::remove_where(st, "associated_policy", |r| {
        r.s("policy_id") == policy && unlinked.iter().any(|id| id == r.s("associated_policy_id"))
    });
    let before = children(st, policy);
    let condition = condition_of(rep);
    for (id, kind, name) in &before {
        if is_script(kind) {
            if condition.is_none() {
                model::delete_policy(st, rs, id);
            }
            continue;
        }
        let Some((property, _)) = SETS.iter().find(|(_, k)| k == kind) else {
            continue;
        };
        let set = model::rep_set(rep, property).unwrap_or_default();
        if set.is_empty() {
            model::delete_policy(st, rs, id);
            continue;
        }
        let mut child = json!({ "name": name });
        child[*property] = values(kind, &set);
        model::set_members(st, realm_id, id, kind, name, &child)?;
    }
    for (property, kind) in SETS {
        if before.iter().any(|(_, k, _)| k == kind) {
            continue;
        }
        for value in model::rep_set(rep, property).unwrap_or_default() {
            let member = (property, values(kind, std::slice::from_ref(&value)));
            create_child(st, realm_id, rs, policy, owner, kind, Some(member))?;
        }
    }
    if let Some(condition) = condition
        && !before.iter().any(|(_, k, _)| k.starts_with("script-"))
    {
        create_condition(st, realm_id, rs, policy, owner, &condition)?;
    }
    // A permission the update left without a policy of its own would be decided by those that stayed alone.
    if (!own.is_empty() || !unlinked.is_empty())
        && model::own_associated(st, policy).is_empty()
        && !children(st, policy).is_empty()
    {
        model::delete_policy(st, rs, policy);
    }
    Ok(())
}

/// `onRemove`: the permission's own associated policies go; the removal of the permission unlinks any other.
pub fn on_remove(st: &mut Staging, rs: &str, policy: &str) {
    for id in model::own_associated(st, policy) {
        model::delete_policy(st, rs, &id);
    }
}

/// `ModelToRepresentation.buildGroupPath`.
pub fn group_path(st: &Staging, id: &str) -> Option<String> {
    let g = st.find("keycloak_group", &[("id", id)])?;
    let name = g.s("name").to_owned();
    match g.o("parent_group").filter(|p| p.trim() != "") {
        Some(parent) => Some(format!("{}/{name}", group_path(st, parent)?)),
        None => Some(format!("/{name}")),
    }
}

/// `toRepresentation` and the common fields, as `UmaPermissionRepresentation` is written. A member whose object is
/// gone is left out.
pub fn representation(st: &Staging, id: &str) -> Json {
    let common = model::policy_common(st, id);
    let (mut head, tail): (Vec<_>, Vec<_>) = common
        .into_iter()
        .partition(|(k, _)| k != "logic" && k != "decisionStrategy");
    let scopes: Vec<Json> = st
        .rows("scope_policy")
        .iter()
        .filter(|r| r.s("policy_id") == id)
        .filter_map(|r| st.find("resource_server_scope", &[("id", r.s("scope_id"))]))
        .map(|s| Json::String(s.s("name").to_owned()))
        .collect();
    head.push(("scopes".into(), Json::Array(scopes)));
    head.extend(tail);
    if let Some(owner) = st
        .find("resource_server_policy", &[("id", id)])
        .and_then(|p| p.o("owner").map(str::to_owned))
    {
        head.push(("owner".into(), Json::String(owner)));
    }
    let mut sets: [Vec<String>; 4] = Default::default();
    let mut condition = None;
    for (child, kind, _) in children(st, id) {
        if is_script(&kind) {
            condition = Some(kind);
            continue;
        }
        let Some(at) = SETS.iter().position(|(_, k)| *k == kind) else {
            continue;
        };
        let property = SETS[at].0;
        let Some(stored) = model::policy_config(st, &child)
            .into_iter()
            .find(|(k, _)| k == property)
            .and_then(|(_, v)| serde_json::from_str::<Value>(&v).ok())
        else {
            continue;
        };
        for item in stored.as_array().into_iter().flatten() {
            let key = item.as_str().or_else(|| item["id"].as_str());
            let Some(key) = key else {
                continue;
            };
            let name = match kind.as_str() {
                "role" => role_name(st, key),
                "group" => group_path(st, key),
                "client" => model::client_id_of(st, key),
                _ => model::username(st, key),
            };
            if let Some(name) = name
                && !sets[at].contains(&name)
            {
                sets[at].push(name);
            }
        }
    }
    for (set, (property, _)) in sets.into_iter().zip(SETS) {
        if !set.is_empty() {
            let items = set.into_iter().map(Json::String).collect();
            head.push((property.into(), Json::Array(items)));
        }
    }
    if let Some(c) = condition {
        head.push(("condition".into(), Json::String(c)));
    }
    Json::Object(head)
}

/// A role's name, `clientId/name` for a client role.
fn role_name(st: &Staging, id: &str) -> Option<String> {
    let role = st.find("keycloak_role", &[("id", id)])?;
    let name = role.s("name").to_owned();
    match role.o("client") {
        Some(client) => Some(format!("{}/{name}", model::client_id_of(st, client)?)),
        None => Some(name),
    }
}
