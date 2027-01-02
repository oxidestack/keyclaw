//! Permission tickets as stored rows (`JPAPermissionTicketStore`, `PermissionTicketAdapter` and
//! `UserManagedPermissionUtil` as the cache layer runs them): create, find, grant (which keeps the requester's `uma`
//! permission in step), delete (which drops that permission when no granted ticket is left), and
//! `ModelToRepresentation.toRepresentation(PermissionTicket)`.

use serde_json::{Value, json};

use crate::authz::RowExt;
use crate::authz::resource_server::{self as model, Mode};
use crate::json::json_string;
use crate::realm::rows::Staging;

const TABLE: &str = "resource_server_perm_ticket";

/// `PermissionTicket.FilterOption`s a query names.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub id: Option<String>,
    pub owner: Option<String>,
    pub requester: Option<String>,
    pub resource: Option<String>,
    pub resource_name: Option<String>,
    pub scope: Option<String>,
    pub scope_is_null: Option<bool>,
    pub granted: Option<bool>,
    pub policy_is_not_null: bool,
}

fn matches(st: &Staging, rs: Option<&str>, r: &crate::realm::Row<'_>, f: &Filter) -> bool {
    let eq = |col: &str, v: &Option<String>| v.as_deref().is_none_or(|v| r.s(col) == v);
    rs.is_none_or(|rs| r.s("resource_server_id") == rs)
        && eq("id", &f.id)
        && eq("owner", &f.owner)
        && eq("requester", &f.requester)
        && eq("resource_id", &f.resource)
        && eq("scope_id", &f.scope)
        && f.resource_name.as_deref().is_none_or(|n| {
            st.find("resource_server_resource", &[("id", r.s("resource_id"))])
                .is_some_and(|res| res.s("name") == n)
        })
        && f.scope_is_null
            .is_none_or(|null| r.o("scope_id").is_none() == null)
        && f.granted
            .is_none_or(|g| !r.value("granted_timestamp").is_null() == g)
        && (!f.policy_is_not_null || r.o("policy_id").is_some())
}

/// `find(resourceServer, filters, first, max)`: ids ordered by id, `first`/`max` as JPA paginates (negative is none).
pub fn find(st: &Staging, rs: Option<&str>, f: &Filter, first: i64, max: i64) -> Vec<String> {
    let mut ids: Vec<String> = st
        .rows(TABLE)
        .iter()
        .filter(|r| matches(st, rs, r, f))
        .map(|r| r.s("id").to_owned())
        .collect();
    ids.sort();
    let it = ids.into_iter().skip(first.max(0) as usize);
    if max > -1 {
        it.take(max as usize).collect()
    } else {
        it.collect()
    }
}

/// `create(resourceServer, resource, scope, requester)`: the owner is the resource's.
pub fn create(
    st: &mut Staging,
    rs: &str,
    resource: &str,
    scope: Option<&str>,
    requester: &str,
) -> String {
    let id = crate::crypto::uuid_v4();
    let owner = st
        .find("resource_server_resource", &[("id", resource)])
        .map(|r| r.s("owner").to_owned())
        .unwrap_or_default();
    st.insert(
        TABLE,
        vec![
            ("id", json!(id)),
            ("owner", json!(owner)),
            ("requester", json!(requester)),
            (
                "created_timestamp",
                json!(crate::clock::current_time_millis()),
            ),
            ("granted_timestamp", Value::Null),
            ("resource_id", json!(resource)),
            ("scope_id", scope.map_or(Value::Null, |s| json!(s))),
            ("resource_server_id", json!(rs)),
            ("policy_id", Value::Null),
        ],
    );
    id
}

fn column(st: &Staging, id: &str, col: &str) -> Option<String> {
    st.find(TABLE, &[("id", id)])
        .and_then(|r| r.o(col).map(str::to_owned))
}

fn set(st: &mut Staging, id: &str, col: &'static str, v: Value) {
    if let Some(i) = st.position(TABLE, |r| r.s("id") == id) {
        st.set(TABLE, i, col, v);
    }
}

pub fn is_granted(st: &Staging, id: &str) -> bool {
    st.find(TABLE, &[("id", id)])
        .is_some_and(|r| !r.value("granted_timestamp").is_null())
}

/// `setGrantedTimestamp(millis)` then `UserManagedPermissionUtil.updatePolicy`.
pub fn grant(st: &mut Staging, realm_id: &str, id: &str) -> Result<(), model::Error> {
    set(
        st,
        id,
        "granted_timestamp",
        json!(crate::clock::current_time_millis()),
    );
    update_policy(st, realm_id, id)
}

/// `ticket.setPolicy(policy)`. The ticket's row references the policy, and the staged writes run updates before
/// inserts: the row is written again after the policy (removed and re-inserted with the same values), so a policy
/// this request created exists before the ticket names it.
fn relink(st: &mut Staging, id: &str, policy: Option<&str>) {
    let Some(i) = st.position(TABLE, |r| r.s("id") == id) else {
        return;
    };
    let columns = [
        "id",
        "owner",
        "requester",
        "created_timestamp",
        "granted_timestamp",
        "resource_id",
        "scope_id",
        "resource_server_id",
    ];
    let mut values: Vec<(&'static str, Value)> = {
        let rows = st.rows(TABLE);
        columns
            .iter()
            .map(|c| (*c, rows[i].value(c).clone()))
            .collect()
    };
    values.push(("policy_id", policy.map_or(Value::Null, |p| json!(p))));
    st.remove(TABLE, i);
    st.insert(TABLE, values);
}

/// `UserManagedPermissionUtil.updatePolicy`.
fn update_policy(st: &mut Staging, realm_id: &str, id: &str) -> Result<(), model::Error> {
    let Some(row) = st.find(TABLE, &[("id", id)]) else {
        return Ok(());
    };
    let rs = row.s("resource_server_id").to_owned();
    let owner = row.s("owner").to_owned();
    let requester = row.s("requester").to_owned();
    let resource = row.s("resource_id").to_owned();
    let scope = row.o("scope_id").map(str::to_owned);
    let granted = !row.value("granted_timestamp").is_null();
    let mut policy = row.o("policy_id").map(str::to_owned);
    if policy.is_none() {
        let f = Filter {
            owner: Some(owner.clone()),
            requester: Some(requester.clone()),
            resource: Some(resource.clone()),
            policy_is_not_null: true,
            ..Default::default()
        };
        policy = find(st, Some(&rs), &f, -1, -1)
            .first()
            .and_then(|t| column(st, t, "policy_id"));
    }
    if granted {
        let policy = match policy {
            Some(p) => p,
            None => create_user_managed_permission(
                st,
                realm_id,
                &rs,
                &owner,
                &requester,
                &resource,
                scope.as_deref(),
            )?,
        };
        if let Some(s) = &scope
            && st
                .find("scope_policy", &[("policy_id", &policy), ("scope_id", s)])
                .is_none()
        {
            st.insert(
                "scope_policy",
                vec![("scope_id", json!(s)), ("policy_id", json!(policy))],
            );
        }
        relink(st, id, Some(&policy));
    } else if let Some(s) = &scope {
        if let Some(p) = &policy {
            model::remove_where(st, "scope_policy", |r| {
                r.s("policy_id") == p && r.s("scope_id") == s
            });
        }
        set(st, id, "policy_id", Value::Null);
    }
    Ok(())
}

/// `createUserManagedPermission`: a user policy for the requester and a `uma` permission over it, both owned by the
/// ticket's owner, on the ticket's resource (and scope).
fn create_user_managed_permission(
    st: &mut Staging,
    realm_id: &str,
    rs: &str,
    owner: &str,
    requester: &str,
    resource: &str,
    scope: Option<&str>,
) -> Result<String, model::Error> {
    let user_name = crate::crypto::uuid_v4();
    let user_policy = model::insert_policy(st, rs, None, "user", &user_name, Some(owner));
    model::policy_to_model(
        st,
        realm_id,
        rs,
        &user_policy,
        &json!({ "name": user_name, "type": "user", "users": [requester] }),
        Mode::Create,
    )?;
    let name = crate::crypto::uuid_v4();
    let policy = model::insert_policy(st, rs, None, "uma", &name, Some(owner));
    if let Some(i) = st.position("resource_server_policy", |r| r.s("id") == policy) {
        st.set("resource_server_policy", i, "decision_strategy", json!(1));
        st.set("resource_server_policy", i, "logic", json!(0));
    }
    st.insert(
        "associated_policy",
        vec![
            ("policy_id", json!(policy)),
            ("associated_policy_id", json!(user_policy)),
        ],
    );
    st.insert(
        "resource_policy",
        vec![
            ("resource_id", json!(resource)),
            ("policy_id", json!(policy)),
        ],
    );
    if let Some(s) = scope {
        st.insert(
            "scope_policy",
            vec![("scope_id", json!(s)), ("policy_id", json!(policy))],
        );
    }
    Ok(policy)
}

/// Whether a ticket holds `policy`: `FK_FRSRPO2901` keeps such a permission from being deleted.
pub fn hold(st: &Staging, policy: &str) -> bool {
    st.rows(TABLE)
        .iter()
        .any(|r| r.o("policy_id") == Some(policy))
}

/// `delete(id)` as the cache layer runs it: the row, then `UserManagedPermissionUtil.removePolicy`.
pub fn delete(st: &mut Staging, id: &str) {
    let Some(row) = st.find(TABLE, &[("id", id)]) else {
        return;
    };
    let rs = row.s("resource_server_id").to_owned();
    let owner = row.s("owner").to_owned();
    let requester = row.s("requester").to_owned();
    let resource = row.s("resource_id").to_owned();
    let scope = row.o("scope_id").map(str::to_owned);
    let policy = row.o("policy_id").map(str::to_owned);
    model::remove_where(st, TABLE, |r| r.s("id") == id);
    let Some(policy) = policy else {
        return;
    };
    let f = Filter {
        owner: Some(owner),
        requester: Some(requester),
        resource: Some(resource),
        granted: Some(true),
        ..Default::default()
    };
    if find(st, Some(&rs), &f, -1, -1).is_empty() {
        let associated = model::own_associated(st, &policy);
        // Tickets still pointing at the permission lose it first (the foreign key).
        let pointing: Vec<String> = st
            .rows(TABLE)
            .iter()
            .filter(|r| r.o("policy_id") == Some(policy.as_str()))
            .map(|r| r.s("id").to_owned())
            .collect();
        for t in pointing {
            set(st, &t, "policy_id", Value::Null);
        }
        for a in associated {
            model::delete_policy(st, &rs, &a);
        }
        model::delete_policy(st, &rs, &policy);
    } else if let Some(s) = scope {
        model::remove_where(st, "scope_policy", |r| {
            r.s("policy_id") == policy && r.s("scope_id") == s
        });
    }
}

/// `ModelToRepresentation.toRepresentation(PermissionTicket, authorization, returnNames)` as Jackson writes
/// `PermissionTicketRepresentation`.
pub fn representation(
    st: &Staging,
    realm_id: &str,
    id: &str,
    return_names: bool,
) -> Option<String> {
    let r = st.find(TABLE, &[("id", id)])?;
    let resource = r.s("resource_id").to_owned();
    let mut m: Vec<String> = vec![format!("\"id\":{}", json_string(r.s("id")))];
    let owner = r.s("owner").to_owned();
    let requester = r.s("requester").to_owned();
    let scope = r.o("scope_id").map(str::to_owned);
    m.push(format!("\"owner\":{}", json_string(&owner)));
    m.push(format!("\"resource\":{}", json_string(&resource)));
    if let Some(s) = &scope {
        m.push(format!("\"scope\":{}", json_string(s)));
    }
    m.push(format!(
        "\"granted\":{}",
        !r.value("granted_timestamp").is_null()
    ));
    let username = |u: &str| {
        st.find("user_entity", &[("realm_id", realm_id), ("id", u)])
            .map(|x| x.s("username").to_owned())
    };
    if return_names {
        if let Some(n) = scope
            .as_deref()
            .and_then(|s| st.find("resource_server_scope", &[("id", s)]))
        {
            m.push(format!("\"scopeName\":{}", json_string(n.s("name"))));
        }
        if let Some(n) = st.find("resource_server_resource", &[("id", &resource)]) {
            m.push(format!("\"resourceName\":{}", json_string(n.s("name"))));
        }
    }
    m.push(format!("\"requester\":{}", json_string(&requester)));
    if return_names {
        let owner_name = username(&owner).or_else(|| {
            st.find("client", &[("id", &owner)])
                .map(|c| c.s("client_id").to_owned())
        });
        if let Some(n) = owner_name {
            m.push(format!("\"ownerName\":{}", json_string(&n)));
        }
        if let Some(n) = username(&requester) {
            m.push(format!("\"requesterName\":{}", json_string(&n)));
        }
    }
    Some(format!("{{{}}}", m.join(",")))
}
