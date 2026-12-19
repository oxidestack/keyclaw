//! Roles: `RealmModel.addRole` / `ClientModel.addRole` (`JpaRealmProvider.addRealmRole`, `addClientRole`), role
//! attributes, composites, and the role lookups the rest of an import resolves names with.

use serde_json::{Value, json};

use super::{Failure, field, string_lists, text};
use crate::realm::rows::Staging;

/// A realm role's id by name (`RealmModel.getRole`).
pub fn realm_role(st: &Staging, realm_id: &str, name: &str) -> Option<String> {
    st.rows("keycloak_role")
        .into_iter()
        .find(|r| {
            r.value("realm_id").as_str() == Some(realm_id)
                && r.value("client_role").as_bool() != Some(true)
                && r.value("name").as_str() == Some(name)
        })
        .map(|r| r.str("id").to_owned())
}

/// A client role's id by name (`ClientModel.getRole`).
pub fn client_role(st: &Staging, client: &str, name: &str) -> Option<String> {
    st.rows("keycloak_role")
        .into_iter()
        .find(|r| {
            r.value("client").as_str() == Some(client) && r.value("name").as_str() == Some(name)
        })
        .map(|r| r.str("id").to_owned())
}

/// `JpaRealmProvider.addRealmRole`: a duplicate name is a `ModelDuplicateException`.
pub fn add_realm_role(
    st: &mut Staging,
    realm_id: &str,
    id: Option<String>,
    name: &str,
) -> Result<String, Failure> {
    if realm_role(st, realm_id, name).is_some() {
        return Err(Failure::Conflict(None));
    }
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "keycloak_role",
        vec![
            ("id", json!(id)),
            ("client_realm_constraint", json!(realm_id)),
            ("client_role", json!(false)),
            ("description", Value::Null),
            ("name", json!(name)),
            ("realm_id", json!(realm_id)),
            ("client", Value::Null),
            ("realm", Value::Null),
        ],
    );
    Ok(id)
}

/// `JpaRealmProvider.addClientRole`.
pub fn add_client_role(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    id: Option<String>,
    name: &str,
) -> Result<String, Failure> {
    if client_role(st, client, name).is_some() {
        return Err(Failure::Conflict(None));
    }
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "keycloak_role",
        vec![
            ("id", json!(id)),
            ("client_realm_constraint", json!(client)),
            ("client_role", json!(true)),
            ("description", Value::Null),
            ("name", json!(name)),
            ("realm_id", json!(realm_id)),
            ("client", json!(client)),
            ("realm", Value::Null),
        ],
    );
    Ok(id)
}

/// `RealmModel.getRole(name)`, else `addRole(name)`.
pub fn realm_role_or_add(st: &mut Staging, realm_id: &str, name: &str) -> Result<String, Failure> {
    match realm_role(st, realm_id, name) {
        Some(id) => Ok(id),
        None => add_realm_role(st, realm_id, None, name),
    }
}

/// `ClientModel.getRole(name)`, else `addRole(name)`.
pub fn client_role_or_add(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    name: &str,
) -> Result<String, Failure> {
    match client_role(st, client, name) {
        Some(id) => Ok(id),
        None => add_client_role(st, realm_id, client, None, name),
    }
}

/// `RoleAdapter.setDescription`.
pub fn set_description(st: &mut Staging, role: &str, description: Option<String>) {
    if let Some(i) = st.position("keycloak_role", |r| r.str("id") == role) {
        st.set(
            "keycloak_role",
            i,
            "description",
            description.map_or(Value::Null, Value::String),
        );
    }
}

/// `RoleAdapter.setAttribute(name, values)`: one row per value (the role is new, so nothing to replace).
pub fn set_attribute(st: &mut Staging, role: &str, name: &str, values: &[String]) {
    for v in values {
        st.insert(
            "role_attribute",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("role_id", json!(role)),
                ("name", json!(name)),
                ("value", json!(v)),
            ],
        );
    }
}

/// `RoleAdapter.addCompositeRole`: once per child.
pub fn add_composite(st: &mut Staging, parent: &str, child: &str) {
    if st
        .find(
            "composite_role",
            &[("composite", parent), ("child_role", child)],
        )
        .is_none()
    {
        st.insert(
            "composite_role",
            vec![("composite", json!(parent)), ("child_role", json!(child))],
        );
    }
}

/// A client's internal id by `clientId` (`RealmModel.getClientByClientId`).
pub fn client_by_client_id(st: &Staging, realm_id: &str, client_id: &str) -> Option<String> {
    st.find(
        "client",
        &[("realm_id", realm_id), ("client_id", client_id)],
    )
    .map(|r| r.str("id").to_owned())
}

/// `RepresentationToModel.createRole`: id, name, description and attributes of a realm role.
pub fn create_realm_role(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<String, Failure> {
    let name = text(field(rep, "name")).unwrap_or_default();
    let id = add_realm_role(st, realm_id, text(field(rep, "id")), &name)?;
    if let Some(d) = text(field(rep, "description")) {
        set_description(st, &id, Some(d));
    }
    for (k, values) in string_lists(field(rep, "attributes")) {
        set_attribute(st, &id, &k, &values);
    }
    Ok(id)
}

/// `RepresentationToModel.addComposites`.
fn add_composites(
    st: &mut Staging,
    realm_id: &str,
    role: &str,
    rep: &Value,
) -> Result<(), Failure> {
    let Some(composites) = field(rep, "composites") else {
        return Ok(());
    };
    for name in super::strings(field(composites, "realm")) {
        let child = realm_role(st, realm_id, &name).ok_or_else(|| {
            Failure::Server(format!("Unable to find composite realm role: {name}"))
        })?;
        add_composite(st, role, &child);
    }
    for (client_id, names) in string_lists(field(composites, "client")) {
        let client = client_by_client_id(st, realm_id, &client_id).ok_or_else(|| {
            Failure::Server(format!(
                "App doesn't exist in role definitions: {}",
                text(field(rep, "name")).unwrap_or_default()
            ))
        })?;
        for name in names {
            let child = client_role(st, &client, &name).ok_or_else(|| {
                Failure::Server(format!("Unable to find composite client role: {name}"))
            })?;
            add_composite(st, role, &child);
        }
    }
    Ok(())
}

/// `RepresentationToModel.importRoles`: realm roles (the default role excepted), client roles, then composites.
pub fn import_roles(
    st: &mut Staging,
    realm_id: &str,
    default_role: &str,
    roles: Option<&Value>,
) -> Result<(), Failure> {
    let Some(roles) = roles else { return Ok(()) };
    let realm_roles: Vec<Value> = field(roles, "realm")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let client_roles: Vec<(String, Vec<Value>)> = field(roles, "client")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_array().cloned().unwrap_or_default()))
                .collect()
        })
        .unwrap_or_default();
    for rep in &realm_roles {
        if text(field(rep, "name")).as_deref() != Some(default_role) {
            create_realm_role(st, realm_id, rep)?;
        }
    }
    for (client_id, reps) in &client_roles {
        let client = client_by_client_id(st, realm_id, client_id).ok_or_else(|| {
            Failure::Server(format!(
                "App doesn't exist in role definitions: {client_id}"
            ))
        })?;
        for rep in reps {
            let name = text(field(rep, "name")).unwrap_or_default();
            let id = add_client_role(st, realm_id, &client, text(field(rep, "id")), &name)?;
            set_description(st, &id, text(field(rep, "description")));
            for (k, values) in string_lists(field(rep, "attributes")) {
                set_attribute(st, &id, &k, &values);
            }
        }
    }
    for rep in &realm_roles {
        let name = text(field(rep, "name")).unwrap_or_default();
        if let Some(role) = realm_role(st, realm_id, &name) {
            add_composites(st, realm_id, &role, rep)?;
        }
    }
    for (client_id, reps) in &client_roles {
        let client = client_by_client_id(st, realm_id, client_id).unwrap_or_default();
        for rep in reps {
            let name = text(field(rep, "name")).unwrap_or_default();
            if let Some(role) = client_role(st, &client, &name) {
                add_composites(st, realm_id, &role, rep)?;
            }
        }
    }
    Ok(())
}
