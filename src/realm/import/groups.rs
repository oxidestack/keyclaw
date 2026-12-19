//! Groups: `RepresentationToModel.importGroup` (`JpaRealmProvider.createGroup`, attributes, role mappings, subgroups)
//! and `KeycloakModelUtils.setDefaultGroups`.

use serde_json::{Value, json};

use super::{Failure, field, string_lists, strings, text};
use crate::realm::rows::Staging;

/// `GroupEntity.TOP_PARENT_ID`.
pub const TOP_PARENT: &str = " ";

/// `JpaRealmProvider.createGroup` (a realm group); siblings may not share a name.
pub fn create_group(
    st: &mut Staging,
    realm_id: &str,
    id: Option<String>,
    name: &str,
    parent: Option<&str>,
) -> Result<String, Failure> {
    let parent = parent.unwrap_or(TOP_PARENT);
    if id.as_deref() == Some(TOP_PARENT) {
        return Err(Failure::BadRequest(
            "The ID of the new group is equals to the tag used for top level groups".into(),
        ));
    }
    if st
        .find(
            "keycloak_group",
            &[
                ("realm_id", realm_id),
                ("parent_group", parent),
                ("name", name),
            ],
        )
        .is_some()
    {
        return Err(Failure::Conflict(Some(super::DUPLICATE_RESOURCE.into())));
    }
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "keycloak_group",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_group", json!(parent)),
            ("realm_id", json!(realm_id)),
            ("type", json!(0)),
            ("description", Value::Null),
        ],
    );
    Ok(id)
}

/// `GroupAdapter.grantRole`.
pub fn grant_role(st: &mut Staging, group: &str, role: &str) {
    if st
        .find(
            "group_role_mapping",
            &[("group_id", group), ("role_id", role)],
        )
        .is_none()
    {
        st.insert(
            "group_role_mapping",
            vec![("role_id", json!(role)), ("group_id", json!(group))],
        );
    }
}

/// `RepresentationToModel.importGroup`.
pub fn import_group(
    st: &mut Staging,
    realm_id: &str,
    parent: Option<&str>,
    rep: &Value,
) -> Result<String, Failure> {
    let name = text(field(rep, "name")).unwrap_or_default();
    let group = create_group(st, realm_id, text(field(rep, "id")), &name, parent)?;
    if let Some(d) = text(field(rep, "description"))
        && let Some(i) = st.position("keycloak_group", |r| r.str("id") == group)
    {
        st.set("keycloak_group", i, "description", json!(d));
    }
    for (k, values) in string_lists(field(rep, "attributes")) {
        for v in values {
            st.insert(
                "group_attribute",
                vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("name", json!(k)),
                    ("value", json!(v)),
                    ("group_id", json!(group)),
                ],
            );
        }
    }
    for name in strings(field(rep, "realmRoles")) {
        let role = super::roles::realm_role_or_add(st, realm_id, name.trim())?;
        grant_role(st, &group, &role);
    }
    for (client_id, names) in string_lists(field(rep, "clientRoles")) {
        let client =
            super::roles::client_by_client_id(st, realm_id, &client_id).ok_or_else(|| {
                Failure::Server(format!(
                    "Unable to find client role mappings for client: {client_id}"
                ))
            })?;
        for name in names {
            let role = super::roles::client_role_or_add(st, realm_id, &client, name.trim())?;
            grant_role(st, &group, &role);
        }
    }
    if let Some(Value::Array(subs)) = field(rep, "subGroups") {
        for sub in subs {
            import_group(st, realm_id, Some(&group), sub)?;
        }
    }
    Ok(group)
}

/// `KeycloakModelUtils.setDefaultGroups` on a new realm.
pub fn set_default_groups(
    st: &mut Staging,
    realm_id: &str,
    paths: &[String],
) -> Result<(), Failure> {
    for path in paths {
        let group = super::users::group_by_path(st, realm_id, path).ok_or_else(|| {
            Failure::Server(format!("default group in realm rep doesn't exist: {path}"))
        })?;
        if st
            .find(
                "realm_default_groups",
                &[("realm_id", realm_id), ("group_id", &group)],
            )
            .is_none()
        {
            st.insert(
                "realm_default_groups",
                vec![("realm_id", json!(realm_id)), ("group_id", json!(group))],
            );
        }
    }
    Ok(())
}
