//! Client scopes: what `RealmManager.importRealm` leaves out of the new realm when the representation gives its own
//! (`createDefaultClientScopes` skipped, `setupOfflineTokens` skipped or partial, `setupAuthorizationServices` finding
//! `uma_authorization` already there), and `DefaultExportImportManager.createClientScopes` with the realm's default
//! client scope lists.
//!
//! The new realm's rows come from a template recorded with every setup step run, so [`prepare`] takes away what the
//! oracle would not have written before the import writes the representation's own rows.

use serde_json::{Value, json};

use super::{Failure, field, remove_role, remove_scope, string_map, strings, text};
use crate::realm::rows::Staging;

/// The scopes and roles `RealmManager.importRealm` sets up only when the representation lacks them.
const OFFLINE_ACCESS: &str = "offline_access";
const UMA_AUTHORIZATION: &str = "uma_authorization";

/// `hasClientScope(rep, name)`.
fn has_client_scope(rep: &Value, name: &str) -> bool {
    field(rep, "clientScopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|s| text(field(s, "name")).as_deref() == Some(name))
}

/// `hasRealmRole(rep, name)`.
pub fn has_realm_role(rep: &Value, name: &str) -> bool {
    field(rep, "roles")
        .and_then(|r| field(r, "realm"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|r| text(field(r, "name")).as_deref() == Some(name))
}

/// The template's rows that `RealmManager.importRealm` would not have written for `rep`, removed; `rep` loses the
/// `offline_access` realm role `setupOfflineTokens` takes out of it.
pub fn prepare(st: &mut Staging, realm_id: &str, rep: &mut Value) {
    let given = field(rep, "clientScopes").is_some();
    let (offline_role, offline_scope) = (
        has_realm_role(rep, OFFLINE_ACCESS),
        has_client_scope(rep, OFFLINE_ACCESS),
    );
    let template_scope = |st: &Staging, name: &str| {
        st.find("client_scope", &[("realm_id", realm_id), ("name", name)])
            .map(|r| r.str("id").to_owned())
    };
    let realm_role = |st: &Staging, name: &str| super::roles::realm_role(st, realm_id, name);
    if offline_role && offline_scope {
        // `setupOfflineTokens` is skipped: both come from the representation.
        if let Some(id) = realm_role(st, OFFLINE_ACCESS) {
            remove_role(st, &id);
        }
    } else if offline_role {
        // `setupOfflineTokens` keeps its own role and drops the representation's.
        if let Some(Value::Array(roles)) = rep.get_mut("roles").and_then(|r| r.get_mut("realm")) {
            if let Some(i) = roles
                .iter()
                .position(|r| text(field(r, "name")).as_deref() == Some(OFFLINE_ACCESS))
            {
                roles.remove(i);
            }
        }
    }
    if offline_scope && let Some(id) = template_scope(st, OFFLINE_ACCESS) {
        remove_scope(st, &id);
    }
    if given {
        // `createDefaultClientScopes` is skipped, and with it the scopes it would add to the built-in clients.
        let scopes: Vec<String> = st
            .rows("client_scope")
            .iter()
            .filter(|r| r.str("realm_id") == realm_id && r.str("name") != OFFLINE_ACCESS)
            .map(|r| r.str("id").to_owned())
            .collect();
        for id in scopes {
            remove_scope(st, &id);
        }
        let clients: Vec<String> = st
            .rows("client")
            .iter()
            .filter(|r| r.str("realm_id") == realm_id)
            .map(|r| r.str("id").to_owned())
            .collect();
        while let Some(i) = st.position("client_scope_client", |r| {
            clients.iter().any(|c| c == r.str("client_id"))
        }) {
            st.remove("client_scope_client", i);
        }
    }
    // `setupAuthorizationServices` finds the representation's `uma_authorization` and adds nothing.
    if has_realm_role(rep, UMA_AUTHORIZATION)
        && let Some(id) = realm_role(st, UMA_AUTHORIZATION)
    {
        remove_role(st, &id);
    }
}

/// `ClientScopeAdapter.setAttribute`: replaces an existing value, otherwise adds the attribute (a null value stored).
fn set_attribute(st: &mut Staging, scope: &str, name: &str, value: Option<&str>) {
    let value = value.map_or(Value::Null, |v| json!(v));
    match st.position("client_scope_attributes", |r| {
        r.str("scope_id") == scope && r.str("name") == name
    }) {
        Some(i) => st.set("client_scope_attributes", i, "value", value),
        None => {
            st.insert(
                "client_scope_attributes",
                vec![
                    ("scope_id", json!(scope)),
                    ("value", value),
                    ("name", json!(name)),
                ],
            );
        }
    }
}

/// `RepresentationToModel.createClientScope`: the scope (`JpaRealmProvider.addClientScope`, its name through
/// `convertClientScopeName`), description, protocol, protocol mappers (with `MigrationUtils.updateProtocolMappers`)
/// and attributes. Returns the scope's id and name.
pub fn create_client_scope(
    st: &mut Staging,
    realm_id: &str,
    rep: &Value,
) -> Result<(String, String), Failure> {
    let Some(name) = text(field(rep, "name")) else {
        return Err(Failure::Server(
            "java.lang.NullPointerException: the client scope has no name".into(),
        ));
    };
    let name = name.replace(' ', "_");
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    if st
        .find("client_scope", &[("realm_id", realm_id), ("name", &name)])
        .is_some()
        || st.find("client_scope", &[("id", &id)]).is_some()
    {
        return Err(Failure::Conflict(Some(super::DUPLICATE_RESOURCE.into())));
    }
    st.insert(
        "client_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("realm_id", json!(realm_id)),
            (
                "description",
                text(field(rep, "description")).map_or(Value::Null, Value::String),
            ),
            (
                "protocol",
                text(field(rep, "protocol")).map_or(Value::Null, Value::String),
            ),
        ],
    );
    if let Some(Value::Array(mappers)) = field(rep, "protocolMappers") {
        for m in mappers {
            super::clients::add_protocol_mapper(st, "client_scope_id", &id, m);
        }
    }
    for (k, v) in string_map(field(rep, "attributes")) {
        set_attribute(st, &id, &k, v.as_deref());
    }
    Ok((id, name))
}

/// `createClientScopes`, then `addDefaultClientScope` for the names of `defaultDefaultClientScopes` and
/// `defaultOptionalClientScopes` among the scopes just created (others are warned about and skipped).
pub fn import(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let mut created: Vec<(String, String)> = Vec::new();
    for s in field(rep, "clientScopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (id, name) = create_client_scope(st, realm_id, s)?;
        // A `HashMap` by name: a later scope of the same name would win (the insert above refuses it first).
        created.push((name, id));
    }
    for (list, default) in [
        ("defaultDefaultClientScopes", true),
        ("defaultOptionalClientScopes", false),
    ] {
        for name in strings(field(rep, list)) {
            match created.iter().find(|(n, _)| *n == name) {
                Some((_, id)) => {
                    st.insert(
                        "default_client_scope",
                        vec![
                            ("realm_id", json!(realm_id)),
                            ("scope_id", json!(id)),
                            ("default_scope", json!(default)),
                        ],
                    );
                }
                None => {
                    crate::admin::warn(&format!("Referenced client scope '{name}' doesn't exist"))
                }
            }
        }
    }
    Ok(())
}
