//! Identity providers: `RepresentationToModel.toModel(realm, IdentityProviderRepresentation)` stored by
//! `JpaIdentityProviderStorageProvider.create`, and their mappers (`createMapper`).

use serde_json::{Value, json};

use super::{Failure, field, string_map, text};
use crate::realm::idps::{self, Invalid};
use crate::realm::rows::Staging;

/// Whether an identity provider factory with this id is deployed.
pub fn known_provider(provider_id: &str) -> bool {
    crate::realm::idps::known_provider(provider_id)
}

/// A flow's id by alias (`RealmModel.getFlowByAlias`).
fn flow_by_alias(st: &Staging, realm_id: &str, alias: &str) -> Option<String> {
    st.find(
        "authentication_flow",
        &[("realm_id", realm_id), ("alias", alias)],
    )
    .map(|r| r.str("id").to_owned())
}

/// `toModel` (the factory's `validate` included) + `create`: the provider row (unset `Boolean`s stay null) and its
/// non-empty config entries.
pub fn create(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<String, Failure> {
    let ssl_required = st
        .find("realm", &[("id", realm_id)])
        .and_then(|r| r.opt("ssl_required").map(str::to_owned))
        .unwrap_or_else(|| "external".to_owned());
    let mut model = {
        let lookup = |alias: &str| flow_by_alias(st, realm_id, alias);
        idps::to_model(rep, &lookup, &ssl_required).map_err(|e| match e {
            Invalid::Argument(m) => Failure::Server(m),
            Invalid::Model(m) => Failure::BadRequest(m),
        })?
    };
    if model.alias.as_deref().is_some_and(|a| {
        st.find(
            "identity_provider",
            &[("realm_id", realm_id), ("provider_alias", a)],
        )
        .is_some()
    }) {
        return Err(Failure::Conflict(Some(super::DUPLICATE_RESOURCE.into())));
    }
    if model.internal_id.is_empty() {
        model.internal_id = crate::crypto::uuid_v4();
    }
    let (row, config) = idps::rows(&model, realm_id);
    st.insert("identity_provider", row);
    for c in config {
        st.insert("identity_provider_config", c);
    }
    Ok(model.internal_id)
}

/// `createMapper`: mapper names are unique per identity provider.
pub fn create_mapper(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<String, Failure> {
    let name = text(field(rep, "name"));
    let alias = text(field(rep, "identityProviderAlias"));
    if let (Some(n), Some(a)) = (&name, &alias)
        && st
            .find(
                "identity_provider_mapper",
                &[("realm_id", realm_id), ("idp_alias", a), ("name", n)],
            )
            .is_some()
    {
        return Err(Failure::BadRequest(format!(
            "Identity Provider {a} already contains a mapper with name {n}"
        )));
    }
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    let s = |v: Option<String>| v.map_or(Value::Null, Value::String);
    st.insert(
        "identity_provider_mapper",
        vec![
            ("id", json!(id)),
            ("name", s(name)),
            ("idp_alias", s(alias)),
            (
                "idp_mapper_name",
                s(text(field(rep, "identityProviderMapper"))),
            ),
            ("realm_id", json!(realm_id)),
        ],
    );
    for (k, v) in string_map(field(rep, "config")) {
        let Some(v) = v.filter(|v| !v.is_empty()) else {
            continue;
        };
        st.insert(
            "idp_mapper_config",
            vec![
                ("idp_mapper_id", json!(id)),
                ("value", json!(v)),
                ("name", json!(k)),
            ],
        );
    }
    Ok(id)
}
