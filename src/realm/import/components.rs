//! Components: `DefaultExportImportManager.importComponents` (each through `RealmAdapter.importComponentModel`: the
//! factory's `validateConfiguration`, no `onCreate`), and the defaults the representation's own components replace:
//! `DefaultKeyProviders.createProviders` runs only when the realm has no key provider after the import, and
//! `DefaultClientRegistrationPolicies.addDefaultPolicies` only when it has no client registration policy; with the
//! representation's `privateKey` the RSA providers are `rsa` / `rsa-enc` of that key ([`private_key_providers`]).

use serde_json::{Value, json};

use super::{Failure, field, text};
use crate::admin::components::ldap::MapperRealm;
use crate::realm::keys::Config;
use crate::realm::rows::Staging;

const KEY_PROVIDER: &str = "org.keycloak.keys.KeyProvider";
const REGISTRATION_POLICY: &str =
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy";

/// The representation's top-level components of `provider_type` (a non-empty list).
fn gives(rep: &Value, provider_type: &str) -> bool {
    field(rep, "components")
        .and_then(|c| field(c, provider_type))
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty())
}

/// Removes a component, its configuration and its sub-components.
fn remove_component(st: &mut Staging, id: &str) {
    let children: Vec<String> = st
        .rows("component")
        .iter()
        .filter(|r| r.opt("parent_id") == Some(id) && r.str("id") != id)
        .map(|r| r.str("id").to_owned())
        .collect();
    for c in children {
        remove_component(st, &c);
    }
    while let Some(i) = st.position("component_config", |r| r.str("component_id") == id) {
        st.remove("component_config", i);
    }
    while let Some(i) = st.position("component", |r| r.str("id") == id) {
        st.remove("component", i);
    }
}

/// The template's key providers and client registration policies, removed when the representation gives its own of
/// that type (the setup steps that write them would find them and add nothing).
pub fn prepare(st: &mut Staging, realm_id: &str, rep: &Value) {
    for provider_type in [KEY_PROVIDER, REGISTRATION_POLICY] {
        if !gives(rep, provider_type) {
            continue;
        }
        let ids: Vec<String> = st
            .rows("component")
            .iter()
            .filter(|r| {
                r.str("realm_id") == realm_id
                    && r.opt("parent_id") == Some(realm_id)
                    && r.str("provider_type") == provider_type
            })
            .map(|r| r.str("id").to_owned())
            .collect();
        for id in ids {
            remove_component(st, &id);
        }
    }
}

/// A `MultivaluedHashMap<String, String>` configuration as Jackson binds it (null lists and values left out).
fn config(rep: &Value) -> Config {
    match field(rep, "config") {
        Some(Value::Object(m)) => m
            .iter()
            .filter_map(|(k, v)| match v {
                Value::Array(values) => Some((
                    k.clone(),
                    values.iter().filter_map(|x| text(Some(x))).collect(),
                )),
                Value::Null => None,
                other => Some((k.clone(), text(Some(other)).into_iter().collect())),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `realm.getComponent(id).getConfig()` on the staged rows: the configuration of the component `id`, `None` when no
/// component has that id (a top-level component's parent is the realm).
pub fn staged_config(st: &Staging, id: &str) -> Option<Config> {
    st.find("component", &[("id", id)])?;
    let mut config: Config = Vec::new();
    for r in st.rows("component_config") {
        if r.str("component_id") != id {
            continue;
        }
        let value = r.str("value").to_owned();
        match config.iter_mut().find(|(k, _)| k == r.str("name")) {
            Some((_, values)) => values.push(value),
            None => config.push((r.str("name").to_owned(), vec![value])),
        }
    }
    Some(config)
}

/// The columns of a `COMPONENT` row.
pub struct Component<'a> {
    pub id: &'a str,
    pub name: Option<&'a str>,
    pub parent: &'a str,
    pub provider_id: &'a str,
    pub provider_type: &'a str,
    pub realm_id: &'a str,
    pub sub_type: Option<&'a str>,
}

/// `RealmAdapter.importComponentModel`'s rows after validation: the `COMPONENT` row (an id taken already is the
/// primary key at the flush) and one `COMPONENT_CONFIG` row per value (`setConfig`).
pub fn insert_component(st: &mut Staging, c: &Component, config: &Config) -> Result<(), Failure> {
    if st.find("component", &[("id", c.id)]).is_some() {
        return Err(Failure::Conflict(Some(super::DUPLICATE_RESOURCE.into())));
    }
    let opt = |v: Option<&str>| v.map_or(Value::Null, |v| json!(v));
    st.insert(
        "component",
        vec![
            ("id", json!(c.id)),
            ("name", opt(c.name)),
            ("parent_id", json!(c.parent)),
            ("provider_id", json!(c.provider_id)),
            ("provider_type", json!(c.provider_type)),
            ("realm_id", json!(c.realm_id)),
            ("sub_type", opt(c.sub_type)),
        ],
    );
    insert_config(st, c.id, config);
    Ok(())
}

/// One `COMPONENT_CONFIG` row per value of `config`.
pub fn insert_config(st: &mut Staging, id: &str, config: &Config) {
    for (k, values) in config {
        for v in values {
            st.insert(
                "component_config",
                vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            );
        }
    }
}

/// `importComponents(newRealm, components, parentId)`.
pub fn import(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let Some(components) = field(rep, "components").cloned() else {
        return Ok(());
    };
    let name = st
        .find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    import_level(st, realm_id, &name, &components, realm_id)
}

fn import_level(
    st: &mut Staging,
    realm_id: &str,
    realm_name: &str,
    components: &Value,
    parent: &str,
) -> Result<(), Failure> {
    let Value::Object(by_type) = components else {
        return Ok(());
    };
    for (provider_type, list) in by_type {
        for c in list.as_array().into_iter().flatten() {
            let provider_id = text(field(c, "providerId")).unwrap_or_default();
            let mut config = config(c);
            // The realm as the factories' validation reads it (client registration policies look up client scopes).
            let realm = crate::realm::Realm::from_tables(&st.tables, realm_name)
                .ok_or_else(|| Failure::Server("the new realm's rows are incomplete".into()))?;
            let parent_config = staged_config(st, parent);
            let role_exists =
                |name: &str| Some(crate::admin::components::role_from_string(&realm, name));
            let group_exists =
                |path: &str| Some(super::users::group_by_path(st, realm_id, path).is_some());
            let lookups = MapperRealm {
                parent: Some(parent_config.as_ref()),
                role_exists: &role_exists,
                group_exists: &group_exists,
            };
            crate::admin::components::validate_import(
                provider_type,
                &provider_id,
                &realm,
                &mut config,
                &lookups,
            )
            .map_err(Failure::Server)?;
            let id = text(field(c, "id"))
                .or_else(|| crate::admin::components::import_id(provider_type, &provider_id))
                .unwrap_or_else(crate::crypto::uuid_v4);
            insert_component(
                st,
                &Component {
                    id: &id,
                    name: text(field(c, "name")).as_deref(),
                    parent,
                    provider_id: &provider_id,
                    provider_type,
                    realm_id,
                    sub_type: text(field(c, "subType")).as_deref(),
                },
                &config,
            )?;
            if let Some(sub) = field(c, "subComponents") {
                import_level(st, realm_id, realm_name, sub, &id)?;
            }
        }
    }
    Ok(())
}

/// `DefaultKeyProviders.createProviders(realm, privateKey, certificate)`, which `importRealm` runs instead of the
/// generated defaults when the representation has a `privateKey` and the realm no key provider: `rsa` (`sig`) and
/// `rsa-enc` (`enc`) at priority 100 holding that key (and `certificate` when given; each through `addComponentModel`,
/// so the factory's validation generates a missing certificate), then the HMAC and AES providers, which the template
/// already has. The template's generated RSA providers are what those calls would not have created.
pub fn private_key_providers(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    if gives(rep, KEY_PROVIDER) {
        return Ok(());
    }
    let Some(private_key) = text(field(rep, "privateKey")) else {
        return Ok(());
    };
    let certificate = text(field(rep, "certificate"));
    let generated: Vec<String> = st
        .rows("component")
        .iter()
        .filter(|r| {
            r.str("realm_id") == realm_id
                && r.opt("parent_id") == Some(realm_id)
                && r.str("provider_type") == KEY_PROVIDER
                && matches!(r.str("provider_id"), "rsa-generated" | "rsa-enc-generated")
        })
        .map(|r| r.str("id").to_owned())
        .collect();
    for id in generated {
        remove_component(st, &id);
    }
    let name = st
        .find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    let realm = crate::realm::Realm::from_tables(&st.tables, &name)
        .ok_or_else(|| Failure::Server("the new realm's rows are incomplete".into()))?;
    for (provider, key_use) in [("rsa", "sig"), ("rsa-enc", "enc")] {
        let mut config: Config = vec![
            ("keyUse".to_owned(), vec![key_use.to_owned()]),
            ("priority".to_owned(), vec!["100".to_owned()]),
            ("privateKey".to_owned(), vec![private_key.clone()]),
        ];
        if let Some(c) = &certificate {
            config.push(("certificate".to_owned(), vec![c.clone()]));
        }
        crate::admin::components::validate_import(
            KEY_PROVIDER,
            provider,
            &realm,
            &mut config,
            &MapperRealm::unknown(),
        )
        .map_err(Failure::Server)?;
        let id = crate::crypto::uuid_v4();
        st.insert(
            "component",
            vec![
                ("id", json!(id)),
                ("name", json!(provider)),
                ("parent_id", json!(realm_id)),
                ("provider_id", json!(provider)),
                ("provider_type", json!(KEY_PROVIDER)),
                ("realm_id", json!(realm_id)),
                ("sub_type", Value::Null),
            ],
        );
        for (k, values) in &config {
            for v in values {
                st.insert(
                    "component_config",
                    vec![
                        ("id", json!(crate::crypto::uuid_v4())),
                        ("component_id", json!(id)),
                        ("name", json!(k)),
                        ("value", json!(v)),
                    ],
                );
            }
        }
    }
    Ok(())
}
