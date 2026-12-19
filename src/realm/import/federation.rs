//! The legacy user federation of a representation: `DefaultExportImportManager.importUserFederationProvidersAndMappers`.
//! `ldap` and `kerberos` providers (`userFederationProviders`) become user storage components
//! (`convertFedProviderToComponent`), the mappers of an `ldap` provider (`userFederationMappers`, matched by the
//! provider's display name) LDAP mapper components (`convertFedMapperToComponent`), each through
//! `RealmAdapter.importComponentModel` (the factory's validation, no `onCreate`). A provider no mapper names then gets
//! its factory's `onCreate` (`ComponentUtil.notifyCreated`): an LDAP provider its default mappers, a Kerberos provider
//! (or an LDAP one allowing Kerberos authentication) the realm's disabled `auth-spnego` executions as alternative.
//! Other providers and mappers of unknown providers are left out.

use serde_json::{Value, json};

use super::components::{Component, insert_component, insert_config, staged_config};
use super::{Failure, field, int, string_map, text};
use crate::admin::components::ldap::{self, MapperRealm};
use crate::realm::keys::Config;
use crate::realm::rows::Staging;

const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";
const ALTERNATIVE: i64 = 2;
const DISABLED: i64 = 3;

/// `MultivaluedHashMap.putSingle`.
fn put_single(config: &mut Config, key: &str, value: String) {
    match config.iter_mut().find(|(k, _)| k == key) {
        Some((_, values)) => *values = vec![value],
        None => config.push((key.to_owned(), vec![value])),
    }
}

/// A `Map<String, String>` configuration put value by value (`putSingle`); a null value is left out.
fn put_all(config: &mut Config, rep: &Value) {
    for (k, v) in string_map(field(rep, "config")) {
        if let Some(v) = v {
            put_single(config, &k, v);
        }
    }
}

/// An `int` of the representation (Jackson's 0 for a missing or null one).
fn int_of(rep: &Value, name: &str) -> String {
    (int(field(rep, name)).unwrap_or(0) as i32).to_string()
}

fn realm_of(st: &Staging, realm_id: &str) -> Result<crate::realm::Realm, Failure> {
    let name = st
        .find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    crate::realm::Realm::from_tables(&st.tables, &name)
        .ok_or_else(|| Failure::Server("the new realm's rows are incomplete".into()))
}

/// `importComponentModel` of a converted model: validation with the realm's lookups, then the rows.
fn import_component(
    st: &mut Staging,
    realm_id: &str,
    c: &Component,
    config: &mut Config,
) -> Result<(), Failure> {
    validate_staged(
        st,
        realm_id,
        c.provider_type,
        c.provider_id,
        c.parent,
        config,
    )?;
    insert_component(st, c, config)
}

/// The factory's `validateConfiguration` of a component under `parent` on the staged rows (`RealmAdapter
/// .importComponentModel` and `updateComponent` start with it), with the realm's lookups an LDAP mapper reads.
pub(super) fn validate_staged(
    st: &Staging,
    realm_id: &str,
    provider_type: &str,
    provider_id: &str,
    parent: &str,
    config: &mut Config,
) -> Result<(), Failure> {
    let realm = realm_of(st, realm_id)?;
    let parent_config = staged_config(st, parent);
    let role_exists = |name: &str| Some(crate::admin::components::role_from_string(&realm, name));
    let group_exists = |path: &str| Some(super::users::group_by_path(st, realm_id, path).is_some());
    let lookups = MapperRealm {
        parent: Some(parent_config.as_ref()),
        role_exists: &role_exists,
        group_exists: &group_exists,
    };
    crate::admin::components::validate_import(provider_type, provider_id, &realm, config, &lookups)
        .map_err(Failure::Server)
}

/// `setConfig` of an updated component on the staged rows: the rows of every key whose values changed from `before`
/// (or that is gone) replaced by `after`'s values.
pub(super) fn rewrite_config(st: &mut Staging, id: &str, before: &Config, after: &Config) {
    let changed =
        |k: &str| after.iter().find(|(n, _)| n == k) != before.iter().find(|(n, _)| n == k);
    let keys: Vec<String> = before
        .iter()
        .chain(after.iter())
        .map(|(k, _)| k.clone())
        .filter(|k| changed(k))
        .collect();
    for k in &keys {
        while let Some(i) = st.position("component_config", |r| {
            r.str("component_id") == id && r.str("name") == k
        }) {
            st.remove("component_config", i);
        }
    }
    let fresh: Config = after
        .iter()
        .filter(|(k, _)| keys.contains(k))
        .cloned()
        .collect();
    insert_config(st, id, &fresh);
}

/// `CredentialHelper.setOrReplaceAuthenticationRequirement(.., KERBEROS, ALTERNATIVE, DISABLED)` on the staged
/// executions.
fn kerberos_alternative(st: &mut Staging, realm_id: &str) {
    while let Some(i) = st.position("authentication_execution", |r| {
        r.str("realm_id") == realm_id
            && r.str("authenticator") == "auth-spnego"
            && r.value("requirement").as_i64() == Some(DISABLED)
    }) {
        st.set(
            "authentication_execution",
            i,
            "requirement",
            json!(ALTERNATIVE),
        );
    }
}

/// `LDAPStorageProviderFactory.onCreate` of the staged provider `id`: its default mappers, and its configuration
/// completed (`realm.updateComponent`).
pub(super) fn ldap_on_create(st: &mut Staging, realm_id: &str, id: &str) {
    let before = staged_config(st, id).unwrap_or_default();
    let mut config = before.clone();
    if ldap::kerberos(&config) {
        kerberos_alternative(st, realm_id);
    }
    let mappers = ldap::on_create(&mut config);
    rewrite_config(st, id, &before, &config);
    for m in &mappers {
        let mapper_id = crate::crypto::uuid_v4();
        st.insert(
            "component",
            vec![
                ("id", json!(mapper_id)),
                ("name", json!(m.name)),
                ("parent_id", json!(id)),
                ("provider_id", json!(m.provider_id)),
                ("provider_type", json!(ldap::MAPPER_TYPE)),
                ("realm_id", json!(realm_id)),
                ("sub_type", Value::Null),
            ],
        );
        insert_config(st, &mapper_id, &m.config);
    }
}

/// `importUserFederationProvidersAndMappers(session, rep, newRealm)`.
pub fn import(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    // Display name -> (component id, provider id): a `HashMap`, a later provider of the same name replaces the earlier.
    let mut storage: Vec<(Option<String>, String, String)> = Vec::new();
    for fed in field(rep, "userFederationProviders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let provider_id = text(field(fed, "providerName"));
        let Some(provider_id) = provider_id.filter(|p| p == ldap::PROVIDER_ID || p == "kerberos")
        else {
            continue;
        };
        let display_name = text(field(fed, "displayName"));
        // `setFullSyncPeriod`, `setPriority`, `setChangedSyncPeriod`, then the representation's configuration.
        let mut config: Config = Vec::new();
        put_single(&mut config, "fullSyncPeriod", int_of(fed, "fullSyncPeriod"));
        put_single(&mut config, "priority", int_of(fed, "priority"));
        put_single(
            &mut config,
            "changedSyncPeriod",
            int_of(fed, "changedSyncPeriod"),
        );
        put_all(&mut config, fed);
        let id = text(field(fed, "id"))
            .or_else(|| crate::admin::components::import_id(USER_STORAGE, &provider_id))
            .unwrap_or_else(crate::crypto::uuid_v4);
        let component = Component {
            id: &id,
            name: display_name.as_deref(),
            parent: realm_id,
            provider_id: &provider_id,
            provider_type: USER_STORAGE,
            realm_id,
            sub_type: None,
        };
        import_component(st, realm_id, &component, &mut config)?;
        storage.retain(|(n, ..)| *n != display_name);
        storage.push((display_name, id, provider_id));
    }
    let mut without_mappers: Vec<Option<String>> =
        storage.iter().map(|(n, ..)| n.clone()).collect();
    for m in field(rep, "userFederationMappers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let display_name = text(field(m, "federationProviderDisplayName"));
        let Some((_, parent, parent_provider)) =
            storage.iter().find(|(n, ..)| *n == display_name).cloned()
        else {
            continue;
        };
        // `mapperConvertSet.get(parent.getProviderId())`: only an LDAP parent has a mapper type.
        let Some(provider_type) =
            (parent_provider == ldap::PROVIDER_ID).then_some(ldap::MAPPER_TYPE)
        else {
            return Err(Failure::Server(
                "java.lang.IllegalArgumentException: Invalid component type".into(),
            ));
        };
        let mut config: Config = Vec::new();
        put_all(&mut config, m);
        let id = text(field(m, "id")).unwrap_or_else(crate::crypto::uuid_v4);
        let provider_id = text(field(m, "federationMapperType")).unwrap_or_default();
        let name = text(field(m, "name"));
        let component = Component {
            id: &id,
            name: name.as_deref(),
            parent: &parent,
            provider_id: &provider_id,
            provider_type,
            realm_id,
            sub_type: None,
        };
        import_component(st, realm_id, &component, &mut config)?;
        without_mappers.retain(|n| *n != display_name);
    }
    for name in without_mappers {
        let Some((_, id, provider_id)) = storage.iter().find(|(n, ..)| *n == name) else {
            continue;
        };
        if provider_id == ldap::PROVIDER_ID {
            ldap_on_create(st, realm_id, id);
        } else {
            // `KerberosFederationProviderFactory.onCreate`.
            kerberos_alternative(st, realm_id);
        }
    }
    Ok(())
}
