//! `DELETE /admin/realms/{realm}`: `RealmManager.removeRealm` (`JpaRealmProvider.removeRealm`, then the realm's master
//! admin client in `master`, the realm's user sessions).
//!
//! Every row that belongs to the realm goes, children before parents so PostgreSQL's foreign keys hold at each
//! statement: users and their data, default groups, clients and what hangs off them, client scopes, roles (with the
//! composite links and grants that name them from anywhere, the master realm's `admin` composites included),
//! organizations, groups, identity providers, components, flows, required actions, the realm's own tables, sessions,
//! and the realm row. Events (`EVENT_ENTITY`, `ADMIN_EVENT_ENTITY`) stay, as in Keycloak.

use serde_json::Value;

use crate::realm::Realm;
use crate::store::{Backend, Write};

/// The values of `column` in the rows of `table` whose `key` column is one of `values`.
async fn ids(
    backend: &Backend,
    table: &str,
    key: &str,
    values: &[String],
    column: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for v in values {
        for row in backend
            .select(table, &[(key, Value::from(v.as_str()))])
            .await?
            .iter()
        {
            if let Some(id) = row.value(column).as_str()
                && !out.iter().any(|x| x == id)
            {
                out.push(id.to_owned());
            }
        }
    }
    Ok(out)
}

fn delete_in(table: &'static str, column: &'static str, values: &[String]) -> Write {
    Write::DeleteIn {
        table,
        column,
        values: values.to_vec(),
    }
}

/// The writes that remove `realm` and its master admin client.
pub async fn writes(backend: &Backend, realm: &Realm) -> Result<Vec<Write>, String> {
    let realm_ids = vec![realm.id.clone()];
    let by_realm = |table| ids(backend, table, "realm_id", &realm_ids, "id");

    let users = by_realm("user_entity").await?;
    let consents = ids(backend, "user_consent", "user_id", &users, "id").await?;
    let fed_consents = by_realm("fed_user_consent").await?;
    let mut clients = by_realm("client").await?;
    if let Some(master_client) = realm.column_str("master_admin_client")
        && !clients.iter().any(|c| c == master_client)
    {
        clients.push(master_client.to_owned());
    }
    let scopes = by_realm("client_scope").await?;
    let mut roles = by_realm("keycloak_role").await?;
    for r in ids(backend, "keycloak_role", "client", &clients, "id").await? {
        if !roles.contains(&r) {
            roles.push(r);
        }
    }
    let mut mappers = ids(backend, "protocol_mapper", "client_id", &clients, "id").await?;
    mappers.extend(ids(backend, "protocol_mapper", "client_scope_id", &scopes, "id").await?);
    let groups = by_realm("keycloak_group").await?;
    let orgs = by_realm("org").await?;
    let idps = ids(
        backend,
        "identity_provider",
        "realm_id",
        &realm_ids,
        "internal_id",
    )
    .await?;
    let idp_mappers = by_realm("identity_provider_mapper").await?;
    let components = by_realm("component").await?;
    let federation = by_realm("user_federation_provider").await?;
    let federation_mappers = by_realm("user_federation_mapper").await?;
    let flows = by_realm("authentication_flow").await?;
    let configs = by_realm("authenticator_config").await?;
    let actions = by_realm("required_action_provider").await?;
    let sessions = ids(
        backend,
        "offline_user_session",
        "realm_id",
        &realm_ids,
        "user_session_id",
    )
    .await?;

    // The clients' resource servers (`JPAResourceServerStore.delete` from the client-removed event).
    let resource_servers = ids(backend, "resource_server", "id", &clients, "id").await?;
    let policies = ids(
        backend,
        "resource_server_policy",
        "resource_server_id",
        &resource_servers,
        "id",
    )
    .await?;
    let resources = ids(
        backend,
        "resource_server_resource",
        "resource_server_id",
        &resource_servers,
        "id",
    )
    .await?;

    let r = &realm_ids;
    let mut authz = vec![
        delete_in("associated_policy", "policy_id", &policies),
        delete_in("associated_policy", "associated_policy_id", &policies),
        delete_in("policy_config", "policy_id", &policies),
        delete_in("resource_policy", "policy_id", &policies),
        delete_in("scope_policy", "policy_id", &policies),
        delete_in(
            "resource_server_perm_ticket",
            "resource_server_id",
            &resource_servers,
        ),
        delete_in(
            "resource_server_policy",
            "resource_server_id",
            &resource_servers,
        ),
        delete_in("resource_attribute", "resource_id", &resources),
        delete_in("resource_uris", "resource_id", &resources),
        delete_in("resource_scope", "resource_id", &resources),
        delete_in(
            "resource_server_resource",
            "resource_server_id",
            &resource_servers,
        ),
        delete_in(
            "resource_server_scope",
            "resource_server_id",
            &resource_servers,
        ),
        delete_in("resource_server", "id", &resource_servers),
    ];
    authz.retain(|w| !matches!(w, Write::DeleteIn { values, .. } if values.is_empty()));
    let mut out = authz;
    out.extend(vec![
        // `UserProvider.preRemove(realm)`.
        delete_in("credential", "user_id", &users),
        delete_in("user_attribute", "user_id", &users),
        delete_in("user_required_action", "user_id", &users),
        delete_in("user_role_mapping", "user_id", &users),
        delete_in("user_group_membership", "user_id", &users),
        delete_in("user_consent_client_scope", "user_consent_id", &consents),
        delete_in("user_consent", "user_id", &users),
        delete_in("federated_identity", "user_id", &users),
        delete_in("user_entity", "realm_id", r),
        delete_in("fed_user_attribute", "realm_id", r),
        // `deleteFederatedUserConsentClientScopesByRealm`.
        delete_in(
            "fed_user_consent_cl_scope",
            "user_consent_id",
            &fed_consents,
        ),
        delete_in("fed_user_consent", "realm_id", r),
        delete_in("fed_user_credential", "realm_id", r),
        delete_in("fed_user_group_membership", "realm_id", r),
        delete_in("fed_user_required_action", "realm_id", r),
        delete_in("fed_user_role_mapping", "realm_id", r),
        delete_in("federated_user", "realm_id", r),
        delete_in("broker_link", "realm_id", r),
        delete_in("realm_default_groups", "realm_id", r),
        // `ClientProvider.removeClients(realm)` and the master admin client.
        delete_in("client_attributes", "client_id", &clients),
        delete_in("redirect_uris", "client_id", &clients),
        delete_in("web_origins", "client_id", &clients),
        delete_in("client_node_registrations", "client_id", &clients),
        delete_in("client_auth_flow_bindings", "client_id", &clients),
        delete_in("scope_mapping", "client_id", &clients),
        delete_in("client_scope_client", "client_id", &clients),
        delete_in("client_scope_client", "scope_id", &scopes),
        delete_in("protocol_mapper_config", "protocol_mapper_id", &mappers),
        delete_in("protocol_mapper", "client_id", &clients),
        delete_in("protocol_mapper", "client_scope_id", &scopes),
        delete_in("user_consent", "client_id", &clients),
        // `deleteDefaultClientScopeRealmMappingByRealm`, `ClientScopeProvider.removeClientScopes`.
        delete_in("default_client_scope", "realm_id", r),
        delete_in("client_scope_attributes", "scope_id", &scopes),
        delete_in("client_scope_role_mapping", "scope_id", &scopes),
        // `RoleProvider.removeRoles(realm)`: every link to the roles, from any realm.
        delete_in("composite_role", "composite", &roles),
        delete_in("composite_role", "child_role", &roles),
        delete_in("role_attribute", "role_id", &roles),
        delete_in("user_role_mapping", "role_id", &roles),
        delete_in("group_role_mapping", "role_id", &roles),
        delete_in("scope_mapping", "role_id", &roles),
        delete_in("client_scope_role_mapping", "role_id", &roles),
        delete_in("client_scope", "realm_id", r),
        delete_in("keycloak_role", "id", &roles),
        delete_in("client", "id", &clients),
        // Organizations, groups, identity providers, initial access.
        delete_in("org_domain", "org_id", &orgs),
        delete_in("org_invitation", "organization_id", &orgs),
        delete_in("org", "realm_id", r),
        delete_in("group_attribute", "group_id", &groups),
        delete_in("group_role_mapping", "group_id", &groups),
        delete_in("user_group_membership", "group_id", &groups),
        delete_in("keycloak_group", "realm_id", r),
        delete_in("identity_provider_config", "identity_provider_id", &idps),
        delete_in("idp_mapper_config", "idp_mapper_id", &idp_mappers),
        delete_in("identity_provider_mapper", "realm_id", r),
        delete_in("identity_provider", "realm_id", r),
        delete_in("client_initial_access", "realm_id", r),
        // The realm entity's cascades.
        delete_in("component_config", "component_id", &components),
        delete_in("component", "realm_id", r),
        delete_in(
            "user_federation_mapper_config",
            "user_federation_mapper_id",
            &federation_mappers,
        ),
        delete_in("user_federation_mapper", "realm_id", r),
        delete_in(
            "user_federation_config",
            "user_federation_provider_id",
            &federation,
        ),
        delete_in("user_federation_provider", "realm_id", r),
        delete_in("authenticator_config_entry", "authenticator_id", &configs),
        delete_in("authenticator_config", "realm_id", r),
        delete_in("authentication_execution", "flow_id", &flows),
        delete_in("authentication_execution", "realm_id", r),
        delete_in("authentication_flow", "realm_id", r),
        delete_in("required_action_config", "required_action_id", &actions),
        delete_in("required_action_provider", "realm_id", r),
        delete_in("realm_attribute", "realm_id", r),
        delete_in("realm_events_listeners", "realm_id", r),
        delete_in("realm_enabled_event_types", "realm_id", r),
        delete_in("realm_required_credential", "realm_id", r),
        delete_in("realm_smtp_config", "realm_id", r),
        delete_in("realm_supported_locales", "realm_id", r),
        delete_in("realm_localizations", "realm_id", r),
        // `UserSessionProvider.onRealmRemoved`.
        delete_in("offline_client_session", "user_session_id", &sessions),
        delete_in("offline_user_session", "realm_id", r),
        delete_in("realm", "id", r),
    ]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Every row of a created realm goes, and nothing of master but the new realm's admin client and its links.
    #[tokio::test]
    async fn removal_leaves_the_tables_as_they_were_before_the_realm_was_created() {
        let master =
            crate::realm::seed::master_realm(None, &std::collections::HashMap::new()).unwrap();
        let master_realm = Realm::from_tables(&master, "master").unwrap();
        let resolve = |reference: &str| -> Option<String> {
            match reference {
                "{{realm:master}}" => Some(master_realm.id.clone()),
                "{{realm-role:master:admin}}" => master_realm
                    .roles
                    .values()
                    .find(|r| r.client.is_none() && r.name == "admin")
                    .map(|r| r.id.clone()),
                _ => None,
            }
        };
        let new = crate::realm::template::new_realm("gone", "gone-id", &resolve).unwrap();
        let backend = Backend::Memory(Mutex::new(master.clone()));
        backend.insert_tables(&new, &[]).await.unwrap();
        let all = match &backend {
            Backend::Memory(t) => t.lock().unwrap().clone(),
            _ => unreachable!(),
        };
        let realm = Realm::from_tables(&all, "gone").unwrap();
        let writes = writes(&backend, &realm).await.unwrap();
        backend.execute(&writes).await.unwrap();
        let after = match &backend {
            Backend::Memory(t) => t.lock().unwrap().clone(),
            _ => unreachable!(),
        };
        for t in &after.0 {
            let before = master.table(&t.name).map_or(0, |b| b.rows.len());
            assert_eq!(t.rows.len(), before, "{}", t.name);
        }
    }
}
