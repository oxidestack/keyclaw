//! The `MigrateTo*` model migrations on the rows of a PostgreSQL database a Keycloak 23.0.0-26.5.2 stored, as `DefaultMigrationManager.migrate` runs them on every realm (`DefaultMigrationManager.java:90-135`).
//! The MariaDB/MySQL store has the same code over its driver (`storage::mysql::init`); what is
//! the same on both comes from [`crate::storage::model_upgrade`].

use tokio_postgres::Client;

use super::{Failure, ModelVersion, unsupported_model_migration};
use crate::logging;
use crate::storage::model_upgrade;

const MIGRATION_MANAGER: &str = "org.keycloak.storage.datastore.DefaultMigrationManager";
const REALM_MIGRATION: &str = "org.keycloak.migration.migrators.RealmMigration";

/// The migrators after 23.0.0, in order, with the version they name.
const MIGRATORS: [(ModelVersion, &str); 9] = [
    (ModelVersion(24, 0, 0), "24.0.0"),
    (ModelVersion(24, 0, 3), "24.0.3"),
    (ModelVersion(25, 0, 0), "25.0.0"),
    (ModelVersion(26, 0, 0), "26.0.0"),
    (ModelVersion(26, 1, 0), "26.1.0"),
    (ModelVersion(26, 2, 0), "26.2.0"),
    (ModelVersion(26, 3, 0), "26.3.0"),
    (ModelVersion(26, 4, 0), "26.4.0"),
    (ModelVersion(26, 4, 3), "26.4.3"),
];

/// The `MigrateTo*` migrators newer than `stored`, on every realm of the database (in one transaction):
/// - 24.0.0 drops the `userProfileEnabled` realm attribute and, for a realm that did not have it set, adds the user
///   profile with unmanaged attributes enabled, moves the LDAP `useTruststoreSpi` value `ldapsOnly` to `always`,
///   adds the `hmac-generated-hs512` key provider and binds the `first broker login` flow
///   (`MigrateTo24_0_0.migrateRealm`);
/// - 24.0.3 adds the `delete_credential` required action (`DefaultRequiredActions.addDeleteCredentialAction`);
/// - 25.0.0 adds the `basic` client scope to every realm and its OpenID Connect clients (`MigrateTo25_0_0.migrateRealm`);
/// - 26.0.0 gives the admin console and admin CLI clients full scope and the lightweight access token attribute
///   (`MigrateTo26_0_0.migrateRealm`); its session-store migration touches nothing a database holds;
/// - 26.1.0 adds the `service_account` client scope (`OIDCLoginProtocolFactory.addServiceAccountClientScope`);
/// - 26.3.0 adds the `idp_link` required action (`DefaultRequiredActions.addIdpLink`);
/// - 26.2.0 and 26.4.0 change nothing a database holds;
/// - 26.4.3 resets the admin permissions client's scopes, which keyclaw does not carry out: a realm with admin
///   permissions enabled is refused.
pub(crate) async fn migrate_data(
    client: &Client,
    q: &str,
    stored: ModelVersion,
) -> Result<(), Failure> {
    let sql = |e: tokio_postgres::Error| Failure::sql(&e);
    client.batch_execute("BEGIN").await.map_err(sql)?;
    match migrate_realms(client, q, stored).await {
        Ok(()) => client.batch_execute("COMMIT").await.map_err(sql),
        Err(e) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Err(e)
        }
    }
}

async fn migrate_realms(client: &Client, q: &str, stored: ModelVersion) -> Result<(), Failure> {
    let sql = |e: tokio_postgres::Error| Failure::sql(&e);
    let realms: Vec<(String, String)> = client
        .query(&format!("SELECT ID, NAME FROM {q}REALM ORDER BY NAME"), &[])
        .await
        .map_err(sql)?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    for (version, text) in MIGRATORS {
        if stored >= version {
            continue;
        }
        logging::info(
            MIGRATION_MANAGER,
            "main",
            &format!("Migrating older model to {text}"),
        );
        for (id, name) in &realms {
            match text {
                "24.0.0" => migrate_to_24_0_0(client, q, id, name, stored).await?,
                "24.0.3" => add_delete_credential(client, q, id).await.map_err(sql)?,
                "25.0.0" => add_basic_scope(client, q, id).await.map_err(sql)?,
                "26.0.0" => lightweight_admin_clients(client, q, id)
                    .await
                    .map_err(sql)?,
                "26.1.0" => add_service_account_scope(client, q, id)
                    .await
                    .map_err(sql)?,
                "26.3.0" => add_idp_link(client, q, id).await.map_err(sql)?,
                "26.4.3" => {
                    let enabled = client
                        .query_opt(
                            &format!(
                                "SELECT VALUE FROM {q}REALM_ATTRIBUTE WHERE REALM_ID = $1 AND NAME = 'adminPermissionsClientId'"
                            ),
                            &[id],
                        )
                        .await
                        .map_err(sql)?;
                    if enabled.is_some() {
                        return Err(unsupported_model_migration(&format!(
                            "{}.{}.{} (realm '{name}' has admin permissions)",
                            stored.0, stored.1, stored.2
                        )));
                    }
                }
                _ => {}
            }
            logging::info(
                REALM_MIGRATION,
                "main",
                &format!("migrated realm {name} to {text}"),
            );
        }
    }
    Ok(())
}

/// `OIDCLoginProtocolFactory.addServiceAccountClientScope`, unless the realm has the scope.
async fn add_service_account_scope(
    client: &Client,
    q: &str,
    realm: &str,
) -> Result<(), tokio_postgres::Error> {
    let present = client
        .query_opt(
            &format!(
                "SELECT ID FROM {q}CLIENT_SCOPE WHERE REALM_ID = $1 AND NAME = 'service_account'"
            ),
            &[&realm],
        )
        .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = crate::crypto::uuid_v4();
    client
        .execute(
            &format!(
                "INSERT INTO {q}CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ($1, 'service_account', $2, 'Specific scope for a client enabled for service accounts', 'openid-connect')"
            ),
            &[&scope, &realm],
        )
        .await?;
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        client
            .execute(
                &format!(
                    "INSERT INTO {q}CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES ($1, $2, $3)"
                ),
                &[&scope, &value, &name],
            )
            .await?;
    }
    // `UserSessionNoteMapper.createClaimMapper(name, note, claim, "String", true, true, true)`.
    for (name, claim) in [
        ("Client ID", "client_id"),
        ("Client Host", "clientHost"),
        ("Client IP Address", "clientAddress"),
    ] {
        let mapper = crate::crypto::uuid_v4();
        client
            .execute(
                &format!(
                    "INSERT INTO {q}PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES ($1, $2, 'openid-connect', 'oidc-usersessionmodel-note-mapper', NULL, $3)"
                ),
                &[&mapper, &name, &scope],
            )
            .await?;
        for (key, value) in [
            ("user.session.note", claim),
            ("claim.name", claim),
            ("jsonType.label", "String"),
            ("id.token.claim", "true"),
            ("access.token.claim", "true"),
            ("introspection.token.claim", "true"),
        ] {
            client
                .execute(
                    &format!(
                        "INSERT INTO {q}PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES ($1, $2, $3)"
                    ),
                    &[&mapper, &value, &key],
                )
                .await?;
        }
    }
    Ok(())
}

/// `DefaultRequiredActions.addIdpLink`, unless the realm has the action.
async fn add_idp_link(client: &Client, q: &str, realm: &str) -> Result<(), tokio_postgres::Error> {
    let present = client
        .query_opt(
            &format!(
                "SELECT ID FROM {q}REQUIRED_ACTION_PROVIDER WHERE REALM_ID = $1 AND ALIAS = 'idp_link'"
            ),
            &[&realm],
        )
        .await?;
    if present.is_none() {
        client
            .execute(
                &format!(
                    "INSERT INTO {q}REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES ($1, 'idp_link', 'Linking Identity Provider', $2, TRUE, FALSE, 'idp_link', 120)"
                ),
                &[&crate::crypto::uuid_v4(), &realm],
            )
            .await?;
    }
    Ok(())
}

/// `MigrateTo24_0_0.migrateRealm` on the rows of one realm.
async fn migrate_to_24_0_0(
    client: &Client,
    q: &str,
    realm: &str,
    name: &str,
    stored: ModelVersion,
) -> Result<(), Failure> {
    let e = |e: tokio_postgres::Error| Failure::sql(&e);
    // `updateUserProfileSettings`: the attribute goes; without it set to true, unmanaged attributes stay enabled (the
    // component has no name, as the oracle stores it).
    let enabled: Option<String> = client
        .query_opt(
            &format!(
                "SELECT VALUE FROM {q}REALM_ATTRIBUTE WHERE REALM_ID = $1 AND NAME = 'userProfileEnabled'"
            ),
            &[&realm],
        )
        .await
        .map_err(e)?
        .map(|r| r.get(0));
    client
        .execute(
            &format!(
                "DELETE FROM {q}REALM_ATTRIBUTE WHERE REALM_ID = $1 AND NAME = 'userProfileEnabled'"
            ),
            &[&realm],
        )
        .await
        .map_err(e)?;
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        let component = client
            .query_opt(
                &format!(
                    "SELECT ID FROM {q}COMPONENT WHERE REALM_ID = $1 AND PARENT_ID = $1 AND PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider'"
                ),
                &[&realm],
            )
            .await
            .map_err(e)?;
        if component.is_some() {
            // Rewriting a stored configuration as Jackson prints it is not carried out.
            return Err(unsupported_model_migration(&format!(
                "{}.{}.{} (realm '{name}' has a user profile configuration)",
                stored.0, stored.1, stored.2
            )));
        }
        let id = crate::crypto::uuid_v4();
        client
            .execute(
                &format!(
                    "INSERT INTO {q}COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ($1, NULL, $2, 'declarative-user-profile', 'org.keycloak.userprofile.UserProfileProvider', $2, NULL)"
                ),
                &[&id, &realm],
            )
            .await
            .map_err(e)?;
        client
            .execute(
                &format!(
                    "INSERT INTO {q}COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ($1, $2, 'kc.user.profile.config', $3)"
                ),
                &[
                    &crate::crypto::uuid_v4(),
                    &id,
                    &model_upgrade::UNMANAGED_USER_PROFILE,
                ],
            )
            .await
            .map_err(e)?;
    }
    // `updateLdapProviderConfig`.
    client
        .execute(
            &format!(
                "UPDATE {q}COMPONENT_CONFIG SET VALUE = 'always' WHERE NAME = 'useTruststoreSpi' AND VALUE = 'ldapsOnly' \
                 AND COMPONENT_ID IN (SELECT ID FROM {q}COMPONENT WHERE PARENT_ID = $1 AND PROVIDER_TYPE = 'org.keycloak.storage.UserStorageProvider')"
            ),
            &[&realm],
        )
        .await
        .map_err(e)?;
    // `createHS512ComponentModelKey`: `DefaultKeyProviders.createSecretProvider`, unless the realm has one.
    let hs512 = client
        .query_opt(
            &format!(
                "SELECT c.ID FROM {q}COMPONENT c JOIN {q}COMPONENT_CONFIG a ON a.COMPONENT_ID = c.ID AND a.NAME = 'algorithm' AND a.VALUE = 'HS512' \
                 WHERE c.PARENT_ID = $1 AND c.PROVIDER_TYPE = 'org.keycloak.keys.KeyProvider' AND c.PROVIDER_ID = 'hmac-generated'"
            ),
            &[&realm],
        )
        .await
        .map_err(e)?;
    if hs512.is_none() {
        let id = crate::crypto::uuid_v4();
        client
            .execute(
                &format!(
                    "INSERT INTO {q}COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ($1, 'hmac-generated-hs512', $2, 'hmac-generated', 'org.keycloak.keys.KeyProvider', $2, NULL)"
                ),
                &[&id, &realm],
            )
            .await
            .map_err(e)?;
        // The provider's `onCreate`: a 128-byte secret and its key id, after the configured priority and algorithm.
        let secret = crate::crypto::b64url(&crate::crypto::random_bytes(128));
        for (key, value) in [
            ("priority", "100".to_owned()),
            ("algorithm", "HS512".to_owned()),
            ("secret", secret),
            ("kid", crate::crypto::uuid_v4()),
        ] {
            client
                .execute(
                    &format!(
                        "INSERT INTO {q}COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ($1, $2, $3, $4)"
                    ),
                    &[&crate::crypto::uuid_v4(), &id, &key, &value],
                )
                .await
                .map_err(e)?;
        }
    }
    // `bindFirstBrokerLoginFlow`.
    let flow: Option<String> = client
        .query_opt(
            &format!(
                "SELECT ID FROM {q}AUTHENTICATION_FLOW WHERE REALM_ID = $1 AND ALIAS = 'first broker login'"
            ),
            &[&realm],
        )
        .await
        .map_err(e)?
        .map(|r| r.get(0));
    if let Some(flow) = flow {
        client
            .execute(
                &format!(
                    "DELETE FROM {q}REALM_ATTRIBUTE WHERE REALM_ID = $1 AND NAME = 'firstBrokerLoginFlowId'"
                ),
                &[&realm],
            )
            .await
            .map_err(e)?;
        client
            .execute(
                &format!(
                    "INSERT INTO {q}REALM_ATTRIBUTE (NAME, REALM_ID, VALUE) VALUES ('firstBrokerLoginFlowId', $1, $2)"
                ),
                &[&realm, &flow],
            )
            .await
            .map_err(e)?;
    }
    Ok(())
}

/// `DefaultRequiredActions.addDeleteCredentialAction`, unless the realm has the action.
async fn add_delete_credential(
    client: &Client,
    q: &str,
    realm: &str,
) -> Result<(), tokio_postgres::Error> {
    let present = client
        .query_opt(
            &format!(
                "SELECT ID FROM {q}REQUIRED_ACTION_PROVIDER WHERE REALM_ID = $1 AND ALIAS = 'delete_credential'"
            ),
            &[&realm],
        )
        .await?;
    if present.is_none() {
        client
            .execute(
                &format!(
                    "INSERT INTO {q}REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES ($1, 'delete_credential', 'Delete Credential', $2, TRUE, FALSE, 'delete_credential', 110)"
                ),
                &[&crate::crypto::uuid_v4(), &realm],
            )
            .await?;
    }
    Ok(())
}

/// `MigrateTo25_0_0.migrateRealm`: `OIDCLoginProtocolFactory.addBasicClientScope` (the scope with its `auth_time` and
/// `sub` mappers, a default scope of the realm) and the scope as a default one of every OpenID Connect client that
/// is not bearer-only; nothing when the realm has a scope of that name.
async fn add_basic_scope(
    client: &Client,
    q: &str,
    realm: &str,
) -> Result<(), tokio_postgres::Error> {
    let present = client
        .query_opt(
            &format!("SELECT ID FROM {q}CLIENT_SCOPE WHERE REALM_ID = $1 AND NAME = 'basic'"),
            &[&realm],
        )
        .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = crate::crypto::uuid_v4();
    client
        .execute(
            &format!(
                "INSERT INTO {q}CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ($1, 'basic', $2, 'OpenID Connect scope for add all basic claims to the token', 'openid-connect')"
            ),
            &[&scope, &realm],
        )
        .await?;
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        client
            .execute(
                &format!(
                    "INSERT INTO {q}CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES ($1, $2, $3)"
                ),
                &[&scope, &value, &name],
            )
            .await?;
    }
    for (name, kind, config) in model_upgrade::BASIC_SCOPE_MAPPERS {
        let mapper = crate::crypto::uuid_v4();
        client
            .execute(
                &format!(
                    "INSERT INTO {q}PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES ($1, $2, 'openid-connect', $3, NULL, $4)"
                ),
                &[&mapper, &name, &kind, &scope],
            )
            .await?;
        for (key, value) in config {
            client
                .execute(
                    &format!(
                        "INSERT INTO {q}PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES ($1, $2, $3)"
                    ),
                    &[&mapper, value, key],
                )
                .await?;
        }
    }
    client
        .execute(
            &format!(
                "INSERT INTO {q}DEFAULT_CLIENT_SCOPE (REALM_ID, SCOPE_ID, DEFAULT_SCOPE) VALUES ($1, $2, TRUE)"
            ),
            &[&realm, &scope],
        )
        .await?;
    client
        .execute(
            &format!(
                "INSERT INTO {q}CLIENT_SCOPE_CLIENT (CLIENT_ID, SCOPE_ID, DEFAULT_SCOPE) \
                 SELECT ID, $1, TRUE FROM {q}CLIENT WHERE REALM_ID = $2 AND BEARER_ONLY = FALSE AND PROTOCOL = 'openid-connect'"
            ),
            &[&scope, &realm],
        )
        .await?;
    Ok(())
}

/// `MigrateTo26_0_0.migrateRealm`: `FULL_SCOPE_ALLOWED` and the lightweight access token attribute on the realm's
/// `security-admin-console` and `admin-cli` clients.
async fn lightweight_admin_clients(
    client: &Client,
    q: &str,
    realm: &str,
) -> Result<(), tokio_postgres::Error> {
    let clients: Vec<String> = client
        .query(
            &format!(
                "SELECT ID FROM {q}CLIENT WHERE REALM_ID = $1 AND CLIENT_ID IN ('security-admin-console', 'admin-cli') \
                 ORDER BY CLIENT_ID"
            ),
            &[&realm],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    for id in clients {
        client
            .execute(
                &format!("UPDATE {q}CLIENT SET FULL_SCOPE_ALLOWED = TRUE WHERE ID = $1"),
                &[&id],
            )
            .await?;
        client
            .execute(
                &format!(
                    "DELETE FROM {q}CLIENT_ATTRIBUTES WHERE CLIENT_ID = $1 AND NAME = 'client.use.lightweight.access.token.enabled'"
                ),
                &[&id],
            )
            .await?;
        client
            .execute(
                &format!(
                    "INSERT INTO {q}CLIENT_ATTRIBUTES (CLIENT_ID, NAME, VALUE) VALUES ($1, 'client.use.lightweight.access.token.enabled', 'true')"
                ),
                &[&id],
            )
            .await?;
    }
    Ok(())
}
