//! `QuarkusKeycloakApplication.createTemporaryAdmin` on a new install whose startup import brought the admin realm
//! (`KeycloakApplication.bootstrap`: `runImport()`, then `createTemporaryAdmin`, KeycloakApplication.java:149-150):
//! the bootstrap admin user and service account are added to the imported master realm, and a duplicate aborts the
//! startup. On every other new install they are written with the master realm's own rows (`seed`).

use serde_json::{Value, json};

use super::rows::Staging;
use super::seed::{ADMIN_REALM, Bootstrap, BootstrapAdmin, BootstrapClient};
use crate::config::Config;
use crate::logging::Level;

/// `createTemporaryAdmin` after the import: the user (`createTemporaryMasterRealmAdminUser`), then the service account
/// (`createTemporaryMasterRealmAdminService`); `Err` with the `RuntimeException`'s message that aborts the startup.
pub async fn create_after_import(config: &Config) -> Result<(), String> {
    let bootstrap = Bootstrap::from_config(config);
    if let Some(user) = &bootstrap.user
        && !create_user(user).await?
    {
        return Err("Aborting startup and the creation of the master realm, because the temporary admin user account \
                    could not be created."
            .into());
    }
    if let Some(client) = &bootstrap.client
        && !create_service(client).await?
    {
        return Err("Aborting startup and the creation of the master realm, because the temporary admin service \
                    account could not be created."
            .into());
    }
    Ok(())
}

/// `ApplianceBootstrap.createMasterRealmAdminUser(username, password, isTemporary = true, initialUser = false)`: an
/// enabled user marked `is_temporary_admin` with the password and master's `admin` role, KC-SERVICES0077; a taken
/// username is `addUserFailedUserExists` (KC-SERVICES0010) and `false`.
pub async fn create_user(admin: &BootstrapAdmin) -> Result<bool, String> {
    let master = super::realm(ADMIN_REALM).ok_or("no master realm after the import")?;
    let id = master.id.clone();
    let by_realm = || vec![("realm_id", json!(id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(id))]),
        ("keycloak_role", by_realm()),
        ("user_entity", by_realm()),
    ])
    .await?;
    let mut st = Staging::stored(tables);
    if st
        .find(
            "user_entity",
            &[
                ("realm_id", &id),
                ("username", &admin.username.to_lowercase()),
            ],
        )
        .is_some()
    {
        services(
            Level::Error,
            &format!(
                "KC-SERVICES0010: Failed to add user '{}' to realm '{ADMIN_REALM}': user with username exists",
                admin.username
            ),
        );
        return Ok(false);
    }
    let user = super::import::users::add_user(&mut st, &id, None, &admin.username, true);
    if let Some(i) = st.position("user_entity", |r| r.str("id") == user) {
        st.set("user_entity", i, "enabled", json!(true));
    }
    st.insert(
        "user_attribute",
        crate::admin::users::attribute_row(&user, "is_temporary_admin", "true"),
    );
    let policy = crate::credential::PasswordPolicy::parse(master.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, &admin.password);
    st.insert(
        "credential",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(user)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(10)),
            ("version", json!(0)),
        ],
    );
    let role =
        super::import::roles::realm_role(&st, &id, "admin").ok_or("no admin role in master")?;
    super::import::users::grant_role(&mut st, &user, &role);
    commit(st).await?;
    services(
        Level::Info,
        &format!(
            "KC-SERVICES0077: Created temporary admin user with username {}",
            admin.username
        ),
    );
    Ok(true)
}

/// `ApplianceBootstrap.createTemporaryMasterRealmAdminService`: a confidential client with service accounts and no
/// standard flow, its service account granted master's `admin` role, the lightweight-token and temporary-admin
/// attributes, KC-SERVICES0078; a taken client id is `addClientFailedClientExists` (KC-SERVICES0109) and `false`.
pub async fn create_service(client: &BootstrapClient) -> Result<bool, String> {
    let master = super::realm(ADMIN_REALM).ok_or("no master realm after the import")?;
    let rep = json!({
        "clientId": client.client_id,
        "enabled": true,
        "serviceAccountsEnabled": true,
        "standardFlowEnabled": false,
        "publicClient": false,
        "secret": client.secret,
    });
    let (mut st, created) = match crate::admin::clients::stage_create(&master, &rep).await {
        Ok(c) => c,
        Err(super::import::Failure::Conflict(_)) => {
            services(
                Level::Error,
                &format!(
                    "KC-SERVICES0109: Failed to add client '{}' to realm '{ADMIN_REALM}': client with client ID exists",
                    client.client_id
                ),
            );
            return Ok(false);
        }
        Err(e) => return Err(format!("{e:?}")),
    };
    let account = st
        .find(
            "user_entity",
            &[("service_account_client_link", &created.id)],
        )
        .map(|r| r.str("id").to_owned())
        .ok_or("no service account user")?;
    let roles = crate::store::backend()
        .select(
            "keycloak_role",
            &[
                ("realm_id", json!(master.id)),
                ("client_role", json!(false)),
                ("name", json!("admin")),
            ],
        )
        .await?;
    let admin = roles
        .first()
        .map(|r| r.str("id").to_owned())
        .ok_or("no admin role in master")?;
    super::import::users::grant_role(&mut st, &account, &admin);
    for name in [
        "client.use.lightweight.access.token.enabled",
        "is_temporary_admin",
    ] {
        super::import::clients::set_attribute(&mut st, &created.id, name, Some("true"));
    }
    commit(st).await?;
    services(
        Level::Info,
        &format!(
            "KC-SERVICES0078: Created temporary admin service account with client id {}",
            client.client_id
        ),
    );
    Ok(true)
}

/// The writes stored, then the read model reloaded.
async fn commit(st: Staging) -> Result<(), String> {
    let (_, writes) = st.finish();
    crate::store::backend().execute(&writes).await?;
    super::reload().await
}

/// A `ServicesLogger` line from the bootstrap's thread.
fn services(level: Level, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "main",
        thread_id: 1,
        message,
    });
}
