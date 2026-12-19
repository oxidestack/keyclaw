//! The old suite's run-on-server setup lambdas that create user storage components of the testing providers JAR
//! through the model (`RealmModel.addComponentModel`):
//!
//! - `UserStorageGracefulDegradationTest.addUserStorageProvider` (`@Before`): a `failing-user-storage` component and
//!   three enabled local users with emails.
//! - `UserStorageGracefulDegradationTest.removeUserStorageProvider` (`@After`): those users removed.
//! - `OrganizationFederationTest.afterImportTestRealm`: a `user-password-props-arq` component on the captured
//!   property file.
//!
//! `RealmAdapter.addComponentModel` validates the configuration through the factory (`ComponentUtil.
//! getComponentFactory(...).validateConfiguration`) before storing it; the factories' `onCreate` is the no-op default.
//! Boundary: a `ComponentValidationException` answers 500 here, where Keycloak serializes the exception.

use serde_json::{Value, json};

use super::super::custom_storage;
use super::super::lambdas::{self, Stop};
use super::super::run_on_server::Thrown;
use crate::realm::Realm;
use crate::realm::keys::{Config, Invalid};
use crate::store::{self, Write};

/// `UserStorageProvider.class.getName()`.
const USER_STORAGE: &str = custom_storage::USER_STORAGE;

/// `realm.addComponentModel(model)` of a user storage component of the old suite's testing providers JAR whose
/// `parentId` is the realm: validated, stored with its configuration, the realm's model refreshed; its id.
pub(super) async fn add_user_storage(
    realm: &Realm,
    id: Option<String>,
    name: &str,
    provider_id: &str,
    config: &[(&str, &str)],
) -> Result<String, Stop> {
    let model: Config = config
        .iter()
        .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
        .collect();
    // `DummyUserFederationProviderFactory`: the no-op default `validateConfiguration`.
    let dummy = provider_id == super::sync_dummy::DUMMY && custom_storage::deployed();
    let validated = if dummy {
        Some(Ok(()))
    } else {
        custom_storage::validate_old_suite_user_storage(provider_id, &model)
    };
    match validated {
        Some(Ok(())) => {}
        Some(Err(Invalid::Message(m) | Invalid::Unsupported(m))) => {
            return Err(Stop::Server(format!(
                "org.keycloak.component.ComponentValidationException: {m}"
            )));
        }
        // `ComponentUtil.getComponentFactory`: no such factory.
        None => {
            return Err(Stop::Server(
                "java.lang.IllegalArgumentException: Invalid component type".into(),
            ));
        }
    }
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    let mut writes = vec![Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_id", json!(realm.id)),
            ("provider_id", json!(provider_id)),
            ("provider_type", json!(USER_STORAGE)),
            ("realm_id", json!(realm.id)),
            ("sub_type", Value::Null),
        ],
    }];
    for (k, v) in config {
        writes.push(Write::Insert {
            table: "component_config",
            values: vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("component_id", json!(id)),
                ("name", json!(k)),
                ("value", json!(v)),
            ],
        });
    }
    store::backend().execute(&writes).await?;
    if crate::realm::model_reads(&writes) {
        crate::realm::apply_writes(&realm.id, &writes).await?;
    }
    Ok(id)
}

/// `UserStorageGracefulDegradationTest.addUserStorageProvider`'s lambda. Its `providerIdRef.set(...)` reaches only
/// the server's deserialized copy of the reference, so nothing is answered.
pub(super) async fn graceful_degradation_setup() -> Result<(), Stop> {
    // `session.realms().getRealm("test")` looks the realm up by id.
    let realm = crate::realm::realm_by_id("test").ok_or(Thrown::NullPointer)?;
    add_user_storage(
        &realm,
        Some(crate::crypto::uuid_v4()),
        "failing-user-storage",
        "failing-user-storage",
        &[
            ("priority", "0"),
            ("failOnSearch", "true"),
            ("failOnCount", "true"),
        ],
    )
    .await?;
    // `session.users().addUser(realm, name)` (the failing provider is no `UserRegistrationProvider`: local users),
    // `setEnabled(true)`, `setEmail(email)`.
    for (username, email) in [
        ("local-user1", "local1@example.com"),
        ("local-user2", "local2@example.com"),
        ("local-admin", "admin@example.com"),
    ] {
        if crate::users::by_username(&realm.id, username)
            .await?
            .is_some()
        {
            return Err(Stop::Server(format!(
                "org.keycloak.models.ModelDuplicateException: User exists: {username}"
            )));
        }
        let id = lambdas::add_user(&realm, username, Some(email)).await?;
        store::backend()
            .execute(&[Write::Update {
                table: "user_entity",
                key: vec![("id", json!(id))],
                set: vec![("enabled", json!(true))],
            }])
            .await?;
    }
    Ok(())
}

/// `UserStorageGracefulDegradationTest.removeUserStorageProvider`'s lambda: the component of `provider_id` (empty for
/// the test's `null`, which it always is: `addUserStorageProvider` set only the server's copy of its reference)
/// removed when present, then the three local users when present.
pub(super) async fn graceful_degradation_cleanup(provider_id: &str) -> Result<(), Stop> {
    let realm = crate::realm::realm_by_id("test").ok_or(Thrown::NullPointer)?;
    if !provider_id.is_empty() {
        // `realm.getComponent(id)`, then `realm.removeComponent(model)`: the row, its configuration and its
        // sub-components' (none for a `failing-user-storage` component).
        let rows = store::backend()
            .select(
                "component",
                &[("id", json!(provider_id)), ("realm_id", json!(realm.id))],
            )
            .await?;
        if !rows.is_empty() {
            let writes = vec![
                Write::Delete {
                    table: "component_config",
                    key: vec![("component_id", json!(provider_id))],
                },
                Write::Delete {
                    table: "component",
                    key: vec![("id", json!(provider_id))],
                },
            ];
            store::backend().execute(&writes).await?;
            if crate::realm::model_reads(&writes) {
                crate::realm::apply_writes(&realm.id, &writes).await?;
            }
        }
    }
    for username in ["local-user1", "local-user2", "local-admin"] {
        if let Some(user) = crate::users::by_username(&realm.id, username).await? {
            super::run_on_server::remove_user(&realm, &user.id).await?;
        }
    }
    Ok(())
}

/// `OrganizationFederationTest.afterImportTestRealm`'s lambda: the `user-props` provider on `propertyFile`.
pub(super) async fn organization_federation_setup(property_file: &str) -> Result<(), Stop> {
    // `AbstractLDAPTest.TEST_REALM_NAME`, by name.
    let realm = crate::realm::realm("test").ok_or(Thrown::NullPointer)?;
    add_user_storage(
        &realm,
        None,
        "user-props",
        custom_storage::USER_PROPS,
        &[
            ("priority", "0"),
            ("propertyFile", property_file),
            ("federatedStorage", "true"),
        ],
    )
    .await?;
    Ok(())
}
