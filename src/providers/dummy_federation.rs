//! `workflow.step.DeleteUserWorkflowStepTest`'s run-on-server lambdas over the test provider
//! `DummyUserFederationProvider` (`keycloak-tests-custom-providers` 26.5.3), recognised before
//! `crate::workflows::run_on_server`'s table (which keeps the test's non-federated lambdas):
//!
//! - `testDeleteFederatedUserWithFlagEnabled` `:127` (`ed79bf18$1`): `user1` is in the local store, enabled.
//! - its `:135` (`72946fd5$1`, captured `userRemoved`): the factory's map holds `user1` or not, then (kept) removed.
//! - `testDeleteUserRemovesAllScheduledSteps` `:221` (`1cde9cc$1`) with `federated` true: `user1` left the local store,
//!   its map entry is removed, nothing is scheduled for the captured user id. With `federated` false the workflow
//!   table runs it.
//!
//! The map is `crate::providers::custom_storage`'s (`DummyUserFederationProviderFactory.users`).

use serde_json::json;

use super::custom_storage::{self, USER_STORAGE};
use super::run_on_server::{Answer, Captured, Entry, Kind, Thrown, hamcrest, junit, recognise};
use crate::realm::Realm;
use crate::store;

/// `DeleteUserWorkflowStepTest.USER_NAME`.
const USER_NAME: &str = "user1";
const CLASS: &str = "org.keycloak.tests.workflow.step.DeleteUserWorkflowStepTest";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lambda {
    LocalUserPresent,
    FederatedUserRemoved,
    RemovedWithScheduledSteps,
}

const TABLE: &[Entry<Lambda>] = &[
    Entry {
        class: CLASS,
        method: "lambda$testDeleteFederatedUserWithFlagEnabled$ed79bf18$1",
        args: &[],
        lambda: Lambda::LocalUserPresent,
    },
    Entry {
        class: CLASS,
        method: "lambda$testDeleteFederatedUserWithFlagEnabled$72946fd5$1",
        args: &[Kind::Bool],
        lambda: Lambda::FederatedUserRemoved,
    },
    Entry {
        class: CLASS,
        method: "lambda$testDeleteUserRemovesAllScheduledSteps$1cde9cc$1",
        args: &[Kind::Bool, Kind::Str],
        lambda: Lambda::RemovedWithScheduledSteps,
    },
];

/// Runs the lambda when this table knows it (and, for `1cde9cc$1`, `federated` is true): `None` otherwise.
pub(super) async fn run_known(
    realm: &Realm,
    class: &str,
    method: &str,
    args: &[crate::java::jser::Value],
) -> Option<Result<Answer, String>> {
    let (lambda, captured) = recognise(TABLE, class, method, args)?;
    if *lambda == Lambda::RemovedWithScheduledSteps && !captured[0].bool() {
        return None;
    }
    if !custom_storage::deployed() {
        // The test provider's classes are not on the server: the lambda's class does not resolve them.
        return None;
    }
    Some(run(realm, *lambda, &captured).await)
}

async fn run(realm: &Realm, lambda: Lambda, captured: &[Captured]) -> Result<Answer, String> {
    match lambda {
        Lambda::LocalUserPresent => {
            // `UserStoragePrivateUtil.userLocalStorage(session).getUserByUsername(realm, USER_NAME)`.
            let user = match local_user_id(realm, USER_NAME).await? {
                Some(id) => crate::users::by_id(&id).await?,
                None => None,
            };
            if let Err(t) = junit::assert_not_null(user.is_some(), None) {
                return Ok(Answer::Thrown(t));
            }
            let enabled = user.is_some_and(|u| u.enabled);
            Ok(junit::assert_true(enabled, None).into())
        }
        Lambda::FederatedUserRemoved => {
            let user_removed = captured[0].bool();
            if let Err(t) = storage_model(realm).await? {
                return Ok(Answer::Thrown(t));
            }
            // `provider.getUserByUsername(realm, USER_NAME)`: the map's entry, whatever became of its user.
            let federated = custom_storage::dummy_get(USER_NAME);
            let checked = if user_removed {
                junit::assert_null(
                    federated.as_deref().map(jpa_user_to_string).as_deref(),
                    None,
                )
            } else {
                junit::assert_not_null(federated.is_some(), None)
            };
            if let Err(t) = checked {
                return Ok(Answer::Thrown(t));
            }
            if !user_removed && let Some(id) = federated {
                remove_entry(&id).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::RemovedWithScheduledSteps => {
            let user_id = captured[1].str();
            let local = local_user_id(realm, USER_NAME).await?;
            if let Err(t) =
                junit::assert_null(local.as_deref().map(jpa_user_to_string).as_deref(), None)
            {
                return Ok(Answer::Thrown(t));
            }
            if let Err(t) = storage_model(realm).await? {
                return Ok(Answer::Thrown(t));
            }
            // `provider.removeUser(realm, provider.getUserByUsername(realm, USER_NAME))`: `user.getUsername()` on null.
            let Some(id) = custom_storage::dummy_get(USER_NAME) else {
                return Ok(Answer::Thrown(Thrown::NullPointer));
            };
            remove_entry(&id).await?;
            let steps = crate::workflows::store::by_resource(user_id).await?;
            Ok(hamcrest::has_size("", steps.len(), 0).into())
        }
    }
}

/// `realm.getStorageProviders(UserStorageProvider.class).findFirst().orElse(null)` then `assertNotNull(model)`.
async fn storage_model(realm: &Realm) -> Result<Result<(), Thrown>, String> {
    let rows = store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm.id)),
                ("provider_type", json!(USER_STORAGE)),
            ],
        )
        .await?;
    Ok(junit::assert_not_null(!rows.is_empty(), None))
}

/// `provider.removeUser(realm, federatedUser)`: `users.remove(user.getUsername())`, the adapter's username (its
/// entity's, also once the user left the store).
async fn remove_entry(user_id: &str) -> Result<(), String> {
    let name = match crate::users::by_id(user_id).await? {
        Some(u) => u.username,
        None => USER_NAME.to_owned(),
    };
    custom_storage::dummy_remove(&name);
    Ok(())
}

/// The local store's user id for `username` in the realm (`JpaUserProvider.getUserByUsername`, no validation).
async fn local_user_id(realm: &Realm, username: &str) -> Result<Option<String>, String> {
    let rows = store::backend()
        .select(
            "user_entity",
            &[
                ("realm_id", json!(realm.id)),
                ("username", json!(username.to_lowercase())),
            ],
        )
        .await?;
    Ok(rows.first().map(|r| r.str("id").to_owned()))
}

/// `Object.toString()` of the JPA `UserAdapter` the map (or the local store) answers: the identity hash cannot be
/// reproduced, so a hash of the id stands in for it (as `crate::workflows::run_on_server` does for the cache's).
fn jpa_user_to_string(id: &str) -> String {
    let hash = id
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
    format!("org.keycloak.models.jpa.UserAdapter@{hash:x}")
}
