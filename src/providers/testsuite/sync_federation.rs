//! `SyncFederationTest`'s run-on-server lambdas (`testsuite/integration-arquillian/tests/base/src/test/
//! java/org/keycloak/testsuite/federation/sync/SyncFederationTest.java`). Each test creates a `test-sync-dummy`
//! component of `dummy`, `sync-dummy` or `ignored-dummy` in the realm `test` through `addComponentModel`, drives
//! [`crate::user_storage_sync`] (the timer tasks, `StoreSyncEvent`, `UserStoragePrivateUtil.runFullSync` /
//! `runPeriodicSync`) and asserts the dummy factory's counters, the sync results and `lastSync`; the last lambda
//! removes the component.

use std::time::Duration;

use serde_json::json;

use super::super::lambdas::Stop;
use super::super::run_on_server::{Answer, Captured, Thrown};
use super::run_on_server::junit4;
use super::sync_dummy;
use crate::realm::Realm;
use crate::store::Write;
use crate::user_storage_sync::{self as sync, ProviderModel};

/// `AuthRealm.TEST`.
const TEST: &str = "test";

/// The component name every test uses.
const NAME: &str = "test-sync-dummy";

/// One `SyncFederationTest` lambda.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStep {
    /// test01 / test02 `fetch`: the `dummy` factory's counters as `{"full":…,"changed":…}`.
    Counters,
    /// The component created (`addComponentModel`).
    Create(Setup),
    /// test01 #2 / test02 #4 (captures the counters): one sync observed, the timer cancelled, nothing after it.
    PeriodicSynced,
    /// test02 #2 (captures the counters): no sync while both periods are -1.
    NoSync,
    /// test02 #3: `changedSyncPeriod` set to 1, `updateComponent`.
    EnableChanged,
    /// test03 #2: a manual sync ignored while the timer's `sync-dummy` sync waits.
    Concurrent,
    /// test04 / test05 #2: both manual syncs of `ignored-dummy` ignored.
    BothIgnored,
    /// test04 / test05 #3: `getLastSync()` still 0.
    LastSyncZero,
    /// testForceManualSync #2: a full sync two milliseconds after creation is not ignored.
    ForceFull,
    /// Every test's last lambda: `removeComponent`.
    Remove,
}

/// Which test's component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    OnCreate,
    OnUpdate,
    Concurrent,
    Ignored,
    Long,
    ForceManual,
}

impl Setup {
    /// The factory and the configuration the test's `UserStorageProviderModel` setters put, in order.
    fn model(self) -> (&'static str, Vec<(&'static str, &'static str)>) {
        // `setPriority(1)`, then the periods, then `setLastSync(0)` (both modes).
        let periods = |full, changed| {
            let mut c = vec![("priority", "1"), ("fullSyncPeriod", full)];
            if let Some(changed) = changed {
                c.push(("changedSyncPeriod", changed));
            }
            c.extend([("lastSync_FULL", "0"), ("lastSync_CHANGED", "0")]);
            c
        };
        match self {
            Setup::OnCreate => (sync_dummy::DUMMY, periods("-1", Some("1"))),
            Setup::OnUpdate => (sync_dummy::DUMMY, periods("-1", Some("-1"))),
            Setup::Concurrent => {
                let mut c = periods("-1", Some("1"));
                c.push((sync_dummy::WAIT_TIME, "20"));
                (sync_dummy::SYNC_DUMMY, c)
            }
            Setup::Ignored => (sync_dummy::IGNORED_DUMMY, periods("-1", Some("-1"))),
            Setup::Long => (
                sync_dummy::IGNORED_DUMMY,
                periods("2147484", Some("2147484")),
            ),
            Setup::ForceManual => (sync_dummy::DUMMY, periods("1", None)),
        }
    }
}

/// `session.realms().getRealmByName("test")`, dereferenced.
fn test_realm() -> Result<std::sync::Arc<Realm>, Stop> {
    Ok(crate::realm::realm(TEST).ok_or(Thrown::NullPointer)?)
}

/// `findDummyProviderModel(realm)`: the first of the realm's components named `test-sync-dummy`, dereferenced.
async fn find(realm: &Realm) -> Result<ProviderModel, Stop> {
    let rows = crate::store::backend()
        .select(
            "component",
            &[("realm_id", json!(realm.id)), ("name", json!(NAME))],
        )
        .await?;
    let id = rows.first().map(|r| r.str("id").to_owned());
    let Some(id) = id else {
        return Err(Thrown::NullPointer.into());
    };
    Ok(sync::load(&realm.id, &id)
        .await?
        .ok_or(Thrown::NullPointer)?)
}

/// The `dummy` factory (`sessionFactory.getProviderFactory(UserStorageProvider.class, "dummy")`), dereferenced.
fn dummy() -> Result<&'static sync_dummy::Factory, Stop> {
    Ok(sync_dummy::factory_of(sync_dummy::DUMMY).ok_or(Thrown::NullPointer)?)
}

/// `state.get(key)` unboxed to `int`.
fn state(captured: &[Captured], key: &str) -> Result<i64, Stop> {
    Ok(captured
        .first()
        .and_then(|c| c.int(key))
        .ok_or(Thrown::NullPointer)?)
}

/// `SyncFederationTest.sleep(ms)`.
async fn sleep(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// `Assert.assertEquals(message, long expected, long actual)`.
fn assert_equals_msg(message: &str, expected: i64, actual: i64) -> Result<(), Thrown> {
    if expected == actual {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "{message} expected:<{expected}> but was:<{actual}>"
        )))
    }
}

/// `Assert.assertTrue(message, condition)`.
fn assert_true_msg(message: &str, condition: bool) -> Result<(), Thrown> {
    if condition {
        Ok(())
    } else {
        Err(Thrown::Assertion(message.to_owned()))
    }
}

/// `Assert.assertTrue(condition)`.
fn assert_true(condition: bool) -> Result<(), Thrown> {
    junit4::assert_false(!condition)
}

/// `while (true) { if (!runPeriodicSync(...).isIgnored()) break; sleep(1000); }`.
async fn periodic_until_not_ignored(model: &ProviderModel) {
    while sync::run_periodic_sync(model).await.ignored {
        sleep(1000).await;
    }
}

/// One lambda's body.
pub(super) async fn run(step: SyncStep, captured: &[Captured]) -> Result<Answer, Stop> {
    match step {
        SyncStep::Counters => {
            let f = dummy()?;
            // A `HashMap` of "full" and "changed": both in bucket 15, so in insertion order.
            Ok(Answer::Json(format!(
                r#"{{"full":{},"changed":{}}}"#,
                f.full_sync_counter(),
                f.changed_sync_counter()
            )))
        }
        SyncStep::Create(setup) => {
            if setup == Setup::Concurrent {
                sync_dummy::restart_latches();
            }
            let realm = test_realm()?;
            let (provider_id, config) = setup.model();
            let id = super::federation::add_user_storage(&realm, None, NAME, provider_id, &config)
                .await?;
            // `UserStorageManager.onCreate`: `StoreSyncEvent` once the transaction commits.
            if let Some(model) = sync::load(&realm.id, &id).await? {
                sync::refresh(&model, false).await?;
            }
            Ok(Answer::Nothing)
        }
        SyncStep::PeriodicSynced => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            let f = dummy()?;
            sleep(1800).await;
            // `StoreSyncEvent.fire(session, appRealm, dummyModel, true)`: the timer cancelled.
            sync::refresh(&model, true).await?;
            periodic_until_not_ignored(&model).await;
            let full = state(captured, "full")?;
            let changed = state(captured, "changed")?;
            let new_changed = f.changed_sync_counter();
            junit4::assert_equals(full, f.full_sync_counter())?;
            assert_true_msg(
                &format!("Assertion failed. newChanged={new_changed}, changed={changed}"),
                new_changed > changed + 1,
            )?;
            sleep(1800).await;
            junit4::assert_equals(full, f.full_sync_counter())?;
            let newest_changed = f.changed_sync_counter();
            assert_equals_msg(
                &format!(
                    "Assertion failed. newChanged={new_changed}, newestChanged={newest_changed}"
                ),
                new_changed,
                newest_changed,
            )?;
            Ok(Answer::Nothing)
        }
        SyncStep::NoSync => {
            let f = dummy()?;
            sleep(1800).await;
            let full = state(captured, "full")?;
            let changed = state(captured, "changed")?;
            junit4::assert_equals(full, f.full_sync_counter())?;
            let new_changed = f.changed_sync_counter();
            assert_equals_msg(
                &format!("Assertion failed. changed={changed}, newChanged={new_changed}"),
                changed,
                new_changed,
            )?;
            Ok(Answer::Nothing)
        }
        SyncStep::EnableChanged => {
            let realm = test_realm()?;
            let previous = find(&realm).await?;
            // `setChangedSyncPeriod(1)`, `realm.updateComponent(model)`.
            let write = if previous.first("changedSyncPeriod").is_some() {
                Write::Update {
                    table: "component_config",
                    key: vec![
                        ("component_id", json!(previous.id)),
                        ("name", json!("changedSyncPeriod")),
                    ],
                    set: vec![("value", json!("1"))],
                }
            } else {
                Write::Insert {
                    table: "component_config",
                    values: vec![
                        ("id", json!(crate::crypto::uuid_v4())),
                        ("component_id", json!(previous.id)),
                        ("name", json!("changedSyncPeriod")),
                        ("value", json!("1")),
                    ],
                }
            };
            sync::commit(&realm.id, &[write]).await?;
            // `UserStorageManager.onUpdate`: `StoreSyncEvent` when the sync settings changed.
            let actual = find(&realm).await?;
            if sync::sync_settings_updated(&previous, &actual) {
                sync::refresh(&actual, false).await?;
            }
            Ok(Answer::Nothing)
        }
        SyncStep::Concurrent => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            sync_dummy::latch_started().wait(20000).await;
            assert_true(sync::run_periodic_sync(&model).await.ignored)?;
            sync::refresh(&model, true).await?;
            sync_dummy::latch_wait().count_down();
            sync_dummy::latch_finished().wait(20000).await;
            periodic_until_not_ignored(&model).await;
            Ok(Answer::Nothing)
        }
        SyncStep::BothIgnored => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            assert_true(sync::run_full_sync(&model).await.ignored)?;
            assert_true(sync::run_periodic_sync(&model).await.ignored)?;
            Ok(Answer::Nothing)
        }
        SyncStep::LastSyncZero => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            junit4::assert_equals(0, model.last_sync())?;
            Ok(Answer::Nothing)
        }
        SyncStep::ForceFull => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            sleep((model.full_sync_period().max(0) as u64) * 2).await;
            junit4::assert_false(sync::run_full_sync(&model).await.ignored)?;
            Ok(Answer::Nothing)
        }
        SyncStep::Remove => {
            let realm = test_realm()?;
            let model = find(&realm).await?;
            remove_component(&realm, &model).await?;
            Ok(Answer::Nothing)
        }
    }
}

/// `realm.removeComponent(model)` of a user storage component: `UserStorageManager.preRemove` (the users it imported,
/// its federated storage rows, `StoreSyncEvent` removed), then the component, its children and their configuration.
async fn remove_component(realm: &Realm, model: &ProviderModel) -> Result<(), Stop> {
    let backend = crate::store::backend();
    let mut writes = Vec::new();
    let imported = backend
        .select(
            "user_entity",
            &[
                ("realm_id", json!(realm.id)),
                ("federation_link", json!(model.id)),
            ],
        )
        .await?;
    for u in imported.iter() {
        writes.extend(crate::admin::users::removal_writes(u.str("id")).await?);
    }
    let fed_consents: Vec<String> = backend
        .select(
            "fed_user_consent",
            &[("storage_provider_id", json!(model.id))],
        )
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    writes.push(Write::DeleteIn {
        table: "fed_user_consent_cl_scope",
        column: "user_consent_id",
        values: fed_consents,
    });
    for table in [
        "broker_link",
        "fed_user_attribute",
        "fed_user_consent",
        "fed_user_credential",
        "fed_user_group_membership",
        "fed_user_required_action",
        "fed_user_role_mapping",
        "federated_user",
    ] {
        writes.push(Write::Delete {
            table,
            key: vec![("storage_provider_id", json!(model.id))],
        });
    }
    sync::refresh(model, true).await?;
    let mut removed: Vec<String> = backend
        .select("component", &[("parent_id", json!(model.id))])
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    removed.push(model.id.clone());
    writes.push(Write::DeleteIn {
        table: "component_config",
        column: "component_id",
        values: removed.clone(),
    });
    writes.push(Write::DeleteIn {
        table: "component",
        column: "id",
        values: removed,
    });
    sync::commit(&realm.id, &writes).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::run_on_server::recognise;
    use super::super::run_on_server::{OldLambda, TABLE};
    use super::*;
    use crate::java::jser;

    const CLASS: &str = "org.keycloak.testsuite.federation.sync.SyncFederationTest";

    /// The 24 lambdas `javap -p` lists for SyncFederationTest in the 26.5.3 tests JAR, each in the table once.
    #[test]
    fn every_sync_federation_lambda_is_in_the_table() {
        let methods = [
            "lambda$test05LongSync$26a8868a$4",
            "lambda$test05LongSync$26a8868a$3",
            "lambda$test05LongSync$26a8868a$2",
            "lambda$test05LongSync$26a8868a$1",
            "lambda$test04IgnoredSync$26a8868a$4",
            "lambda$test04IgnoredSync$26a8868a$3",
            "lambda$test04IgnoredSync$26a8868a$2",
            "lambda$test04IgnoredSync$26a8868a$1",
            "lambda$test03ConcurrentSync$26a8868a$3",
            "lambda$test03ConcurrentSync$26a8868a$2",
            "lambda$test03ConcurrentSync$26a8868a$1",
            "lambda$test02PeriodicSyncOnUpdate$26a8868a$3",
            "lambda$test02PeriodicSyncOnUpdate$2a0bb2ed$2",
            "lambda$test02PeriodicSyncOnUpdate$26a8868a$2",
            "lambda$test02PeriodicSyncOnUpdate$2a0bb2ed$1",
            "lambda$test02PeriodicSyncOnUpdate$26a8868a$1",
            "lambda$test02PeriodicSyncOnUpdate$cc744307$1",
            "lambda$testForceManualSync$26a8868a$3",
            "lambda$testForceManualSync$26a8868a$2",
            "lambda$testForceManualSync$26a8868a$1",
            "lambda$test01PeriodicSyncOnCreate$26a8868a$2",
            "lambda$test01PeriodicSyncOnCreate$2a0bb2ed$1",
            "lambda$test01PeriodicSyncOnCreate$26a8868a$1",
            "lambda$test01PeriodicSyncOnCreate$cc744307$1",
        ];
        for m in methods {
            let n = TABLE
                .iter()
                .filter(|e| e.class == CLASS && e.method == m)
                .count();
            assert_eq!(n, 1, "{m}");
        }
        assert_eq!(
            TABLE.iter().filter(|e| e.class == CLASS).count(),
            methods.len()
        );
    }

    /// The counters map the client captures: `ObjectOutputStream.writeObject` of a `LinkedHashMap` {"full": 0,
    /// "changed": 3} as OpenJDK 25 writes it.
    #[test]
    fn the_captured_counters_map_is_decoded() {
        let b64 = "rO0ABXNyABdqYXZhLnV0aWwuTGlua2VkSGFzaE1hcDTATlwQbMD7AgABWgALYWNjZXNzT3JkZXJ4cgARamF2YS51dGlsLkhhc2hNYXAFB9rBwxZg0QMAAkYACmxvYWRGYWN0b3JJAAl0aHJlc2hvbGR4cD9AAAAAAAAMdwgAAAAQAAAAAnQABGZ1bGxzcgARamF2YS5sYW5nLkludGVnZXIS4qCk94GHOAIAAUkABXZhbHVleHIAEGphdmEubGFuZy5OdW1iZXKGrJUdC5TgiwIAAHhwAAAAAHQAB2NoYW5nZWRzcQB+AAQAAAADeAA=";
        let bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).unwrap();
        let map = jser::read(&bytes).unwrap().contents.remove(0);
        let method = "lambda$test01PeriodicSyncOnCreate$2a0bb2ed$1";
        let (lambda, captured) = recognise(TABLE, CLASS, method, &[map]).unwrap();
        assert_eq!(*lambda, OldLambda::SyncFederation(SyncStep::PeriodicSynced));
        assert_eq!(captured[0].int("full"), Some(0));
        assert_eq!(captured[0].int("changed"), Some(3));
    }
}
