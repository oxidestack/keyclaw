//! The run-on-server lambdas of upstream's workflow tests (`org.keycloak.tests.workflow`, keycloak-tests-base 26.5.3)
//! that keyclaw runs natively: `crate::providers`' `testing-run-on-server` finds them in [`TABLE`] by capturing
//! class and synthetic method name (fixed by the tests JAR, read with `javap -p`) and decodes their captured
//! arguments; [`run`] performs each body over the same model operations, in the same order, and ends as the JVM
//! would: normally, with a JSON result (`FetchOnServer`), or with the `Throwable` the body throws (JUnit's
//! `AssertionFailedError`, Hamcrest's `AssertionError`, a `NullPointerException` on a missing user, an
//! `ArrayIndexOutOfBoundsException` from `Stream.toList().get(i)`). Writes a body makes before it throws stay, as
//! the provider commits the session whatever the lambda ends with.
//!
//! `DeleteUserWorkflowStepTest`'s federated lambdas (the test provider `DummyUserFederationProvider`) run in
//! `crate::providers::dummy_federation`, which is asked first. Left out: `StepRunnerScheduledTaskTest` (`@Disabled`
//! upstream); it answers `ClassNotFoundException` as before.

use serde_json::json;

use super::store::{self, Scheduled};
use super::{Step, Workflow};
use crate::providers::run_on_server::{Answer, Captured, Entry, Kind, Thrown, hamcrest, junit};
use crate::realm::Realm;
use crate::store::Write;
use crate::users::User;

/// What a recognised workflow lambda does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lambda {
    /// `AbstractWorkflowTest.runScheduledSteps(Duration)`: `Time.setOffset(seconds)`, `runScheduledSteps()`,
    /// `Time.setOffset(0)`.
    RunScheduledSteps,
    /// `assertTrue|assertFalse(user.isEnabled()[, message])` for a user found by name (`None`: the captured one).
    Enabled {
        username: Option<&'static str>,
        enabled: bool,
        message: Option<&'static str>,
    },
    /// `assertNull(getUserByUsername(name))` (`None`: the captured name).
    Absent { username: Option<&'static str> },
    /// `assertNotNull(getUserByUsername(name), message)`.
    Present {
        username: &'static str,
        message: &'static str,
    },
    /// `NotificationStepTest`: the user still exists and is disabled.
    DisabledAfterNotification,
    /// `DisableActiveWorkflowTest`'s second check: one step scheduled, for `testuser`, still enabled.
    PausedWhileDisabled,
    /// `DisableActiveWorkflowTest`'s third check: `testuser` disabled, `thirduser` enabled.
    ResumedWhenEnabled,
    /// `AdhocWorkflowTest`: `assertNull|assertNotNull(alice.getAttributes().get("message"))`, then optionally
    /// `removeAttribute("message")` in a `finally`.
    AliceMessage { present: bool, remove: bool },
    /// `AdhocWorkflowTest.testDeactivateWorkflowForResource`: both attributes set, two workflows scheduled.
    AliceInBothWorkflows,
    /// `AdhocWorkflowTest.testDeactivateWorkflowForResource`: one workflow scheduled for the captured user id.
    OneScheduledWorkflow,
    /// `assertUserAttribute` / `assertUserRoles` (captured name, `shouldExist`): the `notified` attribute.
    Notified,
    /// `ExpressionConditionWorkflowTest.checkWorkflowRunsForUser` (captured name, `shouldHaveAttribute`): the
    /// `notified` attribute (removed when expected), then the user's sessions removed.
    NotifiedThenLogout,
    /// `ImmediateWorkflowExecutionTest`: `testuser`'s `message` attribute is `message` and the user is disabled.
    ImmediateRun,
    /// One workflow (`hasSize(1)`) with `hasSize(n)` scheduled steps.
    ScheduledCount(usize),
    /// `GroupWorkflowConditionTest`: the scheduled users are exactly the even `group-member-N`.
    EvenGroupMembersScheduled,
    /// `IdpLinkConditionWorkflowTest`: the three `new-idp-user-` users scheduled at step `index` (0: also two steps).
    NewIdpUsersAt { index: usize },
    /// `IdpLinkConditionWorkflowTest`: 13 scheduled, 10 `idp-user-` at the first step, 3 `new-idp-user-` at the
    /// second.
    AllIdpUsersScheduled,
    /// `ScheduledWorkflowExecutionTest`: `testuser` scheduled at the first of two steps.
    ScheduledAtFirst,
    /// `ScheduledWorkflowExecutionTest`: `testuser` scheduled at the second step; `Time.setOffset(0)` at the end.
    ScheduledAtSecond,
    /// `RestartStepTest` (`FetchOnServer`): `testuser`'s scheduled step in the first workflow, its time returned;
    /// `step`: also check it is that step (`assertEquals(.., "The step should have been scheduled again")`).
    RestartScheduledAt { step: Option<usize> },
    /// `RestartStepTest`: `testuser` scheduled again at step `step`, later than the captured time; `attributes`
    /// first checks `first` / `second`; `remove` removes an attribute after the checks (before them for `first`, as
    /// upstream); `fetch` returns the new time.
    RestartAgain {
        step: usize,
        attributes: Option<(bool, bool)>,
        remove: Option<&'static str>,
        fetch: bool,
    },
    /// `WorkflowConcurrencyTest` (`FetchOnServer`, captured user id): one step scheduled, its id returned.
    ConcurrencyFirstStep,
    /// `WorkflowConcurrencyTest` (`FetchOnServer`, captured name and id): `attribute` is `attr1`, enabled, one step
    /// scheduled, its id returned.
    ConcurrencySecondStep,
    /// `WorkflowConcurrencyTest` (captured id and step id): one step scheduled, the captured one.
    ConcurrencyUnchanged,
    /// `WorkflowConcurrencyTest` (captured id, `cancelled`, first step id): none scheduled when cancelled, else the
    /// first step again.
    ConcurrencyRestarted,
    /// `DeleteUserWorkflowStepTest` (captured user id): two workflows, two steps scheduled for the user.
    TwoStepsScheduled,
    /// `DeleteUserWorkflowStepTest` (captured `federated`, user id): the user is gone and nothing is scheduled for
    /// it. The non-federated half; `crate::providers::dummy_federation` runs the federated one ahead of this table.
    UserRemoved,
    /// `WorkflowManagementTest.testDelete` (captured workflow id, user id): one step scheduled, for the user.
    OneStepForUser,
    /// `WorkflowManagementTest.testDelete` (captured workflow id): nothing scheduled for the workflow.
    NothingScheduled,
}

macro_rules! entry {
    ($class:literal, $method:literal, [$($k:ident),*], $lambda:expr) => {
        Entry { class: concat!("org.keycloak.tests.workflow.", $class), method: $method, args: &[$(Kind::$k),*], lambda: $lambda }
    };
}

const SCHEDULED_FOR_USER: &str = "A step should have been scheduled for the user ";
const SCHEDULED_AGAIN: &str = "The step should have been scheduled again";
const LATER: &str = "The step should have been scheduled again at a later time";

/// The workflow tests' lambdas keyclaw recognises (synthetic names from `javap -p` over the 26.5.3 tests JAR;
/// the `$N` suffix counts lambdas of one method and hash in source order).
pub const TABLE: &[Entry<Lambda>] = &[
    entry!(
        "AbstractWorkflowTest",
        "lambda$runScheduledSteps$cd382b90$1",
        [Duration],
        Lambda::RunScheduledSteps
    ),
    // execution/DisableActiveWorkflowTest.java:79, 103, 135
    entry!(
        "execution.DisableActiveWorkflowTest",
        "lambda$testDisableActiveWorkflow$417d1c58$1",
        [],
        Lambda::Enabled {
            username: Some("testuser"),
            enabled: true,
            message: Some("The second step (disable) should NOT have run.")
        }
    ),
    entry!(
        "execution.DisableActiveWorkflowTest",
        "lambda$testDisableActiveWorkflow$417d1c58$2",
        [],
        Lambda::PausedWhileDisabled
    ),
    entry!(
        "execution.DisableActiveWorkflowTest",
        "lambda$testDisableActiveWorkflow$417d1c58$3",
        [],
        Lambda::ResumedWhenEnabled
    ),
    // execution/BrokeredUserLifecycleWorkflowTest.java:189, 289, 305
    entry!(
        "execution.BrokeredUserLifecycleWorkflowTest",
        "lambda$testWorkflowToManageBrokeredUserLifecycle$a82884d8$1",
        [Str],
        Lambda::Absent { username: None }
    ),
    entry!(
        "execution.BrokeredUserLifecycleWorkflowTest",
        "lambda$testWorkflowBasedOnFederatedIdentityMembership$417d1c58$1",
        [],
        Lambda::Present {
            username: "alice",
            message: "User alice should not be deleted as she is no longer associated with the IDP and thus the workflow."
        }
    ),
    entry!(
        "execution.BrokeredUserLifecycleWorkflowTest",
        "lambda$testWorkflowBasedOnFederatedIdentityMembership$417d1c58$2",
        [],
        Lambda::Absent {
            username: Some("bob")
        }
    ),
    // execution/ScheduledWorkflowExecutionTest.java:60, 82
    entry!(
        "execution.ScheduledWorkflowExecutionTest",
        "lambda$testWorkflowDoesNotFallThroughStepsInSingleRun$417d1c58$1",
        [],
        Lambda::ScheduledAtFirst
    ),
    entry!(
        "execution.ScheduledWorkflowExecutionTest",
        "lambda$testWorkflowDoesNotFallThroughStepsInSingleRun$417d1c58$2",
        [],
        Lambda::ScheduledAtSecond
    ),
    // execution/ImmediateWorkflowExecutionTest.java:45
    entry!(
        "execution.ImmediateWorkflowExecutionTest",
        "lambda$testRunImmediateWorkflow$417d1c58$1",
        [],
        Lambda::ImmediateRun
    ),
    // execution/WorkflowConcurrencyTest.java:237, 246, 263, 275
    entry!(
        "execution.WorkflowConcurrencyTest",
        "lambda$assertWorkflowAffectedOnCorrectEvent$2c3656a3$1",
        [Str],
        Lambda::ConcurrencyFirstStep
    ),
    entry!(
        "execution.WorkflowConcurrencyTest",
        "lambda$assertWorkflowAffectedOnCorrectEvent$d2db4365$1",
        [Str, Str],
        Lambda::ConcurrencySecondStep
    ),
    entry!(
        "execution.WorkflowConcurrencyTest",
        "lambda$assertWorkflowAffectedOnCorrectEvent$93ca0d87$1",
        [Str, Str],
        Lambda::ConcurrencyUnchanged
    ),
    entry!(
        "execution.WorkflowConcurrencyTest",
        "lambda$assertWorkflowAffectedOnCorrectEvent$92cd0d3e$1",
        [Str, Bool, Str],
        Lambda::ConcurrencyRestarted
    ),
    // condition/UserAttributeWorkflowConditionTest.java:104, 136
    entry!(
        "condition.UserAttributeWorkflowConditionTest",
        "lambda$testActivateWorkflowForEligibleResources$417d1c58$1",
        [],
        Lambda::ScheduledCount(10)
    ),
    entry!(
        "condition.UserAttributeWorkflowConditionTest",
        "lambda$assertUserAttribute$b81c8b0a$1",
        [Str, Bool],
        Lambda::Notified
    ),
    // condition/RoleWorkflowConditionTest.java:109, 148
    entry!(
        "condition.RoleWorkflowConditionTest",
        "lambda$testActivateWorkflowForEligibleResources$417d1c58$1",
        [],
        Lambda::ScheduledCount(10)
    ),
    entry!(
        "condition.RoleWorkflowConditionTest",
        "lambda$assertUserRoles$6cd52ded$1",
        [Str, Bool],
        Lambda::Notified
    ),
    // condition/IdpLinkConditionWorkflowTest.java:159, 184, 211
    entry!(
        "condition.IdpLinkConditionWorkflowTest",
        "lambda$testAssignWorkflowToExistingResources$417d1c58$1",
        [],
        Lambda::NewIdpUsersAt { index: 0 }
    ),
    entry!(
        "condition.IdpLinkConditionWorkflowTest",
        "lambda$testAssignWorkflowToExistingResources$417d1c58$2",
        [],
        Lambda::NewIdpUsersAt { index: 1 }
    ),
    entry!(
        "condition.IdpLinkConditionWorkflowTest",
        "lambda$testAssignWorkflowToExistingResources$417d1c58$3",
        [],
        Lambda::AllIdpUsersScheduled
    ),
    // condition/ExpressionConditionWorkflowTest.java:133
    entry!(
        "condition.ExpressionConditionWorkflowTest",
        "lambda$checkWorkflowRunsForUser$417fa2c9$1",
        [Str, Bool],
        Lambda::NotifiedThenLogout
    ),
    // condition/GroupWorkflowConditionTest.java:123
    entry!(
        "condition.GroupWorkflowConditionTest",
        "lambda$testActivateWorkflowForEligibleResources$417d1c58$1",
        [],
        Lambda::EvenGroupMembersScheduled
    ),
    // activation/AdhocWorkflowTest.java:84, 114, 122, 137, 145, 153, 200, 216
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocImmediateWorkflow$417d1c58$1",
        [],
        Lambda::AliceMessage {
            present: true,
            remove: false
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocTimedWorkflow$417d1c58$1",
        [],
        Lambda::AliceMessage {
            present: false,
            remove: false
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocTimedWorkflow$417d1c58$2",
        [],
        Lambda::AliceMessage {
            present: true,
            remove: true
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocTimedWorkflow$417d1c58$3",
        [],
        Lambda::AliceMessage {
            present: false,
            remove: false
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocTimedWorkflow$417d1c58$4",
        [],
        Lambda::AliceMessage {
            present: false,
            remove: false
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testRunAdHocTimedWorkflow$417d1c58$5",
        [],
        Lambda::AliceMessage {
            present: true,
            remove: false
        }
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testDeactivateWorkflowForResource$417d1c58$1",
        [],
        Lambda::AliceInBothWorkflows
    ),
    entry!(
        "activation.AdhocWorkflowTest",
        "lambda$testDeactivateWorkflowForResource$f07842b3$1",
        [Str],
        Lambda::OneScheduledWorkflow
    ),
    // activation/UserAuthenticationWorkflowTest.java:90, 99, 108, 126, 135, 171, 179, 196
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$1",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$2",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$3",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$4",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$5",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: false,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testMultipleWorkflows$a82884d8$1",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testMultipleWorkflows$a82884d8$2",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    entry!(
        "activation.UserAuthenticationWorkflowTest",
        "lambda$testMultipleWorkflows$a82884d8$3",
        [Str],
        Lambda::Enabled {
            username: None,
            enabled: true,
            message: None
        }
    ),
    // step/RestartStepTest.java:65, 78, 97 (testRestartWorkflow)
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartWorkflow$f7d198c6$1",
        [],
        Lambda::RestartScheduledAt { step: None }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartWorkflow$3fd1cb56$1",
        [Long],
        Lambda::RestartAgain {
            step: 0,
            attributes: None,
            remove: None,
            fetch: true
        }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartWorkflow$6185e06$1",
        [Long],
        Lambda::RestartAgain {
            step: 0,
            attributes: None,
            remove: None,
            fetch: false
        }
    ),
    // step/RestartStepTest.java:176, 191, 214, 237 (testRestartFromPosition)
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromPosition$20c434ea$1",
        [],
        Lambda::RestartScheduledAt { step: Some(0) }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromPosition$ab44447a$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: Some((true, false)),
            remove: Some("first"),
            fetch: true
        }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromPosition$424475bd$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: Some((true, true)),
            remove: None,
            fetch: true
        }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromPosition$a3d48732$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: None,
            remove: None,
            fetch: false
        }
    ),
    // step/RestartStepTest.java:276, 291, 313, 335 (testRestartFromLastStep)
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromLastStep$20c434ea$1",
        [],
        Lambda::RestartScheduledAt { step: Some(0) }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromLastStep$ab44447a$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: Some((true, false)),
            remove: Some("first"),
            fetch: true
        }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromLastStep$424475bd$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: Some((false, true)),
            remove: Some("second"),
            fetch: true
        }
    ),
    entry!(
        "step.RestartStepTest",
        "lambda$testRestartFromLastStep$a3d48732$1",
        [Long],
        Lambda::RestartAgain {
            step: 2,
            attributes: Some((false, true)),
            remove: None,
            fetch: false
        }
    ),
    // step/NotificationStepTest.java:183, 194
    entry!(
        "step.NotificationStepTest",
        "lambda$testCompleteUserLifecycleWithMultipleNotifications$417d1c58$1",
        [],
        Lambda::Enabled {
            username: Some("testuser5"),
            enabled: true,
            message: Some("User should still be enabled after notification")
        }
    ),
    entry!(
        "step.NotificationStepTest",
        "lambda$testCompleteUserLifecycleWithMultipleNotifications$417d1c58$2",
        [],
        Lambda::DisabledAfterNotification
    ),
    // step/DeleteUserWorkflowStepTest.java:208, 221
    entry!(
        "step.DeleteUserWorkflowStepTest",
        "lambda$testDeleteUserRemovesAllScheduledSteps$ec72ea1e$1",
        [Str],
        Lambda::TwoStepsScheduled
    ),
    entry!(
        "step.DeleteUserWorkflowStepTest",
        "lambda$testDeleteUserRemovesAllScheduledSteps$1cde9cc$1",
        [Bool, Str],
        Lambda::UserRemoved
    ),
    // WorkflowManagementTest.java:306, 320
    entry!(
        "WorkflowManagementTest",
        "lambda$testDelete$7ef41304$1",
        [Str, Str],
        Lambda::OneStepForUser
    ),
    entry!(
        "WorkflowManagementTest",
        "lambda$testDelete$b4c80474$1",
        [Str],
        Lambda::NothingScheduled
    ),
];

/// How a body stops early: a `Throwable` of the lambda (the provider's answer), or a failure of keyclaw itself.
enum Stop {
    Thrown(Thrown),
    Server(String),
}

impl From<Thrown> for Stop {
    fn from(t: Thrown) -> Stop {
        Stop::Thrown(t)
    }
}

impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Server(e)
    }
}

type Body = Result<Answer, Stop>;

/// A model reference the body dereferences: `NullPointerException` when it is null.
fn deref<T>(v: Option<T>) -> Result<T, Stop> {
    v.ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `list.get(index)` on a `Stream.toList()`.
fn get<T>(list: &[T], index: usize) -> Result<&T, Stop> {
    list.get(index)
        .ok_or(Stop::Thrown(Thrown::IndexOutOfBounds {
            index,
            length: list.len(),
        }))
}

/// `start()`'s future, built in a frame of its own and moved to the heap (`crate::main_plane::boxed`).
///
/// Every model read and write [`body`] awaits goes through it. Debug builds give `body`'s poll frame a stack slot of
/// each awaited future per call site; its fifty-odd call sites over the user and workflow stores made that frame
/// ~775 KB on x86_64 Linux. 1293's `Database::MsSql` arms grew those futures by a few KB each, and multiplied by the
/// call sites that tipped `testing-run-on-server` past the oracle harness's 1.5 MiB worker stack on aarch64 Linux
/// . Boxed, a call site costs `body` a pointer. A copy, not a use, of `main_plane::boxed`: this module
/// sits below `main_plane`.
fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

/// `session.users().getUserByUsername(realm, name)`.
async fn user_by_name(realm: &Realm, name: &str) -> Result<Option<User>, Stop> {
    Ok(boxed(|| crate::users::by_username(&realm.id, name)).await?)
}

/// `session.users().getUserById(realm, id)`.
async fn user_by_id(realm: &Realm, id: &str) -> Result<Option<User>, Stop> {
    Ok(boxed(|| crate::users::by_id_in(&realm.id, id)).await?)
}

/// `Object.toString()` of a user model (the cache's `UserAdapter`, no override): the identity hash cannot be
/// reproduced, so a hash of the id stands in for it.
fn user_to_string(user: &User) -> String {
    let hash = user
        .id
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
    format!("org.keycloak.models.cache.infinispan.UserAdapter@{hash:x}")
}

/// `user.getAttributes().get(name)`: the JPA adapter's map, the root attributes included.
fn attribute(user: &User, name: &str) -> Option<Vec<String>> {
    match name {
        "firstName" | "lastName" | "email" | "username" => Some(
            user.attribute_values(name)
                .into_iter()
                .map(|v| v.unwrap_or_else(|| "null".into()))
                .collect(),
        ),
        _ => {
            let values: Vec<String> = user
                .attributes
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
                .collect();
            (!values.is_empty()).then_some(values)
        }
    }
}

/// `user.getAttributes().keySet()`.
fn attribute_names(user: &User) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (n, _) in &user.attributes {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    for root in ["firstName", "lastName", "email", "username"] {
        if !names.iter().any(|n| n == root) {
            names.push(root.to_owned());
        }
    }
    names
}

/// `user.removeAttribute(name)`.
async fn remove_attribute(user: &User, name: &str) -> Result<(), Stop> {
    let writes = [Write::Delete {
        table: "user_attribute",
        key: vec![("user_id", json!(user.id)), ("name", json!(name))],
    }];
    Ok(boxed(|| crate::store::backend().execute(&writes)).await?)
}

/// `session.sessions().removeUserSessions(realm, user)`: the user's online sessions.
async fn remove_user_sessions(realm: &Realm, user: &User) -> Result<(), Stop> {
    let mut writes = Vec::new();
    for s in boxed(|| crate::oidc::session::user_sessions(&realm.id, &user.id, false)).await? {
        writes.extend(crate::oidc::session::remove_user_session_writes(
            &s.session.id,
            false,
        ));
    }
    if !writes.is_empty() {
        boxed(|| crate::store::backend().execute(&writes)).await?;
    }
    Ok(())
}

/// `provider.getWorkflows().toList()`.
async fn workflows(realm: &Realm) -> Result<Vec<Workflow>, Stop> {
    Ok(boxed(|| store::workflows(&realm.id)).await?)
}

/// `workflow.getSteps().toList()`.
async fn steps(workflow: &Workflow) -> Result<Vec<Step>, Stop> {
    Ok(boxed(|| store::steps(&workflow.id)).await?)
}

/// `stateProvider.getScheduledStep(workflowId, resourceId)`.
async fn scheduled_step(workflow_id: &str, resource_id: &str) -> Result<Option<Scheduled>, Stop> {
    Ok(by_resource(resource_id)
        .await?
        .into_iter()
        .find(|s| s.workflow_id == workflow_id))
}

/// `stateProvider.getScheduledStepsByResource(resourceId)`.
async fn by_resource(resource_id: &str) -> Result<Vec<Scheduled>, Stop> {
    Ok(boxed(|| store::by_resource(resource_id)).await?)
}

/// `stateProvider.getScheduledStepsByWorkflow(workflowId)`.
async fn by_workflow(workflow_id: &str) -> Result<Vec<Scheduled>, Stop> {
    Ok(boxed(|| store::by_workflow(workflow_id)).await?)
}

/// `provider.getScheduledWorkflowsByResource(resourceId)` ([`super::engine::scheduled_for`]).
async fn scheduled_for(
    realm: &Realm,
    resource_id: &str,
) -> Result<Vec<(Workflow, Vec<(Step, Option<i64>)>)>, Stop> {
    Ok(boxed(|| super::engine::scheduled_for(realm, resource_id)).await?)
}

/// `assertEquals(expected, actual)` over `int`s (`List.size()`).
fn equals(expected: usize, actual: usize) -> Result<(), Stop> {
    Ok(junit::assert_equals(expected, actual, None)?)
}

/// Waits until the system clock has left the millisecond this request arrived in.
///
/// The provider loads the lambda's classes from the test's class server (an HTTP round trip) before it runs it, so on
/// the oracle the clock has always moved on from a step that an earlier request scheduled with `Instant.now()`.
/// keyclaw runs the lambda natively, often in that same millisecond, and `getDueScheduledSteps`' strict
/// `scheduledStepTimestamp < Time.currentTimeMillis()` then leaves a step scheduled exactly `offset` ahead undue
/// (`NotificationStepTest`, a 5-day step under a 5-day offset).
async fn past_this_millisecond() {
    let arrived = crate::clock::system_millis();
    while crate::clock::system_millis() <= arrived {
        tokio::time::sleep(std::time::Duration::from_micros(200)).await;
    }
}

/// Runs `lambda` with its decoded `captured` arguments in `realm`: `None` for the federated half of `UserRemoved`
/// (run by `crate::providers::dummy_federation` before this table is consulted), else the answer or a server failure.
pub async fn run(
    realm: &Realm,
    lambda: Lambda,
    captured: &[Captured],
) -> Option<Result<Answer, String>> {
    if lambda == Lambda::UserRemoved && captured[0].bool() {
        return None;
    }
    if lambda == Lambda::RunScheduledSteps {
        // `Time.setOffset(Math.toIntExact(duration.toSeconds()))`, `runScheduledSteps()`, `Time.setOffset(0)`.
        let offset = i32::try_from(captured[0].long()).ok()?;
        past_this_millisecond().await;
        crate::clock::set_offset(offset);
        let result =
            super::engine::run_scheduled_steps(realm, crate::clock::current_time_millis()).await;
        crate::clock::set_offset(0);
        return Some(result.map(|()| Answer::Nothing));
    }
    let result = body(realm, lambda, captured).await;
    if lambda == Lambda::ScheduledAtSecond {
        // `finally { Time.setOffset(0); }`
        crate::clock::set_offset(0);
    }
    Some(match result {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

async fn body(realm: &Realm, lambda: Lambda, captured: &[Captured]) -> Body {
    let arg = |i: usize| captured.get(i).map(Captured::str).unwrap_or("");
    let flag = |i: usize| captured.get(i).is_some_and(Captured::bool);
    match lambda {
        Lambda::RunScheduledSteps => Ok(Answer::Nothing),
        Lambda::Enabled {
            username,
            enabled,
            message,
        } => {
            let user = deref(user_by_name(realm, username.unwrap_or_else(|| arg(0))).await?)?;
            if enabled {
                junit::assert_true(user.enabled, message)?;
            } else {
                junit::assert_false(user.enabled, message)?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::Absent { username } => {
            let user = user_by_name(realm, username.unwrap_or_else(|| arg(0))).await?;
            junit::assert_null(user.as_ref().map(user_to_string).as_deref(), None)?;
            Ok(Answer::Nothing)
        }
        Lambda::Present { username, message } => {
            let user = user_by_name(realm, username).await?;
            junit::assert_not_null(user.is_some(), Some(message))?;
            Ok(Answer::Nothing)
        }
        Lambda::DisabledAfterNotification => {
            let user = deref(user_by_name(realm, "testuser5").await?)?;
            let user = user_by_id(realm, &user.id).await?;
            junit::assert_not_null(
                user.is_some(),
                Some("User should still exist after disable"),
            )?;
            junit::assert_false(deref(user)?.enabled, Some("User should be disabled"))?;
            Ok(Answer::Nothing)
        }
        Lambda::PausedWhileDisabled => {
            let registered = workflows(realm).await?;
            equals(1, registered.len())?;
            let scheduled = by_workflow(&registered[0].id).await?;
            equals(1, scheduled.len())?;
            let user = user_by_id(realm, &scheduled[0].resource_id).await?;
            junit::assert_not_null(user.is_some(), None)?;
            junit::assert_true(deref(user)?.username.starts_with("testuser"), None)?;
            let user = deref(user_by_name(realm, "testuser").await?)?;
            junit::assert_true(
                user.enabled,
                Some("The second step (disable) should NOT have run as the workflow is disabled."),
            )?;
            Ok(Answer::Nothing)
        }
        Lambda::ResumedWhenEnabled => {
            let user = deref(user_by_name(realm, "testuser").await?)?;
            junit::assert_false(
                user.enabled,
                Some("The second step (disable) should have run as the workflow was re-enabled."),
            )?;
            let user = deref(user_by_name(realm, "thirduser").await?)?;
            junit::assert_true(
                user.enabled,
                Some("The second step (disable) should NOT have run"),
            )?;
            Ok(Answer::Nothing)
        }
        Lambda::AliceMessage { present, remove } => {
            let user = deref(user_by_name(realm, "alice").await?)?;
            let message = attribute(&user, "message").map(|v| hamcrest::list(&v));
            let checked = if present {
                junit::assert_not_null(message.is_some(), None)
            } else {
                junit::assert_null(message.as_deref(), None)
            };
            if remove {
                remove_attribute(&user, "message").await?;
            }
            checked?;
            Ok(Answer::Nothing)
        }
        Lambda::AliceInBothWorkflows => {
            let user = deref(user_by_name(realm, "alice").await?)?;
            hamcrest::has_items("", &attribute_names(&user), &["workflowOne", "workflowTwo"])?;
            let scheduled = scheduled_for(realm, &user.id).await?;
            hamcrest::has_size("", scheduled.len(), 2)?;
            Ok(Answer::Nothing)
        }
        Lambda::OneScheduledWorkflow => {
            let scheduled = scheduled_for(realm, arg(0)).await?;
            hamcrest::has_size("", scheduled.len(), 1)?;
            Ok(Answer::Nothing)
        }
        Lambda::Notified | Lambda::NotifiedThenLogout => {
            let username = arg(0);
            let user = user_by_name(realm, username).await?;
            let message =
                (lambda == Lambda::NotifiedThenLogout).then(|| format!("{username} not found"));
            junit::assert_not_null(user.is_some(), message.as_deref())?;
            let user = deref(user)?;
            let notified = attribute(&user, "notified").is_some();
            if flag(1) {
                junit::assert_true(notified, None)?;
                if lambda == Lambda::NotifiedThenLogout {
                    remove_attribute(&user, "notified").await?;
                }
            } else {
                junit::assert_false(notified, None)?;
            }
            if lambda == Lambda::NotifiedThenLogout {
                remove_user_sessions(realm, &user).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::ImmediateRun => {
            let user = user_by_name(realm, "testuser").await?;
            if user.is_none() {
                return Err(
                    Thrown::Assertion("\nExpected: not null\n     but: was null".into()).into(),
                );
            }
            let user = deref(user)?;
            let message = attribute(&user, "message");
            let Some(message) = message else {
                return Err(
                    Thrown::Assertion("\nExpected: not null\n     but: was null".into()).into(),
                );
            };
            hamcrest::is_str("", Some(get(&message, 0)?.as_str()), "message")?;
            junit::assert_false(user.enabled, None)?;
            Ok(Answer::Nothing)
        }
        Lambda::ScheduledCount(n) => {
            let registered = workflows(realm).await?;
            hamcrest::has_size("", registered.len(), 1)?;
            let scheduled = by_workflow(&get(&registered, 0)?.id).await?;
            hamcrest::has_size("", scheduled.len(), n)?;
            Ok(Answer::Nothing)
        }
        Lambda::EvenGroupMembersScheduled => {
            let registered = workflows(realm).await?;
            hamcrest::has_size("", registered.len(), 1)?;
            let mut scheduled_users = Vec::new();
            for s in by_workflow(&get(&registered, 0)?.id).await? {
                scheduled_users.push(deref(user_by_id(realm, &s.resource_id).await?)?.username);
            }
            hamcrest::has_size("", scheduled_users.len(), 10)?;
            let expected = realm_usernames(realm)
                .await?
                .into_iter()
                .filter(|u| {
                    u.strip_prefix("group-member-")
                        .is_some_and(|n| n.parse::<i64>().is_ok_and(|n| n % 2 == 0))
                })
                .collect::<Vec<_>>();
            let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
            hamcrest::contains_in_any_order("", Some(&scheduled_users), &expected)?;
            Ok(Answer::Nothing)
        }
        Lambda::NewIdpUsersAt { index } => {
            let registered = workflows(realm).await?;
            equals(1, registered.len())?;
            let workflow = &registered[0];
            let steps = steps(workflow).await?;
            if index == 0 {
                equals(2, steps.len())?;
            }
            let step = get(&steps, index)?;
            let scheduled = by_workflow(&workflow.id).await?;
            equals(3, scheduled.len())?;
            for s in &scheduled {
                junit::assert_equals_str(Some(&step.id), Some(&s.step_id), None)?;
                users_named(realm, std::slice::from_ref(s), "new-idp-user-").await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::AllIdpUsersScheduled => {
            let registered = workflows(realm).await?;
            equals(1, registered.len())?;
            let workflow = &registered[0];
            let scheduled = by_workflow(&workflow.id).await?;
            equals(13, scheduled.len())?;
            let steps = steps(workflow).await?;
            equals(2, steps.len())?;
            let notify: Vec<Scheduled> = scheduled
                .iter()
                .filter(|s| s.step_id == steps[0].id)
                .cloned()
                .collect();
            equals(10, notify.len())?;
            users_named(realm, &notify, "idp-user-").await?;
            let disable: Vec<Scheduled> = scheduled
                .iter()
                .filter(|s| s.step_id == steps[1].id)
                .cloned()
                .collect();
            equals(3, disable.len())?;
            users_named(realm, &disable, "new-idp-user-").await?;
            Ok(Answer::Nothing)
        }
        Lambda::ScheduledAtFirst => {
            let user = user_by_name(realm, "testuser").await?;
            let registered = workflows(realm).await?;
            equals(1, registered.len())?;
            let workflow = &registered[0];
            let steps = steps(workflow).await?;
            equals(2, steps.len())?;
            let user = deref(user)?;
            let scheduled = scheduled_step(&workflow.id, &user.id).await?;
            let message = format!("{SCHEDULED_FOR_USER}{}", user.username);
            junit::assert_not_null(scheduled.is_some(), Some(&message))?;
            junit::assert_equals_str(
                Some(&steps[0].id),
                scheduled.as_ref().map(|s| s.step_id.as_str()),
                None,
            )?;
            Ok(Answer::Nothing)
        }
        Lambda::ScheduledAtSecond => {
            let user = deref(user_by_name(realm, "testuser").await?)?;
            let user = deref(user_by_id(realm, &user.id).await?)?;
            let registered = workflows(realm).await?;
            equals(1, registered.len())?;
            let workflow = &registered[0];
            let steps = steps(workflow).await?;
            let step = get(&steps, 1)?;
            let scheduled = scheduled_step(&workflow.id, &user.id).await?;
            let message = format!("{SCHEDULED_FOR_USER}{}", user.username);
            junit::assert_not_null(scheduled.is_some(), Some(&message))?;
            junit::assert_equals_str(
                Some(&step.id),
                scheduled.as_ref().map(|s| s.step_id.as_str()),
                Some("The second step should have been scheduled"),
            )?;
            Ok(Answer::Nothing)
        }
        Lambda::RestartScheduledAt { step } => {
            let user = user_by_name(realm, "testuser").await?;
            let registered = workflows(realm).await?;
            let workflow = get(&registered, 0)?;
            let expected = match step {
                Some(i) => Some(get(&steps(workflow).await?, i)?.clone()),
                None => None,
            };
            let user = deref(user)?;
            let scheduled = scheduled_step(&workflow.id, &user.id).await?;
            let message = format!("{SCHEDULED_FOR_USER}{}", user.username);
            junit::assert_not_null(scheduled.is_some(), Some(&message))?;
            let scheduled = deref(scheduled)?;
            if let Some(expected) = expected {
                junit::assert_equals_str(
                    Some(&expected.id),
                    Some(&scheduled.step_id),
                    Some(SCHEDULED_AGAIN),
                )?;
            }
            Ok(Answer::Json(scheduled.scheduled_at.to_string()))
        }
        Lambda::RestartAgain {
            step,
            attributes,
            remove,
            fetch,
        } => {
            let user = user_by_name(realm, "testuser").await?;
            if let Some((first, second)) = attributes {
                let user = deref(user.clone())?;
                check_attribute(&user, "first", first)?;
                check_attribute(&user, "second", second)?;
                if remove == Some("first") {
                    remove_attribute(&user, "first").await?;
                }
            }
            let registered = workflows(realm).await?;
            let workflow = get(&registered, 0)?;
            let expected = get(&steps(workflow).await?, step)?.clone();
            let user = deref(user)?;
            let scheduled = scheduled_step(&workflow.id, &user.id).await?;
            let message = format!("{SCHEDULED_FOR_USER}{}", user.username);
            junit::assert_not_null(scheduled.is_some(), Some(&message))?;
            let scheduled = deref(scheduled)?;
            junit::assert_equals_str(
                Some(&expected.id),
                Some(&scheduled.step_id),
                Some(SCHEDULED_AGAIN),
            )?;
            hamcrest::greater_than(LATER, scheduled.scheduled_at, captured[0].long())?;
            if remove == Some("second") {
                remove_attribute(&user, "second").await?;
            }
            Ok(if fetch {
                Answer::Json(scheduled.scheduled_at.to_string())
            } else {
                Answer::Nothing
            })
        }
        Lambda::ConcurrencyFirstStep => {
            let steps = by_resource(arg(0)).await?;
            hamcrest::has_size("", steps.len(), 1)?;
            Ok(Answer::Json(json!(steps[0].step_id).to_string()))
        }
        Lambda::ConcurrencySecondStep => {
            let user = deref(user_by_name(realm, arg(0)).await?)?;
            hamcrest::is_str("", user.first_attribute("attribute").as_deref(), "attr1")?;
            junit::assert_true(user.enabled, None)?;
            let steps = by_resource(arg(1)).await?;
            hamcrest::has_size("", steps.len(), 1)?;
            Ok(Answer::Json(json!(steps[0].step_id).to_string()))
        }
        Lambda::ConcurrencyUnchanged => {
            let steps = by_resource(arg(0)).await?;
            hamcrest::has_size("", steps.len(), 1)?;
            hamcrest::is_str("", Some(&steps[0].step_id), arg(1))?;
            Ok(Answer::Nothing)
        }
        Lambda::ConcurrencyRestarted => {
            let steps = by_resource(arg(0)).await?;
            if flag(1) {
                hamcrest::has_size("", steps.len(), 0)?;
            } else {
                hamcrest::has_size("", steps.len(), 1)?;
                hamcrest::is_str("", Some(&steps[0].step_id), arg(2))?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::TwoStepsScheduled => {
            equals(2, workflows(realm).await?.len())?;
            let steps = by_resource(arg(0)).await?;
            hamcrest::has_size("", steps.len(), 2)?;
            Ok(Answer::Nothing)
        }
        Lambda::UserRemoved => {
            let user = user_by_id(realm, arg(1)).await?;
            junit::assert_null(user.as_ref().map(user_to_string).as_deref(), None)?;
            let steps = by_resource(arg(1)).await?;
            hamcrest::has_size("", steps.len(), 0)?;
            Ok(Answer::Nothing)
        }
        Lambda::OneStepForUser => {
            let steps = by_workflow(arg(0)).await?;
            hamcrest::has_size("", steps.len(), 1)?;
            hamcrest::is_str("", Some(&steps[0].resource_id), arg(1))?;
            Ok(Answer::Nothing)
        }
        Lambda::NothingScheduled => {
            junit::assert_true(by_workflow(arg(0)).await?.is_empty(), None)?;
            Ok(Answer::Nothing)
        }
    }
}

/// `assertThat(user.getAttributes().get(name), present ? containsInAnyOrder(name) : nullValue())`: `RestartStepTest`
/// sets each attribute to its own name.
fn check_attribute(user: &User, name: &str, present: bool) -> Result<(), Stop> {
    let values = attribute(user, name);
    if present {
        hamcrest::contains_in_any_order("", values.as_deref(), &[name])?;
    } else {
        hamcrest::null_value("", values.as_deref())?;
    }
    Ok(())
}

/// For each scheduled step: `assertNotNull(getUserById(resourceId))`, `assertTrue(username.startsWith(prefix))`.
async fn users_named(realm: &Realm, scheduled: &[Scheduled], prefix: &str) -> Result<(), Stop> {
    for s in scheduled {
        let user = user_by_id(realm, &s.resource_id).await?;
        junit::assert_not_null(user.is_some(), None)?;
        junit::assert_true(deref(user)?.username.starts_with(prefix), None)?;
    }
    Ok(())
}

/// `searchForUserStream(realm, Map.of())` usernames (service accounts left out), sorted by username.
async fn realm_usernames(realm: &Realm) -> Result<Vec<String>, Stop> {
    let key = [("realm_id", json!(realm.id))];
    let rows = boxed(|| crate::store::backend().select("user_entity", &key)).await?;
    let mut names: Vec<String> = rows
        .iter()
        .filter(|r| r.value("service_account_client_link").is_null())
        .map(|r| r.str("username").to_owned())
        .collect();
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKG: &str = "org.keycloak.tests.workflow.";

    /// A step scheduled `offset` ahead by the request before is due to `runScheduledSteps` under that offset, however
    /// fast the two requests follow each other.
    #[tokio::test]
    async fn run_scheduled_steps_starts_in_a_later_millisecond() {
        for _ in 0..50 {
            let scheduled = crate::clock::system_millis();
            past_this_millisecond().await;
            assert!(crate::clock::system_millis() > scheduled);
        }
    }

    #[test]
    fn every_entry_is_a_workflow_test_lambda_and_unique() {
        for (i, e) in TABLE.iter().enumerate() {
            assert!(e.class.starts_with(PKG), "{}", e.class);
            assert!(e.method.starts_with("lambda$"), "{}", e.method);
            assert!(
                !TABLE[..i]
                    .iter()
                    .any(|o| o.class == e.class && o.method == e.method),
                "{} {} twice",
                e.class,
                e.method
            );
        }
    }

    #[test]
    fn the_run_scheduled_steps_lambda_keeps_its_name() {
        let e = &TABLE[0];
        assert_eq!(
            (e.class, e.method),
            (
                "org.keycloak.tests.workflow.AbstractWorkflowTest",
                "lambda$runScheduledSteps$cd382b90$1"
            )
        );
        assert_eq!(e.args, &[Kind::Duration]);
    }

    #[test]
    fn attributes_include_the_root_ones() {
        let user = User {
            username: "alice".into(),
            attributes: vec![
                ("workflowOne".into(), "first".into()),
                ("workflowOne".into(), "x".into()),
            ],
            ..Default::default()
        };
        assert_eq!(
            attribute(&user, "workflowOne"),
            Some(vec!["first".into(), "x".into()])
        );
        assert_eq!(attribute(&user, "message"), None);
        assert_eq!(
            attribute_names(&user),
            ["workflowOne", "firstName", "lastName", "email", "username"]
        );
    }

    /// The stack [`a_lambda_runs_on_a_small_stack`] leaves [`run`]: a third of the oracle harness's 1.5 MiB worker
    /// stack. In a debug build `body`'s poll frame alone was ~775 KB on x86_64 and aarch64 Linux before its model calls
    /// were boxed; `run` and everything below it now take ~0.35 MB at most there.
    const RUN_STACK: usize = 512 * 1024;

    /// The lowest usable address of the calling thread's stack: the start of the `/proc/self/maps` mapping that holds
    /// one of its locals (the guard page is a mapping of its own below it).
    #[cfg(target_os = "linux")]
    fn stack_bottom() -> usize {
        let local = 0u8;
        let here = std::hint::black_box(&local) as *const u8 as usize;
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .filter_map(|l| {
                let (start, end) = l.split(' ').next()?.split_once('-')?;
                Some((
                    usize::from_str_radix(start, 16).ok()?,
                    usize::from_str_radix(end, 16).ok()?,
                ))
            })
            .find(|&(start, end)| start <= here && here < end)
            .unwrap()
            .0
    }

    /// Calls `f` once at most `left` bytes above `bottom`, going down in frames of 4 KiB to get there: a thread's
    /// stack is not the size asked for (glibc gave a 480 KiB request a 2 MiB stack on aarch64 Linux), so the test
    /// spends the excess itself.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn with_stack_left(bottom: usize, left: usize, f: &mut dyn FnMut()) {
        let pad = [0u8; 4096];
        let here = std::hint::black_box(&pad) as *const [u8; 4096] as usize;
        if here - bottom > left {
            with_stack_left(bottom, left, f);
        } else {
            f();
        }
    }

    /// `run` keeps to [`RUN_STACK`]: a body whose poll frame outgrows it again aborts this test binary with "thread
    /// 'run-on-server-small-stack' has overflowed its stack" (the run-on-server request overflowed the
    /// worker stack in the oracle scenarios on aarch64 Linux, where CI runs). Without an installed store the lambda's
    /// first model read panics, which the test allows: its frames are on the stack by then. Linux only: it finds the
    /// stack through `/proc/self/maps`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lambda_runs_on_a_small_stack() {
        let tables = crate::realm::seed::master_realm(None, &Default::default()).unwrap();
        let realm = Realm::from_tables(&tables, "master").unwrap();
        let entry = TABLE
            .iter()
            .find(|e| e.method == "lambda$testActivateWorkflowOnUserAuthentication$a82884d8$1")
            .unwrap();
        let (lambda, captured) = (entry.lambda, [Captured::Str("admin".into())]);
        std::thread::Builder::new()
            .name("run-on-server-small-stack".into())
            .stack_size(4 * RUN_STACK)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                with_stack_left(stack_bottom(), RUN_STACK, &mut || {
                    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        runtime.block_on(run(&realm, lambda, &captured))
                    }));
                    drop(ran);
                });
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
