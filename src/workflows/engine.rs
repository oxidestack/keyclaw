//! Workflow execution (`DefaultWorkflowProvider`, `EventBasedWorkflow`, `RunWorkflowTask`, `ScheduleWorkflowTask`,
//! `RestartWorkflowTask`, the step and condition providers, `WorkflowEventListener`, `WorkflowRunnerScheduledTask`,
//! `ScheduledWorkflowRunner`).
//!
//! Keycloak decides activation while it handles an event (in the request's transaction) and runs the workflow in a
//! task enlisted after the transaction completes, in a transaction of its own; with
//! `spi-workflow--default--executor-blocking` the request waits for the task. keyclaw always runs the tasks before
//! the request answers, after its writes are committed, which is the blocking executor's behaviour, waiting for each
//! at most `spi-workflow--default--executor-task-timeout` (a task past it carries on and the request answers 500
//! `TimeoutException`, [`submit_or_timeout`]). Each step's writes
//! are committed as the step ends. Events the steps cause (a group joined, a role granted) are handled once the task
//! is done, as the task's own session would.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use serde_json::json;

use super::store::{self, Scheduled};
use super::{Config, Step, Workflow, duration, expression::Expr};
use crate::realm::Realm;
use crate::store::Write;

/// `ResourceOperationType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    UserCreated,
    UserAuthenticated,
    UserFederatedIdentityAdded,
    UserFederatedIdentityRemoved,
    UserGroupMembershipAdded,
    UserGroupMembershipRemoved,
    UserRoleGranted,
    UserRoleRevoked,
    AdHoc,
}

impl Operation {
    /// `ResourceOperationType.valueOf(name.replace("-", "_").toUpperCase())`.
    pub fn parse(name: &str) -> Option<Operation> {
        Some(match name.replace('-', "_").to_uppercase().as_str() {
            "USER_CREATED" => Operation::UserCreated,
            "USER_AUTHENTICATED" => Operation::UserAuthenticated,
            "USER_FEDERATED_IDENTITY_ADDED" => Operation::UserFederatedIdentityAdded,
            "USER_FEDERATED_IDENTITY_REMOVED" => Operation::UserFederatedIdentityRemoved,
            "USER_GROUP_MEMBERSHIP_ADDED" => Operation::UserGroupMembershipAdded,
            "USER_GROUP_MEMBERSHIP_REMOVED" => Operation::UserGroupMembershipRemoved,
            "USER_ROLE_GRANTED" => Operation::UserRoleGranted,
            "USER_ROLE_REVOKED" => Operation::UserRoleRevoked,
            "AD_HOC" => Operation::AdHoc,
            _ => return None,
        })
    }
}

/// `WorkflowEvent` of resource type `USERS`: the operation, the user, and what the operation's predicate compares a
/// parameter with (the login's client id, the group's path, the role's name, the identity provider's alias).
#[derive(Debug, Clone)]
pub struct ResourceEvent {
    pub operation: Operation,
    pub resource_id: String,
    pub detail: Option<String>,
}

impl ResourceEvent {
    pub fn new(operation: Operation, resource_id: &str, detail: Option<&str>) -> ResourceEvent {
        ResourceEvent {
            operation,
            resource_id: resource_id.to_owned(),
            detail: detail.map(str::to_owned),
        }
    }

    /// `ResourceOperationType.test(event, detail)`: the default predicate (same operation) and the operation's own.
    fn test(&self, operation: Operation, param: Option<&str>) -> bool {
        if self.operation != operation {
            return false;
        }
        let Some(param) = param else { return true };
        match operation {
            Operation::UserAuthenticated => self.detail.as_deref() == Some(param),
            Operation::UserGroupMembershipAdded | Operation::UserGroupMembershipRemoved => {
                let expected = if param.starts_with('/') {
                    param.to_owned()
                } else {
                    format!("/{param}")
                };
                self.detail.as_deref() == Some(expected.as_str())
            }
            Operation::UserRoleGranted
            | Operation::UserRoleRevoked
            | Operation::UserFederatedIdentityAdded
            | Operation::UserFederatedIdentityRemoved => self.detail.as_deref() == Some(param),
            _ => true,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------------------------------------------

fn log(level: crate::logging::Level, category: &'static str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

const PROVIDER_LOG: &str = "org.keycloak.models.workflow.DefaultWorkflowProvider";

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

/// What can stop workflow processing.
#[derive(Debug, Clone)]
pub enum Failure {
    /// `WorkflowInvalidStateException`: the workflow is disabled with this message.
    Invalid(String),
    /// Anything else (a store error, an `IllegalStateException`): the task fails.
    Other(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Failure {
        Failure::Other(e)
    }
}

async fn execute(writes: &[Write]) -> Result<(), String> {
    crate::store::backend().execute(writes).await
}

// ---------------------------------------------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------------------------------------------

/// The realm's groups as `KeycloakModelUtils.findGroupByPath` and `buildGroupPath` see them.
struct Groups(Vec<(String, String, Option<String>)>);

impl Groups {
    async fn load(realm_id: &str) -> Result<Groups, String> {
        let rows = crate::store::backend()
            .select("keycloak_group", &[("realm_id", json!(realm_id))])
            .await?;
        Ok(Groups(
            rows.iter()
                .filter(|g| g.value("type").as_i64().unwrap_or(0) == 0)
                .map(|g| {
                    (
                        g.str("id").to_owned(),
                        g.str("name").to_owned(),
                        g.opt("parent_group")
                            .filter(|p| !p.trim().is_empty() && *p != " ")
                            .map(str::to_owned),
                    )
                })
                .collect(),
        ))
    }

    fn find(&self, path: &str) -> Option<String> {
        crate::admin::groups::find_id_by_path(path, |parent, name| {
            self.0
                .iter()
                .find(|(_, n, p)| n == name && p.as_deref() == parent)
                .map(|(id, ..)| id.clone())
        })
    }

    /// `buildGroupPath`.
    fn path(&self, id: &str) -> String {
        let mut names = Vec::new();
        let mut current = Some(id.to_owned());
        while let Some(c) = current {
            let Some((_, name, parent)) = self.0.iter().find(|(i, ..)| *i == c) else {
                break;
            };
            names.push(name.clone());
            current = parent.clone();
        }
        names.reverse();
        crate::admin::groups::build_path(&names)
    }

    fn ancestors(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut current = Some(id.to_owned());
        while let Some(c) = current {
            out.push(c.clone());
            current = self
                .0
                .iter()
                .find(|(i, ..)| *i == c)
                .and_then(|(_, _, p)| p.clone());
        }
        out
    }
}

/// `RoleWorkflowConditionProvider.getRole` / `RoleBasedStepProvider.getRole`: `client/role` or a realm role.
fn role_id(realm: &Realm, name: &str, strict_split: bool) -> Option<String> {
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() > 1 {
        if strict_split && parts.len() != 2 {
            return None;
        }
        let client = realm.client_by_client_id(parts[0])?;
        return realm
            .roles
            .values()
            .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == parts[1])
            .map(|r| r.id.clone());
    }
    realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == name)
        .map(|r| r.id.clone())
}

/// `RoleUtils.hasRole(roles, role)`: one of the roles is it, or a composite containing it.
fn has_role(realm: &Realm, roles: &[String], target: &str) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = roles.to_vec();
    while let Some(r) = stack.pop() {
        if r == target {
            return true;
        }
        if seen.insert(r.clone())
            && let Some(role) = realm.roles.get(&r)
        {
            stack.extend(role.composites.iter().cloned());
        }
    }
    false
}

/// `UserAttributeWorkflowConditionProvider.parseKeyValuePair`: `Properties.load` of one `key:value` (or `key=value`,
/// `key value`) line, with its escapes.
fn key_value(text: &str) -> (String, String) {
    let chars: Vec<char> = text.trim_start().chars().collect();
    let mut key = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            key.push(unescape_char(chars[i + 1]));
            i += 2;
            continue;
        }
        if matches!(c, ':' | '=' | ' ' | '\t' | '\x0c') {
            break;
        }
        key.push(c);
        i += 1;
    }
    while i < chars.len() && matches!(chars[i], ' ' | '\t' | '\x0c') {
        i += 1;
    }
    if i < chars.len() && matches!(chars[i], ':' | '=') {
        i += 1;
    }
    while i < chars.len() && matches!(chars[i], ' ' | '\t' | '\x0c') {
        i += 1;
    }
    let mut value = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            value.push(unescape_char(chars[i + 1]));
            i += 2;
            continue;
        }
        value.push(c);
        i += 1;
    }
    (key, value)
}

fn unescape_char(c: char) -> char {
    match c {
        't' => '\t',
        'n' => '\n',
        'r' => '\r',
        'f' => '\x0c',
        other => other,
    }
}

/// `WorkflowConditionProvider.evaluate` of `name(param)` for the user `user_id`.
async fn condition(
    realm: &Realm,
    name: &str,
    param: Option<&str>,
    user_id: &str,
) -> Result<bool, Failure> {
    let Some(provider) = super::CONDITION_PROVIDERS.iter().find(|p| **p == name) else {
        return Err(Failure::Invalid(format!(
            "Could not find condition provider: {name}"
        )));
    };
    match *provider {
        "has-role" => {
            let param = param
                .filter(|p| !p.trim().is_empty())
                .ok_or_else(|| Failure::Invalid("Expected role name not set.".into()))?;
            let Some(role) = role_id(realm, param, true) else {
                return Err(Failure::Invalid(format!(
                    "Role with name {param} does not exist."
                )));
            };
            let Some(user) = crate::users::by_id(user_id).await? else {
                return Ok(false);
            };
            Ok(has_role(realm, &user.role_ids, &role))
        }
        "is-member-of" => {
            let param = param
                .filter(|p| !p.trim().is_empty())
                .ok_or_else(|| Failure::Invalid("Expected group path not set.".into()))?;
            let groups = Groups::load(&realm.id).await?;
            let Some(group) = groups.find(param) else {
                return Err(Failure::Invalid(format!(
                    "Group with name {param} does not exist."
                )));
            };
            let Some(user) = crate::users::by_id(user_id).await? else {
                return Ok(false);
            };
            // `RoleUtils.isMember`: the group itself or one of its subgroups.
            Ok(user
                .groups
                .iter()
                .any(|g| groups.ancestors(&g.id).contains(&group)))
        }
        "has-identity-provider-link" => {
            let param = param.filter(|p| !p.trim().is_empty()).ok_or_else(|| {
                Failure::Invalid("Expected identity provider alias is not set.".into())
            })?;
            if realm.identity_provider(param).is_none() {
                return Err(Failure::Invalid(format!(
                    "Identity provider {param} does not exist."
                )));
            }
            if crate::users::by_id(user_id).await?.is_none() {
                return Ok(false);
            }
            let links = crate::store::backend()
                .select("federated_identity", &[("user_id", json!(user_id))])
                .await?;
            Ok(links.iter().any(|r| r.str("identity_provider") == param))
        }
        _ => {
            let param = param
                .ok_or_else(|| Failure::Invalid("Expected 'key:value' pair is not set.".into()))?;
            let Some(user) = crate::users::by_id(user_id).await? else {
                return Ok(false);
            };
            let (key, value) = key_value(param);
            let values: Vec<String> = user.attribute_values(&key).into_iter().flatten().collect();
            let expected: Vec<&str> = value.split(',').collect();
            // `CollectionUtil.collectionEquals`: same size, every expected value present.
            Ok(values.len() == expected.len()
                && expected.iter().all(|e| values.iter().any(|v| v == e)))
        }
    }
}

/// `ConditionEvaluator`: `if` over the user.
fn evaluate_conditions<'a>(
    realm: &'a Realm,
    expr: &'a Expr,
    user_id: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Failure>> + Send + 'a>> {
    Box::pin(async move {
        Ok(match expr {
            Expr::Or(a, b) => {
                evaluate_conditions(realm, a, user_id).await?
                    || evaluate_conditions(realm, b, user_id).await?
            }
            Expr::And(a, b) => {
                evaluate_conditions(realm, a, user_id).await?
                    && evaluate_conditions(realm, b, user_id).await?
            }
            Expr::Not(a) => !evaluate_conditions(realm, a, user_id).await?,
            Expr::Call(name, param) => condition(realm, name, param.as_deref(), user_id).await?,
        })
    })
}

/// `EventEvaluator`: `on` (or a concurrency expression) over the event.
fn evaluate_events(expr: &Expr, event: &ResourceEvent) -> Result<bool, Failure> {
    Ok(match expr {
        Expr::Or(a, b) => evaluate_events(a, event)? || evaluate_events(b, event)?,
        Expr::And(a, b) => evaluate_events(a, event)? && evaluate_events(b, event)?,
        Expr::Not(a) => !evaluate_events(a, event)?,
        Expr::Call(name, param) => {
            let op = Operation::parse(name).ok_or_else(|| {
                Failure::Other(format!("No enum constant ResourceOperationType.{name}"))
            })?;
            event.test(op, param.as_deref())
        }
    })
}

fn parse(expression: &str) -> Result<Expr, Failure> {
    super::expression::parse(expression).map_err(|e| Failure::Invalid(e.message(expression)))
}

/// `EventBasedWorkflow.validateResourceConditions`.
async fn conditions_hold(
    realm: &Realm,
    workflow: &Workflow,
    user_id: &str,
) -> Result<bool, Failure> {
    match workflow
        .config
        .first("conditions")
        .filter(|c| !c.trim().is_empty())
    {
        None => Ok(true),
        Some(c) => evaluate_conditions(realm, &parse(c)?, user_id).await,
    }
}

/// `EventBasedWorkflow.activate`.
async fn activates(
    realm: &Realm,
    workflow: &Workflow,
    event: &ResourceEvent,
) -> Result<bool, Failure> {
    let on_event = if event.operation == Operation::AdHoc {
        true
    } else {
        match workflow.config.first("on").filter(|c| !c.trim().is_empty()) {
            None => false,
            Some(on) => evaluate_events(&parse(on)?, event)?,
        }
    };
    Ok(on_event && conditions_hold(realm, workflow, &event.resource_id).await?)
}

/// `EventBasedWorkflow.matchesConcurrencySetting`.
async fn matches_concurrency(
    realm: &Realm,
    workflow: &Workflow,
    event: &ResourceEvent,
    key: &str,
) -> Result<bool, Failure> {
    let Some(setting) = workflow.config.first(key).filter(|c| !c.trim().is_empty()) else {
        return Ok(false);
    };
    if setting.eq_ignore_ascii_case("true") {
        let has_on = workflow
            .config
            .first("on")
            .is_some_and(|o| !o.trim().is_empty());
        return Ok(has_on && activates(realm, workflow, event).await?);
    }
    evaluate_events(&parse(setting)?, event)
}

// ---------------------------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------------------------

/// `DefaultWorkflowExecutionContext`.
#[derive(Debug, Clone)]
struct Context {
    workflow: Workflow,
    steps: Vec<Step>,
    step: Option<String>,
    execution_id: String,
    resource_id: String,
    completed: bool,
}

impl Context {
    fn step(&self) -> Option<&Step> {
        self.step
            .as_ref()
            .and_then(|id| self.steps.iter().find(|s| &s.id == id))
    }

    /// `getNextStep`: the step after the current one.
    fn next_step(&self) -> Option<Step> {
        let id = self.step.as_ref()?;
        let i = self.steps.iter().position(|s| &s.id == id)?;
        self.steps.get(i + 1).cloned()
    }
}

/// What a task leaves behind: the events its steps caused.
#[derive(Default)]
struct Effects {
    events: Vec<ResourceEvent>,
}

/// A task enlisted after the transaction (`RunWorkflowTask`, `ScheduleWorkflowTask`).
enum Task {
    Run(Context),
    Schedule(Context),
}

impl Task {
    fn class_name(&self) -> &'static str {
        match self {
            Task::Run(_) => "org.keycloak.models.workflow.RunWorkflowTask",
            Task::Schedule(_) => "org.keycloak.models.workflow.ScheduleWorkflowTask",
        }
    }
}

/// `DefaultWorkflowProviderFactory.DEFAULT_EXECUTOR_TASK_TIMEOUT` (milliseconds).
const DEFAULT_TASK_TIMEOUT: i64 = 1000;

/// `spi-workflow--default--executor-task-timeout`.
static TASK_TIMEOUT: OnceLock<i64> = OnceLock::new();

fn task_timeout() -> std::time::Duration {
    let ms = *TASK_TIMEOUT.get_or_init(|| DEFAULT_TASK_TIMEOUT);
    std::time::Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

/// A workflow task outlived `executor-task-timeout` (`orTimeout`'s `TimeoutException`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedOut;

/// What `future.join()` throws for a timed-out task, as `KeycloakErrorHandler` logs it.
pub const TIMEOUT_EXCEPTION: &str =
    "java.util.concurrent.CompletionException: java.util.concurrent.TimeoutException";

/// A session's bookkeeping: the workflows already activated per resource (`kc.workflow.scheduled`) and the tasks to
/// run once its writes are committed.
#[derive(Default)]
struct Session {
    scheduled: HashMap<String, HashSet<String>>,
    tasks: Vec<Task>,
    /// Events the session's own steps caused (a restart runs steps at once): handled after its tasks.
    events: Vec<ResourceEvent>,
}

fn now_millis() -> i64 {
    crate::clock::system_millis()
}

/// `stateProvider.scheduleStep(workflow, step, resourceId, executionId)` with `after` (milliseconds from now).
async fn schedule_step(ctx: &Context, step: &Step, after: &str) -> Result<(), Failure> {
    let Ok(Some(ms)) = duration::parse(Some(after)) else {
        return Err(Failure::Other(format!(
            "Invalid duration ({after}) found when scheduling step {} in workflow {}",
            step.provider_id,
            ctx.workflow.name().unwrap_or("null")
        )));
    };
    let at = now_millis().saturating_add(i64::try_from(ms).unwrap_or(i64::MAX));
    let w = store::schedule_writes(
        &ctx.workflow.id,
        &step.id,
        &ctx.resource_id,
        &ctx.execution_id,
        at,
    )
    .await?;
    execute(&[w]).await?;
    Ok(())
}

/// `RunWorkflowTask.run` (with `restart_at`: `RestartWorkflowTask`, which starts over at that step without running
/// it first).
fn run_workflow<'a>(
    realm: &'a Realm,
    ctx: &'a mut Context,
    restart_at: Option<usize>,
    effects: &'a mut Effects,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Failure>> + Send + 'a>> {
    Box::pin(async move {
        let mut next = match restart_at {
            Some(position) => match ctx.steps.get(position) {
                Some(s) => Some(s.clone()),
                None => {
                    return Err(Failure::Other(format!(
                        "Invalid position to restart workflow: {position}"
                    )));
                }
            },
            None => match ctx.step().cloned() {
                Some(current) => run_step(realm, ctx, &current, effects).await?,
                None => ctx.steps.first().cloned(),
            },
        };
        if ctx.completed {
            return Ok(());
        }
        while let Some(step) = next {
            if duration::is_positive(step.after()) {
                schedule_step(ctx, &step, step.after().unwrap_or("")).await?;
                if restart_at.is_some() {
                    ctx.completed = true;
                }
                return Ok(());
            }
            let mut step_ctx = ctx.clone();
            step_ctx.step = Some(step.id.clone());
            next = run_step(realm, &mut step_ctx, &step, effects).await?;
            if step_ctx.completed {
                ctx.completed = true;
                return Ok(());
            }
        }
        execute(&[store::remove_execution(&ctx.execution_id)]).await?;
        if restart_at.is_some() {
            ctx.completed = true;
        }
        Ok(())
    })
}

/// Runs one step (`getStepProvider(...).run(context)`) and answers the next one.
async fn run_step(
    realm: &Realm,
    ctx: &mut Context,
    step: &Step,
    effects: &mut Effects,
) -> Result<Option<Step>, Failure> {
    ctx.step = Some(step.id.clone());
    if !super::STEP_PROVIDERS.contains(&step.provider_id.as_str()) {
        return Err(Failure::Invalid(format!(
            "Step not found: {}",
            step.provider_id
        )));
    }
    let user = crate::users::by_id(&ctx.resource_id).await?;
    let user_id = ctx.resource_id.clone();
    match step.provider_id.as_str() {
        "disable-user" => {
            if user.as_ref().is_some_and(|u| u.enabled) {
                execute(&[Write::Update {
                    table: "user_entity",
                    key: vec![("id", json!(user_id))],
                    set: vec![("enabled", json!(false))],
                }])
                .await?;
            }
        }
        "delete-user" => {
            if let Some(u) = &user {
                // `DeleteUserStepProvider.run`: a federated user's provider is asked (`UserManager.removeUser(realm,
                // user)`) only with `propagate-to-provider` (`Boolean.parseBoolean`); otherwise the local store
                // alone removes it. The removal's writes include the state rows (`UserRemovedEvent`).
                let federated = u
                    .federation_link
                    .as_deref()
                    .is_some_and(|l| !l.trim().is_empty());
                let propagate = step
                    .config
                    .first("propagate-to-provider")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                if federated && propagate {
                    crate::providers::custom_storage::linked_removal(u).await?;
                }
                execute(&crate::admin::users::removal_writes(&user_id).await?).await?;
            }
        }
        "set-user-attribute" => {
            if let Some(u) = &user {
                for (key, values) in &step.config.0 {
                    if key.starts_with("after") || key.starts_with("priority") {
                        continue;
                    }
                    let values: Vec<String> = values.iter().flatten().cloned().collect();
                    execute(&set_attribute(&u.id, key, &values)).await?;
                }
            }
        }
        "set-user-required-action" | "remove-user-required-action" => {
            if let Some(u) = &user {
                let action = step.config.first("action").unwrap_or_default().to_owned();
                const ACTIONS: [&str; 8] = [
                    "VERIFY_EMAIL",
                    "UPDATE_PROFILE",
                    "CONFIGURE_TOTP",
                    "CONFIGURE_RECOVERY_AUTHN_CODES",
                    "UPDATE_PASSWORD",
                    "TERMS_AND_CONDITIONS",
                    "VERIFY_PROFILE",
                    "UPDATE_EMAIL",
                ];
                let add = step.provider_id == "set-user-required-action";
                if !ACTIONS.contains(&action.as_str()) {
                    let class = if add {
                        "AddRequiredActionStepProvider"
                    } else {
                        "RemoveRequiredActionStepProvider"
                    };
                    log(
                        crate::logging::Level::Warn,
                        if add {
                            "org.keycloak.models.workflow.AddRequiredActionStepProvider"
                        } else {
                            "org.keycloak.models.workflow.RemoveRequiredActionStepProvider"
                        },
                        &format!(
                            "Invalid required action {} configured in {class}",
                            step.config.first("action").unwrap_or("null")
                        ),
                    );
                } else if add && !u.required_actions.contains(&action) {
                    execute(&[Write::Insert {
                        table: "user_required_action",
                        values: vec![("user_id", json!(u.id)), ("required_action", json!(action))],
                    }])
                    .await?;
                } else if !add && u.required_actions.contains(&action) {
                    execute(&[Write::Delete {
                        table: "user_required_action",
                        key: vec![("user_id", json!(u.id)), ("required_action", json!(action))],
                    }])
                    .await?;
                }
            }
        }
        "join-group" | "leave-group" => {
            if let Some(u) = &user {
                let join = step.provider_id == "join-group";
                let groups = Groups::load(&realm.id).await?;
                let mut member: Vec<String> = u.groups.iter().map(|g| g.id.clone()).collect();
                for path in step
                    .config
                    .get("group")
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .flatten()
                {
                    let Some(gid) = groups.find(&path) else {
                        // `joinGroup(null)` throws; the provider logs and stops.
                        log(
                            crate::logging::Level::Error,
                            "org.keycloak.models.workflow.GroupBasedStepProvider",
                            &format!("Failed to manage group membership for user {}", u.id),
                        );
                        break;
                    };
                    let is_member = member.contains(&gid);
                    if join && !is_member {
                        execute(&[Write::Insert {
                            table: "user_group_membership",
                            values: vec![
                                ("group_id", json!(gid)),
                                ("user_id", json!(u.id)),
                                ("membership_type", json!("UNMANAGED")),
                            ],
                        }])
                        .await?;
                        member.push(gid.clone());
                        effects.events.push(ResourceEvent::new(
                            Operation::UserGroupMembershipAdded,
                            &u.id,
                            Some(&groups.path(&gid)),
                        ));
                    } else if !join && is_member {
                        execute(&[Write::Delete {
                            table: "user_group_membership",
                            key: vec![("group_id", json!(gid)), ("user_id", json!(u.id))],
                        }])
                        .await?;
                        member.retain(|m| *m != gid);
                        effects.events.push(ResourceEvent::new(
                            Operation::UserGroupMembershipRemoved,
                            &u.id,
                            Some(&groups.path(&gid)),
                        ));
                    }
                }
            }
        }
        "grant-role" | "revoke-role" => {
            if let Some(u) = &user {
                let grant = step.provider_id == "grant-role";
                let mut direct = u.role_ids.clone();
                for name in step
                    .config
                    .get("role")
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .flatten()
                {
                    let Some(rid) = role_id(realm, &name, false) else {
                        log(
                            crate::logging::Level::Error,
                            "org.keycloak.models.workflow.RoleBasedStepProvider",
                            &format!("Failed to grant role to user {}", u.id),
                        );
                        break;
                    };
                    let role_name = realm
                        .roles
                        .get(&rid)
                        .map(|r| r.name.clone())
                        .unwrap_or_default();
                    if grant && !direct.contains(&rid) {
                        execute(&[Write::Insert {
                            table: "user_role_mapping",
                            values: vec![("role_id", json!(rid)), ("user_id", json!(u.id))],
                        }])
                        .await?;
                        direct.push(rid.clone());
                        effects.events.push(ResourceEvent::new(
                            Operation::UserRoleGranted,
                            &u.id,
                            Some(&role_name),
                        ));
                    } else if !grant && direct.contains(&rid) {
                        execute(&[Write::Delete {
                            table: "user_role_mapping",
                            key: vec![("role_id", json!(rid)), ("user_id", json!(u.id))],
                        }])
                        .await?;
                        direct.retain(|d| *d != rid);
                        effects.events.push(ResourceEvent::new(
                            Operation::UserRoleRevoked,
                            &u.id,
                            Some(&role_name),
                        ));
                    }
                }
            }
        }
        "notify-user" => {
            let next = ctx.next_step();
            super::notify::run(realm, user.as_ref(), step, next.as_ref()).await?;
        }
        "restart" => {
            // `RestartWorkflowStepProvider(position).run`: `context.restart(position)`.
            let position = step
                .config
                .first("position")
                .and_then(|p| p.trim().parse::<i64>().ok())
                .unwrap_or(0);
            let position = usize::try_from(position).map_err(|_| {
                Failure::Other(format!("Invalid position to restart workflow: {position}"))
            })?;
            run_workflow(realm, ctx, Some(position), effects).await?;
        }
        _ => {}
    }
    Ok(ctx.next_step())
}

/// `UserAdapter.setAttribute(name, values)` on the JPA entity: the root attributes are columns.
fn set_attribute(user_id: &str, key: &str, values: &[String]) -> Vec<Write> {
    let column = match key {
        "username" => Some("username"),
        "email" => Some("email"),
        "firstName" => Some("first_name"),
        "lastName" => Some("last_name"),
        _ => None,
    };
    if let Some(column) = column {
        let value = values.first().map(|v| {
            if matches!(column, "username" | "email") {
                v.to_lowercase()
            } else {
                v.clone()
            }
        });
        return vec![Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user_id))],
            set: vec![(column, json!(value))],
        }];
    }
    let mut out = vec![Write::Delete {
        table: "user_attribute",
        key: vec![("user_id", json!(user_id)), ("name", json!(key))],
    }];
    for v in values {
        out.push(Write::Insert {
            table: "user_attribute",
            values: crate::admin::users::attribute_row(user_id, key, v),
        });
    }
    out
}

/// `ScheduleWorkflowTask.run`: the first step scheduled at the workflow's `notBefore`.
async fn schedule_first(ctx: &Context) -> Result<(), Failure> {
    let Some(first) = ctx.steps.first() else {
        return Err(Failure::Invalid(format!(
            "No steps found for workflow {}",
            ctx.workflow.name().unwrap_or("null")
        )));
    };
    let not_before = ctx.workflow.not_before.clone().unwrap_or_default();
    schedule_step(ctx, first, &not_before).await
}

/// `processEvent(workflows, event)` within `session`.
async fn process_event(
    realm: &Realm,
    session: &mut Session,
    workflows: &[Workflow],
    event: &ResourceEvent,
) -> Result<(), String> {
    let mut scheduled: Option<HashMap<String, Scheduled>> = None;
    for workflow in workflows {
        if !workflow.is_enabled() {
            continue;
        }
        let outcome: Result<(), Failure> = async {
            if scheduled.is_none() {
                let rows = store::by_resource(&event.resource_id).await?;
                scheduled = Some(
                    rows.into_iter()
                        .map(|s| (s.workflow_id.clone(), s))
                        .collect(),
                );
            }
            let current = scheduled
                .as_ref()
                .and_then(|m| m.get(&workflow.id))
                .cloned();
            match current {
                None => {
                    if activates(realm, workflow, event).await? {
                        let ids = session
                            .scheduled
                            .entry(event.resource_id.clone())
                            .or_default();
                        if !ids.insert(workflow.id.clone()) {
                            return Ok(());
                        }
                        let ctx = Context {
                            workflow: workflow.clone(),
                            steps: store::steps(&workflow.id).await?,
                            step: None,
                            execution_id: crate::crypto::uuid_v4(),
                            resource_id: event.resource_id.clone(),
                            completed: false,
                        };
                        if duration::is_positive(workflow.not_before.as_deref()) {
                            session.tasks.push(Task::Schedule(ctx));
                        } else {
                            session.tasks.push(Task::Run(ctx));
                        }
                    }
                }
                Some(state) => {
                    if matches_concurrency(realm, workflow, event, "restart-in-progress").await? {
                        let mut ctx = Context {
                            workflow: workflow.clone(),
                            steps: store::steps(&workflow.id).await?,
                            step: None,
                            execution_id: state.execution_id.clone(),
                            resource_id: event.resource_id.clone(),
                            completed: false,
                        };
                        let mut effects = Effects::default();
                        run_workflow(realm, &mut ctx, Some(0), &mut effects).await?;
                        session.events.extend(effects.events);
                    } else if matches_concurrency(realm, workflow, event, "cancel-in-progress")
                        .await?
                    {
                        execute(&[store::remove_execution(&state.execution_id)]).await?;
                    }
                }
            }
            Ok(())
        }
        .await;
        match outcome {
            Ok(()) => {}
            Err(Failure::Invalid(message)) => disable(workflow, &message).await?,
            Err(Failure::Other(e)) => return Err(e),
        }
    }
    Ok(())
}

/// The `WorkflowInvalidStateException` handler of `processEvent`: the workflow disabled with the error.
async fn disable(workflow: &Workflow, message: &str) -> Result<(), String> {
    let mut config: Config = workflow.config.clone();
    config.put_single("enabled", "false");
    config.put_single("error", message);
    execute(&store::config_writes(&workflow.id, &config)).await?;
    crate::realm::reload().await?;
    log(
        crate::logging::Level::Warn,
        PROVIDER_LOG,
        &format!("Workflow {} was disabled due to: {message}", workflow.id),
    );
    Ok(())
}

/// `WorkflowExecutor.submit` of each of a session's tasks, as the blocking executor does: the task runs on a task of
/// its own and the session waits for it at most `executor-task-timeout` (`orTimeout(...).join()`). A task that outlives
/// the timeout is logged and carries on; the session goes on with its next task and ends [`TimedOut`].
fn run_tasks<'a>(
    realm: &'a Realm,
    tasks: Vec<Task>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TimedOut>> + Send + 'a>> {
    Box::pin(async move {
        if tasks.is_empty() {
            return Ok(());
        }
        let shared = std::sync::Arc::new(realm.clone());
        let mut outcome = Ok(());
        for task in tasks {
            // `WorkflowTask`: its id, `commitImpl`'s `startTime = Time.currentTimeMillis()`, and the `Runnable`'s
            // `Object.toString()`.
            let id = crate::crypto::uuid_v4();
            let start = crate::clock::current_time_millis();
            let runnable = format!("{}@{:x}", task.class_name(), identity_hash(&id));
            let handle = tokio::spawn(run_task(shared.clone(), task));
            if tokio::time::timeout(task_timeout(), handle).await.is_err() {
                // `whenComplete` before `submit` returns: `future` is still null, so the status is `SCHEDULED`.
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Warn,
                    category: "org.keycloak.models.workflow.WorkflowExecutor",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "CompletableFutureDelayScheduler",
                    thread_id: 0,
                    message: &format!(
                        "Timeout occurred while processing workflow task: id: {id}, executionTime: {}ms , status: \
                         SCHEDULED, task: [{runnable}]",
                        crate::clock::system_millis() - start
                    ),
                });
                outcome = Err(TimedOut);
            }
        }
        outcome
    })
}

/// One task (`RunWorkflowTask.run`, `ScheduleWorkflowTask.run`) in a session of its own, then the events its steps
/// caused.
async fn run_task(realm: std::sync::Arc<Realm>, task: Task) {
    let mut effects = Effects::default();
    let result = match task {
        Task::Run(mut ctx) => run_workflow(&realm, &mut ctx, None, &mut effects).await,
        Task::Schedule(ctx) => schedule_first(&ctx).await,
    };
    if let Err(e) = result {
        let message = match e {
            Failure::Invalid(m) | Failure::Other(m) => m,
        };
        log(
            crate::logging::Level::Error,
            "org.keycloak.models.workflow.WorkflowTask",
            &format!("Failed to run workflow task: {message}"),
        );
    }
    if !effects.events.is_empty() {
        // The task's own session: a timeout of its tasks fails the task, which nobody waits for any more.
        let _ = submit_in(&realm, effects.events).await;
    }
}

/// A stand-in for `System.identityHashCode`: some 32-bit value, printed by `Object.toString()` in hex.
fn identity_hash(seed: &str) -> u32 {
    u32::from_str_radix(&seed[..8], 16).unwrap_or(0)
}

/// `WorkflowProvider.submit` for each event, in one session.
fn submit_in<'a>(
    realm: &'a Realm,
    events: Vec<ResourceEvent>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TimedOut>> + Send + 'a>> {
    Box::pin(async move {
        let workflows = match store::workflows(&realm.id).await {
            Ok(w) => w,
            Err(e) => {
                log(crate::logging::Level::Error, PROVIDER_LOG, &e);
                return Ok(());
            }
        };
        if workflows.is_empty() {
            return Ok(());
        }
        let mut session = Session::default();
        for event in &events {
            if let Err(e) = process_event(realm, &mut session, &workflows, event).await {
                log(crate::logging::Level::Error, PROVIDER_LOG, &e);
            }
        }
        finish(realm, session).await
    })
}

/// A session's tasks, then the events its own steps caused: [`TimedOut`] when a task outlived the timeout.
async fn finish(realm: &Realm, mut session: Session) -> Result<(), TimedOut> {
    let tasks = std::mem::take(&mut session.tasks);
    let outcome = run_tasks(realm, tasks).await;
    if !session.events.is_empty() {
        let more = submit_in(realm, std::mem::take(&mut session.events)).await;
        return outcome.and(more);
    }
    outcome
}

// ---------------------------------------------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------------------------------------------

/// `WorkflowEventListener` for events of the realm `realm_id` (admin events, user events and the model's provider
/// events: group membership, role mappings, federated identities), handled after the request's writes are committed.
/// A task that outlives `executor-task-timeout` is not reported; see [`submit_or_timeout`].
pub async fn submit(realm_id: &str, events: Vec<ResourceEvent>) {
    let _ = submit_or_timeout(realm_id, events).await;
}

/// [`submit`], answering the request's failure when a workflow task outlived `executor-task-timeout`: the
/// `CompletionException` out of the transaction's commit, which `KeycloakErrorHandler` answers 500 `unknown_error`
/// (the request's writes stay committed and the task carries on).
pub async fn submit_or_timeout(
    realm_id: &str,
    events: Vec<ResourceEvent>,
) -> Result<(), crate::http1::Response> {
    if !super::enabled() || events.is_empty() {
        return Ok(());
    }
    ensure_started();
    let Some(realm) = crate::realm::realm_by_id(realm_id) else {
        return Ok(());
    };
    submit_in(&realm, events)
        .await
        .map_err(|TimedOut| crate::admin::uncaught(TIMEOUT_EXCEPTION))
}

/// `WorkflowEventListener.onEvent(Event)`: `LOGIN` and `REGISTER` user events (`ResourceType.USERS.toEvent`).
/// A task that outlives `executor-task-timeout` is not reported; see [`on_user_events_or_timeout`].
pub async fn on_user_events(events: &[crate::oidc::event::Event]) {
    let _ = on_user_events_or_timeout(events).await;
}

/// [`on_user_events`], answering [`TimedOut`] when a workflow task outlived `executor-task-timeout`: on 26.5.3 the
/// request's commit throws the `CompletionException` and the endpoint answers 500 `unknown_error` (a password grant
/// does, scenario `workflow_executor_task_timeout_login`), while the task carries on.
pub async fn on_user_events_or_timeout(
    events: &[crate::oidc::event::Event],
) -> Result<(), TimedOut> {
    if !super::enabled() {
        return Ok(());
    }
    let mut by_realm: Vec<(String, Vec<ResourceEvent>)> = Vec::new();
    for e in events {
        if e.error.is_some() {
            continue;
        }
        let operation = match e.event_type.as_deref() {
            Some("LOGIN") => Operation::UserAuthenticated,
            Some("REGISTER") => Operation::UserCreated,
            _ => continue,
        };
        let Some(user) = e.user_id.as_deref() else {
            continue;
        };
        let event = ResourceEvent::new(operation, user, e.client_id.as_deref());
        match by_realm.iter_mut().find(|(r, _)| *r == e.realm_id) {
            Some((_, list)) => list.push(event),
            None => by_realm.push((e.realm_id.clone(), vec![event])),
        }
    }
    let mut outcome = Ok(());
    for (realm_id, events) in by_realm {
        ensure_started();
        let Some(realm) = crate::realm::realm_by_id(&realm_id) else {
            continue;
        };
        outcome = outcome.and(submit_in(&realm, events).await);
    }
    outcome
}

/// The model events (`RoleGrantedEvent`, `RoleRevokedEvent`, `GroupMemberJoinEvent`, `GroupMemberLeaveEvent`,
/// `FederatedIdentityCreatedEvent`, `FederatedIdentityRemovedEvent`) that a request's writes to `USER_ROLE_MAPPING`,
/// `USER_GROUP_MEMBERSHIP` and `FEDERATED_IDENTITY` amount to, read before they are committed:
/// one per row inserted or removed by its key (removals by user only, as a user's removal does, fire nothing).
pub async fn events_of(realm: &Realm, writes: &[Write]) -> Vec<ResourceEvent> {
    if !super::enabled() {
        return Vec::new();
    }
    let value = |pairs: &[(&'static str, serde_json::Value)], column: &str| {
        pairs
            .iter()
            .find(|(c, _)| *c == column)
            .and_then(|(_, v)| v.as_str().map(str::to_owned))
    };
    let mut groups: Option<Groups> = None;
    let mut out = Vec::new();
    for w in writes {
        let (table, pairs, added) = match w {
            Write::Insert { table, values } => (*table, values.as_slice(), true),
            Write::Delete { table, key } => (*table, key.as_slice(), false),
            _ => continue,
        };
        let Some(user) = value(pairs, "user_id") else {
            continue;
        };
        match table {
            "user_role_mapping" => {
                let Some(role) = value(pairs, "role_id") else {
                    continue;
                };
                let name = realm.roles.get(&role).map(|r| r.name.clone());
                let op = if added {
                    Operation::UserRoleGranted
                } else {
                    Operation::UserRoleRevoked
                };
                out.push(ResourceEvent::new(op, &user, name.as_deref()));
            }
            "user_group_membership" => {
                let Some(group) = value(pairs, "group_id") else {
                    continue;
                };
                if groups.is_none() {
                    match Groups::load(&realm.id).await {
                        Ok(g) => groups = Some(g),
                        Err(_) => continue,
                    }
                }
                let path = groups.as_ref().map(|g| g.path(&group));
                let op = if added {
                    Operation::UserGroupMembershipAdded
                } else {
                    Operation::UserGroupMembershipRemoved
                };
                out.push(ResourceEvent::new(op, &user, path.as_deref()));
            }
            // `FederatedIdentityCreatedEvent` / `FederatedIdentityRemovedEvent` (`UserStorageManager`).
            "federated_identity" => {
                let Some(alias) = value(pairs, "identity_provider") else {
                    continue;
                };
                let op = if added {
                    Operation::UserFederatedIdentityAdded
                } else {
                    Operation::UserFederatedIdentityRemoved
                };
                out.push(ResourceEvent::new(op, &user, Some(&alias)));
            }
            _ => {}
        }
    }
    out
}

/// The workflow events of a request about to commit `writes` ([`events_of`] plus `more`), checked as Keycloak
/// handles them inside the request's transaction: an `on` expression naming something that is not an operation
/// throws there (`ResourceOperationType.valueOf`), which fails the request with a server error and rolls its writes
/// back. Hand the events to [`submit`] once the writes are committed.
pub async fn prepare(
    realm: &Realm,
    writes: &[Write],
    more: Vec<ResourceEvent>,
) -> Result<Vec<ResourceEvent>, crate::http1::Response> {
    if !super::enabled() {
        return Ok(Vec::new());
    }
    let mut events = events_of(realm, writes).await;
    events.extend(more);
    if events.is_empty() {
        return Ok(events);
    }
    let workflows = store::workflows(&realm.id)
        .await
        .map_err(|e| crate::admin::users::server_error(&e))?;
    for workflow in workflows.iter().filter(|w| w.is_enabled()) {
        let Some(on) = workflow.config.first("on").filter(|c| !c.trim().is_empty()) else {
            continue;
        };
        let Ok(expr) = super::expression::parse(on) else {
            continue;
        };
        for event in events.iter().filter(|e| e.operation != Operation::AdHoc) {
            if let Err(Failure::Other(e)) = evaluate_events(&expr, event) {
                return Err(crate::admin::users::server_error(&format!(
                    "IllegalArgumentException: {e}"
                )));
            }
        }
    }
    Ok(events)
}

/// The state rows of a removed user (`UserRemovedEvent`), as a write of the removal's transaction.
pub fn user_removed(user_id: &str) -> Write {
    store::remove_by_resource(user_id)
}

// ---------------------------------------------------------------------------------------------------------------
// Admin operations
// ---------------------------------------------------------------------------------------------------------------

/// `activate(workflow, type, resourceId)`: an `AD_HOC` event for this workflow only.
pub async fn activate(realm: &Realm, workflow: Workflow, resource_id: &str) -> Result<(), String> {
    ensure_started();
    let mut session = Session::default();
    let event = ResourceEvent::new(Operation::AdHoc, resource_id, None);
    process_event(realm, &mut session, std::slice::from_ref(&workflow), &event).await?;
    finish(realm, session)
        .await
        .map_err(|TimedOut| TIMEOUT_EXCEPTION.to_owned())
}

/// `runScheduledSteps()` with the clock at `now` (milliseconds).
pub async fn run_scheduled_steps(realm: &Realm, now: i64) -> Result<(), String> {
    for workflow in store::workflows(&realm.id).await? {
        if !workflow.is_enabled() {
            continue;
        }
        let due: Vec<Scheduled> = store::by_workflow(&workflow.id)
            .await?
            .into_iter()
            .filter(|s| s.scheduled_at < now)
            .collect();
        if due.is_empty() {
            continue;
        }
        let steps = store::steps(&workflow.id).await?;
        for scheduled in due {
            let holds = match conditions_hold(realm, &workflow, &scheduled.resource_id).await {
                Ok(h) => h,
                Err(Failure::Invalid(m) | Failure::Other(m)) => return Err(m),
            };
            if !holds {
                execute(&[store::remove_execution(&scheduled.execution_id)]).await?;
                continue;
            }
            if !steps.iter().any(|s| s.id == scheduled.step_id) {
                log(
                    crate::logging::Level::Warn,
                    PROVIDER_LOG,
                    &format!(
                        "Could not find step {} in workflow {} for resource {}. Cancelling execution of the workflow.",
                        scheduled.step_id, scheduled.workflow_id, scheduled.resource_id
                    ),
                );
                execute(&[store::remove_execution(&scheduled.execution_id)]).await?;
                continue;
            }
            let ctx = Context {
                workflow: workflow.clone(),
                steps: steps.clone(),
                step: Some(scheduled.step_id.clone()),
                execution_id: scheduled.execution_id.clone(),
                resource_id: scheduled.resource_id.clone(),
                completed: false,
            };
            let _ = run_tasks(realm, vec![Task::Run(ctx)]).await;
        }
    }
    Ok(())
}

/// `getScheduledWorkflowsByResource`: each workflow the resource is in, with the steps from the scheduled one on and
/// the time each is due.
pub async fn scheduled_for(
    realm: &Realm,
    resource_id: &str,
) -> Result<Vec<(Workflow, Vec<(Step, Option<i64>)>)>, String> {
    let mut out = Vec::new();
    for s in store::by_resource(resource_id).await? {
        let Some(workflow) = store::workflow(&realm.id, &s.workflow_id).await? else {
            continue;
        };
        let steps = store::steps(&workflow.id).await?;
        let start = steps
            .iter()
            .position(|st| st.id == s.step_id)
            .unwrap_or(steps.len());
        let mut at: Option<i64> = None;
        let mut with_times = Vec::new();
        for step in &steps[start..] {
            match at {
                None => at = Some(s.scheduled_at),
                Some(t) => {
                    if let Some(after) = step.after() {
                        let ms = duration::parse(Some(after)).ok().flatten().unwrap_or(0);
                        at = Some(t.saturating_add(i64::try_from(ms).unwrap_or(0)));
                    }
                }
            }
            with_times.push((step.clone(), at));
        }
        out.push((workflow, with_times));
    }
    Ok(out)
}

/// `activateForAllEligibleResources`: an `AD_HOC` event for each user of the realm the workflow is not running for
/// and whose conditions hold, up to `schedule.batch-size` (100).
pub async fn activate_for_all_eligible(realm: &Realm, workflow: &Workflow) -> Result<(), String> {
    if !workflow.is_enabled() {
        return Ok(());
    }
    let batch: usize = workflow
        .config
        .first("schedule.batch-size")
        .and_then(|b| b.parse().ok())
        .unwrap_or(100);
    let users = crate::store::backend()
        .select("user_entity", &[("realm_id", json!(realm.id))])
        .await?;
    let running: HashSet<String> = store::by_workflow(&workflow.id)
        .await?
        .into_iter()
        .map(|s| s.resource_id)
        .collect();
    let mut ids = Vec::new();
    for u in users.iter() {
        if ids.len() >= batch {
            break;
        }
        let id = u.str("id").to_owned();
        if running.contains(&id) {
            continue;
        }
        match conditions_hold(realm, workflow, &id).await {
            Ok(true) => ids.push(id),
            Ok(false) => {}
            Err(Failure::Invalid(m) | Failure::Other(m)) => return Err(m),
        }
    }
    for id in ids {
        let mut session = Session::default();
        let event = ResourceEvent::new(Operation::AdHoc, &id, None);
        process_event(realm, &mut session, std::slice::from_ref(workflow), &event).await?;
        let _ = finish(realm, session).await;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------------------------------------------

/// `WorkflowsEventListenerFactory`'s `step-runner-task-interval` default: 12 hours.
const DEFAULT_STEP_RUNNER_INTERVAL: u64 = 12 * 60 * 60 * 1000;

static STEP_RUNNER_INTERVAL: OnceLock<u64> = OnceLock::new();
static STARTED: std::sync::Once = std::sync::Once::new();
/// The `workflow-<id>` timers of workflows with `schedule.after`.
static TIMERS: OnceLock<Mutex<HashMap<String, tokio::task::AbortHandle>>> = OnceLock::new();

fn timers() -> &'static Mutex<HashMap<String, tokio::task::AbortHandle>> {
    TIMERS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn init(config: &crate::config::Config) {
    // `config.getLong("executorTaskTimeout", DEFAULT_EXECUTOR_TASK_TIMEOUT)`.
    let timeout = config
        .value("spi-workflow--default--executor-task-timeout")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(DEFAULT_TASK_TIMEOUT);
    let _ = TASK_TIMEOUT.set(timeout);
    let interval = config
        .value("spi-events-listener--workflow-event-listener--step-runner-task-interval")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_STEP_RUNNER_INTERVAL);
    let _ = STEP_RUNNER_INTERVAL.set(interval);
    // The bootstrap installs the store after this call: the timers start once it is done (or with the first
    // workflow request, whichever comes first).
    if super::enabled() && tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            ensure_started();
        });
    }
}

/// Starts the step runner and the scheduled workflows' timers once, when the feature is on and a runtime is there.
pub fn ensure_started() {
    if !super::enabled() || tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    STARTED.call_once(|| {
        let interval = *STEP_RUNNER_INTERVAL.get_or_init(|| DEFAULT_STEP_RUNNER_INTERVAL);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(interval.max(1))).await;
                // `WorkflowRunnerScheduledTask`: every realm, each in a transaction of its own, traced as
                // `ScheduledTaskRunner` traces the task (`workflow-runner-task.run`; oracle, 2026-11-04,
                // `tracing_workflow_runner`): the task's job lists the realms (`session.realms()`), each realm's job
                // resolves its realm and sets it on the context (`kc.realmName`, the last realm's).
                let mut traced = crate::tracing_provider::TimerRun {
                    enlisted: vec![crate::tracing_provider::Enlisting::RealmCache],
                    ..Default::default()
                };
                for realm in crate::realm::realms() {
                    traced.realm_name = Some(realm.name.clone());
                    traced
                        .jobs
                        .push(vec![crate::tracing_provider::Enlisting::RealmCache]);
                    if let Err(e) =
                        run_scheduled_steps(&realm, crate::clock::current_time_millis()).await
                    {
                        log(
                            crate::logging::Level::Error,
                            "org.keycloak.models.workflow.WorkflowRunnerScheduledTask",
                            &format!(
                                "Failed to run workflow steps on realm with id '{}': {e}",
                                realm.id
                            ),
                        );
                    }
                }
                crate::tracing_provider::trace_timer_run("workflow-runner-task", &traced);
            }
        });
        // `PostMigrationEvent`: every workflow's schedule.
        tokio::spawn(async {
            for realm in crate::realm::realms() {
                if let Ok(workflows) = store::workflows(&realm.id).await {
                    for w in workflows {
                        reschedule(&realm.id, &w);
                    }
                }
            }
        });
    });
}

/// `ScheduledWorkflowRunner`'s logger.
const RUNNER_LOG: &str = "org.keycloak.models.workflow.ScheduledWorkflowRunner";

/// `ScheduledTaskRunner.run`'s `logger.errorf(t, "Failed to run scheduled task %s", ...)` for a task that threw.
fn scheduled_task_failed(task: &str, thrown: Option<&crate::tracing_provider::Throwable>) {
    let cause = thrown.map_or(String::new(), |t| format!(": {}: {}", t.class, t.message));
    log(
        crate::logging::Level::Error,
        "org.keycloak.services.scheduled.ScheduledTaskRunner",
        &format!("Failed to run scheduled task {task}{cause}"),
    );
}

/// `cancelScheduledWorkflow`.
pub fn cancel(workflow_id: &str) {
    if let Some(handle) = timers().lock().unwrap().remove(workflow_id) {
        handle.abort();
    }
}

/// `scheduleWorkflow(workflow)`: a timer every `schedule.after` running `activateForAllEligibleResources`
/// (`ScheduledWorkflowRunner`), replacing any earlier one.
pub fn reschedule(realm_id: &str, workflow: &Workflow) {
    cancel(&workflow.id);
    if !super::enabled() || tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let Some(after) = workflow.config.first("schedule.after") else {
        return;
    };
    let Ok(Some(ms)) = duration::parse(Some(after)) else {
        return;
    };
    let ms = u64::try_from(ms).unwrap_or(0).max(1);
    let (realm_id, workflow_id) = (realm_id.to_owned(), workflow.id.clone());
    let task = tokio::spawn(async move {
        let task_name = format!("workflow-{workflow_id}");
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            // `ScheduledWorkflowRunner.run` (task `workflow-<id>`) as `ScheduledTaskRunner` traces it: a missing
            // realm or workflow throws out of the job, which `ScheduledTaskRunner` records and logs, and the task
            // stays scheduled (oracle, 2026-11-04, `tracing_scheduled_task_failed`).
            let mut traced = crate::tracing_provider::TimerRun {
                enlisted: vec![crate::tracing_provider::Enlisting::RealmCache],
                ..Default::default()
            };
            let thrown = |message: String| {
                crate::tracing_provider::Throwable::new("java.lang.IllegalStateException", &message)
            };
            let Some(realm) = crate::realm::realm_by_id(&realm_id) else {
                log(
                    crate::logging::Level::Warn,
                    RUNNER_LOG,
                    &format!(
                        "Realm {realm_id} for scheduled workflow {workflow_id} not found, cancelling task"
                    ),
                );
                traced.thrown = Some(thrown(format!(
                    "Realm for scheduled workflow not found: {realm_id}"
                )));
                crate::tracing_provider::trace_timer_run(&task_name, &traced);
                scheduled_task_failed(&task_name, traced.thrown.as_ref());
                continue;
            };
            traced.realm_name = Some(realm.name.clone());
            let Ok(Some(workflow)) = store::workflow(&realm.id, &workflow_id).await else {
                // `provider.getWorkflow(id)`: `getWorkflowComponent` throws for a missing component, before the
                // runner's own null check (oracle, 2026-11-04, `tracing_scheduled_task_failed`).
                traced.thrown = Some(crate::tracing_provider::Throwable::new(
                    "jakarta.ws.rs.BadRequestException",
                    &format!("Not a valid resource workflow: {workflow_id}"),
                ));
                crate::tracing_provider::trace_timer_run(&task_name, &traced);
                scheduled_task_failed(&task_name, traced.thrown.as_ref());
                continue;
            };
            if let Err(e) = activate_for_all_eligible(&realm, &workflow).await {
                log(
                    crate::logging::Level::Error,
                    PROVIDER_LOG,
                    &format!(
                        "Error while executing scheduled workflow {} in realm {}: {e}",
                        workflow.name().unwrap_or("null"),
                        realm.name
                    ),
                );
            }
            crate::tracing_provider::trace_timer_run(&task_name, &traced);
        }
    });
    timers()
        .lock()
        .unwrap()
        .insert(workflow.id.clone(), task.abort_handle());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_value_pairs() {
        assert_eq!(key_value("key:value"), ("key".into(), "value".into()));
        assert_eq!(key_value("a\\:b:c,d"), ("a:b".into(), "c,d".into()));
        assert_eq!(key_value("k = v"), ("k".into(), "v".into()));
    }

    #[test]
    fn event_predicates() {
        let e = ResourceEvent::new(Operation::UserGroupMembershipAdded, "u", Some("/g"));
        assert!(e.test(Operation::UserGroupMembershipAdded, Some("g")));
        assert!(e.test(Operation::UserGroupMembershipAdded, None));
        assert!(!e.test(Operation::UserGroupMembershipRemoved, None));
        assert_eq!(
            Operation::parse("user-created"),
            Some(Operation::UserCreated)
        );
    }
}
