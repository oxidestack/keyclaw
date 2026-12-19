//! Workflows (`Profile.Feature.WORKFLOWS`, preview in 26.5.3): the admin resource under
//! `/admin/realms/{realm}/workflows` (`WorkflowsResource`, `WorkflowResource`), workflows stored as components
//! ([`store`]), and their execution (`DefaultWorkflowProvider`, [`engine`]): activation on the events a workflow
//! declares, conditions, steps run at once or scheduled in `WORKFLOW_STATE`, and the timers that run due steps and
//! scheduled workflows.
//!
//! The rest of the server reaches workflows through the hooks of [`engine`] (user and admin events, membership
//! changes, user removal) and [`init`] at startup.

pub mod admin;
pub mod duration;
pub mod engine;
pub mod expression;
pub mod notify;
pub mod representation;
pub mod run_on_server;
pub mod store;

pub use engine::{Operation, ResourceEvent};

/// `WorkflowProvider.class.getName()`: the provider type of workflow components.
pub const WORKFLOW_PROVIDER: &str = "org.keycloak.models.workflow.WorkflowProvider";
/// `WorkflowStepProvider.class.getName()`: the provider type of step components.
pub const STEP_PROVIDER: &str = "org.keycloak.models.workflow.WorkflowStepProvider";

/// Whether the `workflows` feature is enabled (`Profile.isFeatureEnabled(Feature.WORKFLOWS)`).
pub fn enabled() -> bool {
    crate::realm::features::enabled("workflows")
}

/// A `MultivaluedHashMap<String, String>` kept in insertion order (Java's `HashMap` order is not contract).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Config(pub Vec<(String, Vec<Option<String>>)>);

impl Config {
    pub fn get(&self, key: &str) -> Option<&Vec<Option<String>>> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `getFirst`.
    pub fn first(&self, key: &str) -> Option<&str> {
        self.get(key)
            .and_then(|v| v.first())
            .and_then(|v| v.as_deref())
    }

    /// `put`: the key's values replaced (a new key goes last).
    pub fn put(&mut self, key: &str, values: Vec<Option<String>>) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = values,
            None => self.0.push((key.to_owned(), values)),
        }
    }

    /// `putSingle`.
    pub fn put_single(&mut self, key: &str, value: &str) {
        self.put(key, vec![Some(value.to_owned())]);
    }

    /// `add`.
    pub fn add(&mut self, key: &str, value: Option<String>) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => v.push(value),
            None => self.0.push((key.to_owned(), vec![value])),
        }
    }

    pub fn remove(&mut self, key: &str) {
        self.0.retain(|(k, _)| k != key);
    }
}

/// `Workflow`: a workflow component's id and configuration, and the `notBefore` an activation sets.
#[derive(Debug, Clone)]
pub struct Workflow {
    pub id: String,
    pub config: Config,
    pub not_before: Option<String>,
}

impl Workflow {
    pub fn name(&self) -> Option<&str> {
        self.config.first("name")
    }

    /// `isEnabled`: `Boolean.parseBoolean(getFirstOrDefault("enabled", "true"))`.
    pub fn is_enabled(&self) -> bool {
        match self.config.get("enabled").and_then(|v| v.first()) {
            None => true,
            Some(v) => v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("true")),
        }
    }
}

/// `WorkflowStep`: a step component.
#[derive(Debug, Clone)]
pub struct Step {
    pub id: String,
    pub provider_id: String,
    pub config: Config,
}

impl Step {
    /// `getPriority`: `Integer.MAX_VALUE` when missing or not an int.
    pub fn priority(&self) -> i32 {
        self.config
            .first("priority")
            .and_then(|p| p.parse().ok())
            .unwrap_or(i32::MAX)
    }

    pub fn after(&self) -> Option<&str> {
        self.config.first("after")
    }
}

/// `WorkflowStepProviderFactory` ids of the distribution.
pub const STEP_PROVIDERS: [&str; 11] = [
    "disable-user",
    "notify-user",
    "delete-user",
    "set-user-attribute",
    "set-user-required-action",
    "grant-role",
    "revoke-role",
    "join-group",
    "leave-group",
    "remove-user-required-action",
    "restart",
];

/// `WorkflowConditionProviderFactory` ids of the distribution.
pub const CONDITION_PROVIDERS: [&str; 4] = [
    "is-member-of",
    "has-identity-provider-link",
    "has-user-attribute",
    "has-role",
];

/// Startup (`DefaultWorkflowProviderFactory` on `PostMigrationEvent`, `WorkflowsEventListenerFactory.postInit`):
/// reads the executor and step runner options and starts the timers.
pub fn init(config: &crate::config::Config) {
    engine::init(config);
}
