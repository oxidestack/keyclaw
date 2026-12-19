//! Workflows and their steps as components (`DefaultWorkflowProvider.addWorkflow`, `Workflow.addStep`): a
//! `COMPONENT` row of type `WorkflowProvider` under the realm, one of type `WorkflowStepProvider` under it per step,
//! and a `COMPONENT_CONFIG` row per configuration value. Runtime state is `WORKFLOW_STATE`
//! (`JpaWorkflowStateProvider`, `WorkflowStateEntity`).

use serde_json::{Value, json};

use super::{Config, STEP_PROVIDER, Step, WORKFLOW_PROVIDER, Workflow};
use crate::store::{self, Write};

/// The configuration of one component, values in stored order.
async fn config(component_id: &str) -> Result<Config, String> {
    let rows = store::backend()
        .select("component_config", &[("component_id", json!(component_id))])
        .await?;
    let mut out = Config::default();
    for r in rows.iter() {
        let name = r.str("name").to_owned();
        let value = r.opt("value").map(str::to_owned);
        out.add(&name, value);
    }
    Ok(out)
}

/// `realm.getComponentsStream(realmId, WorkflowProvider)`: the realm's workflows in physical order.
pub async fn workflows(realm_id: &str) -> Result<Vec<Workflow>, String> {
    let rows = store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm_id)),
                ("parent_id", json!(realm_id)),
                ("provider_type", json!(WORKFLOW_PROVIDER)),
            ],
        )
        .await?;
    let mut out = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        let config = config(&id).await?;
        out.push(Workflow {
            id,
            config,
            not_before: None,
        });
    }
    Ok(out)
}

/// `getWorkflowComponent(id)`: the workflow with this id in the realm, if it is one.
pub async fn workflow(realm_id: &str, id: &str) -> Result<Option<Workflow>, String> {
    let rows = store::backend()
        .select(
            "component",
            &[("id", json!(id)), ("realm_id", json!(realm_id))],
        )
        .await?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    if r.str("provider_type") != WORKFLOW_PROVIDER {
        return Ok(None);
    }
    Ok(Some(Workflow {
        id: id.to_owned(),
        config: config(id).await?,
        not_before: None,
    }))
}

/// `Workflow.getSteps()`: the step components sorted by `priority` (a stable sort over physical order; a missing or
/// unparseable priority sorts last).
pub async fn steps(workflow_id: &str) -> Result<Vec<Step>, String> {
    let rows = store::backend()
        .select(
            "component",
            &[
                ("parent_id", json!(workflow_id)),
                ("provider_type", json!(STEP_PROVIDER)),
            ],
        )
        .await?;
    let mut out = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        let config = config(&id).await?;
        out.push(Step {
            id,
            provider_id: r.str("provider_id").to_owned(),
            config,
        });
    }
    out.sort_by_key(Step::priority);
    Ok(out)
}

fn component(
    id: &str,
    parent: &str,
    provider_id: &str,
    provider_type: &str,
    realm_id: &str,
) -> Write {
    Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", Value::Null),
            ("parent_id", json!(parent)),
            ("provider_id", json!(provider_id)),
            ("provider_type", json!(provider_type)),
            ("realm_id", json!(realm_id)),
            ("sub_type", Value::Null),
        ],
    }
}

/// `COMPONENT_CONFIG` rows for every value (`RealmAdapter.setConfig`: one row per value).
fn config_rows(component_id: &str, config: &Config) -> Vec<Write> {
    let mut out = Vec::new();
    for (name, values) in &config.0 {
        for v in values {
            out.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(component_id)),
                    ("name", json!(name)),
                    ("value", v.clone().map_or(Value::Null, Value::String)),
                ],
            });
        }
    }
    out
}

/// `addWorkflow` and `addSteps`.
pub fn create_writes(realm_id: &str, workflow: &Workflow, steps: &[Step]) -> Vec<Write> {
    let mut out = vec![component(
        &workflow.id,
        realm_id,
        "default",
        WORKFLOW_PROVIDER,
        realm_id,
    )];
    out.extend(config_rows(&workflow.id, &workflow.config));
    for s in steps {
        out.push(component(
            &s.id,
            &workflow.id,
            &s.provider_id,
            STEP_PROVIDER,
            realm_id,
        ));
        out.extend(config_rows(&s.id, &s.config));
    }
    out
}

/// `realm.updateComponent`: the component's configuration replaced.
pub fn config_writes(component_id: &str, config: &Config) -> Vec<Write> {
    let mut out = vec![Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(component_id))],
    }];
    out.extend(config_rows(component_id, config));
    out
}

/// `removeWorkflow`: the steps, the workflow component and the workflow's state rows.
pub fn remove_writes(workflow_id: &str, steps: &[Step]) -> Vec<Write> {
    let mut ids: Vec<String> = steps.iter().map(|s| s.id.clone()).collect();
    ids.push(workflow_id.to_owned());
    vec![
        Write::DeleteIn {
            table: "component_config",
            column: "component_id",
            values: ids.clone(),
        },
        Write::DeleteIn {
            table: "component",
            column: "id",
            values: ids,
        },
        Write::Delete {
            table: "workflow_state",
            key: vec![("workflow_id", json!(workflow_id))],
        },
    ]
}

/// `WorkflowStateProvider.ScheduledStep`.
#[derive(Debug, Clone)]
pub struct Scheduled {
    pub workflow_id: String,
    pub step_id: String,
    pub resource_id: String,
    pub execution_id: String,
    pub scheduled_at: i64,
}

async fn state(key: &[(&str, Value)]) -> Result<Vec<Scheduled>, String> {
    let rows = store::backend().select("workflow_state", key).await?;
    Ok(rows
        .iter()
        .map(|r| Scheduled {
            workflow_id: r.str("workflow_id").to_owned(),
            step_id: r.str("scheduled_step_id").to_owned(),
            resource_id: r.str("resource_id").to_owned(),
            execution_id: r.str("execution_id").to_owned(),
            scheduled_at: r.value("scheduled_step_timestamp").as_i64().unwrap_or(0),
        })
        .collect())
}

pub async fn by_resource(resource_id: &str) -> Result<Vec<Scheduled>, String> {
    state(&[("resource_id", json!(resource_id))]).await
}

pub async fn by_workflow(workflow_id: &str) -> Result<Vec<Scheduled>, String> {
    state(&[("workflow_id", json!(workflow_id))]).await
}

pub async fn by_execution(execution_id: &str) -> Result<Option<Scheduled>, String> {
    Ok(state(&[("execution_id", json!(execution_id))])
        .await?
        .into_iter()
        .next())
}

/// `scheduleStep`: the execution's row, created or moved to `step` at `timestamp`.
pub async fn schedule_writes(
    workflow_id: &str,
    step_id: &str,
    resource_id: &str,
    execution_id: &str,
    timestamp: i64,
) -> Result<Write, String> {
    Ok(if by_execution(execution_id).await?.is_some() {
        Write::Update {
            table: "workflow_state",
            key: vec![("execution_id", json!(execution_id))],
            set: vec![
                ("scheduled_step_id", json!(step_id)),
                ("scheduled_step_timestamp", json!(timestamp)),
            ],
        }
    } else {
        Write::Insert {
            table: "workflow_state",
            values: vec![
                ("execution_id", json!(execution_id)),
                ("resource_id", json!(resource_id)),
                ("workflow_id", json!(workflow_id)),
                ("resource_type", Value::Null),
                ("scheduled_step_id", json!(step_id)),
                ("scheduled_step_timestamp", json!(timestamp)),
            ],
        }
    })
}

pub fn remove_execution(execution_id: &str) -> Write {
    Write::Delete {
        table: "workflow_state",
        key: vec![("execution_id", json!(execution_id))],
    }
}

pub fn remove_by_workflow_and_resource(workflow_id: &str, resource_id: &str) -> Write {
    Write::Delete {
        table: "workflow_state",
        key: vec![
            ("workflow_id", json!(workflow_id)),
            ("resource_id", json!(resource_id)),
        ],
    }
}

/// `removeByResource` (`UserRemovedEvent`): the state rows of a removed user.
pub fn remove_by_resource(resource_id: &str) -> Write {
    Write::Delete {
        table: "workflow_state",
        key: vec![("resource_id", json!(resource_id))],
    }
}
