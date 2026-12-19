//! `FlowUtil` (keycloak-tests-utils-shared 26.5.3, `org.keycloak.testsuite.util.FlowUtil`) over a realm's flow rows,
//! for the old suite's run-on-server lambdas. One [`FlowUtil`] is one run-on-server session: it
//! reads the realm's flows and executions once, stages the writes the Java helper's model calls make, and commits
//! them together. A [`Cursor`] is one Java `FlowUtil` instance: its `currentFlow`, `maxPriority` and the execution list
//! `getExecutions()` caches; a sub-flow initializer gets a fresh one, as `newFlowUtil` does.
//!
//! [`Node`] writes a builder chain as data: `addAuthenticatorExecution` ([`Node::Exec`]) and `addSubFlowExecution`
//! ([`Node::Sub`]) with their initializers' content, applied in order by [`FlowUtil::build`].

use serde_json::{Value as Json, json};

use crate::providers::lambdas::Stop;
use crate::realm::Realm;
use crate::store::{self, Write};

/// `AuthenticationExecutionModel.Requirement` ordinals.
pub(super) const REQUIRED: i64 = 0;
pub(super) const CONDITIONAL: i64 = 1;
pub(super) const ALTERNATIVE: i64 = 2;
pub(super) const DISABLED: i64 = 3;

/// `AuthenticationFlow.BASIC_FLOW` / `FORM_FLOW`.
pub(super) const BASIC_FLOW: &str = "basic-flow";
pub(super) const FORM_FLOW: &str = "form-flow";

/// The realm columns of `defineAsBrowserFlow`, `defineAsDirectGrantFlow`, `defineAsResetCredentialsFlow`,
/// `defineAsRegistrationFlow`.
pub(super) const BROWSER_BINDING: &str = "browser_flow";
pub(super) const DIRECT_GRANT_BINDING: &str = "direct_grant_flow";
pub(super) const RESET_CREDENTIALS_BINDING: &str = "reset_credentials_flow";
pub(super) const REGISTRATION_BINDING: &str = "registration_flow";

/// `FlowUtil.FlowUtilException`, a test class: a server failure here (its serialized form is not kept).
pub(super) fn flow_util_exception(message: &str) -> Stop {
    Stop::Server(format!(
        "org.keycloak.testsuite.util.FlowUtil$FlowUtilException: {message}"
    ))
}

/// One stored execution.
#[derive(Debug, Clone)]
pub(super) struct Execution {
    pub(super) id: String,
    pub(super) parent: String,
    pub(super) priority: i64,
    pub(super) authenticator_flow: bool,
    pub(super) flow_id: Option<String>,
    pub(super) config: Option<String>,
}

/// One Java `FlowUtil` instance.
#[derive(Debug, Clone)]
pub(super) struct Cursor {
    /// `currentFlow.getId()`.
    pub(super) flow: String,
    /// `maxPriority`.
    pub(super) max: i64,
    /// `getExecutions()`'s cached list, read once.
    executions: Option<Vec<String>>,
}

impl Cursor {
    pub(super) fn at(flow: &str) -> Cursor {
        Cursor {
            flow: flow.to_owned(),
            max: 0,
            executions: None,
        }
    }
}

/// An `addAuthenticatorExecution` / `addSubFlowExecution` call of a builder chain.
#[derive(Debug, Clone)]
pub(super) enum Node {
    /// `addAuthenticatorExecution(requirement, providerId[, priority][, configInitializer])`; `config` is the map the
    /// initializer leaves (`Some(vec![])` for `config -> {}`).
    Exec {
        requirement: i64,
        authenticator: String,
        priority: Option<i64>,
        config: Option<Vec<(String, String)>>,
    },
    /// `addSubFlowExecution([alias, providerId,] requirement, initializer)`: no alias is `"sf" + rand.nextInt()` of a
    /// `basic-flow`.
    Sub {
        alias: Option<String>,
        provider: &'static str,
        requirement: i64,
        children: Vec<Node>,
    },
}

/// `addAuthenticatorExecution(requirement, providerId)`.
pub(super) fn exec(requirement: i64, authenticator: &str) -> Node {
    Node::Exec {
        requirement,
        authenticator: authenticator.to_owned(),
        priority: None,
        config: None,
    }
}

/// `addAuthenticatorExecution(requirement, providerId, config -> ...)`.
pub(super) fn exec_cfg(requirement: i64, authenticator: &str, config: &[(&str, &str)]) -> Node {
    exec_map(
        requirement,
        authenticator,
        config
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    )
}

/// `addAuthenticatorExecution(requirement, providerId, config -> config.setConfig(map))`.
pub(super) fn exec_map(
    requirement: i64,
    authenticator: &str,
    config: Vec<(String, String)>,
) -> Node {
    Node::Exec {
        requirement,
        authenticator: authenticator.to_owned(),
        priority: None,
        config: Some(config),
    }
}

/// `addSubFlowExecution(requirement, initializer)`.
pub(super) fn sub(requirement: i64, children: Vec<Node>) -> Node {
    Node::Sub {
        alias: None,
        provider: BASIC_FLOW,
        requirement,
        children,
    }
}

/// `addSubFlowExecution(alias, providerId, requirement, initializer)`.
pub(super) fn named_sub(
    alias: &str,
    provider: &'static str,
    requirement: i64,
    children: Vec<Node>,
) -> Node {
    Node::Sub {
        alias: Some(alias.to_owned()),
        provider,
        requirement,
        children,
    }
}

/// The realm's flows and executions as one run-on-server session sees them, and the writes it made.
pub(super) struct FlowUtil {
    realm_id: String,
    flows: Vec<(String, Option<String>)>,
    executions: Vec<Execution>,
    configs: Vec<(String, Option<String>)>,
    writes: Vec<Write>,
}

impl FlowUtil {
    pub(super) async fn load(realm: &Realm) -> Result<FlowUtil, Stop> {
        let backend = store::backend();
        let flows = backend
            .select("authentication_flow", &[("realm_id", json!(realm.id))])
            .await?
            .iter()
            .map(|r| (r.str("id").to_owned(), r.opt("alias").map(str::to_owned)))
            .collect();
        let executions = backend
            .select("authentication_execution", &[("realm_id", json!(realm.id))])
            .await?
            .iter()
            .map(|r| Execution {
                id: r.str("id").to_owned(),
                parent: r.str("flow_id").to_owned(),
                priority: r.get("priority").as_i64().unwrap_or(0),
                authenticator_flow: r.get("authenticator_flow").as_bool().unwrap_or(false),
                flow_id: r.opt("auth_flow_id").map(str::to_owned),
                config: r.opt("auth_config").map(str::to_owned),
            })
            .collect();
        let configs = backend
            .select("authenticator_config", &[("realm_id", json!(realm.id))])
            .await?
            .iter()
            .map(|r| (r.str("id").to_owned(), r.opt("alias").map(str::to_owned)))
            .collect();
        Ok(FlowUtil {
            realm_id: realm.id.clone(),
            flows,
            executions,
            configs,
            writes: Vec::new(),
        })
    }

    /// `realm.getFlowByAlias(alias)`'s id.
    pub(super) fn flow_by_alias(&self, alias: &str) -> Option<String> {
        self.flows
            .iter()
            .find(|(_, a)| a.as_deref() == Some(alias))
            .map(|(id, _)| id.clone())
    }

    /// `realm.getAuthenticationFlowById(id).getAlias()`.
    pub(super) fn flow_alias(&self, id: &str) -> Option<String> {
        self.flows
            .iter()
            .find(|(i, _)| i == id)
            .and_then(|(_, a)| a.clone())
    }

    /// `realm.getAuthenticatorConfigByAlias(alias)`'s id.
    pub(super) fn config_by_alias(&self, alias: &str) -> Option<String> {
        self.configs
            .iter()
            .find(|(_, a)| a.as_deref() == Some(alias))
            .map(|(id, _)| id.clone())
    }

    /// `selectFlow(alias)`: the flow's id.
    pub(super) fn select_flow(&self, alias: &str) -> Result<String, Stop> {
        self.flow_by_alias(alias).ok_or_else(|| {
            flow_util_exception(&format!("Can't select flow: {alias} does not exist"))
        })
    }

    /// `inFlow(alias, ...)`: the flow's id.
    pub(super) fn in_flow(&self, alias: &str) -> Result<String, Stop> {
        self.flow_by_alias(alias)
            .ok_or_else(|| flow_util_exception(&format!("Can't find flow by alias: {alias}")))
    }

    /// `inForms(...)`: the flow `<alias> forms`.
    pub(super) fn in_forms(&self, alias: &str) -> Result<String, Stop> {
        self.in_flow(&format!("{alias} forms"))
    }

    /// `realm.getAuthenticationExecutionsStream(flowId)`: by priority.
    pub(super) fn executions(&self, flow_id: &str) -> Vec<Execution> {
        let mut out: Vec<Execution> = self
            .executions
            .iter()
            .filter(|e| e.parent == flow_id)
            .cloned()
            .collect();
        out.sort_by_key(|e| e.priority);
        out
    }

    /// `clearAuthenticationFlow(flowId)`: each execution's sub-flow cleared and removed, its config removed, then the
    /// execution.
    pub(super) fn clear(&mut self, flow_id: &str) {
        for e in self.executions(flow_id) {
            if e.authenticator_flow
                && let Some(sub) = &e.flow_id
            {
                self.clear(sub);
                self.flows.retain(|(id, _)| id != sub);
                self.writes.push(Write::Delete {
                    table: "authentication_flow",
                    key: vec![("id", json!(sub))],
                });
            }
            if let Some(c) = &e.config {
                self.configs.retain(|(id, _)| id != c);
                self.writes.push(Write::Delete {
                    table: "authenticator_config_entry",
                    key: vec![("authenticator_id", json!(c))],
                });
                self.writes.push(Write::Delete {
                    table: "authenticator_config",
                    key: vec![("id", json!(c))],
                });
            }
            self.remove_execution(&e.id);
        }
    }

    /// `realm.removeAuthenticatorExecution(execution)`: the row only.
    pub(super) fn remove_execution(&mut self, id: &str) {
        self.executions.retain(|e| e.id != id);
        // The execution goes before the flows its parent clear removes: delete it first in the batch.
        let at = self
            .writes
            .iter()
            .position(|w| {
                matches!(
                    w,
                    Write::Delete {
                        table: "authentication_flow",
                        ..
                    }
                )
            })
            .unwrap_or(self.writes.len());
        self.writes.insert(
            at,
            Write::Delete {
                table: "authentication_execution",
                key: vec![("id", json!(id))],
            },
        );
    }

    /// `removeExecution(index)` of a `FlowUtil` instance: `getExecutions().remove(index)` (the list read once per
    /// instance), then the row.
    pub(super) fn remove_execution_at(
        &mut self,
        at: &mut Cursor,
        index: usize,
    ) -> Result<(), Stop> {
        if at.executions.is_none() {
            at.executions = Some(
                self.executions(&at.flow)
                    .into_iter()
                    .map(|e| e.id)
                    .collect(),
            );
        }
        let list = at.executions.as_mut().expect("read above");
        if index >= list.len() {
            return Err(
                crate::providers::run_on_server::Thrown::ListIndexOutOfBounds {
                    index,
                    length: list.len(),
                }
                .into(),
            );
        }
        let id = list.remove(index);
        self.remove_execution(&id);
        Ok(())
    }

    /// `realm.addAuthenticatorConfig(config)`: the config's id (`id` given or a new one).
    pub(super) fn add_config(
        &mut self,
        id: Option<String>,
        alias: &str,
        entries: &[(String, String)],
    ) -> String {
        let id = id.unwrap_or_else(crate::crypto::uuid_v4);
        self.writes.push(Write::Insert {
            table: "authenticator_config",
            values: vec![
                ("id", json!(id)),
                ("alias", json!(alias)),
                ("realm_id", json!(self.realm_id)),
            ],
        });
        for (name, value) in entries {
            self.writes.push(Write::Insert {
                table: "authenticator_config_entry",
                values: vec![
                    ("authenticator_id", json!(id)),
                    ("value", json!(value)),
                    ("name", json!(name)),
                ],
            });
        }
        self.configs.push((id.clone(), Some(alias.to_owned())));
        id
    }

    /// `realm.updateAuthenticatorConfig(config)` after `config.getConfig().put(name, value)`: the entry replaced.
    pub(super) fn put_config_entry(&mut self, config: &str, name: &str, value: &str) {
        self.writes.push(Write::Delete {
            table: "authenticator_config_entry",
            key: vec![("authenticator_id", json!(config)), ("name", json!(name))],
        });
        self.writes.push(Write::Insert {
            table: "authenticator_config_entry",
            values: vec![
                ("authenticator_id", json!(config)),
                ("value", json!(value)),
                ("name", json!(name)),
            ],
        });
    }

    /// `realm.addAuthenticationFlow(model)`: the new flow's id.
    pub(super) fn add_flow(
        &mut self,
        alias: &str,
        description: Option<&str>,
        provider: &str,
        top_level: bool,
        built_in: bool,
    ) -> String {
        let flow_id = crate::crypto::uuid_v4();
        self.writes.push(Write::Insert {
            table: "authentication_flow",
            values: vec![
                ("id", json!(flow_id)),
                ("alias", json!(alias)),
                ("description", description.map_or(Json::Null, |d| json!(d))),
                ("realm_id", json!(self.realm_id)),
                ("provider_id", json!(provider)),
                ("top_level", json!(top_level)),
                ("built_in", json!(built_in)),
            ],
        });
        self.flows.push((flow_id.clone(), Some(alias.to_owned())));
        flow_id
    }

    /// `realm.addAuthenticatorExecution(model)`: the new execution's id.
    pub(super) fn add_raw_execution(
        &mut self,
        parent: &str,
        authenticator: Option<&str>,
        requirement: i64,
        priority: i64,
        flow_id: Option<&str>,
        config: Option<&str>,
    ) -> String {
        let id = crate::crypto::uuid_v4();
        self.writes.push(insert_execution(
            &id,
            &self.realm_id,
            parent,
            authenticator,
            requirement,
            priority,
            flow_id,
            config,
        ));
        self.executions.push(Execution {
            id: id.clone(),
            parent: parent.to_owned(),
            priority,
            authenticator_flow: flow_id.is_some(),
            flow_id: flow_id.map(str::to_owned),
            config: config.map(str::to_owned),
        });
        id
    }

    /// `addAuthenticatorExecution(requirement, providerId, configInitializer)` at `maxPriority + 10`: a config, when
    /// given, gets a random id and the alias `"cfg" + id.hashCode()`.
    pub(super) fn add_execution(
        &mut self,
        parent: &str,
        max_priority: &mut i64,
        requirement: i64,
        authenticator: &str,
        config: Option<Vec<(String, String)>>,
    ) {
        let priority = *max_priority + 10;
        self.add_execution_at(
            parent,
            max_priority,
            requirement,
            authenticator,
            priority,
            config,
        );
    }

    /// `addAuthenticatorExecution(requirement, providerId, priority, configInitializer)`: `maxPriority` becomes the
    /// larger of it and `priority`.
    pub(super) fn add_execution_at(
        &mut self,
        parent: &str,
        max_priority: &mut i64,
        requirement: i64,
        authenticator: &str,
        priority: i64,
        config: Option<Vec<(String, String)>>,
    ) {
        *max_priority = (*max_priority).max(priority);
        let config_id = config.map(|entries| {
            let id = crate::crypto::uuid_v4();
            let alias = format!("cfg{}", java_hash_code(&id));
            self.add_config(Some(id), &alias, &entries)
        });
        self.add_raw_execution(
            parent,
            Some(authenticator),
            requirement,
            priority,
            None,
            config_id.as_deref(),
        );
    }

    /// `addSubFlowExecution(alias, "basic-flow", requirement, maxPriority + 10, ...)`: a non-top-level flow and its
    /// execution; the new flow's id.
    pub(super) fn add_sub_flow(
        &mut self,
        parent: &str,
        max_priority: &mut i64,
        alias: &str,
        requirement: i64,
    ) -> String {
        self.add_sub_flow_of(parent, max_priority, alias, BASIC_FLOW, requirement)
    }

    /// `addSubFlowExecution(alias, providerId, requirement, maxPriority + 10, ...)`. A `form-flow`'s execution names
    /// `registration-page-form` (KEYCLOAK-14161).
    pub(super) fn add_sub_flow_of(
        &mut self,
        parent: &str,
        max_priority: &mut i64,
        alias: &str,
        provider: &str,
        requirement: i64,
    ) -> String {
        let priority = *max_priority + 10;
        *max_priority = (*max_priority).max(priority);
        let flow_id = self.add_flow(alias, None, provider, false, false);
        let authenticator = (provider == FORM_FLOW).then_some("registration-page-form");
        self.add_raw_execution(
            parent,
            authenticator,
            requirement,
            priority,
            Some(&flow_id),
            None,
        );
        flow_id
    }

    /// A builder chain on a `FlowUtil` instance: each node added in order, a sub-flow's content by its own instance.
    pub(super) fn build(&mut self, at: &mut Cursor, nodes: &[Node]) {
        for n in nodes {
            match n {
                Node::Exec {
                    requirement,
                    authenticator,
                    priority,
                    config,
                } => {
                    let priority = priority.unwrap_or(at.max + 10);
                    self.add_execution_at(
                        &at.flow,
                        &mut at.max,
                        *requirement,
                        authenticator,
                        priority,
                        config.clone(),
                    );
                }
                Node::Sub {
                    alias,
                    provider,
                    requirement,
                    children,
                } => {
                    let alias = alias.clone().unwrap_or_else(random_sub_flow_alias);
                    let flow =
                        self.add_sub_flow_of(&at.flow, &mut at.max, &alias, provider, *requirement);
                    let mut inner = Cursor::at(&flow);
                    self.build(&mut inner, children);
                }
            }
        }
    }

    /// `defineAs…Flow()`: the realm's binding `column` set to the flow.
    pub(super) fn define_as(&mut self, column: &'static str, flow_id: &str) {
        self.writes.push(Write::Update {
            table: "realm",
            key: vec![("id", json!(self.realm_id))],
            set: vec![(column, json!(flow_id))],
        });
    }

    /// `defineAsBrowserFlow()`.
    pub(super) fn define_as_browser_flow(&mut self, flow_id: &str) {
        self.define_as(BROWSER_BINDING, flow_id);
    }

    /// Writes staged outside the flow model (a client, an identity provider), committed with the rest.
    pub(super) fn push(&mut self, write: Write) {
        self.writes.push(write);
    }

    /// The run-on-server session's commit.
    pub(super) async fn commit(self, realm: &Realm) -> Result<(), Stop> {
        if !self.writes.is_empty() {
            store::backend().execute(&self.writes).await?;
        }
        crate::realm::reload_realms(&[&realm.id]).await?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_execution(
    id: &str,
    realm_id: &str,
    parent: &str,
    authenticator: Option<&str>,
    requirement: i64,
    priority: i64,
    flow_id: Option<&str>,
    config: Option<&str>,
) -> Write {
    Write::Insert {
        table: "authentication_execution",
        values: vec![
            ("id", json!(id)),
            ("alias", Json::Null),
            (
                "authenticator",
                authenticator.map_or(Json::Null, |a| json!(a)),
            ),
            ("realm_id", json!(realm_id)),
            ("flow_id", json!(parent)),
            ("requirement", json!(requirement)),
            ("priority", json!(priority)),
            ("authenticator_flow", json!(flow_id.is_some())),
            ("auth_flow_id", flow_id.map_or(Json::Null, |f| json!(f))),
            ("auth_config", config.map_or(Json::Null, |c| json!(c))),
        ],
    }
}

/// `"sf" + new Random(System.currentTimeMillis()).nextInt()`: any `int`.
pub(super) fn random_sub_flow_alias() -> String {
    let b = crate::crypto::random_bytes(4);
    format!("sf{}", i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// `String.hashCode()` over UTF-16 code units.
pub(super) fn java_hash_code(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_string_hash_code() {
        assert_eq!(java_hash_code(""), 0);
        // 99 * 31^2 + 102 * 31 + 103.
        assert_eq!(java_hash_code("cfg"), 98_404);
        // "Aa" and "BB" collide in Java.
        assert_eq!(java_hash_code("Aa"), java_hash_code("BB"));
    }
}
