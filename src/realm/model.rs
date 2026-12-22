//! The parts of a realm the token endpoint reads: clients, client scopes with their protocol mappers, roles, required
//! action providers and the direct grant flow, built from the stored rows as Keycloak's realm cache sees them.

use std::collections::{HashMap, HashSet};

use super::Tables;

#[derive(Debug, Clone, PartialEq)]
pub struct ProtocolMapper {
    pub id: String,
    pub name: String,
    pub protocol: String,
    /// The mapper's provider id (`protocol_mapper_name`), for example `oidc-usermodel-attribute-mapper`.
    pub mapper: String,
    pub config: HashMap<String, String>,
}

impl ProtocolMapper {
    pub fn config(&self, key: &str) -> Option<&str> {
        self.config.get(key).map(String::as_str)
    }

    /// The include flags (`access.token.claim`, ...) count only as the exact string `true`.
    pub fn flag(&self, key: &str) -> bool {
        self.config(key) == Some("true")
    }
}

/// A stored component of the realm (`ComponentModel`, `COMPONENT` and its `COMPONENT_CONFIG` rows): what the admin
/// component endpoints and the user storage lookups read without a round trip.
#[derive(Debug, Clone, PartialEq)]
pub struct Component {
    pub id: String,
    pub name: Option<String>,
    pub provider_id: Option<String>,
    pub provider_type: Option<String>,
    pub parent_id: Option<String>,
    pub sub_type: Option<String>,
    /// Values in stored order, per name in the order its first row came (a null value reads as empty).
    pub config: super::keys::Config,
    /// The values of `config` whose `COMPONENT_CONFIG.VALUE` is NULL, as (name, index into that name's values): a
    /// `MultivaluedHashMap` built in code can hold a null, which the admin representation lists as `[null]`.
    pub nulls: Vec<(String, usize)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Role {
    pub id: String,
    pub name: String,
    /// The owning client's internal id for a client role.
    pub client: Option<String>,
    /// Child role ids, in stored order.
    pub composites: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Client {
    pub id: String,
    pub client_id: String,
    pub enabled: bool,
    pub public_client: bool,
    pub bearer_only: bool,
    pub secret: Option<String>,
    pub protocol: Option<String>,
    pub full_scope_allowed: bool,
    pub consent_required: bool,
    pub direct_access_grants_enabled: bool,
    pub service_accounts_enabled: bool,
    pub client_authenticator_type: Option<String>,
    pub surrogate_auth_required: bool,
    pub not_before: i64,
    pub attributes: HashMap<String, String>,
    pub web_origins: Vec<String>,
    pub redirect_uris: Vec<String>,
    /// (scope id, default?) in stored order.
    pub scopes: Vec<(String, bool)>,
    pub mappers: Vec<ProtocolMapper>,
    /// Role ids of the client's scope mappings.
    pub scope_mappings: Vec<String>,
    /// The `CLIENT` row by column name (what the admin representation reads).
    pub columns: HashMap<String, serde_json::Value>,
    /// `getAuthenticationFlowBindingOverrides`: (binding, flow id) in stored order.
    pub flow_bindings: Vec<(String, String)>,
}

impl Client {
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    pub fn attribute_true(&self, name: &str) -> bool {
        self.attribute(name) == Some("true")
    }
}

#[derive(Debug, Clone)]
pub struct RequiredActionProvider {
    pub alias: String,
    pub provider_id: String,
    pub enabled: bool,
    pub priority: i64,
    /// `defaultAction`: added to every new user.
    pub default_action: bool,
}

/// An execution of the realm's direct grant flow.
#[derive(Debug, Clone)]
pub struct Execution {
    pub id: String,
    pub authenticator: Option<String>,
    /// `AuthenticationExecutionModel.Requirement` ordinal: 0 REQUIRED, 1 CONDITIONAL, 2 ALTERNATIVE, 3 DISABLED.
    pub requirement: i64,
    pub priority: i64,
    /// The sub-flow's executions, ordered by priority.
    pub children: Vec<Execution>,
    /// `AuthenticationExecutionModel.getFlowId`: the id of the sub-flow the execution stands for.
    pub flow_id: Option<String>,
}

/// Mappers per owner id (client or client scope), in stored order, for the clients and client scopes `owners` only:
/// each owner's rows are read through `rows_where` (an index on the live tables), never the whole table.
pub fn protocol_mappers(
    tables: &Tables,
    owners: &HashSet<&str>,
) -> HashMap<String, Vec<ProtocolMapper>> {
    let mut out: HashMap<String, Vec<ProtocolMapper>> = HashMap::new();
    for owner in owners {
        // A mapper belongs to its client scope when it names one, else to its client.
        let by_scope = tables.rows_where("protocol_mapper", "client_scope_id", owner);
        let by_client: Vec<super::Row> = tables
            .rows_where("protocol_mapper", "client_id", owner)
            .into_iter()
            .filter(|m| m.opt("client_scope_id").is_none())
            .collect();
        let rows: Vec<super::Row> = if by_scope.is_empty() || by_client.is_empty() {
            by_scope.into_iter().chain(by_client).collect()
        } else {
            // Both kinds for one owner id: keep the stored order across them.
            tables
                .rows("protocol_mapper")
                .into_iter()
                .filter(|m| m.opt("client_scope_id").or(m.opt("client_id")) == Some(owner))
                .collect()
        };
        if rows.is_empty() {
            continue;
        }
        let mappers = rows
            .iter()
            .map(|m| {
                let id = m.str("id");
                ProtocolMapper {
                    id: id.to_owned(),
                    name: m.str("name").to_owned(),
                    protocol: m.str("protocol").to_owned(),
                    mapper: m.str("protocol_mapper_name").to_owned(),
                    config: tables
                        .rows_where("protocol_mapper_config", "protocol_mapper_id", id)
                        .iter()
                        .map(|c| (c.str("name").to_owned(), c.str("value").to_owned()))
                        .collect(),
                }
            })
            .collect();
        out.insert((*owner).to_owned(), mappers);
    }
    out
}

/// A realm's roles by id: a persistent map, so a role write patches one entry of a model shared with the realm's
/// previous build instead of rebuilding or copying all of them.
pub type Roles = imbl::HashMap<String, Role>;

/// The realm's roles and its clients' roles, each with its composites' child ids in stored order.
pub fn roles(tables: &Tables, realm_id: &str, client_ids: &[String]) -> Roles {
    let mut rows = tables.rows_where("keycloak_role", "realm_id", realm_id);
    for c in client_ids {
        rows.extend(
            tables
                .rows_where("keycloak_role", "client", c)
                .into_iter()
                .filter(|r| r.opt("realm_id") != Some(realm_id)),
        );
    }
    rows.iter()
        .map(|r| {
            let role = role(tables, r);
            (role.id.clone(), role)
        })
        .collect()
}

/// The role of the `KEYCLOAK_ROLE` row `r`, with its composites' child ids in stored order.
pub fn role(tables: &Tables, r: &super::Row) -> Role {
    let client = if r.get("client_role").as_bool() == Some(true) {
        r.opt("client").map(str::to_owned)
    } else {
        None
    };
    let id = r.str("id");
    Role {
        id: id.to_owned(),
        name: r.str("name").to_owned(),
        client,
        composites: tables
            .rows_where("composite_role", "composite", id)
            .iter()
            .map(|c| c.str("child_role").to_owned())
            .collect(),
    }
}

/// The clients of `rows` (the realm's `CLIENT` rows, in stored order) with their side tables.
pub fn clients(
    tables: &Tables,
    rows: &[super::Row],
    mappers: &mut HashMap<String, Vec<ProtocolMapper>>,
) -> Vec<Client> {
    let of = |table: &str, id: &str| tables.rows_where(table, "client_id", id);
    let values = |table: &str, id: &str| -> Vec<String> {
        of(table, id)
            .iter()
            .map(|o| o.str("value").to_owned())
            .collect()
    };
    let columns = tables
        .table("client")
        .map(|t| t.columns.clone())
        .unwrap_or_default();
    let b = |r: &super::Row, c: &str| r.get(c).as_bool().unwrap_or(false);
    rows.iter()
        .map(|c| {
            let id = c.str("id").to_owned();
            Client {
                client_id: c.str("client_id").to_owned(),
                enabled: b(c, "enabled"),
                public_client: b(c, "public_client"),
                bearer_only: b(c, "bearer_only"),
                secret: c.opt("secret").map(str::to_owned),
                protocol: c.opt("protocol").map(str::to_owned),
                full_scope_allowed: b(c, "full_scope_allowed"),
                consent_required: b(c, "consent_required"),
                direct_access_grants_enabled: b(c, "direct_access_grants_enabled"),
                service_accounts_enabled: b(c, "service_accounts_enabled"),
                client_authenticator_type: c.opt("client_authenticator_type").map(str::to_owned),
                surrogate_auth_required: b(c, "surrogate_auth_required"),
                not_before: c.get("not_before").as_i64().unwrap_or(0),
                attributes: of("client_attributes", &id)
                    .iter()
                    .map(|a| (a.str("name").to_owned(), a.str("value").to_owned()))
                    .collect(),
                web_origins: values("web_origins", &id),
                redirect_uris: values("redirect_uris", &id),
                scopes: of("client_scope_client", &id)
                    .iter()
                    .map(|s| {
                        (
                            s.str("scope_id").to_owned(),
                            s.get("default_scope").as_bool().unwrap_or(false),
                        )
                    })
                    .collect(),
                mappers: mappers.remove(&id).unwrap_or_default(),
                scope_mappings: of("scope_mapping", &id)
                    .iter()
                    .map(|s| s.str("role_id").to_owned())
                    .collect(),
                columns: columns
                    .iter()
                    .map(|name| (name.clone(), c.value(name).clone()))
                    .collect(),
                flow_bindings: of("client_auth_flow_bindings", &id)
                    .iter()
                    .map(|s| {
                        (
                            s.str("binding_name").to_owned(),
                            s.str("flow_id").to_owned(),
                        )
                    })
                    .collect(),
                id,
            }
        })
        .collect()
}

pub fn required_actions(tables: &Tables, realm_id: &str) -> Vec<RequiredActionProvider> {
    let mut out: Vec<RequiredActionProvider> = tables
        .rows_where("required_action_provider", "realm_id", realm_id)
        .iter()
        .map(|r| RequiredActionProvider {
            alias: r.str("alias").to_owned(),
            provider_id: r.str("provider_id").to_owned(),
            enabled: r.get("enabled").as_bool().unwrap_or(false),
            priority: r.get("priority").as_i64().unwrap_or(0),
            default_action: r.get("default_action").as_bool().unwrap_or(false),
        })
        .collect();
    // `RequiredActionProviderModel.RequiredActionComparator`: priority, then name (alias here; names are unique per
    // realm in practice).
    out.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.alias.cmp(&b.alias))
    });
    out
}

/// The executions of the flow `flow_id`, ordered by priority, sub-flows expanded.
pub fn flow(tables: &Tables, flow_id: &str) -> Vec<Execution> {
    let mut out: Vec<Execution> = tables
        .rows_where("authentication_execution", "flow_id", flow_id)
        .iter()
        .map(|e| Execution {
            id: e.str("id").to_owned(),
            authenticator: e.opt("authenticator").map(str::to_owned),
            requirement: e.get("requirement").as_i64().unwrap_or(0),
            priority: e.get("priority").as_i64().unwrap_or(0),
            children: e
                .opt("auth_flow_id")
                .filter(|_| e.get("authenticator_flow").as_bool() == Some(true))
                .map(|sub| flow(tables, sub))
                .unwrap_or_default(),
            flow_id: e
                .opt("auth_flow_id")
                .filter(|_| e.get("authenticator_flow").as_bool() == Some(true))
                .map(str::to_owned),
        })
        .collect();
    sort_executions(&mut out);
    out
}

/// `getAuthenticationExecutionsStream`: a flow's executions as stored, stably sorted by
/// `AuthenticationExecutionModel.ExecutionComparator` (`o1.priority - o2.priority`, an `int` subtraction), so equal
/// priorities keep the stored order. The admin API's `PUT .../executions` without a priority stores 0, so ties are
/// ordinary.
pub fn sort_executions(executions: &mut [Execution]) {
    executions.sort_by(|a, b| (a.priority as i32).wrapping_sub(b.priority as i32).cmp(&0));
}

/// The flow bound as the realm's `clientAuthenticationFlow`, as `AuthenticationProcessor.createFlowExecution` and
/// `ClientAuthenticationFlow.findExecutionsToRun` read it.
#[derive(Debug, Clone)]
pub struct ClientAuthFlow {
    /// `AuthenticationFlowModel.getProviderId()`: `client-flow` for a client flow.
    pub provider_id: Option<String>,
    /// The flow's executions by priority (`ExecutionComparator`), sub-flows not expanded (none of them runs).
    pub executions: Vec<Execution>,
}

impl ClientAuthFlow {
    /// The stored flow `flow_id` and its executions; `None` when no such flow is stored.
    pub fn load(tables: &Tables, flow_id: &str) -> Option<ClientAuthFlow> {
        let rows = tables.rows_where("authentication_flow", "id", flow_id);
        let flow = rows.first()?;
        // `getAuthenticationExecutionsStream` (`model::sort_executions`): stored order, stably sorted by priority.
        let mut executions: Vec<Execution> = tables
            .rows_where("authentication_execution", "flow_id", flow_id)
            .iter()
            .map(|e| Execution {
                id: e.str("id").to_owned(),
                authenticator: e.opt("authenticator").map(str::to_owned),
                requirement: e.get("requirement").as_i64().unwrap_or(0),
                priority: e.get("priority").as_i64().unwrap_or(0),
                children: Vec::new(),
                flow_id: e
                    .opt("auth_flow_id")
                    .filter(|_| e.get("authenticator_flow").as_bool() == Some(true))
                    .map(str::to_owned),
            })
            .collect();
        sort_executions(&mut executions);
        Some(ClientAuthFlow {
            provider_id: flow.opt("provider_id").map(str::to_owned),
            executions,
        })
    }
}

/// A role as `ModelToRepresentation.toBriefRepresentation(RoleModel)` needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct RoleBrief {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub composite: bool,
    pub client_role: bool,
    pub container_id: String,
}

/// What the realm representation reads besides the `REALM` row: the side tables, each in stored order.
#[derive(Debug, Clone, Default)]
pub struct RealmRows {
    /// `REALM_ATTRIBUTE` (name, value) in physical order; `setAttribute(name, null)` stores a null value.
    pub attributes: Vec<(String, Option<String>)>,
    pub events_listeners: Vec<String>,
    pub enabled_event_types: Vec<String>,
    pub required_credentials: Vec<String>,
    pub supported_locales: Vec<String>,
    pub smtp: Vec<(String, Option<String>)>,
    /// Paths of the default groups, in stored order.
    pub default_groups: Vec<String>,
    /// Authentication flow aliases by id.
    pub flow_aliases: HashMap<String, String>,
    pub default_role: Option<RoleBrief>,
}

fn group_path(tables: &Tables, id: &str) -> Option<String> {
    let mut names = Vec::new();
    let mut next = Some(id.to_owned());
    while let Some(gid) = next.take() {
        let g = tables
            .rows_where("keycloak_group", "id", &gid)
            .into_iter()
            .next()?;
        names.push(g.str("name").to_owned());
        next = g
            .opt("parent_group")
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned);
        if names.len() > 100 {
            break;
        }
    }
    names.reverse();
    Some(crate::admin::groups::build_path(&names))
}

pub fn realm_rows(tables: &Tables, realm_id: &str, default_role: Option<&str>) -> RealmRows {
    let mine = |table: &str| tables.rows_where(table, "realm_id", realm_id);
    let values = |table: &str| -> Vec<String> {
        mine(table)
            .iter()
            .map(|r| r.str("value").to_owned())
            .collect()
    };
    RealmRows {
        attributes: mine("realm_attribute")
            .iter()
            .map(|a| (a.str("name").to_owned(), a.opt("value").map(str::to_owned)))
            .collect(),
        events_listeners: values("realm_events_listeners"),
        enabled_event_types: values("realm_enabled_event_types"),
        supported_locales: values("realm_supported_locales"),
        required_credentials: mine("realm_required_credential")
            .iter()
            .map(|r| r.str("type").to_owned())
            .collect(),
        smtp: mine("realm_smtp_config")
            .iter()
            .map(|r| (r.str("name").to_owned(), r.opt("value").map(str::to_owned)))
            .collect(),
        default_groups: mine("realm_default_groups")
            .iter()
            .filter_map(|r| group_path(tables, r.str("group_id")))
            .collect(),
        flow_aliases: mine("authentication_flow")
            .iter()
            .map(|f| (f.str("id").to_owned(), f.str("alias").to_owned()))
            .collect(),
        default_role: default_role.and_then(|id| default_role_brief(tables, id)),
    }
}

/// The realm's default role `id` as the realm representation shows it.
pub fn default_role_brief(tables: &Tables, id: &str) -> Option<RoleBrief> {
    tables
        .rows_where("keycloak_role", "id", id)
        .into_iter()
        .next()
        .map(|r| {
            let client_role = r.get("client_role").as_bool() == Some(true);
            RoleBrief {
                id: id.to_owned(),
                name: r.str("name").to_owned(),
                description: r.opt("description").map(str::to_owned),
                composite: !tables
                    .rows_where("composite_role", "composite", id)
                    .is_empty(),
                client_role,
                container_id: if client_role {
                    r.str("client").to_owned()
                } else {
                    r.str("realm_id").to_owned()
                },
            }
        })
}
