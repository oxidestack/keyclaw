//! Fine-grained admin permissions v2 evaluation: what `FineGrainedAdminPermissionEvaluator.hasPermission` computes
//! through `FGAPPolicyEvaluator` (`DefaultPolicyEvaluator` without scope policies, with the resource type's policies
//! and, for a user, the policies of the user's groups and their parents), the permission and identity policy providers
//! (`AbstractPermissionProvider`, `UserPolicyProvider`, `RolePolicyProvider`, `GroupPolicyProvider`,
//! `ClientPolicyProvider`, `AggregatePolicyProvider`) and `DecisionPermissionCollector` with `FGAPEvaluation`'s scope
//! aliases; and the partial evaluation listings filter with (`PartialEvaluator`, the `PartialEvaluationPolicyProvider`
//! side of the identity providers, `JpaUserPartialEvaluationProvider`).
//!
//! Everything here is synchronous over a [`Snapshot`] of the realm's admin permissions resource server and groups, read
//! once per admin request. Policy types without an implementation here (`time`, `regex`, `client-scope`, `js`) never
//! grant: their evaluation has no effect, which `denyIfNoEffect` turns into a deny.

use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::authz::RowExt;
use crate::realm::{Realm, Tables};

/// `AdminPermissionsSchema` resource type names.
pub const USERS: &str = "Users";
pub const GROUPS: &str = "Groups";
pub const CLIENTS: &str = "Clients";
pub const ROLES: &str = "Roles";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Permit,
    Deny,
}

/// The `ResourceType.scopeAliases` of a resource type: `Users` maps `view`, `manage` and `impersonate` to the group
/// scopes that grant them for a group's members.
const USER_ALIASES: [(&str, &str); 3] = [
    ("view", "view-members"),
    ("manage", "manage-members"),
    ("impersonate", "impersonate-members"),
];

/// `AdminPermissionsSchema.getScopeAliases(resourceType, scope)`: the aliases of `scope`, or the scopes `scope` is an
/// alias of.
fn scope_aliases(resource_type: &str, scope: &str) -> Vec<&'static str> {
    if resource_type != USERS {
        return Vec::new();
    }
    if let Some((_, alias)) = USER_ALIASES.iter().find(|(s, _)| *s == scope) {
        return vec![alias];
    }
    USER_ALIASES
        .iter()
        .filter(|(_, a)| *a == scope)
        .map(|(s, _)| *s)
        .collect()
}

#[derive(Debug, Clone)]
pub struct Resource {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub kind: String,
    /// `Policy.getOwner()`: set for a user-managed permission and its associated policies.
    pub owner: Option<String>,
    /// `DecisionStrategy` ordinal: 0 affirmative, 1 unanimous, 2 consensus.
    pub strategy: i64,
    pub negative: bool,
    pub config: HashMap<String, String>,
    /// Resource ids, in stored order.
    pub resources: Vec<String>,
    /// Scope names.
    pub scopes: Vec<String>,
    /// Associated policy ids.
    pub associated: Vec<String>,
}

impl Policy {
    /// `Policy.getResourceType()`.
    pub fn resource_type(&self) -> Option<&str> {
        self.config.get("defaultResourceType").map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct Group {
    pub name: String,
    pub parent: Option<String>,
}

/// A realm's admin permissions resource server and the realm's groups.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// The resource server's (and its client's) id.
    pub server: String,
    /// `PolicyEnforcementMode` ordinal: 0 enforcing, 1 permissive, 2 disabled.
    pub enforcement: i64,
    pub strategy: i64,
    pub resources: Vec<Resource>,
    pub policies: Vec<Policy>,
    /// `resource_policy` rows (resource id, policy id) in stored order.
    pub links: Vec<(String, String)>,
    pub groups: HashMap<String, Group>,
    /// `Resource.getType()` of the typed resources, by resource id.
    pub resource_types: HashMap<String, String>,
    /// `Resource.getAttributes()` of the stored resources by resource id: each name with its values in stored order.
    pub resource_attributes: HashMap<String, Vec<(String, Vec<String>)>>,
    /// The resource server's scope ids by name.
    pub scope_ids: HashMap<String, String>,
    /// `Policy.getDescription()` by policy id, of the policies that have one.
    pub descriptions: HashMap<String, String>,
    /// The ids of the resources with `ownerManagedAccess`.
    pub owner_managed: HashSet<String>,
}

impl Snapshot {
    /// The snapshot of the resource server `server` from its rows (`stored::resource_server_rows`) and the realm's
    /// `keycloak_group` rows.
    pub fn from_tables(server: &str, tables: &Tables) -> Snapshot {
        let int = |v: &Value| v.as_i64().unwrap_or(0);
        let rs = tables
            .rows("resource_server")
            .into_iter()
            .find(|r| r.s("id") == server);
        let scope_names: HashMap<String, String> = tables
            .rows("resource_server_scope")
            .iter()
            .map(|r| (r.s("id").to_owned(), r.s("name").to_owned()))
            .collect();
        let scopes_of = |table: &str, key: &str, id: &str| -> Vec<String> {
            tables
                .rows(table)
                .iter()
                .filter(|r| r.s(key) == id)
                .filter_map(|r| scope_names.get(r.s("scope_id")).cloned())
                .collect()
        };
        let resources = tables
            .rows("resource_server_resource")
            .iter()
            .filter(|r| r.s("resource_server_id") == server)
            .map(|r| Resource {
                id: r.s("id").to_owned(),
                name: r.s("name").to_owned(),
                owner: r.s("owner").to_owned(),
                scopes: scopes_of("resource_scope", "resource_id", r.s("id")),
            })
            .collect();
        let policies = tables
            .rows("resource_server_policy")
            .iter()
            .filter(|r| r.s("resource_server_id") == server)
            .map(|r| {
                let id = r.s("id");
                Policy {
                    id: id.to_owned(),
                    name: r.s("name").to_owned(),
                    kind: r.s("type").to_owned(),
                    owner: r.o("owner").map(str::to_owned),
                    strategy: int(r.value("decision_strategy")),
                    negative: int(r.value("logic")) == 1,
                    config: tables
                        .rows("policy_config")
                        .iter()
                        .filter(|c| c.s("policy_id") == id)
                        .map(|c| (c.s("name").to_owned(), c.s("value").to_owned()))
                        .collect(),
                    resources: tables
                        .rows("resource_policy")
                        .iter()
                        .filter(|c| c.s("policy_id") == id)
                        .map(|c| c.s("resource_id").to_owned())
                        .collect(),
                    scopes: scopes_of("scope_policy", "policy_id", id),
                    associated: tables
                        .rows("associated_policy")
                        .iter()
                        .filter(|c| c.s("policy_id") == id)
                        .map(|c| c.s("associated_policy_id").to_owned())
                        .collect(),
                }
            })
            .collect();
        let resource_types = tables
            .rows("resource_server_resource")
            .iter()
            .filter(|r| r.s("resource_server_id") == server)
            .filter_map(|r| r.o("type").map(|t| (r.s("id").to_owned(), t.to_owned())))
            .collect();
        let links = tables
            .rows("resource_policy")
            .iter()
            .map(|r| (r.s("resource_id").to_owned(), r.s("policy_id").to_owned()))
            .collect();
        let mut resource_attributes: HashMap<String, Vec<(String, Vec<String>)>> = HashMap::new();
        for r in tables.rows("resource_attribute") {
            let entry = resource_attributes
                .entry(r.s("resource_id").to_owned())
                .or_default();
            match entry.iter_mut().find(|(n, _)| n == r.s("name")) {
                Some((_, values)) => values.push(r.s("value").to_owned()),
                None => entry.push((r.s("name").to_owned(), vec![r.s("value").to_owned()])),
            }
        }
        let groups = tables
            .rows("keycloak_group")
            .iter()
            .map(|r| {
                (
                    r.s("id").to_owned(),
                    Group {
                        name: r.s("name").to_owned(),
                        parent: r
                            .o("parent_group")
                            .filter(|p| !p.trim().is_empty())
                            .map(str::to_owned),
                    },
                )
            })
            .collect();
        let owner_managed = tables
            .rows("resource_server_resource")
            .iter()
            .filter(|r| r.s("resource_server_id") == server)
            .filter(|r| {
                let v = r.value("owner_managed_access");
                v.as_bool() == Some(true) || v.as_str() == Some("true") || v.as_i64() == Some(1)
            })
            .map(|r| r.s("id").to_owned())
            .collect();
        Snapshot {
            owner_managed,
            server: server.to_owned(),
            enforcement: rs
                .as_ref()
                .map_or(0, |r| int(r.value("policy_enforce_mode"))),
            strategy: rs.as_ref().map_or(1, |r| int(r.value("decision_strategy"))),
            resources,
            policies,
            links,
            groups,
            resource_types,
            resource_attributes,
            descriptions: tables
                .rows("resource_server_policy")
                .iter()
                .filter(|r| r.s("resource_server_id") == server)
                .filter_map(|r| {
                    r.o("description")
                        .map(|d| (r.s("id").to_owned(), d.to_owned()))
                })
                .collect(),
            scope_ids: tables
                .rows("resource_server_scope")
                .iter()
                .filter(|r| r.s("resource_server_id") == server)
                .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
                .collect(),
        }
    }

    pub fn policy(&self, id: &str) -> Option<&Policy> {
        self.policies.iter().find(|p| p.id == id)
    }

    /// `ResourceStore.findByName(server, name)`: the resource server's own resources.
    pub fn resource_by_name(&self, name: &str) -> Option<&Resource> {
        self.resources
            .iter()
            .find(|r| r.name == name && r.owner == self.server)
    }

    pub fn resource(&self, id: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.id == id)
    }

    /// `getResourceTypeResource`.
    pub fn type_resource(&self, resource_type: &str) -> Option<&Resource> {
        self.resource_by_name(resource_type)
    }

    /// `PolicyStore.findByResource`, less an owned `uma` policy on a resource its owner does not own.
    pub(crate) fn policies_of(&self, resource: &str) -> Vec<&Policy> {
        self.links
            .iter()
            .filter(|(r, _)| r == resource)
            .filter_map(|(_, p)| self.policy(p))
            .filter(|p| {
                p.kind != "uma"
                    || p.owner.as_ref().is_none_or(|owner| {
                        self.resource(resource).is_some_and(|r| r.owner == *owner)
                    })
            })
            .collect()
    }

    /// `PolicyStore.findByResourceType` as `DefaultPolicyEvaluator` reads it: the permissions of a resource type.
    pub(crate) fn policies_of_type<'s>(&'s self, ty: &str) -> impl Iterator<Item = &'s Policy> {
        self.policies.iter().filter(move |p| {
            p.owner.is_none() && p.resource_type() == Some(ty) && !p.associated.is_empty()
        })
    }

    /// `ResourceStore.findByType(server, type)`: the resource server's own typed resources.
    pub(crate) fn resources_of_type<'s>(&'s self, ty: &str) -> impl Iterator<Item = &'s Resource> {
        self.resources.iter().filter(move |r| {
            r.owner == self.server && self.resource_types.get(&r.id).is_some_and(|t| t == ty)
        })
    }

    /// `ModelToRepresentation.buildGroupPath`.
    pub fn group_path(&self, id: &str) -> Option<String> {
        let mut names = Vec::new();
        let mut next = Some(id.to_owned());
        while let Some(g) = next.take() {
            let group = self.groups.get(&g)?;
            names.push(group.name.clone());
            next = group.parent.clone();
            if names.len() > 100 {
                break;
            }
        }
        names.reverse();
        Some(format!("/{}", names.join("/")))
    }

    /// The group and its parents, the group first.
    fn lineage(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut next = Some(id.to_owned());
        while let Some(g) = next.take() {
            if out.contains(&g) {
                break;
            }
            next = self.groups.get(&g).and_then(|x| x.parent.clone());
            out.push(g);
        }
        out
    }
}

/// `new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date())` in UTC, the image's zone.
fn date_time() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    format_date_time(secs)
}

/// `new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date(secs * 1000))` in UTC, the image's zone.
pub fn format_date_time(secs: i64) -> String {
    let c = crate::crypto::civil(secs);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    )
}

/// The admin whose access is evaluated.
#[derive(Debug, Clone, Default)]
pub struct Subject {
    /// `Identity.getId()`: the admin user's id.
    pub id: String,
    /// The identity's roles (the token's, `KeycloakIdentity`): realm role names, client role names by client id.
    pub realm_roles: HashSet<String>,
    pub client_roles: HashMap<String, HashSet<String>>,
    /// Direct group memberships (ids).
    pub groups: Vec<String>,
    /// Ids of every role the user has (`UserModel.hasRole`: mappings, groups, composites).
    pub effective_roles: HashSet<String>,
    /// `kc.client.id`: the token's `azp`.
    pub client_id: Option<String>,
}

/// The request-derived context attributes of a script policy: `kc.client.network.ip_address`,
/// `kc.client.network.host`, `kc.client.user_agent`, and the attributes the evaluation request gave in its
/// `context.attributes` (`PolicyEvaluationService.createEvaluationContext`), which replace any of those.
#[derive(Debug, Clone, Default)]
pub struct ScriptRequest {
    pub remote_addr: Option<String>,
    pub remote_host: Option<String>,
    pub user_agent: Vec<String>,
    pub given: Vec<(String, Vec<String>)>,
    /// `Identity.getAttributes()`: the claims of the identity's access token (`email`, ...), as lists.
    pub claims: Vec<(String, Vec<String>)>,
}

/// What a check is about: a resource type and, for one object, its id (and a user's direct groups).
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub resource_type: &'a str,
    pub id: Option<&'a str>,
    /// For a user: the groups the user is a direct member of.
    pub user_groups: &'a [String],
}

impl<'a> Target<'a> {
    pub fn all(resource_type: &'a str) -> Target<'a> {
        Target {
            resource_type,
            id: None,
            user_groups: &[],
        }
    }

    pub fn one(resource_type: &'a str, id: &'a str) -> Target<'a> {
        Target {
            resource_type,
            id: Some(id),
            user_groups: &[],
        }
    }

    pub fn user(id: &'a str, groups: &'a [String]) -> Target<'a> {
        Target {
            resource_type: USERS,
            id: Some(id),
            user_groups: groups,
        }
    }
}

/// One permission's result: its associated policies' effects (`Result.PolicyResult`).
#[derive(Debug, Clone)]
pub struct PolicyResult {
    pub policy: String,
    /// (associated policy id, effect), in first-evaluation order.
    pub associated: Vec<(String, Effect)>,
}

/// The evaluated resource and what the collector made of it.
#[derive(Debug, Clone)]
pub struct Decision {
    /// The evaluated resource: (id, name, scopes). For an object without a resource of its own, the
    /// `ResourceWrapper` (id and name the object's id).
    pub resource: Resource,
    pub results: Vec<PolicyResult>,
    /// The granted scopes when a permission was granted (`DecisionPermissionCollector.results()`).
    pub granted: Option<BTreeSet<String>>,
}

impl Decision {
    /// `decision.isEvaluated(scope)`: some evaluated permission covers the scope.
    pub fn is_evaluated(&self, snapshot: &Snapshot, scope: &str) -> bool {
        self.results.iter().any(|r| {
            snapshot
                .policy(&r.policy)
                .is_some_and(|p| p.scopes.iter().any(|s| s == scope))
        })
    }

    pub fn grants(&self, scope: &str) -> bool {
        self.granted.as_ref().is_some_and(|g| g.contains(scope))
    }
}

/// How the identity policies see the admin: through the token (`KeycloakIdentity`, permission checks) or through the
/// user model (`UserModelIdentity`, partial evaluation).
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Token,
    Model,
}

/// What a deployed script policy sees of the permission being evaluated (`$evaluation.getPermission()`), set by
/// [`Evaluator::evaluate`] for the length of the call, and the first script failure of that call (a policy script that
/// throws fails the whole evaluation: `RuntimeException("Error evaluating JS Policy [...]")`).
#[derive(Default)]
struct ScriptScope {
    request: ScriptRequest,
    resource: Option<Resource>,
    failure: Option<String>,
    /// The `ResourcePermission.addClaim` calls of the scripts that ran for the permission under evaluation, in order.
    claims: Vec<(String, String)>,
    /// A `PermissionEvaluator` runs the evaluation: the store is read-only (`StoreFactory.setReadOnly(true)`), so a
    /// stored resource's setters throw.
    read_only: bool,
}

thread_local! {
    static SCRIPT_SCOPE: std::cell::RefCell<ScriptScope> = std::cell::RefCell::new(ScriptScope::default());
}

/// Hands the request's context to the script policies of the next evaluations on this thread.
pub fn set_script_request(request: ScriptRequest) {
    SCRIPT_SCOPE.with(|s| s.borrow_mut().request = request);
}

/// The failure a deployed script policy raised during the last [`Evaluator::evaluate`] on this thread, once.
pub fn take_script_failure() -> Option<String> {
    SCRIPT_SCOPE.with(|s| s.borrow_mut().failure.take())
}

pub mod generic;
pub use generic::{Outcome, Perm};

pub struct Evaluator<'a> {
    pub snapshot: &'a Snapshot,
    pub realm: &'a Realm,
    pub subject: &'a Subject,
}

fn json_list(text: Option<&String>) -> Vec<Value> {
    text.and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

/// `AbstractDecisionCollector.isGranted`: a permission's associated policy effects under its decision strategy
/// (`declared` associated policies; a consensus counts the ones without an effect as denies).
pub fn granted_by(strategy: i64, effects: &[Effect], declared: usize) -> bool {
    match strategy {
        0 => effects.contains(&Effect::Permit),
        2 => {
            let grants = effects.iter().filter(|e| **e == Effect::Permit).count();
            grants > declared - grants.min(declared)
        }
        _ => !effects.contains(&Effect::Deny),
    }
}

impl Evaluator<'_> {
    /// `RolePolicyProvider.hasRole`.
    fn has_role(&self, view: View, role_id: &str, fetch: bool) -> bool {
        let Some(role) = self.realm.roles.get(role_id) else {
            return false;
        };
        if fetch || view == View::Model {
            return self.subject.effective_roles.contains(role_id);
        }
        match &role.client {
            Some(owner) => self.realm.client_by_id(owner).is_some_and(|c| {
                self.subject
                    .client_roles
                    .get(&c.client_id)
                    .is_some_and(|r| r.contains(&role.name))
            }),
            None => self.subject.realm_roles.contains(&role.name),
        }
    }

    /// `RolePolicyProvider.isGranted`.
    fn role_granted(&self, view: View, policy: &Policy) -> bool {
        let fetch = policy.config.get("fetchRoles").is_some_and(|v| v == "true");
        let mut granted = false;
        for d in json_list(policy.config.get("roles")) {
            let Some(id) = d["id"].as_str() else { continue };
            if !self.realm.roles.contains_key(id) {
                continue;
            }
            let has = self.has_role(view, id, fetch);
            if !has && d["required"].as_bool() == Some(true) {
                return false;
            } else if has {
                granted = true;
            }
        }
        granted
    }

    /// `GroupPolicyProvider.isGranted` over the admin's group paths.
    fn group_granted(&self, policy: &Policy) -> bool {
        // The identity's `groupsClaim` attribute when it has values, else the user's group paths.
        let claimed: Vec<String> = policy
            .config
            .get("groupsClaim")
            .filter(|c| !c.is_empty())
            .and_then(|claim| {
                SCRIPT_SCOPE.with(|s| {
                    s.borrow()
                        .request
                        .claims
                        .iter()
                        .find(|(n, _)| n == claim)
                        .map(|(_, v)| v.clone())
                })
            })
            .unwrap_or_default();
        let paths: Vec<String> = if claimed.is_empty() {
            self.subject
                .groups
                .iter()
                .filter_map(|g| self.snapshot.group_path(g))
                .collect()
        } else {
            claimed
        };
        for d in json_list(policy.config.get("groups")) {
            let Some(id) = d["id"].as_str() else { continue };
            let Some(allowed) = self.snapshot.groups.get(id) else {
                continue;
            };
            let allowed_path = self.snapshot.group_path(id).unwrap_or_default();
            let extend = d["extendChildren"].as_bool() == Some(true);
            for group in &paths {
                if group.contains('/')
                    && (*group == allowed_path || (extend && group.starts_with(&allowed_path)))
                {
                    return true;
                }
                if *group == allowed.name {
                    return true;
                }
            }
        }
        false
    }

    /// `UserPolicyProvider`: the stored config contains the admin's id.
    fn user_granted(&self, policy: &Policy) -> bool {
        policy
            .config
            .get("users")
            .is_some_and(|u| u.contains(&self.subject.id))
    }

    /// `ClientPolicyProvider`: the client the admin's token was issued for.
    fn client_granted(&self, policy: &Policy) -> bool {
        let Some(client_id) = &self.subject.client_id else {
            return false;
        };
        json_list(policy.config.get("clients")).iter().any(|c| {
            c.as_str()
                .and_then(|id| self.realm.client_by_id(id))
                .is_some_and(|c| c.client_id == *client_id)
        })
    }

    /// `TimePolicyProvider.evaluate`: the request's `kc.time.date_time` (else now) within `nbf`/`noa` and the
    /// `dayMonth`, `month`, `year`, `hour` and `minute` ranges.
    fn time_granted(&self, policy: &Policy) -> bool {
        let given = SCRIPT_SCOPE.with(|s| {
            s.borrow()
                .request
                .given
                .iter()
                .find(|(n, _)| n == "kc.time.date_time")
                .and_then(|(_, v)| v.first().cloned())
        });
        let now = given.unwrap_or_else(date_time);
        // `yyyy-MM-dd HH:mm:ss`; a 10 character bound is a date at midnight (`format`).
        let bound = |key: &str| {
            policy
                .config
                .get(key)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .map(|v| {
                    if v.len() == 10 {
                        format!("{v} 00:00:00")
                    } else {
                        v.to_owned()
                    }
                })
        };
        if bound("nbf").is_some_and(|b| now < b) || bound("noa").is_some_and(|b| now > b) {
            return false;
        }
        let field = |from: usize, to: usize| {
            now.get(from..to)
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0)
        };
        let invalid = |name: &str, value: i64| {
            let Some(start) = policy.config.get(name).and_then(|v| v.parse::<i64>().ok()) else {
                return false;
            };
            match policy
                .config
                .get(&format!("{name}End"))
                .and_then(|v| v.parse::<i64>().ok())
            {
                Some(end) => value < start || value > end,
                None => value != start,
            }
        };
        !(invalid("dayMonth", field(8, 10))
            || invalid("month", field(5, 7))
            || invalid("year", field(0, 4))
            || invalid("hour", field(11, 13))
            || invalid("minute", field(14, 16)))
    }

    /// The effect of an identity (or aggregate) policy, its logic applied (`grant()` / `denyIfNoEffect()`).
    fn effect(&self, view: View, policy: &Policy, depth: usize) -> Effect {
        if let Some(script) = crate::providers::scripts::policy(&policy.kind) {
            return self.script_effect(policy, script);
        }
        let matched = match policy.kind.as_str() {
            "user" => self.user_granted(policy),
            "role" => self.role_granted(view, policy),
            "group" => self.group_granted(policy),
            "client" => self.client_granted(policy),
            "time" => self.time_granted(policy),
            "regex" => self.regex_granted(policy),
            "client-scope" => self.client_scope_granted(policy),
            "aggregate" if depth < 32 => {
                let effects: Vec<Effect> = policy
                    .associated
                    .iter()
                    .filter_map(|a| self.snapshot.policy(a))
                    .map(|a| self.effect(view, a, depth + 1))
                    .collect();
                granted_by(policy.strategy, &effects, policy.associated.len())
            }
            _ => false,
        };
        if matched != policy.negative {
            Effect::Permit
        } else {
            Effect::Deny
        }
    }

    /// `DefaultEvaluationContext.getBaseAttributes`, then the request's own `context.attributes`.
    fn context_attributes(&self) -> Vec<(String, Vec<String>)> {
        let request = SCRIPT_SCOPE.with(|s| s.borrow().request.clone());
        let request = &request;
        let mut attributes: Vec<(String, Vec<String>)> = Vec::new();
        attributes.push(("kc.time.date_time".to_owned(), vec![date_time()]));
        if let Some(addr) = &request.remote_addr {
            attributes.push((
                "kc.client.network.ip_address".to_owned(),
                vec![addr.clone()],
            ));
        }
        if let Some(host) = &request.remote_host {
            attributes.push(("kc.client.network.host".to_owned(), vec![host.clone()]));
        }
        if !request.user_agent.is_empty() {
            attributes.push((
                "kc.client.user_agent".to_owned(),
                request.user_agent.clone(),
            ));
        }
        attributes.push(("kc.realm.name".to_owned(), vec![self.realm.name.clone()]));
        if let Some(client) = &self.subject.client_id {
            attributes.push(("kc.client.id".to_owned(), vec![client.clone()]));
        }
        for (name, values) in &request.given {
            attributes.retain(|(n, _)| n != name);
            attributes.push((name.clone(), values.clone()));
        }
        attributes
    }

    /// `RegexPolicyProvider.evaluate`: the target claim of the identity's token (or of the context attributes) as a
    /// string, matched against the whole `pattern`; a claim that is missing or empty gives no effect.
    fn regex_granted(&self, policy: &Policy) -> bool {
        let Some(claim) = policy.config.get("targetClaim") else {
            return false;
        };
        let attributes = if policy
            .config
            .get("targetContextAttributes")
            .is_some_and(|v| v == "true")
        {
            self.context_attributes()
        } else {
            SCRIPT_SCOPE.with(|s| s.borrow().request.claims.clone())
        };
        let first = |name: &str| {
            attributes
                .iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, v)| v.first().cloned())
        };
        let value = if claim_has_path(claim) {
            let paths = split_claim_path(claim);
            paths.first().and_then(|head| first(head)).and_then(|json| {
                let node: Value = serde_json::from_str(&json).ok()?;
                json_value(&node, &paths[1..].join("."))
            })
        } else {
            first(claim)
        };
        let (Some(value), Some(pattern)) = (value, policy.config.get("pattern")) else {
            return false;
        };
        // `Matcher.matches`: the whole value.
        fancy_regex::Regex::new(&format!("^(?:{pattern})$"))
            .ok()
            .is_some_and(|re| re.is_match(&value).unwrap_or(false))
    }

    /// `ClientScopePolicyProvider.evaluate`: a configured scope the token's `scope` claim lists grants; one marked
    /// `required` that it does not list denies at once (a scope the realm no longer has is skipped).
    fn client_scope_granted(&self, policy: &Policy) -> bool {
        let scope = SCRIPT_SCOPE
            .with(|s| {
                s.borrow()
                    .request
                    .claims
                    .iter()
                    .find(|(n, _)| n == "scope")
                    .and_then(|(_, v)| v.first().cloned())
            })
            .unwrap_or_default();
        let granted: Vec<&str> = scope.split(' ').collect();
        let mut matched = false;
        for def in json_list(policy.config.get("clientScopes")) {
            let Some(name) = def["id"]
                .as_str()
                .and_then(|id| self.realm.client_scopes.iter().find(|c| c.id == id))
                .map(|c| c.name.as_str())
            else {
                continue;
            };
            if granted.contains(&name) {
                matched = true;
            } else if def["required"].as_bool().unwrap_or(false) {
                return false;
            }
        }
        matched
    }

    /// `JSPolicyProvider.evaluate` of a deployed script policy: the script's `grant()`/`deny()` (which honour the
    /// policy's logic), and `denyIfNoEffect` when it calls neither. A script that throws leaves no effect and fails
    /// the evaluation (see [`take_script_failure`]).
    fn script_effect(&self, policy: &Policy, script: &crate::providers::scripts::Script) -> Effect {
        match self.script_outcome(policy, script) {
            Ok(Some(effect)) => effect,
            // `denyIfNoEffect`: `deny()`, which a NEGATIVE policy turns into a permit.
            Ok(None) => {
                if policy.negative {
                    Effect::Permit
                } else {
                    Effect::Deny
                }
            }
            Err(e) => {
                SCRIPT_SCOPE.with(|s| {
                    s.borrow_mut().failure.get_or_insert(e);
                });
                Effect::Deny
            }
        }
    }

    /// `PolicyProvider.evaluate` alone, as the old suite's `PolicyEvaluationTest` calls it on a `DefaultEvaluation`
    /// it builds itself (`new DefaultEvaluation(new ResourcePermission(resource, null, server), context, policy,
    /// decision, authorization, null)`): the policy is the evaluation's *parent* policy, so `grant()` and `deny()`
    /// ignore its logic, and the answer is the provider's own effect, `None` when it set none (no
    /// `denyIfNoEffect`). The context attributes are those of [`set_script_request`]. Ported for the providers that
    /// test evaluates this way, deployed scripts and `time`; another type answers `None`. A script that throws is
    /// `Err` with `JSPolicyProvider`'s `RuntimeException` text.
    pub fn provider_effect(
        &self,
        policy: &Policy,
        resource: Option<Resource>,
    ) -> Result<Option<Effect>, String> {
        SCRIPT_SCOPE.with(|s| {
            let mut scope = s.borrow_mut();
            scope.resource = resource;
            scope.failure = None;
            scope.claims.clear();
            scope.read_only = false;
        });
        let parent = Policy {
            negative: false,
            ..policy.clone()
        };
        if let Some(script) = crate::providers::scripts::policy(&policy.kind) {
            return self.script_outcome(&parent, script);
        }
        Ok(match policy.kind.as_str() {
            // `TimePolicyProvider`: `grant()` within the bounds, `deny()` outside them.
            "time" => Some(if self.time_granted(&parent) {
                Effect::Permit
            } else {
                Effect::Deny
            }),
            _ => None,
        })
    }

    /// The effect a deployed script policy's `grant()`/`deny()` set (the policy's logic applied), `None` when it called
    /// neither; `Err` when the script threw.
    fn script_outcome(
        &self,
        policy: &Policy,
        script: &crate::providers::scripts::Script,
    ) -> Result<Option<Effect>, String> {
        use crate::scripts::{PolicyEffect, PolicyRealm, PolicyRequest, PolicyResource};
        let (resource, read_only) = SCRIPT_SCOPE.with(|s| {
            let s = s.borrow();
            (s.resource.clone(), s.read_only)
        });
        let resource = resource.map(|r| PolicyResource {
            // A stored resource, not a `ResourceWrapper` of an object without one.
            read_only: read_only && self.snapshot.resource(&r.id).is_some(),
            id: r.id.clone(),
            name: r.name,
            owner: r.owner,
            attributes: self
                .snapshot
                .resource_attributes
                .get(&r.id)
                .cloned()
                .unwrap_or_default(),
        });
        let attributes = self.context_attributes();
        let request = SCRIPT_SCOPE.with(|s| s.borrow().request.clone());
        let request = &request;
        let mut group_paths: Vec<(String, String)> = self
            .snapshot
            .groups
            .keys()
            .filter_map(|id| Some((self.snapshot.group_path(id)?, id.clone())))
            .collect();
        group_paths.sort();
        // `KeycloakIdentity`: the token's realm roles and claims.
        let mut identity_roles: Vec<String> = self.subject.realm_roles.iter().cloned().collect();
        identity_roles.sort();
        let identity_attributes: Vec<(String, Vec<String>)> = request.claims.clone();
        let request = PolicyRequest {
            name: &policy.name,
            negative: policy.negative,
            identity_id: &self.subject.id,
            resource: resource.as_ref(),
            attributes: &attributes,
            realm: PolicyRealm {
                id: self.realm.id.clone(),
                roles: self.realm.roles.clone(),
                clients: self
                    .realm
                    .clients
                    .iter()
                    .map(|c| (c.id.clone(), c.client_id.clone()))
                    .collect(),
                group_paths,
            },
            identity_roles: &identity_roles,
            identity_attributes: &identity_attributes,
        };
        match crate::scripts::evaluate_policy(&script.code, &request) {
            Ok((effect, claims)) => {
                SCRIPT_SCOPE.with(|s| s.borrow_mut().claims.extend(claims));
                Ok(match effect {
                    PolicyEffect::Permit => Some(Effect::Permit),
                    PolicyEffect::Deny => Some(Effect::Deny),
                    PolicyEffect::None => None,
                })
            }
            Err(e) => Err(e.0),
        }
    }

    /// The effect of an identity (or aggregate) policy for the admin's token identity (`KeycloakIdentity`).
    pub(crate) fn token_effect(&self, policy: &Policy) -> Effect {
        self.effect(View::Token, policy, 0)
    }

    /// The effect of an identity (or aggregate) policy for a user model identity (`UserModelIdentity`: roles through
    /// `UserModel.hasRole`).
    pub(crate) fn model_effect(&self, policy: &Policy) -> Effect {
        self.effect(View::Model, policy, 0)
    }

    /// The permissions `FGAPPolicyEvaluator` hands the permission providers for `resource`, in evaluation order.
    fn policies_for(&self, target: &Target, resource: &Resource) -> Vec<&Policy> {
        let mut out = self.snapshot.policies_of(&resource.id);
        if target.resource_type == USERS && resource.name != USERS {
            // `UserResourceTypePolicyEvaluator`: each group of the user and its parents, then the group type.
            let mut visited: Vec<String> = Vec::new();
            for g in target.user_groups {
                for id in self.snapshot.lineage(g) {
                    if visited.contains(&id) {
                        break;
                    }
                    if let Some(r) = self.snapshot.resource_by_name(&id) {
                        out.extend(self.snapshot.policies_of(&r.id));
                    }
                    visited.push(id);
                }
            }
            if !target.user_groups.is_empty()
                && let Some(t) = self.snapshot.type_resource(GROUPS)
            {
                out.extend(self.snapshot.policies_of(&t.id));
            }
        }
        if resource.name != target.resource_type
            && let Some(t) = self.snapshot.type_resource(target.resource_type)
        {
            out.extend(self.snapshot.policies_of(&t.id));
        }
        out
    }

    /// `root.getDecision(new ResourcePermission(resourceType, resource, resource.getScopes(), server), server)` for
    /// `FineGrainedAdminPermissionEvaluator.hasPermission`: `None` when the type has no resource or no such scope.
    pub fn decide(&self, target: &Target, scope: &str) -> Option<Decision> {
        let type_resource = self.snapshot.type_resource(target.resource_type)?;
        if !type_resource.scopes.iter().any(|s| s == scope) {
            return None;
        }
        let resource = match target.id {
            None => type_resource.clone(),
            Some(id) => self
                .snapshot
                .resource_by_name(id)
                .cloned()
                .unwrap_or(Resource {
                    id: id.to_owned(),
                    name: id.to_owned(),
                    owner: self.snapshot.server.clone(),
                    scopes: vec![scope.to_owned()],
                }),
        };
        let requested = resource.scopes.clone();
        Some(self.evaluate(target, resource, &requested, false))
    }

    /// One permission's evaluation and collection; `for_evaluation` is `EvaluationDecisionCollector`'s marking.
    pub fn evaluate(
        &self,
        target: &Target,
        resource: Resource,
        requested: &[String],
        for_evaluation: bool,
    ) -> Decision {
        let _ = for_evaluation;
        SCRIPT_SCOPE.with(|s| {
            let mut scope = s.borrow_mut();
            scope.resource = Some(resource.clone());
            scope.failure = None;
            // The admin permissions evaluation keeps the resource's existing behaviour: no read-only refusal.
            scope.read_only = false;
        });
        let all = || Some(requested.iter().cloned().collect::<BTreeSet<_>>());
        if self.snapshot.enforcement == 2 {
            return Decision {
                resource,
                results: Vec::new(),
                granted: all(),
            };
        }
        let policies = self.policies_for(target, &resource);
        if policies.is_empty() {
            let granted = if self.snapshot.enforcement == 1 {
                all()
            } else {
                None
            };
            return Decision {
                resource,
                results: Vec::new(),
                granted,
            };
        }
        // `AbstractPermissionProvider.evaluate` per permission: one effect per associated policy, collected per
        // permission (a permission without associated policies leaves no result).
        let mut results: Vec<PolicyResult> = Vec::new();
        for p in &policies {
            for a in &p.associated {
                let Some(assoc) = self.snapshot.policy(a) else {
                    continue;
                };
                let effect = self.effect(View::Token, assoc, 0);
                let entry = match results.iter().position(|r| r.policy == p.id) {
                    Some(i) => &mut results[i],
                    None => {
                        results.push(PolicyResult {
                            policy: p.id.clone(),
                            associated: Vec::new(),
                        });
                        results.last_mut().unwrap()
                    }
                };
                match entry.associated.iter_mut().find(|(id, _)| id == a) {
                    Some(e) => e.1 = effect,
                    None => entry.associated.push((a.clone(), effect)),
                }
            }
        }
        let granted = self.collect(target, &resource, requested, &results);
        Decision {
            resource,
            results,
            granted,
        }
    }

    /// `DecisionPermissionCollector.onComplete(Result)` for a result whose status is DENY (permissions never set it),
    /// with `FGAPEvaluation.isGranted` / `isDenied`.
    fn collect(
        &self,
        target: &Target,
        resource: &Resource,
        requested: &[String],
        results: &[PolicyResult],
    ) -> Option<BTreeSet<String>> {
        let resource_type = target.resource_type;
        // `scopesGrantedByResource`: scope -> resource ids of the granting permissions.
        let mut granted_by_resource: HashMap<String, HashSet<String>> = HashMap::new();
        let mut granted: BTreeSet<String> = BTreeSet::new();
        let mut denied: BTreeSet<String> = BTreeSet::new();
        let mut any_deny = false;
        for result in results {
            let Some(policy) = self.snapshot.policy(&result.policy) else {
                continue;
            };
            let effects: Vec<Effect> = result.associated.iter().map(|(_, e)| *e).collect();
            let contains_resource = policy.resources.iter().any(|r| *r == resource.id);
            let is_scope = policy.kind == "scope";
            if granted_by(policy.strategy, &effects, policy.associated.len()) {
                if is_scope {
                    for scope in requested {
                        if self.fgap_granted(resource_type, policy, scope, &mut granted_by_resource)
                        {
                            granted.insert(scope.clone());
                            if !resource.scopes.contains(scope) {
                                denied.remove(scope);
                            }
                        }
                    }
                } else if policy.kind == "resource" {
                    granted.extend(requested.iter().cloned());
                }
            } else {
                if policy.kind == "resource" {
                    if contains_resource {
                        denied.extend(requested.iter().cloned());
                    }
                } else if contains_resource || policy.resources.is_empty() {
                    denied.extend(policy.scopes.iter().cloned());
                } else {
                    for scope in requested {
                        if self.fgap_denied(
                            resource_type,
                            resource,
                            policy,
                            scope,
                            &granted_by_resource,
                        ) {
                            denied.insert(scope.clone());
                        }
                    }
                }
                any_deny = true;
            }
        }
        if self.snapshot.strategy == 0 {
            for g in &granted {
                denied.remove(g);
            }
        }
        for d in &denied {
            granted.remove(d);
        }
        // Scope permissions never grant the resource itself here: every resource is owned by the resource server.
        if granted.is_empty() && !requested.is_empty() {
            return None;
        }
        if any_deny && granted.is_empty() {
            return None;
        }
        Some(granted)
    }

    /// `FGAPEvaluation.isGranted`.
    fn fgap_granted(
        &self,
        resource_type: &str,
        policy: &Policy,
        scope: &str,
        granted_by_resource: &mut HashMap<String, HashSet<String>>,
    ) -> bool {
        let mut record = || {
            granted_by_resource
                .entry(scope.to_owned())
                .or_default()
                .extend(policy.resources.iter().cloned());
        };
        if policy.resource_type() == Some(resource_type) && policy.scopes.iter().any(|s| s == scope)
        {
            record();
            return true;
        }
        let aliases = scope_aliases(resource_type, scope);
        if aliases.is_empty() {
            return false;
        }
        let by_group = policy.scopes.iter().any(|s| aliases.contains(&s.as_str()));
        if by_group {
            record();
        }
        by_group
    }

    /// `FGAPEvaluation.isDenied`.
    fn fgap_denied(
        &self,
        resource_type: &str,
        resource: &Resource,
        policy: &Policy,
        scope: &str,
        granted_by_resource: &HashMap<String, HashSet<String>>,
    ) -> bool {
        let specific = !policy
            .resource_type()
            .and_then(|t| self.snapshot.type_resource(t))
            .is_some_and(|t| policy.resources.contains(&t.id));
        if specific && policy.scopes.iter().any(|s| s == scope) {
            return true;
        }
        if policy.resource_type() == Some(resource_type) {
            return !granted_by_resource
                .get(scope)
                .is_some_and(|r| r.contains(&resource.id));
        }
        let aliases = scope_aliases(resource_type, scope);
        if aliases.is_empty() {
            return false;
        }
        for s in &policy.scopes {
            if aliases.contains(&s.as_str()) {
                if specific {
                    return true;
                }
                return granted_by_resource.get(scope).is_none_or(|r| r.is_empty());
            }
        }
        false
    }

    /// `FineGrainedAdminPermissionEvaluator.hasPermission(model, null, scope, defaultValue)`.
    pub fn has_permission(
        &self,
        target: &Target,
        scope: &str,
        default: Option<&dyn Fn() -> bool>,
    ) -> bool {
        let Some(decision) = self.decide(target, scope) else {
            return false;
        };
        if decision.grants(scope) {
            return true;
        }
        if let Some(default) = default
            && !decision.is_evaluated(self.snapshot, scope)
        {
            return default();
        }
        false
    }

    /// `FineGrainedAdminPermissionEvaluator.getIdsByScope`: the object resources of the type's permissions the admin
    /// holds `scope` on.
    pub fn ids_by_scope(&self, resource_type: &str, scope: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        for p in &self.snapshot.policies {
            if p.resource_type() != Some(resource_type) {
                continue;
            }
            for r in &p.resources {
                let Some(res) = self.snapshot.resource(r) else {
                    continue;
                };
                if out.contains(&res.name) {
                    continue;
                }
                let target = Target::one(resource_type, &res.name);
                if self.has_permission(&target, scope, None) {
                    out.insert(res.name.clone());
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------------------------------------------
    // Partial evaluation
    // -----------------------------------------------------------------------------------------------------------

    /// `PartialEvaluator.runEvaluation`: the resource names the admin's dependent permissions allow and deny for
    /// `resource_type` (with `group_type`, the group scope `view-members` instead of `view`).
    pub fn partial(
        &self,
        resource_type: &str,
        group_type: bool,
    ) -> (HashSet<String>, HashSet<String>) {
        let scope = if group_type { "view-members" } else { "view" };
        let mut allowed = HashSet::new();
        let mut denied = HashSet::new();
        let role_ids: Vec<&String> = self.subject.effective_roles.iter().collect();
        for p in &self.snapshot.policies {
            if p.resource_type() != Some(resource_type) || !p.scopes.iter().any(|s| s == scope) {
                continue;
            }
            // `findDependentPolicies` for each partial provider: an associated policy of the provider's type whose
            // config value contains the subject (user id, a role id, a direct group id).
            let assoc: Vec<&Policy> = p
                .associated
                .iter()
                .filter_map(|a| self.snapshot.policy(a))
                .collect();
            let depends = |kind: &str, key: &str, values: &[&String]| {
                assoc.iter().any(|a| {
                    a.kind == kind
                        && a.config
                            .get(key)
                            .is_some_and(|c| values.iter().any(|v| c.contains(v.as_str())))
                })
            };
            let found = [
                depends("user", "users", &[&self.subject.id]),
                depends("role", "roles", &role_ids),
                depends(
                    "group",
                    "groups",
                    &self.subject.groups.iter().collect::<Vec<_>>(),
                ),
            ];
            let names: Vec<String> = p
                .resources
                .iter()
                .filter_map(|r| self.snapshot.resource(r).map(|r| r.name.clone()))
                .collect();
            if found.iter().any(|f| *f) {
                for a in &assoc {
                    let granted = match a.kind.as_str() {
                        "user" => self.user_granted(a),
                        "role" => self.role_granted(View::Model, a),
                        "group" => self.group_granted(a),
                        _ => continue,
                    };
                    if granted != a.negative {
                        allowed.extend(names.iter().cloned());
                    } else {
                        denied.extend(names.iter().cloned());
                    }
                }
            }
        }
        allowed.retain(|a| !denied.contains(a));
        (allowed, denied)
    }

    /// The users listing filter (`PartialEvaluator.buildPredicates` with `JpaUserPartialEvaluationProvider`).
    pub fn user_filter(&self) -> UserFilter {
        let (allowed, denied) = self.partial(USERS, false);
        let (allowed_groups, denied_groups) = self.partial(GROUPS, true);
        UserFilter::build(allowed, denied, allowed_groups, denied_groups)
    }

    /// The groups or clients listing filter (`buildPredicates` without a storage provider).
    pub fn id_filter(&self, resource_type: &str) -> IdFilter {
        let (allowed, denied) = self.partial(resource_type, false);
        IdFilter::build(resource_type, allowed, denied)
    }
}

/// A predicate on a user (id, direct group ids).
#[derive(Debug, Clone)]
pub enum Pred {
    None,
    IdIn(HashSet<String>),
    NotIdIn(HashSet<String>),
    /// Member of any group (`None`) or of one of these groups.
    Member(Option<HashSet<String>>),
    Not(Box<Pred>),
    Or(Vec<Pred>),
}

impl Pred {
    fn test(&self, id: &str, groups: &[String]) -> bool {
        match self {
            Pred::None => false,
            Pred::IdIn(ids) => ids.contains(id),
            Pred::NotIdIn(ids) => !ids.contains(id),
            Pred::Member(None) => !groups.is_empty(),
            Pred::Member(Some(set)) => groups.iter().any(|g| set.contains(g)),
            Pred::Not(p) => !p.test(id, groups),
            Pred::Or(ps) => ps.iter().any(|p| p.test(id, groups)),
        }
    }
}

/// The conjunction of predicates a users query gets (empty: no restriction).
#[derive(Debug, Clone, Default)]
pub struct UserFilter(pub Vec<Pred>);

impl UserFilter {
    pub fn allows(&self, id: &str, groups: &[String]) -> bool {
        self.0.iter().all(|p| p.test(id, groups))
    }

    fn build(
        allowed: HashSet<String>,
        denied: HashSet<String>,
        allowed_groups: HashSet<String>,
        denied_groups: HashSet<String>,
    ) -> UserFilter {
        let type_allowed = allowed.contains(USERS);
        let allowed_ids: HashSet<String> =
            allowed.iter().filter(|a| *a != USERS).cloned().collect();
        let denied_group_ids: HashSet<String> = denied_groups
            .iter()
            .filter(|g| *g != GROUPS)
            .cloned()
            .collect();
        // `getAllowedGroupFilters`.
        let storage = if allowed_groups.is_empty() || denied.contains(USERS) || type_allowed {
            None
        } else if allowed_groups.contains(GROUPS) {
            Some(Pred::Member(None))
        } else {
            Some(Pred::Member(Some(allowed_groups.clone())))
        };
        if allowed.is_empty() && storage.is_none() {
            return UserFilter(vec![Pred::None]);
        }
        let mut preds = Vec::new();
        if !denied.contains(USERS) && !denied.is_empty() {
            preds.push(Pred::NotIdIn(denied.clone()));
        }
        // `getDeniedGroupsFilters`.
        let not_members = || Pred::Not(Box::new(Pred::Member(None)));
        let negate = if denied_groups.contains(GROUPS) {
            Some(if type_allowed {
                if allowed_groups.is_empty() {
                    if denied_group_ids.is_empty() {
                        Pred::Or(vec![not_members(), Pred::IdIn(allowed_ids.clone())])
                    } else {
                        not_members()
                    }
                } else {
                    Pred::Or(vec![
                        not_members(),
                        Pred::Member(Some(allowed_groups.clone())),
                    ])
                }
            } else {
                Pred::Not(Box::new(Pred::Member(Some(denied_group_ids.clone()))))
            })
        } else if (allowed.is_empty() && (allowed_groups.is_empty() || denied.contains(USERS)))
            || denied_groups.is_empty()
        {
            None
        } else {
            Some(Pred::Not(Box::new(Pred::Member(Some(
                denied_groups.clone(),
            )))))
        };
        preds.extend(negate);
        let allowed_ids = if type_allowed {
            HashSet::new()
        } else {
            allowed
        };
        if allowed_ids.is_empty() {
            preds.extend(storage);
            return UserFilter(preds);
        }
        match storage {
            None => preds.push(Pred::IdIn(allowed_ids)),
            Some(s) => preds.push(Pred::Or(vec![s, Pred::IdIn(allowed_ids)])),
        }
        UserFilter(preds)
    }
}

/// The filter on objects of a type without group membership (groups, clients): `buildPredicates` with no storage
/// filters.
#[derive(Debug, Clone)]
pub struct IdFilter {
    none: bool,
    denied: HashSet<String>,
    allowed: Option<HashSet<String>>,
}

impl IdFilter {
    fn build(resource_type: &str, allowed: HashSet<String>, denied: HashSet<String>) -> IdFilter {
        if allowed.is_empty() {
            return IdFilter {
                none: true,
                denied: HashSet::new(),
                allowed: None,
            };
        }
        let denied = if denied.contains(resource_type) {
            HashSet::new()
        } else {
            denied
        };
        let allowed = (!allowed.contains(resource_type)).then_some(allowed);
        IdFilter {
            none: false,
            denied,
            allowed,
        }
    }

    pub fn allows(&self, id: &str) -> bool {
        !self.none
            && !self.denied.contains(id)
            && self.allowed.as_ref().is_none_or(|a| a.contains(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: &str = "admin-id";

    /// A schema-shaped snapshot: the four type resources, an allow and a deny user policy for the admin.
    struct Fixture {
        snap: Snapshot,
        next: usize,
    }

    impl Fixture {
        fn new() -> Fixture {
            let mut snap = Snapshot {
                server: "rs".into(),
                strategy: 1,
                ..Default::default()
            };
            for (t, scopes) in crate::authz::admin_permissions::RESOURCE_TYPES {
                snap.resources.push(Resource {
                    id: format!("type-{t}"),
                    name: t.into(),
                    owner: "rs".into(),
                    scopes: scopes.iter().map(|s| s.to_string()).collect(),
                });
            }
            for (id, negative) in [("allow", false), ("deny", true)] {
                snap.policies.push(Policy {
                    owner: None,
                    id: id.into(),
                    name: id.into(),
                    kind: "user".into(),
                    strategy: 1,
                    negative,
                    config: [("users".to_string(), format!("[\"{ADMIN}\"]"))].into(),
                    resources: vec![],
                    scopes: vec![],
                    associated: vec![],
                });
            }
            for (g, parent) in [
                ("group-0", None),
                ("group-1", None),
                ("group-2", None),
                ("sub", Some("group-1")),
            ] {
                snap.groups.insert(
                    g.into(),
                    Group {
                        name: g.into(),
                        parent: parent.map(str::to_owned),
                    },
                );
            }
            Fixture { snap, next: 0 }
        }

        /// A scope permission over `objects` (or the whole type) with `policy`.
        fn permission(
            &mut self,
            resource_type: &str,
            objects: &[&str],
            scopes: &[&str],
            policy: &str,
        ) {
            self.next += 1;
            let id = format!("perm-{}", self.next);
            let mut resources = Vec::new();
            if objects.is_empty() {
                resources.push(format!("type-{resource_type}"));
            }
            for o in objects {
                let rid = format!("res-{o}");
                if self.snap.resource(&rid).is_none() {
                    let scopes = crate::authz::admin_permissions::RESOURCE_TYPES
                        .iter()
                        .find(|(t, _)| *t == resource_type)
                        .unwrap()
                        .1;
                    self.snap.resources.push(Resource {
                        id: rid.clone(),
                        name: o.to_string(),
                        owner: "rs".into(),
                        scopes: scopes.iter().map(|s| s.to_string()).collect(),
                    });
                }
                resources.push(rid);
            }
            for r in &resources {
                self.snap.links.push((r.clone(), id.clone()));
            }
            self.snap.policies.push(Policy {
                owner: None,
                id,
                name: format!("p{}", self.next),
                kind: "scope".into(),
                strategy: 1,
                negative: false,
                config: [("defaultResourceType".to_string(), resource_type.to_string())].into(),
                resources,
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                associated: vec![policy.into()],
            });
        }

        fn allow_all_users(&mut self) {
            self.permission(USERS, &[], &["view", "manage"], "allow");
        }
        fn deny_all_users(&mut self) {
            self.permission(USERS, &[], &["view", "manage"], "deny");
        }
        fn allow_user(&mut self, u: &str) {
            self.permission(USERS, &[u], &["view", "manage"], "allow");
        }
        fn deny_user(&mut self, u: &str) {
            self.permission(USERS, &[u], &["view", "manage"], "deny");
        }
        fn allow_all_groups(&mut self) {
            self.permission(GROUPS, &[], &["view-members", "manage-members"], "allow");
        }
        fn deny_all_groups(&mut self) {
            self.permission(GROUPS, &[], &["view-members", "manage-members"], "deny");
        }
        fn allow_group(&mut self, g: &str) {
            self.permission(GROUPS, &[g], &["view-members", "manage-members"], "allow");
        }
        fn deny_group(&mut self, g: &str) {
            self.permission(GROUPS, &[g], &["view-members", "manage-members"], "deny");
        }
    }

    fn realm() -> Realm {
        let tables = crate::realm::seed::master_realm(None, &HashMap::new()).unwrap();
        Realm::from_tables(&tables, "master").unwrap()
    }

    /// Users of the Spec test: (id, direct groups).
    const USERS_OF_SPEC: [(&str, &[&str]); 6] = [
        ("alice", &["group-0"]),
        ("bob", &["group-1"]),
        ("mary", &["group-2"]),
        ("tom", &["group-2"]),
        ("jdoe", &[]),
        (ADMIN, &[]),
    ];

    fn check(f: &Fixture, can: &[&str], listed: &[&str]) {
        let realm = realm();
        let subject = Subject {
            id: ADMIN.into(),
            ..Default::default()
        };
        let ev = Evaluator {
            snapshot: &f.snap,
            realm: &realm,
            subject: &subject,
        };
        let filter = ev.user_filter();
        for (u, groups) in USERS_OF_SPEC {
            let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
            let target = Target::user(u, &groups);
            let manage = ev.has_permission(&target, "manage", None);
            let view = ev.has_permission(&target, "view", None);
            assert_eq!(manage, can.contains(&u), "manage {u}");
            assert_eq!(view, can.contains(&u), "view {u}");
            assert_eq!(filter.allows(u, &groups), listed.contains(&u), "listed {u}");
        }
    }

    const ALL: [&str; 6] = ["alice", "bob", "mary", "tom", "jdoe", ADMIN];
    const MEMBERS: [&str; 4] = ["alice", "bob", "mary", "tom"];

    #[test]
    fn nothing_granted() {
        check(&Fixture::new(), &[], &[]);
    }

    #[test]
    fn spec_groups_only() {
        let mut f = Fixture::new();
        f.allow_all_groups();
        check(&f, &MEMBERS, &MEMBERS); // test_02
        let mut f = Fixture::new();
        f.allow_group("group-0");
        f.deny_all_groups();
        check(&f, &["alice"], &["alice"]); // test_06
        let mut f = Fixture::new();
        f.deny_group("group-0");
        f.allow_all_groups();
        check(&f, &["bob", "mary", "tom"], &["bob", "mary", "tom"]); // test_08
    }

    #[test]
    fn spec_all_users() {
        let mut f = Fixture::new();
        f.allow_all_users();
        check(&f, &ALL, &ALL); // test_10
        let mut f = Fixture::new();
        f.allow_all_users();
        f.deny_all_groups();
        check(&f, &["jdoe", ADMIN], &["jdoe", ADMIN]); // test_12
        let mut f = Fixture::new();
        f.allow_all_users();
        f.allow_group("group-0");
        f.deny_all_groups();
        check(&f, &["alice", "jdoe", ADMIN], &["alice", "jdoe", ADMIN]); // test_15
        let mut f = Fixture::new();
        f.allow_all_users();
        f.deny_group("group-0");
        check(
            &f,
            &["bob", "mary", "tom", "jdoe", ADMIN],
            &["bob", "mary", "tom", "jdoe", ADMIN],
        ); // test_16
        let mut f = Fixture::new();
        f.allow_all_users();
        f.deny_group("group-0");
        f.deny_all_groups();
        check(&f, &["jdoe", ADMIN], &["jdoe", ADMIN]); // test_18
    }

    #[test]
    fn spec_denied_users() {
        let mut f = Fixture::new();
        f.deny_all_users();
        f.allow_group("group-0");
        check(&f, &[], &[]); // test_22
        let mut f = Fixture::new();
        f.allow_user("alice");
        f.deny_all_users();
        f.deny_all_groups();
        check(&f, &["alice"], &["alice"]); // test_48
        let mut f = Fixture::new();
        f.allow_user("alice");
        f.deny_all_users();
        f.deny_group("group-0");
        check(&f, &[], &[]); // test_52
        let mut f = Fixture::new();
        f.allow_all_users();
        f.deny_user("alice");
        f.deny_user("jdoe");
        check(
            &f,
            &["bob", "mary", "tom", ADMIN],
            &["bob", "mary", "tom", ADMIN],
        ); // test_55
    }

    #[test]
    fn spec_single_users() {
        let mut f = Fixture::new();
        f.allow_user("alice");
        f.allow_all_groups();
        check(&f, &MEMBERS, &MEMBERS); // test_29
        let mut f = Fixture::new();
        f.allow_user("alice");
        f.allow_group("group-1");
        f.deny_all_groups();
        check(&f, &["alice", "bob"], &["alice", "bob"]); // test_33_a
        let mut f = Fixture::new();
        f.allow_user("alice");
        f.deny_group("group-1");
        f.allow_all_groups();
        check(&f, &["alice", "mary", "tom"], &["alice", "mary", "tom"]); // test_35_a
        let mut f = Fixture::new();
        f.deny_user("tom");
        f.allow_group("group-2");
        check(&f, &["mary"], &["mary"]); // test_58
        let mut f = Fixture::new();
        f.allow_all_users();
        f.deny_user("tom");
        f.allow_group("group-1");
        f.deny_group("group-2");
        check(
            &f,
            &["alice", "bob", "jdoe", ADMIN],
            &["alice", "bob", "jdoe", ADMIN],
        ); // test_60
    }

    #[test]
    fn subgroup_members_inherit_the_parents_permissions() {
        let mut f = Fixture::new();
        f.allow_group("group-1");
        let realm = realm();
        let subject = Subject {
            id: ADMIN.into(),
            ..Default::default()
        };
        let ev = Evaluator {
            snapshot: &f.snap,
            realm: &realm,
            subject: &subject,
        };
        let groups = vec!["sub".to_string()];
        assert!(ev.has_permission(&Target::user("x", &groups), "view", None));
        assert_eq!(f.snap.group_path("sub").as_deref(), Some("/group-1/sub"));
    }

    #[test]
    fn reset_password_defaults_to_manage_when_not_evaluated() {
        let mut f = Fixture::new();
        f.allow_all_users();
        let realm = realm();
        let subject = Subject {
            id: ADMIN.into(),
            ..Default::default()
        };
        let ev = Evaluator {
            snapshot: &f.snap,
            realm: &realm,
            subject: &subject,
        };
        let t = Target::user("jdoe", &[]);
        let manage = || ev.has_permission(&t, "manage", None);
        assert!(ev.has_permission(&t, "reset-password", Some(&manage)));
        assert!(!ev.has_permission(&t, "reset-password", None));
        assert_eq!(scope_aliases(USERS, "view-members"), vec!["view"]);
        assert!(scope_aliases(GROUPS, "view").is_empty());
    }
}

/// `JsonUtils.CLAIM_COMPONENT`: the claim's components, a backslash escaping the next character.
fn split_claim_path(claim: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = claim.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '.' if !cur.is_empty() => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// `JsonUtils.hasPath`: an unescaped dot after at least one character.
fn claim_has_path(claim: &str) -> bool {
    let mut chars = claim.chars();
    let mut seen = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
                seen = true;
            }
            '.' if seen => return true,
            '.' => {}
            _ => seen = true,
        }
    }
    false
}

/// `JsonUtils.getJsonValue(node, claim).toString()`: the value of a (dotted, indexed) path in a JSON claim.
fn json_value(node: &Value, claim: &str) -> Option<String> {
    let fields = split_claim_path(claim);
    if fields.is_empty() || claim.ends_with('.') {
        return None;
    }
    let mut current = node;
    for field in &fields {
        let (name, index) = match field.strip_suffix(']') {
            Some(rest) => {
                let (name, idx) = rest.split_once('[')?;
                let idx: usize = idx.trim().parse().ok()?;
                (name.trim(), Some(idx))
            }
            None => (field.as_str(), None),
        };
        current = current.get(name)?;
        if let (Some(i), true) = (index, current.is_array()) {
            current = current.get(i)?;
        }
        match current {
            Value::Array(items) => {
                let texts: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                return (!texts.is_empty()).then(|| format!("[{}]", texts.join(", ")));
            }
            Value::Null => return None,
            Value::Object(_) => {}
            Value::String(t) => return Some(t.trim().to_owned()).filter(|t| !t.is_empty()),
            other => return Some(other.to_string()),
        }
    }
    Some(current.to_string())
}

#[cfg(test)]
mod owned_policy_tests {
    use super::*;

    fn snapshot() -> Snapshot {
        let resource = |id: &str, owner: &str| Resource {
            id: id.into(),
            name: id.into(),
            owner: owner.into(),
            scopes: Vec::new(),
        };
        let policy = |id: &str, kind: &str, owner: Option<&str>, resources: &[&str]| Policy {
            id: id.into(),
            name: id.into(),
            kind: kind.into(),
            owner: owner.map(str::to_owned),
            strategy: 1,
            negative: false,
            config: HashMap::from([("defaultResourceType".into(), "doc".into())]),
            resources: resources.iter().map(|r| (*r).to_owned()).collect(),
            scopes: Vec::new(),
            associated: vec!["child".into()],
        };
        let policies = vec![
            policy("admins", "resource", None, &["a1", "b1"]),
            policy("one", "uma", Some("alice"), &["a1"]),
            policy("wide", "uma", Some("alice"), &["a1", "a2", "b1"]),
            policy("left", "uma", Some("alice"), &["b1"]),
        ];
        let links = policies
            .iter()
            .flat_map(|p| p.resources.iter().map(|r| (r.clone(), p.id.clone())))
            .collect();
        Snapshot {
            server: "rs".into(),
            resources: vec![
                resource("a1", "alice"),
                resource("a2", "alice"),
                resource("b1", "bob"),
            ],
            policies,
            links,
            ..Default::default()
        }
    }

    fn names<'p>(policies: impl IntoIterator<Item = &'p Policy>) -> Vec<&'p str> {
        policies.into_iter().map(|p| p.id.as_str()).collect()
    }

    #[test]
    fn a_type_reaches_no_owned_policy() {
        assert_eq!(names(snapshot().policies_of_type("doc")), ["admins"]);
    }

    #[test]
    fn only_the_resource_servers_resources_lend_their_permissions_to_a_type() {
        let mut s = snapshot();
        s.resources.push(Resource {
            id: "own".into(),
            name: "own".into(),
            owner: "rs".into(),
            scopes: Vec::new(),
        });
        for id in ["a1", "own"] {
            s.resource_types.insert(id.into(), "doc".into());
        }
        let ids: Vec<&str> = s.resources_of_type("doc").map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["own"]);
    }

    #[test]
    fn an_owned_uma_policy_counts_only_on_its_owners_resources() {
        let s = snapshot();
        assert_eq!(names(s.policies_of("a1")), ["admins", "one", "wide"]);
        assert_eq!(names(s.policies_of("a2")), ["wide"]);
        assert_eq!(names(s.policies_of("b1")), ["admins"]);
    }
}
