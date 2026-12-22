//! Fine-grained admin permissions v1 evaluation: what `MgmtPermissions.evaluatePermission` computes for
//! `UserPermissions`, `GroupPermissions` (and the other v1 evaluators) through the stock policy engine,
//! `DefaultPolicyEvaluator` with `DecisionPermissionCollector` over the realm's permissions client resource server
//! (`realm-management`, `master-realm` in the master realm).
//!
//! Unlike v2 (`FGAPPolicyEvaluator`, [`crate::authz::evaluation`]) there are no resource-type scope aliases and no
//! group lineage: a permission applies to a resource when it is linked to it (`findByResource`), when it is a typed
//! permission of the resource's type (`findByResourceType`), or when it is a scope permission without resources on one
//! of the requested scopes (`findByScopes(server, null, scopes)`). The collector uses `Evaluation`'s defaults
//! (`isGranted`: the permission holds the scope; `isDenied`: never).
//!
//! Identity policies are evaluated by [`Evaluator::token_effect`] (the admin's `KeycloakIdentity`). A non-permission
//! policy linked directly to a resource (only possible through the stores, never through the admin API's permission
//! endpoints) is not evaluated as a permission here.

use std::collections::{BTreeSet, HashSet};

use crate::authz::evaluation::{Effect, Evaluator, Policy, Resource, granted_by};

/// `GroupPermissions.RESOURCE_NAME_PREFIX`.
pub const GROUP_RESOURCE_PREFIX: &str = "group.resource.";
/// `UserPermissions.USERS_RESOURCE`.
pub const USERS_RESOURCE: &str = "Users";
/// The type `GroupPermissions.initialize` gives a group's resource.
pub const GROUP_TYPE: &str = "Group";

/// The v1 evaluator: the policy engine over the realm's permissions client resource server (present: the snapshot
/// exists only when `realmResourceServer()` is not null).
pub struct V1<'a> {
    pub eval: Evaluator<'a>,
    /// The identity is a `UserModelIdentity` (roles through `UserModel.hasRole`) rather than the admin's
    /// `KeycloakIdentity` (the token's role claims).
    pub model: bool,
}

/// `ClientPermissions.RESOURCE_NAME_PREFIX`.
pub const CLIENT_RESOURCE_PREFIX: &str = "client.resource.";
/// `IdentityProviderPermissions.getResourceName`: `idp.resource.<internal id>`.
pub const IDP_RESOURCE_PREFIX: &str = "idp.resource.";
/// `RolePermissions.RESOURCE_NAME_PREFIX`.
pub const ROLE_RESOURCE_PREFIX: &str = "role.resource.";
/// The type `ClientPermissions.initialize` gives a client's resource.
pub const CLIENT_TYPE: &str = "Client";
/// The type `RolePermissions.initialize` gives a role's resource.
pub const ROLE_TYPE: &str = "Role";
/// `UserPermissions.USER_IMPERSONATED_PERMISSION`.
pub const USER_IMPERSONATED_PERMISSION: &str = "user-impersonated.permission.users";

impl V1<'_> {
    /// The permissions `DefaultPolicyEvaluator.evaluate` hands their providers for `resource`, in evaluation order.
    fn policies_for(&self, resource: &Resource, requested: &[String]) -> Vec<&Policy> {
        let snapshot = self.eval.snapshot;
        // `evaluateResourcePolicies`.
        let mut out = snapshot.policies_of(&resource.id);
        // `evaluateResourceTypePolicies`: typed permissions with associated policies. Resources here are owned by the
        // resource server, so the typed resources' own permissions are not added.
        if let Some(kind) = snapshot.resource_types.get(&resource.id) {
            out.extend(
                snapshot.policies.iter().filter(|p| {
                    p.resource_type() == Some(kind.as_str()) && !p.associated.is_empty()
                }),
            );
            if resource.owner != snapshot.server {
                for (id, t) in &snapshot.resource_types {
                    if t == kind
                        && snapshot
                            .resource(id)
                            .is_some_and(|r| r.owner == snapshot.server)
                    {
                        out.extend(snapshot.policies_of(id));
                    }
                }
            }
        }
        // `evaluateScopePolicies`: `findPolicyIdByNullResourceScope`.
        if !requested.is_empty() {
            out.extend(snapshot.policies.iter().filter(|p| {
                p.kind == "scope"
                    && p.resources.is_empty()
                    && p.resource_type().is_none()
                    && p.scopes.iter().any(|s| requested.contains(s))
            }));
        }
        out
    }

    /// `MgmtPermissions.evaluatePermission(new ResourcePermission(resource, resource.getScopes(), server), server)`: the
    /// scopes of the granted permission, or `None` when the collector grants nothing.
    pub fn decide(&self, resource: &Resource) -> Option<BTreeSet<String>> {
        self.decide_scopes(resource, &resource.scopes)
    }

    /// `evaluatePermission(new ResourcePermission(resource, scopes, server), server)`: the granted scopes of a
    /// permission requesting `scopes` of `resource`, or `None` when the collector grants nothing.
    pub fn decide_scopes(
        &self,
        resource: &Resource,
        scopes: &[String],
    ) -> Option<BTreeSet<String>> {
        let snapshot = self.eval.snapshot;
        let requested = scopes.to_vec();
        // `grantAndComplete`: the PERMIT branch of `DecisionPermissionCollector.onComplete`.
        let grant_all = || Some(requested.iter().cloned().collect::<BTreeSet<_>>());
        if snapshot.enforcement == 2 {
            return grant_all();
        }
        let policies = self.policies_for(resource, &requested);
        if policies.is_empty() {
            // Not `verified`: only a permissive server grants.
            return if snapshot.enforcement == 1 {
                grant_all()
            } else {
                None
            };
        }
        // `AbstractPermissionProvider.evaluate` per permission and `AbstractDecisionCollector.onDecision`: one result
        // per permission with at least one associated policy, the associated policies' effects.
        let mut results: Vec<(&Policy, Vec<(String, Effect)>)> = Vec::new();
        for p in policies {
            if p.kind != "scope" && p.kind != "resource" {
                continue;
            }
            for a in &p.associated {
                let Some(assoc) = snapshot.policy(a) else {
                    continue;
                };
                let effect = if self.model {
                    self.eval.model_effect(assoc)
                } else {
                    self.eval.token_effect(assoc)
                };
                let i = match results.iter().position(|(r, _)| r.id == p.id) {
                    Some(i) => i,
                    None => {
                        results.push((p, Vec::new()));
                        results.len() - 1
                    }
                };
                let entry = &mut results[i].1;
                match entry.iter_mut().find(|(id, _)| id == a) {
                    Some(e) => e.1 = effect,
                    None => entry.push((a.clone(), effect)),
                }
            }
        }
        if results.is_empty() {
            return None;
        }
        self.collect(resource, &requested, &results)
    }

    /// `DecisionPermissionCollector.onComplete(Result)` for a DENY-status result (permissions never set the status).
    fn collect(
        &self,
        resource: &Resource,
        requested: &[String],
        results: &[(&Policy, Vec<(String, Effect)>)],
    ) -> Option<BTreeSet<String>> {
        let snapshot = self.eval.snapshot;
        let mut granted: BTreeSet<String> = BTreeSet::new();
        let mut denied: BTreeSet<String> = BTreeSet::new();
        let mut resource_granted = false;
        let mut any_deny = false;
        for (policy, associated) in results {
            let effects: Vec<Effect> = associated.iter().map(|(_, e)| *e).collect();
            let contains_resource = policy.resources.iter().any(|r| *r == resource.id);
            let is_scope = policy.kind == "scope";
            if granted_by(policy.strategy, &effects, policy.associated.len()) {
                if is_scope {
                    for scope in requested {
                        // `Evaluation.isGranted`: the permission holds the scope.
                        if policy.scopes.contains(scope) {
                            granted.insert(scope.clone());
                            if !resource.scopes.contains(scope) {
                                denied.remove(scope);
                            }
                        }
                    }
                } else {
                    granted.extend(requested.iter().cloned());
                }
                if !resource_granted {
                    // `isGrantingAccessToResource`: a scope permission only for a resource the server does not own.
                    resource_granted =
                        (!is_scope || resource.owner != snapshot.server) && contains_resource;
                }
            } else {
                if !is_scope {
                    if contains_resource || !resource_granted {
                        denied.extend(requested.iter().cloned());
                    }
                } else if contains_resource || policy.resources.is_empty() {
                    denied.extend(policy.scopes.iter().cloned());
                }
                // `Evaluation.isDenied` is false by default: nothing more for a permission of other resources.
                any_deny = true;
            }
        }
        if snapshot.strategy == 0 {
            for g in &granted {
                denied.remove(g);
            }
        }
        for d in &denied {
            granted.remove(d);
        }
        if !resource_granted && granted.is_empty() && !requested.is_empty() {
            return None;
        }
        if any_deny && granted.is_empty() {
            return None;
        }
        Some(granted)
    }

    /// `hasPermission(resource, context, scopes)`: one of `scopes` is among the granted permission's scopes.
    pub fn has_permission(&self, resource: &Resource, scopes: &[&str]) -> bool {
        self.decide(resource)
            .is_some_and(|g| g.iter().any(|s| scopes.contains(&s.as_str())))
    }

    /// `MgmtPermissions.evaluatePermission(resource, server, scope)`: a permission requesting the one `scope` of the
    /// resource named `resource` yields a result.
    fn evaluate_scope(&self, resource: &Resource, scope: &str) -> bool {
        self.decide_scopes(resource, &[scope.to_owned()]).is_some()
    }

    /// The permission named `name` exists and has associated policies (`ClientPermissions` / `RolePermissions` fall
    /// back to "no permission" otherwise).
    pub fn has_associated(&self, name: &str) -> bool {
        self.eval
            .snapshot
            .policies
            .iter()
            .find(|p| p.name == name)
            .is_some_and(|p| !p.associated.is_empty())
    }

    /// `ClientPermissions.canView/canManage/canConfigure/canMapRoles...(client)` past the default and same-realm
    /// checks: the client's resource, the permission `<prefix><client id>` with associated policies, and `scope`
    /// evaluated on the resource.
    pub fn client_permission(&self, client_id: &str, prefix: &str, scope: &str) -> bool {
        let Some(resource) = self
            .eval
            .snapshot
            .resource_by_name(&format!("{CLIENT_RESOURCE_PREFIX}{client_id}"))
        else {
            return false;
        };
        self.has_associated(&format!("{prefix}{client_id}")) && self.evaluate_scope(resource, scope)
    }

    /// `IdentityProviderPermissions.canExchangeTo(client, idp)`: the identity provider's resource, the permission
    /// `<prefix><internal id>` with associated policies, and `scope` evaluated on the resource.
    pub fn idp_permission(&self, internal_id: &str, prefix: &str, scope: &str) -> bool {
        let Some(resource) = self
            .eval
            .snapshot
            .resource_by_name(&format!("{IDP_RESOURCE_PREFIX}{internal_id}"))
        else {
            return false;
        };
        self.has_associated(&format!("{prefix}{internal_id}"))
            && self.evaluate_scope(resource, scope)
    }

    /// `RolePermissions.canMapRole/canMapComposite/canMapClientScope(role)` past the default, same-realm and client
    /// checks: `isPermissionsEnabled(role)` (the map-role permission exists), the permission `<prefix><role id>` with
    /// associated policies, and `scope` evaluated on the role's resource.
    pub fn role_permission(&self, role_id: &str, prefix: &str, scope: &str) -> bool {
        let snapshot = self.eval.snapshot;
        let enabled = snapshot
            .policies
            .iter()
            .any(|p| p.name == format!("map-role.permission.{role_id}"));
        if !enabled || !self.has_associated(&format!("{prefix}{role_id}")) {
            return false;
        }
        snapshot
            .resource_by_name(&format!("{ROLE_RESOURCE_PREFIX}{role_id}"))
            .is_some_and(|r| self.evaluate_scope(r, scope))
    }

    /// `ClientPermissions.getClientIdsByScope(scope)`: the ids of the clients whose resource (`findByType(server,
    /// "Client")`) grants `scope`.
    pub fn client_ids_with(&self, scope: &str) -> HashSet<String> {
        self.ids_of_type(CLIENT_TYPE, CLIENT_RESOURCE_PREFIX, scope)
    }

    /// `RolePermissions.getRoleIdsByScope(scope)`: the ids of the roles whose resource (`findByType(server, "Role")`)
    /// grants `scope`.
    pub fn role_ids_with(&self, scope: &str) -> HashSet<String> {
        self.ids_of_type(ROLE_TYPE, ROLE_RESOURCE_PREFIX, scope)
    }

    /// The resources of `kind` on the server granting `scope` (their whole scope set requested), named
    /// `<prefix><id>`: the ids.
    fn ids_of_type(&self, kind: &str, prefix: &str, scope: &str) -> HashSet<String> {
        let snapshot = self.eval.snapshot;
        snapshot
            .resources
            .iter()
            .filter(|r| {
                r.owner == snapshot.server
                    && snapshot.resource_types.get(&r.id).map(String::as_str) == Some(kind)
            })
            .filter(|r| self.has_permission(r, &[scope]))
            .map(|r| r.name.strip_prefix(prefix).unwrap_or(&r.name).to_owned())
            .collect()
    }

    /// `UserPermissions.isImpersonatable(user)` with this evaluator's identity being the user's: true without a
    /// `Users` resource or a `user-impersonated` permission with associated policies, otherwise the
    /// `user-impersonated` scope among the Users resource's granted scopes.
    pub fn impersonatable(&self) -> bool {
        let Some(users) = self.eval.snapshot.resource_by_name(USERS_RESOURCE) else {
            return true;
        };
        if !self.has_associated(USER_IMPERSONATED_PERMISSION) {
            return true;
        }
        self.has_permission(users, &["user-impersonated"])
    }

    /// `UserPermissions.hasPermission(scopes)` on the `Users` resource; without that resource, `grantIfNoPermission`
    /// grants a request for both `view` and `manage`.
    pub fn users_permission(&self, scopes: &[&str], grant_if_no_permission: bool) -> bool {
        match self.eval.snapshot.resource_by_name(USERS_RESOURCE) {
            Some(r) => self.has_permission(r, scopes),
            None => {
                grant_if_no_permission && scopes.contains(&"manage") && scopes.contains(&"view")
            }
        }
    }

    /// `GroupPermissions.hasPermission(group, scopes)`: false when the group has no resource.
    pub fn group_permission(&self, group_id: &str, scopes: &[&str]) -> bool {
        self.eval
            .snapshot
            .resource_by_name(&format!("{GROUP_RESOURCE_PREFIX}{group_id}"))
            .is_some_and(|r| self.has_permission(r, scopes))
    }

    /// The `getGroupIdsWithViewPermission` loop: the ids of the groups whose resource (`findByType(server, "Group")`)
    /// grants one of `scopes`.
    pub fn group_ids_with(&self, scopes: &[&str]) -> HashSet<String> {
        let snapshot = self.eval.snapshot;
        snapshot
            .resources
            .iter()
            .filter(|r| {
                r.owner == snapshot.server
                    && snapshot.resource_types.get(&r.id).map(String::as_str) == Some(GROUP_TYPE)
            })
            .filter(|r| self.has_permission(r, scopes))
            .map(|r| {
                r.name
                    .strip_prefix(GROUP_RESOURCE_PREFIX)
                    .unwrap_or(&r.name)
                    .to_owned()
            })
            .collect()
    }

    /// `UserPermissions.evaluateHierarchy`: `eval` holds for one of the user's groups or one of their parents.
    pub fn any_in_hierarchy(&self, user_groups: &[String], eval: impl Fn(&str) -> bool) -> bool {
        let snapshot = self.eval.snapshot;
        let mut visited: HashSet<String> = HashSet::new();
        for g in user_groups {
            let mut next = Some(g.clone());
            while let Some(id) = next.take() {
                if visited.contains(&id) {
                    break;
                }
                if eval(&id) {
                    return true;
                }
                next = snapshot.groups.get(&id).and_then(|x| x.parent.clone());
                visited.insert(id);
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::evaluation::{Group, Snapshot, Subject};
    use crate::realm::Realm;
    use std::collections::HashMap;

    const ADMIN: &str = "admin-id";

    fn policy(id: &str, kind: &str, strategy: i64) -> Policy {
        Policy {
            id: id.into(),
            name: id.into(),
            kind: kind.into(),
            strategy,
            negative: false,
            config: HashMap::new(),
            resources: Vec::new(),
            scopes: Vec::new(),
            associated: Vec::new(),
        }
    }

    fn user_policy(id: &str, user: &str, negative: bool) -> Policy {
        let mut p = policy(id, "user", 1);
        p.negative = negative;
        p.config.insert("users".into(), format!("[\"{user}\"]"));
        p
    }

    /// The v1 setup of two groups (`GroupPermissions.initialize`): typed resources owned by the server, one empty
    /// scope permission per scope, and the Users resource with its permissions.
    fn snapshot() -> Snapshot {
        let mut snap = Snapshot {
            server: "rs".into(),
            strategy: 1,
            ..Default::default()
        };
        let scopes = [
            "manage",
            "view",
            "view-members",
            "manage-members",
            "manage-membership",
        ];
        for g in ["g1", "g2"] {
            let rid = format!("res-{g}");
            snap.resources.push(Resource {
                id: rid.clone(),
                name: format!("group.resource.{g}"),
                owner: "rs".into(),
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
            });
            snap.resource_types.insert(rid.clone(), GROUP_TYPE.into());
            for s in scopes {
                let pid = format!("{s}.{g}");
                let mut p = policy(&pid, "scope", 1);
                p.resources.push(rid.clone());
                p.scopes.push(s.into());
                snap.links.push((rid.clone(), pid));
                snap.policies.push(p);
            }
            snap.groups.insert(
                g.into(),
                Group {
                    name: g.into(),
                    parent: None,
                },
            );
        }
        snap.policies.push(user_policy("me", ADMIN, false));
        snap.policies.push(user_policy("not-me", ADMIN, true));
        snap
    }

    fn set_policies(snap: &mut Snapshot, permission: &str, policies: &[&str]) {
        let p = snap
            .policies
            .iter_mut()
            .find(|p| p.id == permission)
            .unwrap();
        p.associated = policies.iter().map(|s| s.to_string()).collect();
    }

    fn with<T>(snap: &Snapshot, f: impl FnOnce(&V1) -> T) -> T {
        let tables = crate::realm::seed::master_realm(None, &HashMap::new()).unwrap();
        let realm = Realm::from_tables(&tables, "master").unwrap();
        let subject = Subject {
            id: ADMIN.into(),
            ..Default::default()
        };
        let v1 = V1 {
            eval: Evaluator {
                snapshot: snap,
                realm: &realm,
                subject: &subject,
            },
            model: false,
        };
        f(&v1)
    }

    #[test]
    fn empty_permissions_grant_nothing() {
        let snap = snapshot();
        with(&snap, |v1| {
            assert!(!v1.group_permission("g1", &["view-members", "manage-members"]));
            assert!(
                v1.group_ids_with(&["view-members", "manage-members"])
                    .is_empty()
            );
        });
    }

    #[test]
    fn a_granting_view_members_permission_grants_that_group_only() {
        let mut snap = snapshot();
        set_policies(&mut snap, "view-members.g1", &["me"]);
        with(&snap, |v1| {
            assert!(v1.group_permission("g1", &["view-members", "manage-members"]));
            assert!(!v1.group_permission("g1", &["manage-members"]));
            assert!(!v1.group_permission("g2", &["view-members"]));
            assert_eq!(
                v1.group_ids_with(&["view-members", "manage-members"]),
                HashSet::from(["g1".to_owned()])
            );
        });
    }

    #[test]
    fn a_denying_permission_of_the_resource_removes_its_scope_under_unanimous() {
        let mut snap = snapshot();
        set_policies(&mut snap, "view-members.g1", &["me"]);
        set_policies(&mut snap, "manage-members.g1", &["not-me"]);
        with(&snap, |v1| {
            assert!(v1.group_permission("g1", &["view-members"]));
            assert!(!v1.group_permission("g1", &["manage-members"]));
        });
    }

    #[test]
    fn users_resource_absent_grants_only_with_grant_if_no_permission() {
        let snap = snapshot();
        with(&snap, |v1| {
            assert!(!v1.users_permission(&["view", "manage"], false));
            assert!(v1.users_permission(&["view", "manage"], true));
            assert!(!v1.users_permission(&["view"], true));
        });
    }

    #[test]
    fn resourceless_scope_permission_applies_to_every_resource_with_the_scope() {
        let mut snap = snapshot();
        let mut p = policy("all-view", "scope", 1);
        p.scopes.push("view".into());
        p.associated.push("me".into());
        snap.policies.push(p);
        with(&snap, |v1| {
            assert!(v1.group_permission("g2", &["view"]));
            assert!(!v1.group_permission("g2", &["manage"]));
        });
    }

    #[test]
    fn permissive_and_disabled_servers() {
        let mut snap = snapshot();
        snap.policies.retain(|p| p.kind != "scope");
        snap.links.clear();
        snap.enforcement = 1;
        with(&snap, |v1| assert!(v1.group_permission("g1", &["view"])));
        snap.enforcement = 0;
        with(&snap, |v1| assert!(!v1.group_permission("g1", &["view"])));
        snap.enforcement = 2;
        with(&snap, |v1| assert!(v1.group_permission("g1", &["manage"])));
    }

    /// A client resource with the client scopes' empty permissions (`ClientPermissions.initialize`).
    fn with_client(snap: &mut Snapshot, client: &str) {
        let rid = format!("res-{client}");
        let scopes = ["view", "manage", "configure", "map-roles"];
        snap.resources.push(Resource {
            id: rid.clone(),
            name: format!("{CLIENT_RESOURCE_PREFIX}{client}"),
            owner: "rs".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
        });
        snap.resource_types.insert(rid.clone(), CLIENT_TYPE.into());
        for s in scopes {
            let pid = format!("{s}.permission.client.{client}");
            let mut p = policy(&pid, "scope", 1);
            p.resources.push(rid.clone());
            p.scopes.push(s.into());
            snap.links.push((rid.clone(), pid));
            snap.policies.push(p);
        }
    }

    #[test]
    fn client_permission_needs_associated_policies_and_evaluates_the_one_scope() {
        let mut snap = snapshot();
        with_client(&mut snap, "c1");
        with(&snap, |v1| {
            assert!(!v1.client_permission("c1", "view.permission.client.", "view"))
        });
        set_policies(&mut snap, "view.permission.client.c1", &["me"]);
        set_policies(&mut snap, "configure.permission.client.c1", &["not-me"]);
        with(&snap, |v1| {
            assert!(v1.client_permission("c1", "view.permission.client.", "view"));
            assert!(!v1.client_permission("c1", "configure.permission.client.", "configure"));
            assert!(!v1.client_permission("c2", "view.permission.client.", "view"));
            assert_eq!(v1.client_ids_with("view"), HashSet::from(["c1".to_owned()]));
            assert!(v1.client_ids_with("manage").is_empty());
        });
    }

    #[test]
    fn impersonatable_without_users_resource_or_policies() {
        let mut snap = snapshot();
        with(&snap, |v1| assert!(v1.impersonatable()));
        snap.resources.push(Resource {
            id: "users".into(),
            name: USERS_RESOURCE.into(),
            owner: "rs".into(),
            scopes: vec!["user-impersonated".into(), "impersonate".into()],
        });
        let mut p = policy(USER_IMPERSONATED_PERMISSION, "scope", 1);
        p.resources.push("users".into());
        p.scopes.push("user-impersonated".into());
        snap.links.push(("users".into(), p.id.clone()));
        snap.policies.push(p);
        with(&snap, |v1| assert!(v1.impersonatable()));
        set_policies(&mut snap, USER_IMPERSONATED_PERMISSION, &["not-me"]);
        with(&snap, |v1| assert!(!v1.impersonatable()));
        set_policies(&mut snap, USER_IMPERSONATED_PERMISSION, &["me"]);
        with(&snap, |v1| assert!(v1.impersonatable()));
    }

    #[test]
    fn hierarchy_walks_parents() {
        let mut snap = snapshot();
        snap.groups.insert(
            "child".into(),
            Group {
                name: "child".into(),
                parent: Some("g1".into()),
            },
        );
        set_policies(&mut snap, "view-members.g1", &["me"]);
        with(&snap, |v1| {
            let groups = vec!["child".to_owned()];
            assert!(v1.any_in_hierarchy(&groups, |g| v1.group_permission(g, &["view-members"])));
            let other = vec!["g2".to_owned()];
            assert!(!v1.any_in_hierarchy(&other, |g| v1.group_permission(g, &["view-members"])));
        });
    }
}
