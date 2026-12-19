//! `policy/evaluate` of a regular resource server (not the admin permissions client): `DefaultPolicyEvaluator`
//! over one `ResourcePermission` at a time (the resource's policies, its type's policies, the scope permissions that
//! name none of a resource), `DecisionPermissionCollector` as `PolicyEvaluationService.EvaluationDecisionCollector`
//! specialises it, and `PolicyEvaluationResponseBuilder`'s answer.
//!
//! The identity policies (user, role, group, client, aggregate, time, deployed scripts) are the ones the admin
//! permissions evaluation uses ([`super::Evaluator::effect`]); UMA permissions (`uma`) and the permission tickets
//! behind `Permissions.all` are handled elsewhere.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{Effect, Evaluator, Policy, PolicyResult, Resource, SCRIPT_SCOPE, View, granted_by};

/// A JSON string literal (Jackson writes the text as is, escaping quotes, backslashes and control characters).
fn json_string(text: &str) -> String {
    serde_json::Value::String(text.to_owned()).to_string()
}

/// A `ResourcePermission`: the requested resource (none for scopes no resource carries) and its resolved scopes, in
/// order.
#[derive(Debug, Clone)]
pub struct Perm {
    pub resource: Option<Resource>,
    pub scopes: Vec<String>,
}

/// What evaluating one permission left in the collector.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// A `Result` exists for the permission (a policy answered, or the permission was granted outright).
    pub exists: bool,
    /// The result's status is PERMIT: `grantPermission` ran, or the evaluation granted outright.
    pub permit: bool,
    /// The permission's scopes after `grantPermission`'s `retainAll`.
    pub scopes: Vec<String>,
    /// The policies that answered, with their associated policies' effects.
    pub results: Vec<PolicyResult>,
    /// The `Permission` the collector added to the token's `authorization`: `(scopes)`; present when granted.
    pub granted: Option<Vec<String>>,
    /// `ResourcePermission.addClaim` of the script policies that ran (name, value), in order.
    pub claims: Vec<(String, String)>,
}

impl Evaluator<'_> {
    /// `DefaultPolicyEvaluator.evaluate` for `perm`, then `onComplete` of the collector.
    pub fn evaluate_generic(&self, perm: &Perm) -> Outcome {
        let mut out = self.evaluate_generic_policies(perm);
        out.claims = SCRIPT_SCOPE.with(|s| std::mem::take(&mut s.borrow_mut().claims));
        out
    }

    fn evaluate_generic_policies(&self, perm: &Perm) -> Outcome {
        SCRIPT_SCOPE.with(|s| {
            let mut scope = s.borrow_mut();
            scope.resource = perm.resource.clone();
            // `UnboundedPermissionEvaluator` / `IterablePermissionEvaluator`: `setReadOnly(true)` for the evaluation.
            scope.read_only = true;
            scope.failure = None;
            scope.claims.clear();
        });
        let snap = self.snapshot;
        let mut out = Outcome {
            scopes: perm.scopes.clone(),
            ..Default::default()
        };
        let grant_outright = |mut out: Outcome| {
            out.exists = true;
            out.permit = true;
            // `DecisionPermissionCollector.onComplete` of a PERMIT result.
            let has_scopes = perm.resource.as_ref().is_some_and(|r| !r.scopes.is_empty());
            if perm.scopes.is_empty() && has_scopes {
                return out;
            }
            out.granted = Some(perm.scopes.clone());
            out
        };
        if snap.enforcement == 2 {
            return grant_outright(out);
        }
        let mut policies: Vec<&Policy> = Vec::new();
        if let Some(resource) = &perm.resource {
            policies.extend(snap.policies_of(&resource.id));
            if let Some(ty) = snap.resource_types.get(&resource.id) {
                policies.extend(snap.policies.iter().filter(|p| {
                    p.resource_type() == Some(ty.as_str()) && !p.associated.is_empty()
                }));
                if resource.owner != snap.server {
                    for typed in snap
                        .resources
                        .iter()
                        .filter(|r| snap.resource_types.get(&r.id) == Some(ty))
                    {
                        policies.extend(snap.policies_of(&typed.id));
                    }
                }
            }
        }
        if !perm.scopes.is_empty() {
            policies.extend(snap.policies.iter().filter(|p| {
                p.kind == "scope"
                    && p.resources.is_empty()
                    && p.resource_type().is_none()
                    && p.scopes.iter().any(|s| perm.scopes.contains(s))
            }));
        }
        if policies.is_empty() {
            if snap.enforcement == 1 {
                return grant_outright(out);
            }
            return out;
        }
        // `AbstractPermissionProvider.evaluate` per permission policy, the associated effects cached per permission.
        let mut cache: HashMap<String, Effect> = HashMap::new();
        for p in policies {
            if p.kind != "resource" && p.kind != "scope" && p.kind != "uma" {
                continue;
            }
            // `UMAPolicyProvider.evaluate`: a resource the identity owns is granted without its policies.
            if p.kind == "uma"
                && perm
                    .resource
                    .as_ref()
                    .is_some_and(|r| r.owner == self.subject.id)
            {
                if !out.results.iter().any(|r| r.policy == p.id) {
                    out.results.push(PolicyResult {
                        policy: p.id.clone(),
                        associated: vec![(p.id.clone(), Effect::Permit)],
                    });
                }
                continue;
            }
            for a in &p.associated {
                let Some(assoc) = snap.policy(a) else {
                    continue;
                };
                let effect = *cache
                    .entry(a.clone())
                    .or_insert_with(|| self.effect(View::Token, assoc, 0));
                let entry = match out.results.iter().position(|r| r.policy == p.id) {
                    Some(i) => &mut out.results[i],
                    None => {
                        out.results.push(PolicyResult {
                            policy: p.id.clone(),
                            associated: Vec::new(),
                        });
                        out.results.last_mut().unwrap()
                    }
                };
                match entry.associated.iter_mut().find(|(id, _)| id == a) {
                    Some(e) => e.1 = effect,
                    None => entry.associated.push((a.clone(), effect)),
                }
            }
        }
        if out.results.is_empty() {
            return out;
        }
        out.exists = true;
        // `DecisionPermissionCollector.onComplete` of a result with status DENY.
        let granted = self.collect_generic(perm, &out.results);
        if let Some(granted) = granted {
            out.permit = true;
            out.scopes = perm
                .scopes
                .iter()
                .filter(|s| granted.contains(*s))
                .cloned()
                .collect();
            out.granted = Some(out.scopes.clone());
        }
        out
    }

    /// The scopes `DecisionPermissionCollector.onComplete` grants a result whose status is DENY, `None` when it
    /// grants nothing.
    fn collect_generic(&self, perm: &Perm, results: &[PolicyResult]) -> Option<BTreeSet<String>> {
        let snap = self.snapshot;
        let resource = perm.resource.as_ref();
        let mut granted: BTreeSet<String> = BTreeSet::new();
        let mut denied: BTreeSet<String> = BTreeSet::new();
        let mut resource_granted = false;
        let mut any_deny = false;
        let mut user_managed: Vec<&super::Policy> = Vec::new();
        for result in results {
            let Some(policy) = snap.policy(&result.policy) else {
                continue;
            };
            let effects: Vec<Effect> = result.associated.iter().map(|(_, e)| *e).collect();
            let contains_resource = resource.is_some_and(|r| policy.resources.contains(&r.id));
            let is_scope = policy.kind == "scope";
            let is_resource = policy.kind == "resource";
            if granted_by(policy.strategy, &effects, policy.associated.len()) {
                if is_scope {
                    for scope in &perm.scopes {
                        // `Evaluation.isGranted(policy, scope)`.
                        if policy.scopes.contains(scope) {
                            granted.insert(scope.clone());
                            if resource.is_some_and(|r| !r.scopes.contains(scope)) {
                                denied.remove(scope);
                            }
                        }
                    }
                } else if is_resource {
                    granted.extend(perm.scopes.iter().cloned());
                } else if policy.kind == "uma"
                    && resource.is_some_and(|r| snap.owner_managed.contains(&r.id))
                {
                    user_managed.push(policy);
                }
                if !resource_granted {
                    // `isGrantingAccessToResource`: a scope permission only for a resource another owner holds.
                    let granting = !is_scope || resource.is_some_and(|r| r.owner != snap.server);
                    resource_granted = granting && contains_resource;
                }
            } else {
                if is_resource {
                    if contains_resource || !resource_granted {
                        denied.extend(perm.scopes.iter().cloned());
                    }
                } else if contains_resource || policy.resources.is_empty() {
                    denied.extend(policy.scopes.iter().cloned());
                }
                any_deny = true;
            }
        }
        if snap.strategy == 0 {
            for g in &granted {
                denied.remove(g);
            }
        }
        for d in &denied {
            granted.remove(d);
        }
        if user_managed.is_empty() {
            if !resource_granted && granted.is_empty() && !perm.scopes.is_empty() {
                return None;
            }
        } else {
            for p in &user_managed {
                for s in &p.scopes {
                    if perm.scopes.is_empty() || perm.scopes.contains(s) {
                        granted.insert(s.clone());
                    }
                }
            }
            if granted.is_empty() && resource.is_some_and(|r| !r.scopes.is_empty()) {
                return None;
            }
            any_deny = false;
        }
        if any_deny && granted.is_empty() {
            return None;
        }
        Some(granted)
    }
}

/// One `Permission` of the evaluated token's `authorization` claim.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenPermission {
    pub resource: Option<(String, String)>,
    pub scopes: Vec<String>,
}

/// The answer's pieces: the `PolicyEvaluationResponse` without its `rpt`, and the permissions the token carries.
pub struct Response {
    pub status_permit: bool,
    /// The JSON members of the answer before `rpt`: `"results":[...],"entitlements":false,"status":"..."`.
    pub members: String,
    pub permissions: Vec<TokenPermission>,
}

/// `PolicyEvaluationResponseBuilder.build` (the generic part) over the evaluated permissions in order.
pub fn build_response(ev: &Evaluator<'_>, evaluated: &[(Perm, Outcome)]) -> Response {
    let snap = ev.snapshot;
    // `DecisionPermissionCollector.permissions`: a `LinkedHashSet` of `Permission` (equal resource id and a shared
    // scope, or both without scopes).
    let mut permissions: Vec<TokenPermission> = Vec::new();
    let mut add = |p: TokenPermission| {
        let same = |q: &TokenPermission| {
            q.resource.as_ref().map(|r| &r.0) == p.resource.as_ref().map(|r| &r.0)
                && ((q.scopes.is_empty() && p.scopes.is_empty())
                    || p.scopes.iter().any(|s| q.scopes.contains(s)))
        };
        if !permissions.iter().any(same) {
            permissions.push(p);
        }
    };
    struct Rep {
        id: Option<String>,
        name: String,
        permit: bool,
        scopes: Vec<String>,
        policies: Vec<String>,
    }
    let mut reps: Vec<Rep> = Vec::new();
    for (perm, out) in evaluated {
        if !out.exists {
            continue;
        }
        if let Some(scopes) = &out.granted {
            match &perm.resource {
                Some(r) => add(TokenPermission {
                    resource: Some((r.id.clone(), r.name.clone())),
                    scopes: scopes.clone(),
                }),
                None if !scopes.is_empty() => add(TokenPermission {
                    resource: None,
                    scopes: scopes.clone(),
                }),
                None => {}
            }
        }
        let mut policies = Vec::new();
        for r in &out.results {
            let associated: Vec<String> = r
                .associated
                .iter()
                .map(|(a, e)| policy_json(ev, a, *e, String::new(), None))
                .collect();
            let effects: Vec<Effect> = r.associated.iter().map(|(_, e)| *e).collect();
            let policy = snap.policy(&r.policy);
            let declared = policy.map_or(0, |p| p.associated.len());
            let strategy = policy.map_or(1, |p| p.strategy);
            let effect = if granted_by(strategy, &effects, declared) {
                Effect::Permit
            } else {
                Effect::Deny
            };
            // A resource permission shows the evaluated resource's scopes.
            let own_scopes = (policy.is_some_and(|p| p.kind == "resource"))
                .then(|| perm.resource.as_ref().map(|r| r.scopes.clone()))
                .flatten();
            policies.push(policy_json(
                ev,
                &r.policy,
                effect,
                associated.join(","),
                own_scopes,
            ));
        }
        let (id, name) = match &perm.resource {
            Some(r) => (Some(r.id.clone()), r.name.clone()),
            None => (None, String::new()),
        };
        reps.push(Rep {
            id,
            name,
            permit: out.permit,
            scopes: out.scopes.clone(),
            policies,
        });
    }
    let status_permit = !reps.iter().any(|r| !r.permit);
    // Sorted by resource name, grouped by resource id (the first result of a group is the one answered).
    reps.sort_by(|a, b| {
        let key = |r: &Rep| match &r.id {
            Some(_) => r.name.clone(),
            None => format!("Any Resource with Scopes {}", names_list(&r.scopes)),
        };
        key(a).cmp(&key(b))
    });
    let mut groups: Vec<(Option<String>, Rep)> = Vec::new();
    for rep in reps {
        match groups.iter_mut().find(|(id, _)| *id == rep.id) {
            None => groups.push((rep.id.clone(), rep)),
            Some((_, first)) => {
                if rep.permit {
                    first.permit = true;
                }
                first.policies.extend(rep.policies);
            }
        }
    }
    let mut results = Vec::new();
    for (_, rep) in groups {
        let scope_reps: Vec<String> = rep
            .scopes
            .iter()
            .map(|s| {
                let id = snap.scope_ids.get(s).cloned().unwrap_or_default();
                format!(r#"{{"id":{},"name":{}}}"#, json_string(&id), json_string(s))
            })
            .collect();
        let resource_json = match &rep.id {
            Some(id) => {
                let name = if rep.scopes.is_empty() {
                    rep.name.clone()
                } else {
                    format!("{} with scopes {}", rep.name, names_list(&rep.scopes))
                };
                format!(r#""name":{},"_id":{}"#, json_string(&name), json_string(id))
            }
            None => format!(
                r#""name":{}"#,
                json_string(&format!(
                    "Any Resource with Scopes {}",
                    names_list(&rep.scopes)
                ))
            ),
        };
        let status = if rep.permit { "PERMIT" } else { "DENY" };
        let allowed = if rep.permit {
            scope_reps.join(",")
        } else {
            String::new()
        };
        results.push(format!(
            r#"{{"resource":{{{resource_json}}},"scopes":[{}],"policies":[{}],"status":"{status}","allowedScopes":[{allowed}],"deniedScopes":[]}}"#,
            scope_reps.join(","),
            rep.policies.join(",")
        ));
    }
    let status = if status_permit { "PERMIT" } else { "DENY" };
    Response {
        status_permit,
        members: format!(
            r#""results":[{}],"entitlements":false,"status":"{status}""#,
            results.join(",")
        ),
        permissions,
    }
}

/// `List.toString()` of scope names: `[a, b]`.
fn names_list(names: &[String]) -> String {
    format!("[{}]", names.join(", "))
}

/// `PolicyEvaluationResponseBuilder.toRepresentation` of one policy result: `own_scopes` replaces the policy's scopes
/// (a resource permission shows the evaluated resource's); a DENY lists the policy's own scopes.
fn policy_json(
    ev: &Evaluator<'_>,
    id: &str,
    effect: Effect,
    associated: String,
    own_scopes: Option<Vec<String>>,
) -> String {
    let snap = ev.snapshot;
    let Some(p) = snap.policy(id) else {
        return "null".to_owned();
    };
    let resource_names: Vec<String> = p
        .resources
        .iter()
        .filter_map(|r| snap.resource(r).map(|r| json_string(&r.name)))
        .collect();
    let scope_names: Vec<String> = p.scopes.iter().map(|s| json_string(s)).collect();
    let shown: Vec<String> = match &own_scopes {
        Some(s) => s.iter().map(|s| json_string(s)).collect(),
        None => scope_names.clone(),
    };
    let strategy = match p.strategy {
        0 => "AFFIRMATIVE",
        2 => "CONSENSUS",
        _ => "UNANIMOUS",
    };
    let mut policy = vec![
        format!(r#""id":{}"#, json_string(&p.id)),
        format!(r#""name":{}"#, json_string(&p.name)),
        format!(r#""type":{}"#, json_string(&p.kind)),
    ];
    if let Some(d) = snap.descriptions.get(id) {
        policy.push(format!(r#""description":{}"#, json_string(d)));
    }
    policy.push(format!(r#""resources":[{}]"#, resource_names.join(",")));
    policy.push(format!(r#""scopes":[{}]"#, shown.join(",")));
    policy.push(r#""logic":"POSITIVE""#.to_owned());
    policy.push(format!(r#""decisionStrategy":"{strategy}""#));
    policy.push(r#""config":{}"#.to_owned());
    let deny = effect == Effect::Deny;
    format!(
        r#"{{"policy":{{{}}},"status":"{}","associatedPolicies":[{}],"scopes":[{}]}}"#,
        policy.join(","),
        if deny { "DENY" } else { "PERMIT" },
        associated,
        if deny {
            scope_names.join(",")
        } else {
            String::new()
        }
    )
}

/// The `authorization` claim of the evaluated token (`AccessToken.Authorization`): `claims` are the request's
/// `context.attributes`, which every permission carries.
pub fn authorization_json(
    permissions: &[TokenPermission],
    claims: &[(String, Vec<String>)],
) -> String {
    let claims_json = if claims.is_empty() {
        None
    } else {
        let sorted: BTreeMap<&String, &Vec<String>> = claims.iter().map(|(k, v)| (k, v)).collect();
        let entries: Vec<String> = sorted
            .iter()
            .map(|(k, v)| {
                let values: Vec<String> = v.iter().map(|x| json_string(x)).collect();
                format!("{}:[{}]", json_string(k), values.join(","))
            })
            .collect();
        Some(format!(r#""claims":{{{}}}"#, entries.join(",")))
    };
    let items: Vec<String> = permissions
        .iter()
        .map(|p| {
            let mut members = Vec::new();
            if !p.scopes.is_empty() {
                let scopes: Vec<String> = p.scopes.iter().map(|s| json_string(s)).collect();
                members.push(format!(r#""scopes":[{}]"#, scopes.join(",")));
            }
            if let Some((id, name)) = &p.resource {
                members.push(format!(r#""rsid":{}"#, json_string(id)));
                members.push(format!(r#""rsname":{}"#, json_string(name)));
            }
            members.extend(claims_json.clone());
            format!("{{{}}}", members.join(","))
        })
        .collect();
    format!(r#"{{"permissions":[{}]}}"#, items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_authorization_claim_lists_the_granted_permissions() {
        let permissions = vec![
            TokenPermission {
                resource: Some(("r1".into(), "doc".into())),
                scopes: vec!["read".into()],
            },
            TokenPermission {
                resource: Some(("r2".into(), "bare".into())),
                scopes: Vec::new(),
            },
            TokenPermission {
                resource: None,
                scopes: vec!["admin".into()],
            },
        ];
        assert_eq!(
            authorization_json(&permissions, &[]),
            r#"{"permissions":[{"scopes":["read"],"rsid":"r1","rsname":"doc"},{"rsid":"r2","rsname":"bare"},{"scopes":["admin"]}]}"#
        );
        assert_eq!(
            authorization_json(
                &permissions[2..],
                &[("k".into(), vec!["a".into(), "b".into()])]
            ),
            r#"{"permissions":[{"scopes":["admin"],"claims":{"k":["a","b"]}}]}"#
        );
    }
}
