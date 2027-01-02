//! The old suite's authorization run-on-server lambdas, matched by capturing class and method name.
//! Each is a method reference to a static method of the test class (`javap -p -c` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`: `invokedynamic … run:()RunOnServer`, so nothing is captured
//! and `implMethodName` is the method's own name):
//!
//! - `authz.PolicyEvaluationTest`'s twelve `testCheck…` / `testCachedDecisionsWithNegativePolicies` bodies: policies
//!   created through the policy store (`RepresentationToModel.toModel`) on `resource-server-test` of realm
//!   `authz-test`, then either one `PolicyProvider.evaluate` over a `DefaultEvaluation` the test builds itself (the
//!   provider's own effect, see [`Evaluator::provider_effect`]) or a `PermissionEvaluator` over one
//!   `ResourcePermission` (`DefaultPolicyEvaluator`, see [`Evaluator::evaluate_generic`]).
//! - `authz.PolicyEvaluationCompositeRoleTest::setup`: realm `test` gets client `myclient` with a role, its resource
//!   server, a role policy, a scope permission over `myresource`/`myscope`, a composite realm role and user `user`.
//! - `authz.UserManagedPermissionServiceRunOnServerHelpers`' two lambdas over `resource-server-test`'s policies: what
//!   the deletion of a resource and of its owner leaves behind.
//!
//! The test's identity is an anonymous `Identity` (no id, no attributes), its context `DefaultEvaluationContext`'s
//! base attributes (the run-on-server request's address, the realm's name) with the test's overrides.
//!
//! Every model write a body makes is committed before the next read of the store, where the oracle's session sees its
//! own changes in one transaction: a body that fails after a write leaves that write in place (the old suite removes
//! the realm after each test either way).

use serde_json::{Value, json};

use crate::authz::RowExt;
use crate::authz::evaluation::{
    Effect, Evaluator, Perm, Resource, ScriptRequest, Snapshot, Subject, format_date_time,
    set_script_request, take_script_failure,
};
use crate::authz::resource_server::{self as model, Mode};
use crate::java::jser::Value as JValue;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;
use crate::realm::import::{roles, users};
use crate::realm::rows::Staging;
use crate::store::{self, Write};

use super::junit4;

const POLICY_EVALUATION_TEST: &str = "org.keycloak.testsuite.authz.PolicyEvaluationTest";
const COMPOSITE_ROLE_TEST: &str = "org.keycloak.testsuite.authz.PolicyEvaluationCompositeRoleTest";
const UMA_HELPERS: &str =
    "org.keycloak.testsuite.authz.UserManagedPermissionServiceRunOnServerHelpers";

/// `PolicyEvaluationTest`'s realm and resource server client.
const AUTHZ_TEST: &str = "authz-test";
const RESOURCE_SERVER_TEST: &str = "resource-server-test";
/// `AuthRealm.TEST`.
const TEST: &str = "test";

/// What a recognised lambda does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lambda {
    DateAndTime,
    UserInGroup,
    UserInRole,
    UserInClientRole,
    GroupInRole,
    UserRealmRoles,
    UserClientRoles,
    UserGroups,
    UserAttributes,
    ResourceAttributes,
    ReadOnlyInstances,
    CachedDecisionsWithNegativePolicies,
    CompositeRoleSetup,
    UmaResourceDeleted,
    UmaOwnerDeleted,
}

fn recognise(capturing: &str, method: &str, args: &[JValue]) -> Option<Lambda> {
    if !args.is_empty() {
        return None;
    }
    Some(match (capturing, method) {
        (POLICY_EVALUATION_TEST, "testCheckDateAndTime") => Lambda::DateAndTime,
        (POLICY_EVALUATION_TEST, "testCheckUserInGroup") => Lambda::UserInGroup,
        (POLICY_EVALUATION_TEST, "testCheckUserInRole") => Lambda::UserInRole,
        (POLICY_EVALUATION_TEST, "testCheckUserInClientRole") => Lambda::UserInClientRole,
        (POLICY_EVALUATION_TEST, "testCheckGroupInRole") => Lambda::GroupInRole,
        (POLICY_EVALUATION_TEST, "testCheckUserRealmRoles") => Lambda::UserRealmRoles,
        (POLICY_EVALUATION_TEST, "testCheckUserClientRoles") => Lambda::UserClientRoles,
        (POLICY_EVALUATION_TEST, "testCheckUserGroups") => Lambda::UserGroups,
        (POLICY_EVALUATION_TEST, "testCheckUserAttributes") => Lambda::UserAttributes,
        (POLICY_EVALUATION_TEST, "testCheckResourceAttributes") => Lambda::ResourceAttributes,
        (POLICY_EVALUATION_TEST, "testCheckReadOnlyInstances") => Lambda::ReadOnlyInstances,
        (POLICY_EVALUATION_TEST, "testCachedDecisionsWithNegativePolicies") => {
            Lambda::CachedDecisionsWithNegativePolicies
        }
        (COMPOSITE_ROLE_TEST, "setup") => Lambda::CompositeRoleSetup,
        // `session -> { … }` returned by a static method: the names `javap` shows in the 26.5.3 old-suite build.
        (UMA_HELPERS, "lambda$testRemovePoliciesOnResourceDelete$f7432996$1") => {
            Lambda::UmaResourceDeleted
        }
        (UMA_HELPERS, "lambda$testRemovePolicyWhenOwnerDeleted$f7432996$1") => {
            Lambda::UmaOwnerDeleted
        }
        _ => return None,
    })
}

pub(super) async fn run(
    capturing: &str,
    method: &str,
    args: &[JValue],
) -> Option<Result<Answer, String>> {
    let lambda = recognise(capturing, method, args)?;
    Some(match Box::pin(body(lambda)).await {
        Ok(()) => Ok(Answer::Nothing),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

fn deref<T>(v: Option<T>) -> Result<T, Stop> {
    v.ok_or(Stop::Thrown(Thrown::NullPointer))
}

fn model_error(e: model::Error) -> Stop {
    Stop::Server(e.message().to_owned())
}

/// `Decision.Effect.toString()`, `null` for none.
fn effect_text(effect: Option<Effect>) -> &'static str {
    match effect {
        Some(Effect::Permit) => "PERMIT",
        Some(Effect::Deny) => "DENY",
        None => "null",
    }
}

/// `assertEquals(Effect.PERMIT, evaluation.getEffect())` (`failNotEquals(null, …)`).
fn assert_permit(effect: Option<Effect>) -> Result<(), Stop> {
    assert_effect(Effect::Permit, effect)
}

fn assert_effect(expected: Effect, effect: Option<Effect>) -> Result<(), Stop> {
    if effect == Some(expected) {
        return Ok(());
    }
    Err(Stop::Thrown(Thrown::Assertion(format!(
        "expected:<{}> but was:<{}>",
        effect_text(Some(expected)),
        effect_text(effect)
    ))))
}

/// `Assert.assertNull(evaluation.getEffect())`.
fn assert_no_effect(effect: Option<Effect>) -> Result<(), Stop> {
    Ok(junit4::assert_null(effect.map(|e| effect_text(Some(e))))?)
}

/// One session's model writes over one realm and one resource server: the rows staged, then written together.
struct Tx {
    realm: std::sync::Arc<Realm>,
    st: Staging,
}

impl Tx {
    /// The realm's rows the model resolves names with, plus the resource servers named.
    async fn open(realm: &str, servers: &[&str]) -> Result<Tx, Stop> {
        let realm = deref(crate::realm::realm(realm))?;
        let id = realm.id.clone();
        let by_realm = || vec![("realm_id", json!(id))];
        let mut tables = crate::admin::clients::stored(&[
            ("realm", vec![("id", json!(id))]),
            ("client", by_realm()),
            ("keycloak_role", by_realm()),
            ("keycloak_group", by_realm()),
            ("user_entity", by_realm()),
            ("realm_default_groups", by_realm()),
            ("required_action_provider", by_realm()),
        ])
        .await?;
        for server in servers {
            crate::authz::stored::merge(
                &mut tables,
                crate::authz::stored::resource_server_rows(server).await?,
            );
        }
        Ok(Tx {
            realm,
            st: Staging::stored(tables),
        })
    }

    /// `PolicyStore.create(server, representation)` through `AuthorizationProvider`'s wrapper
    /// (`RepresentationToModel.toModel`: `onImport` for a generic `PolicyRepresentation`, else `onCreate`): the
    /// representation's `resources`, `scopes` and `policies` are found by id, else by name.
    fn create_policy(&mut self, rs: &str, rep: &Value, mode: Mode) -> Result<String, Stop> {
        let name = rep["name"].as_str().unwrap_or_default().to_owned();
        if model::policy_by_name(&self.st, rs, &name).is_some() {
            // `ModelDuplicateException` (the policy's unique name per resource server).
            return Err(Stop::Server(format!(
                "Policy with name [{name}] already exists"
            )));
        }
        let mut resolved = rep.clone();
        let list = |k: &str| -> Vec<String> {
            rep[k]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        };
        if rep["resources"].is_array() {
            let mut ids = Vec::new();
            for r in list("resources") {
                let row = self
                    .st
                    .find(
                        "resource_server_resource",
                        &[("resource_server_id", rs), ("id", &r)],
                    )
                    .or_else(|| {
                        self.st.find(
                            "resource_server_resource",
                            &[("resource_server_id", rs), ("name", &r), ("owner", rs)],
                        )
                    });
                let Some(row) = row else {
                    return Err(Stop::Server(format!(
                        "Resource [{r}] does not exist or is not owned by the resource server."
                    )));
                };
                ids.push(row.s("id").to_owned());
            }
            resolved["resources"] = json!(ids);
        }
        if rep["scopes"].is_array() {
            let mut ids = Vec::new();
            for s in list("scopes") {
                let Some(id) = model::scope_id(&self.st, rs, &s, true) else {
                    return Err(Stop::Server(format!(
                        "Scope with id or name [{s}] does not exist"
                    )));
                };
                ids.push(id);
            }
            resolved["scopes"] = json!(ids);
        }
        if rep["policies"].is_array() {
            let mut ids = Vec::new();
            for p in list("policies") {
                let Some(id) = model::policy_by_id(&self.st, rs, &p)
                    .or_else(|| model::policy_by_name(&self.st, rs, &p))
                else {
                    return Err(Stop::Server(format!("Policy [{p}] does not exist")));
                };
                ids.push(id);
            }
            resolved["policies"] = json!(ids);
        }
        let kind = rep["type"].as_str().unwrap_or_default();
        let id = rep["id"].as_str().map(str::to_owned);
        let id = model::insert_policy(&mut self.st, rs, id, kind, &name, None);
        let realm_id = self.realm.id.clone();
        model::policy_to_model(&mut self.st, &realm_id, rs, &id, &resolved, mode)
            .map_err(model_error)?;
        Ok(id)
    }

    /// `ScopeStore.create(server, name)`.
    fn create_scope(&mut self, rs: &str, name: &str) -> Result<String, Stop> {
        if model::scope_id(&self.st, rs, name, true).is_some() {
            return Err(Stop::Server(format!(
                "Scope with name [{name}] already exists"
            )));
        }
        model::scope_to_model(&mut self.st, rs, &json!({ "name": name }), false)
            .map_err(model_error)
    }

    /// `ResourceStore.create(server, name, owner)` (the owner here is always the resource server's client), then
    /// `setAttribute` and `updateScopes` as the test calls them.
    fn create_resource(
        &mut self,
        rs: &str,
        name: &str,
        attributes: &[(&str, &[&str])],
        scopes: &[&str],
    ) -> Result<String, Stop> {
        let attributes: serde_json::Map<String, Value> = attributes
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!(v)))
            .collect();
        let rep = json!({
            "name": name,
            "attributes": attributes,
            "scopes": scopes.iter().map(|s| json!({ "id": s })).collect::<Vec<_>>(),
        });
        let realm_id = self.realm.id.clone();
        model::resource_to_model(&mut self.st, &realm_id, rs, &rep).map_err(model_error)
    }

    /// The session's commit: every staged change in one transaction, then the read model reloaded.
    async fn commit(self) -> Result<(), Stop> {
        let (_, writes) = self.st.finish();
        commit(writes).await
    }
}

async fn commit(writes: Vec<Write>) -> Result<(), Stop> {
    store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// The evaluation side of a body: the realm as the session's context realm, the resource server's snapshot (read
/// after the body's writes), and the test's anonymous identity.
struct Eval {
    realm: std::sync::Arc<Realm>,
    snapshot: Snapshot,
    subject: Subject,
}

impl Eval {
    async fn load(realm: &str, rs: &str) -> Result<Eval, Stop> {
        let realm = deref(crate::realm::realm(realm))?;
        let tables = crate::authz::stored::import_rows(&realm.id, rs).await?;
        Ok(Eval {
            snapshot: Snapshot::from_tables(rs, &tables),
            realm,
            // `Identity.getId()` is null: no user, no roles, no groups; not a `KeycloakIdentity`, so no `kc.client.id`.
            subject: Subject::default(),
        })
    }

    fn evaluator(&self) -> Evaluator<'_> {
        Evaluator {
            snapshot: &self.snapshot,
            realm: &self.realm,
            subject: &self.subject,
        }
    }

    /// `createEvaluation(…)` then `provider.evaluate(evaluation)`: the policy alone, the effect it set. A provider
    /// that throws (a script's `RuntimeException`) is a server failure here, where the oracle serializes it.
    fn provider_effect(
        &self,
        policy: &str,
        resource: Option<&str>,
        given: Vec<(String, Vec<String>)>,
    ) -> Result<Option<Effect>, Stop> {
        let policy = deref(self.snapshot.policy(policy))?.clone();
        let resource = resource.and_then(|r| self.snapshot.resource(r)).cloned();
        set_script_request(ScriptRequest {
            given,
            ..Default::default()
        });
        self.evaluator()
            .provider_effect(&policy, resource)
            .map_err(Stop::Server)
    }

    /// `authorization.evaluators().from([new ResourcePermission(resource, scopes, server)], context)
    /// .evaluate(server, null)`: the granted permissions (one at most), or the failure that ended the evaluation.
    fn permissions(&self, resource: &str, scopes: &[&str]) -> Result<Result<usize, String>, Stop> {
        let resource: Resource = deref(self.snapshot.resource(resource))?.clone();
        let names: Vec<String> = scopes
            .iter()
            .filter_map(|id| {
                self.snapshot
                    .scope_ids
                    .iter()
                    .find(|(_, v)| v.as_str() == *id)
                    .map(|(name, _)| name.clone())
            })
            .collect();
        let perm = Perm {
            resource: Some(resource),
            scopes: names,
        };
        // Same thread as `evaluate_generic` and `take_script_failure`: no await between the three.
        set_script_request(ScriptRequest::default());
        let outcome = self.evaluator().evaluate_generic(&perm);
        if let Some(failure) = take_script_failure() {
            return Ok(Err(failure));
        }
        Ok(Ok(usize::from(outcome.granted.is_some())))
    }
}

/// `realm.getClientByClientId("resource-server-test")`'s resource server (`findByClient`): its id.
fn authz_test_server() -> Result<String, Stop> {
    let realm = deref(crate::realm::realm(AUTHZ_TEST))?;
    let client = deref(realm.client_by_client_id(RESOURCE_SERVER_TEST))?
        .id
        .clone();
    Ok(client)
}

/// The resource server's policy ids, those of `owner` or of type `uma` when asked.
fn policy_ids(st: &Staging, rs: &str, kind: Option<&str>, owner: Option<&str>) -> Vec<String> {
    st.rows("resource_server_policy")
        .into_iter()
        .filter(|p| {
            p.s("resource_server_id") == rs
                && kind.is_none_or(|k| p.s("type") == k)
                && owner.is_none_or(|o| p.s("owner") == o)
        })
        .map(|p| p.s("id").to_owned())
        .collect()
}

/// `testRemovePoliciesOnResourceDelete`: marta's one `uma` policy is over `Resource A`; deleting the resource leaves
/// her none.
async fn uma_resource_deleted() -> Result<(), Stop> {
    let rs = authz_test_server()?;
    let realm = deref(crate::realm::realm(AUTHZ_TEST))?;
    let marta = deref(crate::users::by_username(&realm.id, "marta").await?)?
        .id
        .clone();
    let mut tx = Tx::open(AUTHZ_TEST, &[&rs]).await?;
    let policies = policy_ids(&tx.st, &rs, Some("uma"), Some(&marta));
    junit4::assert_equals(1, policies.len() as i64)?;
    let resource = deref(
        tx.st
            .rows("resource_policy")
            .into_iter()
            .find(|l| l.s("policy_id") == policies[0])
            .map(|l| l.s("resource_id").to_owned()),
    )?;
    let name = tx
        .st
        .find("resource_server_resource", &[("id", &resource)])
        .map(|r| r.s("name").to_owned());
    let name = deref(name)?;
    if name != "Resource A" {
        return Err(Stop::Thrown(Thrown::Assertion(format!(
            "expected:<Resource A> but was:<{name}>"
        ))));
    }
    model::delete_resource(&mut tx.st, &rs, &resource, true);
    junit4::assert_true(policy_ids(&tx.st, &rs, None, Some(&marta)).is_empty())?;
    tx.commit().await
}

/// `testRemovePolicyWhenOwnerDeleted`: with marta deleted, no policy is left at all.
async fn uma_owner_deleted() -> Result<(), Stop> {
    let rs = authz_test_server()?;
    let tx = Tx::open(AUTHZ_TEST, &[&rs]).await?;
    junit4::assert_true(policy_ids(&tx.st, &rs, Some("uma"), None).is_empty())?;
    junit4::assert_true(policy_ids(&tx.st, &rs, None, None).is_empty())?;
    Ok(())
}

/// `storeFactory.getPolicyStore().create(resourceServer, policyRepresentation)` of a `JSPolicyRepresentation` of a
/// deployed script: committed, then evaluated alone.
async fn script_effect(
    rs: &str,
    name: &str,
    id: Option<&str>,
    script: &str,
    resource: Option<&str>,
) -> Result<Option<Effect>, Stop> {
    let mut rep = json!({ "name": name, "type": format!("script-scripts/{script}") });
    if let Some(id) = id {
        rep["id"] = json!(id);
    }
    let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
    let policy = tx.create_policy(rs, &rep, Mode::Create)?;
    tx.commit().await?;
    Eval::load(AUTHZ_TEST, rs)
        .await?
        .provider_effect(&policy, resource, Vec::new())
}

async fn body(lambda: Lambda) -> Result<(), Stop> {
    if lambda == Lambda::CompositeRoleSetup {
        return composite_role_setup().await;
    }
    if lambda == Lambda::UmaResourceDeleted {
        return uma_resource_deleted().await;
    }
    if lambda == Lambda::UmaOwnerDeleted {
        return uma_owner_deleted().await;
    }
    let rs = authz_test_server()?;
    let rs = rs.as_str();
    match lambda {
        Lambda::DateAndTime => {
            // `System.currentTimeMillis()`: the system clock, not Keycloak's offset `Time`.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            // `notOnOrAfter` an hour from now, formatted as the test formats it (the server's zone, UTC).
            let rep = json!({
                "name": "testCheckDateAndTime",
                "type": "time",
                "notOnOrAfter": format_date_time(now + 3600),
            });
            let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
            let policy = tx.create_policy(rs, &rep, Mode::Create)?;
            tx.commit().await?;
            let eval = Eval::load(AUTHZ_TEST, rs).await?;
            assert_permit(eval.provider_effect(&policy, None, Vec::new())?)?;
            // `kc.time.date_time` an hour and a half from now.
            let later = vec![(
                "kc.time.date_time".to_owned(),
                vec![format_date_time(now + 5400)],
            )];
            assert_effect(Effect::Deny, eval.provider_effect(&policy, None, later)?)?;
        }
        Lambda::UserInGroup => {
            let effect = script_effect(
                rs,
                "testCheckUserInGroup",
                None,
                "allow-group-name-in-role-policy.js",
                None,
            )
            .await?;
            assert_no_effect(effect)?;
            let id = crate::crypto::uuid_v4();
            let effect = script_effect(
                rs,
                &id,
                Some(&id),
                "allow-user-in-group-name-a-policy.js",
                None,
            )
            .await?;
            assert_permit(effect)?;
            for (name, script, permit) in [
                (
                    "allow-user-in-group-path-a-policy",
                    "allow-user-in-group-path-a-policy.js",
                    true,
                ),
                (
                    "allow-user-in-group-path-b-policy",
                    "allow-user-in-group-path-b-policy.js",
                    false,
                ),
                (
                    "allow-user-in-group-path-e-policy",
                    "allow-alice-in-group-child-e-policy.js",
                    true,
                ),
                (
                    "allow-alice-in-group-path-a-policy",
                    "allow-alice-in-group-path-a-policy.js",
                    true,
                ),
                (
                    "allow-alice-in-group-path-a-no-parent-policy.js",
                    "allow-alice-in-group-path-a-no-parent-policy.js",
                    false,
                ),
                (
                    "allow-alice-in-group-path-e-policy.js",
                    "allow-alice-in-group-path-e-policy.js",
                    false,
                ),
                (
                    "allow-alice-in-group-name-e-policy.js",
                    "allow-alice-in-group-name-e-policy.js",
                    false,
                ),
            ] {
                let effect = script_effect(rs, name, None, script, None).await?;
                if permit {
                    assert_permit(effect)?;
                } else {
                    assert_no_effect(effect)?;
                }
            }
        }
        Lambda::UserInRole => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserInRoleA",
                    None,
                    "allow-marta-in-role-a-policy.js",
                    None,
                )
                .await?,
            )?;
            assert_no_effect(
                script_effect(
                    rs,
                    "testCheckUserInRoleB",
                    None,
                    "allow-marta-in-role-b-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::UserInClientRole => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserInClientRole",
                    None,
                    "allow-trinity-in-client-roles-policy.js",
                    None,
                )
                .await?,
            )?;
            assert_no_effect(
                script_effect(
                    rs,
                    "allow-trinity-in-client-role-b-policy",
                    None,
                    "allow-trinity-in-client-role-b-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::GroupInRole => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckGroupInRole",
                    None,
                    "allow-group-in-role-policy.js",
                    None,
                )
                .await?,
            )?;
            let id = crate::crypto::uuid_v4();
            assert_no_effect(
                script_effect(
                    rs,
                    &id,
                    Some(&id),
                    "allow-child-group-in-role-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::UserRealmRoles => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserRealmRoles",
                    None,
                    "allow-user-realm-roles-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::UserClientRoles => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserClientRoles",
                    None,
                    "allow-user-client-roles-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::UserGroups => {
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserGroups",
                    None,
                    "allow-user-from-groups-policy.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::UserAttributes => {
            set_jdoe_attributes().await?;
            assert_permit(
                script_effect(
                    rs,
                    "testCheckUserAttributes",
                    None,
                    "allow-user-with-attributes.js",
                    None,
                )
                .await?,
            )?;
        }
        Lambda::ResourceAttributes => {
            let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
            let policy = tx.create_policy(
                rs,
                &json!({"name": "testCheckResourceAttributes", "type": "script-scripts/allow-resources-with-attributes.js"}),
                Mode::Create,
            )?;
            let resource = tx.create_resource(
                rs,
                "testCheckResourceAttributesResource",
                &[("a1", &["1", "2"]), ("a2", &["3"])],
                &[],
            )?;
            tx.commit().await?;
            let eval = Eval::load(AUTHZ_TEST, rs).await?;
            assert_permit(eval.provider_effect(&policy, Some(&resource), Vec::new())?)?;
        }
        Lambda::ReadOnlyInstances => read_only_instances(rs).await?,
        Lambda::CachedDecisionsWithNegativePolicies => {
            let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
            let read = tx.create_scope(rs, "read")?;
            let write = tx.create_scope(rs, "write")?;
            let policy = crate::crypto::uuid_v4();
            tx.create_policy(
                rs,
                &json!({"name": policy, "type": "script-scripts/default-policy.js", "logic": "NEGATIVE"}),
                Mode::Create,
            )?;
            for scope in [&read, &write] {
                tx.create_policy(
                    rs,
                    &json!({"name": crate::crypto::uuid_v4(), "type": "scope", "scopes": [scope], "policies": [policy]}),
                    Mode::Create,
                )?;
            }
            let resource = tx.create_resource(rs, &crate::crypto::uuid_v4(), &[], &[])?;
            tx.commit().await?;
            let eval = Eval::load(AUTHZ_TEST, rs).await?;
            let granted = eval
                .permissions(&resource, &[&read, &write])?
                .map_err(Stop::Server)?;
            junit4::assert_equals(0, granted as i64)?;
        }
        Lambda::CompositeRoleSetup | Lambda::UmaResourceDeleted | Lambda::UmaOwnerDeleted => {
            unreachable!("handled above")
        }
    }
    Ok(())
}

/// `jdoe.setAttribute("a1", ["1", "2"])`, `jdoe.setSingleAttribute("a2", "3")`: each attribute's rows replaced.
async fn set_jdoe_attributes() -> Result<(), Stop> {
    let realm = deref(crate::realm::realm(AUTHZ_TEST))?;
    let jdoe = deref(crate::users::by_username(&realm.id, "jdoe").await?)?;
    let mut writes = Vec::new();
    for (name, values) in [("a1", &["1", "2"][..]), ("a2", &["3"][..])] {
        writes.push(Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(jdoe.id)), ("name", json!(name))],
        });
        for v in values {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(&jdoe.id, name, v),
            });
        }
    }
    commit(writes).await
}

/// `testCheckReadOnlyInstances`: a `ResourcePermission` over `Resource A`/`Scope A` evaluated by a
/// `PermissionEvaluator` with `check-readonly-context-policy.js` (`getResource().setName('test')`), which must throw
/// (`Instance marked as read-only`); the policy removed afterwards in a transaction of its own, whatever happened.
async fn read_only_instances(rs: &str) -> Result<(), Stop> {
    let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
    let policy = tx.create_policy(
        rs,
        &json!({"name": "testCheckReadOnlyInstances", "type": "script-scripts/check-readonly-context-policy.js"}),
        Mode::Create,
    )?;
    let outcome = read_only_evaluation(tx, rs, &policy).await;
    // `finally`: `runJobInTransaction(…, storeFactory.getPolicyStore().delete(policy.getId()))`.
    let mut tx = Tx::open(AUTHZ_TEST, &[rs]).await?;
    model::delete_policy(&mut tx.st, rs, &policy);
    tx.commit().await?;
    match outcome? {
        // The evaluator threw: `catch (Exception ignore)`.
        Err(_) => Ok(()),
        Ok(_) => Err(Stop::Thrown(Thrown::Assertion(
            "Instances should be marked as read-only".to_owned(),
        ))),
    }
}

async fn read_only_evaluation(
    mut tx: Tx,
    rs: &str,
    policy: &str,
) -> Result<Result<usize, String>, Stop> {
    let scope = tx.create_scope(rs, "Scope A")?;
    let resource = tx.create_resource(rs, "Resource A", &[], &[&scope])?;
    tx.create_policy(
        rs,
        &json!({"name": "testCheckReadOnlyInstances permission", "type": "resource", "policies": [policy], "resources": [resource]}),
        Mode::Create,
    )?;
    // `session.getTransactionManager().commit()`.
    tx.commit().await?;
    let eval = Eval::load(AUTHZ_TEST, rs).await?;
    eval.permissions(&resource, &[&scope])
}

/// `PolicyEvaluationCompositeRoleTest::setup`.
async fn composite_role_setup() -> Result<(), Stop> {
    let mut tx = Tx::open(TEST, &[]).await?;
    let realm_id = tx.realm.id.clone();
    // `session.clients().addClient(realm, "myclient")`: the bare entity (`JpaRealmProvider.addClient`).
    let client = add_client(&mut tx.st, &realm_id, "myclient")?;
    let role1 = roles::add_client_role(&mut tx.st, &realm_id, &client, None, "client-role1")
        .map_err(|f| Stop::Server(format!("{f:?}")))?;
    // `ResourceServerStore.create(client)`: the entity's defaults (enforcing, unanimous, no remote management).
    tx.st.insert(
        "resource_server",
        vec![
            ("id", json!(client)),
            ("allow_rs_remote_mgmt", json!(false)),
            ("policy_enforce_mode", json!(0)),
            ("decision_strategy", json!(1)),
        ],
    );
    // `createRolePolicy`: a generic `PolicyRepresentation`, so `onImport`.
    let roles_config = format!("[{{\"id\":\"{role1}\",\"required\": true}}]");
    tx.create_policy(
        &client,
        &json!({
            "name": "client-role1",
            "type": "role",
            "decisionStrategy": "UNANIMOUS",
            "logic": "POSITIVE",
            "config": {"roles": roles_config, "fetchRoles": "true"},
        }),
        Mode::Import,
    )?;
    tx.create_scope(&client, "myscope")?;
    tx.create_resource(&client, "myresource", &[], &[])?;
    tx.create_policy(
        &client,
        &json!({
            "name": "mypermission",
            "type": "scope",
            "resources": ["myresource"],
            "scopes": ["myscope"],
            "policies": ["client-role1"],
            "decisionStrategy": "UNANIMOUS",
            "logic": "POSITIVE",
        }),
        Mode::Create,
    )?;
    let composite = roles::add_realm_role(&mut tx.st, &realm_id, None, "composite")
        .map_err(|f| Stop::Server(format!("{f:?}")))?;
    roles::add_composite(&mut tx.st, &composite, &role1);
    // `session.users().addUser(realm, "user")`: with the realm's default role, groups and required actions.
    let user = users::add_user(&mut tx.st, &realm_id, None, "user", true);
    users::grant_role(&mut tx.st, &user, &composite);
    tx.commit().await
}

/// `JpaRealmProvider.addClient(realm, clientId)`: a bare entity, enabled with the standard flow, every other column
/// the entity's default (no protocol, so no default client scopes).
fn add_client(st: &mut Staging, realm_id: &str, client_id: &str) -> Result<String, Stop> {
    if roles::client_by_client_id(st, realm_id, client_id).is_some() {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: client {client_id}"
        )));
    }
    let id = crate::crypto::uuid_v4();
    st.insert(
        "client",
        vec![
            ("id", json!(id)),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(client_id)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("secret", Value::Null),
            ("base_url", Value::Null),
            ("bearer_only", json!(false)),
            ("management_url", Value::Null),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm_id)),
            ("protocol", Value::Null),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", Value::Null),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", Value::Null),
            ("root_url", Value::Null),
            ("description", Value::Null),
            ("registration_token", Value::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    );
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_references_are_recognised() {
        assert_eq!(
            recognise(POLICY_EVALUATION_TEST, "testCheckDateAndTime", &[]),
            Some(Lambda::DateAndTime)
        );
        assert_eq!(
            recognise(
                POLICY_EVALUATION_TEST,
                "testCachedDecisionsWithNegativePolicies",
                &[]
            ),
            Some(Lambda::CachedDecisionsWithNegativePolicies)
        );
        assert_eq!(
            recognise(COMPOSITE_ROLE_TEST, "setup", &[]),
            Some(Lambda::CompositeRoleSetup)
        );
        // `testEvaluation` runs on the client; the synthetic `lambda$testCheckReadOnlyInstances$1` is no
        // `RunOnServer`.
        assert_eq!(
            recognise(POLICY_EVALUATION_TEST, "testEvaluation", &[]),
            None
        );
        assert_eq!(
            recognise(
                POLICY_EVALUATION_TEST,
                "testCheckUserGroups",
                &[JValue::Null]
            ),
            None
        );
    }

    #[test]
    fn effect_assertions_read_as_junit_4() {
        let message = |r: Result<(), Stop>| match r {
            Err(Stop::Thrown(Thrown::Assertion(m))) => m,
            _ => String::new(),
        };
        assert_eq!(
            message(assert_permit(None)),
            "expected:<PERMIT> but was:<null>"
        );
        assert_eq!(
            message(assert_effect(Effect::Deny, Some(Effect::Permit))),
            "expected:<DENY> but was:<PERMIT>"
        );
        assert_eq!(
            message(assert_no_effect(Some(Effect::Permit))),
            "expected null, but was:<PERMIT>"
        );
        assert!(assert_no_effect(None).is_ok());
    }
}
