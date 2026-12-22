//! The old suite's brokering run-on-server lambdas, matched by capturing class and synthetic method name
//! (`javap -p -c` over `integration-arquillian-tests-base-26.5.3-tests.jar`; captured arguments in the order the
//! `invokedynamic` site loads them):
//!
//! - `broker.BrokerRunOnServerUtil`: the post-broker OTP flow and its removal, the read-token role granted and
//!   revoked, the AutoLink and ConfirmOverrideLink first-broker flows, the hardcoded session note assert, the expired
//!   session removal, and the two re-authentication variants of `first broker login` (each a copy, then a chain).
//! - `broker.AbstractDefaultIdpTest.configureFlow`: a browser copy whose `identity-provider-redirector` gets a config.
//! - `broker.KcOidcBrokerTest.testIdpRemovedAfterLoginInvalidatesUserSession`: the broker-app sessions after the
//!   broker's removal (one, not valid) and after logout (none).
//! - `broker.AccountLinkTest::checkEmptyFederatedIdentities`: the user `child` has no federated identity left.
//! - `broker.KcOidcPostBrokerLoginTest.configurePostBrokerLoginWithClientScopeConditionAndOTP`.
//! - `broker.KcOidcBrokerLdapReadOnlyTest.addLdapUser`: every LDAP user removed, one added with a password.
//! - `broker.KcOidcFirstBrokerLoginTest`: the token a federated identity stores (`testRefreshTokenSentOnlyOnFirstLogin`:
//!   `brucewayne`'s first one in the context's realm; `testRefreshTokenFetchExternalIdpTokenSuccess`: a named
//!   realm, user and provider).
//!
//! A body that throws a test class's exception (`FlowUtil.FlowUtilException`) or a Keycloak one answers 500 here (no
//! serialized form is kept for them), where Keycloak serializes the exception.

use serde_json::json;

use crate::java::jser::Value;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Thrown, hamcrest};
use crate::realm::Realm;
use crate::store::{self, Write};

use super::flow_util::{ALTERNATIVE, BASIC_FLOW, CONDITIONAL, Cursor, FlowUtil, REQUIRED};
use super::junit4;

const UTIL: &str = "org.keycloak.testsuite.broker.BrokerRunOnServerUtil";
const DEFAULT_IDP_TEST: &str = "org.keycloak.testsuite.broker.AbstractDefaultIdpTest";
const OIDC_BROKER_TEST: &str = "org.keycloak.testsuite.broker.KcOidcBrokerTest";
const ACCOUNT_LINK_TEST: &str = "org.keycloak.testsuite.broker.AccountLinkTest";
const POST_BROKER_TEST: &str = "org.keycloak.testsuite.broker.KcOidcPostBrokerLoginTest";
const KC_OIDC_FIRST_LOGIN_TEST: &str = "org.keycloak.testsuite.broker.KcOidcFirstBrokerLoginTest";
const LDAP_READ_ONLY_TEST: &str = "org.keycloak.testsuite.broker.KcOidcBrokerLdapReadOnlyTest";

/// `DefaultAuthenticationFlows.FIRST_BROKER_LOGIN_FLOW`.
const FIRST_BROKER_LOGIN: &str = "first broker login";
/// `Constants.BROKER_SERVICE_CLIENT_ID` / `READ_TOKEN_ROLE`.
const BROKER_CLIENT: &str = "broker";
const READ_TOKEN_ROLE: &str = "read-token";
/// `IdentityProviderAuthenticatorFactory.PROVIDER_ID`.
const IDP_REDIRECTOR: &str = "identity-provider-redirector";
/// `AccountLinkTest.PARENT_IDP`.
const PARENT_IDP: &str = "parent-idp";

/// What a recognised lambda does.
#[derive(Debug, Clone, PartialEq)]
enum Lambda {
    /// `configurePostBrokerLoginWithOTP(idpAlias)`.
    PostBrokerOtp(String),
    /// `disablePostBrokerLoginFlow(idpAlias)`.
    DisablePostBroker(String),
    /// `grantReadTokenRole(username)` (`true`) / `revokeReadTokenRole(username)` (`false`).
    ReadTokenRole(String, bool),
    /// `configureAutoLinkFlow(idpAlias)`.
    AutoLink(String),
    /// `configureConfirmOverrideLinkFlow(idpAlias)`.
    ConfirmOverrideLink(String),
    /// `assertHardCodedSessionNote()`.
    HardcodedSessionNote,
    /// `removeBrokerExpiredSessions()`.
    RemoveExpiredSessions,
    /// `FlowUtil.inCurrentRealm(session).copyFirstBrokerLoginFlow(newFlowAlias)`.
    CopyFirstBrokerLogin(String),
    /// `copyBrowserFlow(newFlowAlias)`.
    CopyBrowser(String),
    /// `configureBrokerFlowToReAuthenticationWithPasswordForm`'s second lambda (`newFlowAlias`, `idpAlias`).
    ReAuthPasswordForm { flow: String, idp: String },
    /// `configureBrokerFlowToReAuthenticationWithPasswordOrTotp`'s second lambda (`newFlowAlias`, `idpAlias`).
    ReAuthPasswordOrOtp { flow: String, idp: String },
    /// `AbstractDefaultIdpTest.configureFlow`'s second lambda (`newFlowAlias`, `defaultIdpConfig`).
    DefaultIdpConfig {
        flow: String,
        config: Vec<(String, String)>,
    },
    /// `testIdpRemovedAfterLoginInvalidatesUserSession` `$1` (`true`: one session, not valid) / `$2` (`false`: none).
    BrokerAppSessions(bool),
    /// `AccountLinkTest::checkEmptyFederatedIdentities`.
    EmptyFederatedIdentities,
    /// `AccountLinkTest.testDeleteFederatedUserFederatedIdentityOnProviderRemoval`'s lambda (`username`): the user has
    /// no federated identity left, and none of `test-idp-to-delete`.
    NoFederatedIdentities(String),
    /// `configurePostBrokerLoginWithClientScopeConditionAndOTP` (`clientScopeName`, `negate`, `idpAlias`).
    PostBrokerClientScope {
        scope: String,
        negate: bool,
        idp: String,
    },
    /// The token a user's federated identity stores: `realm` the named realm (the context's when `None`), `alias` the
    /// provider (the first identity when `None`).
    FederatedToken {
        realm: Option<String>,
        username: String,
        alias: Option<String>,
    },
    /// `KcOidcBrokerLdapReadOnlyTest.addLdapUser` (`realmName`, `username`, `email`).
    AddLdapUser {
        realm: String,
        username: String,
        email: String,
    },
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn boolean(v: &Value) -> Option<bool> {
    match v {
        Value::Object { class, .. } if class == "java.lang.Boolean" => match v.field("value")? {
            Value::Bool(b) => Some(*b),
            _ => None,
        },
        _ => None,
    }
}

/// A serialized `java.util.HashMap<String, String>` (`HashMap.writeObject`: capacity and size as block data, then each
/// key and value), in stream order; the order is not contract (a `HashMap`).
fn string_map(v: &Value) -> Option<Vec<(String, String)>> {
    let Value::Object {
        class, annotations, ..
    } = v
    else {
        return None;
    };
    if class != "java.util.HashMap" && class != "java.util.LinkedHashMap" {
        return None;
    }
    let items: Vec<&Value> = annotations
        .iter()
        .filter(|a| !matches!(a, Value::Block(_)))
        .collect();
    if items.len() % 2 != 0 {
        return None;
    }
    items
        .chunks(2)
        .map(|kv| Some((text(kv[0])?, text(kv[1])?)))
        .collect()
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Lambda> {
    let s = |i: usize| args.get(i).and_then(text);
    Some(match (capturing, method, args.len()) {
        (UTIL, "lambda$configurePostBrokerLoginWithOTP$83080d27$1", 1) => {
            Lambda::PostBrokerOtp(s(0)?)
        }
        (UTIL, "lambda$disablePostBrokerLoginFlow$83080d27$1", 1) => {
            Lambda::DisablePostBroker(s(0)?)
        }
        (UTIL, "lambda$grantReadTokenRole$9a40844c$1", 1) => Lambda::ReadTokenRole(s(0)?, true),
        (UTIL, "lambda$revokeReadTokenRole$9a40844c$1", 1) => Lambda::ReadTokenRole(s(0)?, false),
        (UTIL, "lambda$configureAutoLinkFlow$83080d27$1", 1) => Lambda::AutoLink(s(0)?),
        (UTIL, "lambda$configureConfirmOverrideLinkFlow$83080d27$1", 1) => {
            Lambda::ConfirmOverrideLink(s(0)?)
        }
        (UTIL, "lambda$assertHardCodedSessionNote$f7432996$1", 0) => Lambda::HardcodedSessionNote,
        (UTIL, "lambda$removeBrokerExpiredSessions$f7432996$1", 0) => Lambda::RemoveExpiredSessions,
        (UTIL, "lambda$configureBrokerFlowToReAuthenticationWithPasswordForm$56c02011$1", 1)
        | (UTIL, "lambda$configureBrokerFlowToReAuthenticationWithPasswordOrTotp$56c02011$1", 1) => {
            Lambda::CopyFirstBrokerLogin(s(0)?)
        }
        (UTIL, "lambda$configureBrokerFlowToReAuthenticationWithPasswordForm$be1cb1ec$1", 2) => {
            Lambda::ReAuthPasswordForm {
                flow: s(0)?,
                idp: s(1)?,
            }
        }
        (UTIL, "lambda$configureBrokerFlowToReAuthenticationWithPasswordOrTotp$be1cb1ec$1", 2) => {
            Lambda::ReAuthPasswordOrOtp {
                flow: s(0)?,
                idp: s(1)?,
            }
        }
        (DEFAULT_IDP_TEST, "lambda$configureFlow$e8275ae8$1", 1) => Lambda::CopyBrowser(s(0)?),
        (DEFAULT_IDP_TEST, "lambda$configureFlow$25e91c19$1", 2) => Lambda::DefaultIdpConfig {
            flow: s(0)?,
            config: string_map(&args[1])?,
        },
        (
            OIDC_BROKER_TEST,
            "lambda$testIdpRemovedAfterLoginInvalidatesUserSession$26a8868a$1",
            0,
        ) => Lambda::BrokerAppSessions(true),
        (
            OIDC_BROKER_TEST,
            "lambda$testIdpRemovedAfterLoginInvalidatesUserSession$26a8868a$2",
            0,
        ) => Lambda::BrokerAppSessions(false),
        // A method reference: `implMethodName` is the static method itself.
        (ACCOUNT_LINK_TEST, "checkEmptyFederatedIdentities", 0) => Lambda::EmptyFederatedIdentities,
        (
            ACCOUNT_LINK_TEST,
            "lambda$testDeleteFederatedUserFederatedIdentityOnProviderRemoval$950b900a$1",
            1,
        ) => Lambda::NoFederatedIdentities(s(0)?),
        (
            POST_BROKER_TEST,
            "lambda$configurePostBrokerLoginWithClientScopeConditionAndOTP$313e1cf2$1",
            3,
        ) => Lambda::PostBrokerClientScope {
            scope: s(0)?,
            negate: boolean(&args[1])?,
            idp: s(2)?,
        },
        (
            KC_OIDC_FIRST_LOGIN_TEST,
            "lambda$testRefreshTokenSentOnlyOnFirstLogin$8809bd7b$1"
            | "lambda$testRefreshTokenSentOnlyOnFirstLogin$31756be2$1",
            0,
        ) => Lambda::FederatedToken {
            realm: None,
            username: "brucewayne".to_owned(),
            alias: None,
        },
        (
            KC_OIDC_FIRST_LOGIN_TEST,
            "lambda$testRefreshTokenFetchExternalIdpTokenSuccess$7294318$1"
            | "lambda$testRefreshTokenFetchExternalIdpTokenSuccess$93b5097f$1",
            3,
        ) => Lambda::FederatedToken {
            realm: Some(s(0)?),
            username: s(1)?,
            alias: Some(s(2)?),
        },
        (LDAP_READ_ONLY_TEST, "lambda$addLdapUser$abe65f7c$1", 3) => Lambda::AddLdapUser {
            realm: s(0)?,
            username: s(1)?,
            email: s(2)?,
        },
        _ => return None,
    })
}

pub(super) async fn run(
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Answer, String>> {
    let lambda = recognise(capturing, method, args)?;
    Some(match Box::pin(body(realm, lambda)).await {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// `session.identityProviders().getByAlias(alias)`, then dereferenced: its internal id.
fn idp_id(realm: &Realm, alias: &str) -> Result<String, Stop> {
    realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
        .map(|i| i.internal_id.clone())
        .ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `idp.set…FlowId(flow)` + `session.identityProviders().update(idp)`.
fn idp_flow(internal_id: &str, column: &'static str, flow: Option<&str>) -> Write {
    Write::Update {
        table: "identity_provider",
        key: vec![("internal_id", json!(internal_id))],
        set: vec![(column, flow.map_or(serde_json::Value::Null, |f| json!(f)))],
    }
}

const FIRST_BROKER_COLUMN: &str = "first_broker_login_flow_id";
const POST_BROKER_COLUMN: &str = "post_broker_login_flow_id";

async fn commit(realm: &Realm, writes: Vec<Write>) -> Result<(), Stop> {
    crate::admin::clients::commit(realm, writes, None)
        .await
        .map_err(|r| Stop::Server(format!("run-on-server commit failed ({})", r.status)))
}

/// `realm.getAuthenticationExecutionsStream(flowId)` with each execution's id and authenticator, by priority.
async fn executions(realm: &Realm, flow_id: &str) -> Result<Vec<(String, Option<String>)>, Stop> {
    let rows = store::backend()
        .select(
            "authentication_execution",
            &[("realm_id", json!(realm.id)), ("flow_id", json!(flow_id))],
        )
        .await?;
    let mut out: Vec<(i64, String, Option<String>)> = rows
        .iter()
        .map(|r| {
            (
                r.get("priority").as_i64().unwrap_or(0),
                r.str("id").to_owned(),
                r.opt("authenticator").map(str::to_owned),
            )
        })
        .collect();
    out.sort_by_key(|e| e.0);
    Ok(out.into_iter().map(|(_, id, a)| (id, a)).collect())
}

async fn body(realm: &Realm, lambda: Lambda) -> Result<Answer, Stop> {
    match lambda {
        Lambda::PostBrokerOtp(alias) => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.add_flow(
                "post-broker",
                Some("post-broker flow with OTP"),
                BASIC_FLOW,
                true,
                false,
            );
            f.add_raw_execution(&flow, Some("auth-otp-form"), REQUIRED, 20, None, None);
            f.push(idp_flow(
                &idp_id(realm, &alias)?,
                POST_BROKER_COLUMN,
                Some(&flow),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::DisablePostBroker(alias) => {
            commit(
                realm,
                vec![idp_flow(&idp_id(realm, &alias)?, POST_BROKER_COLUMN, None)],
            )
            .await?;
            Ok(Answer::Nothing)
        }
        Lambda::ReadTokenRole(username, grant) => {
            let client = realm
                .client_by_client_id(BROKER_CLIENT)
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let roles = crate::admin::roles::load(realm).await?;
            // `brokerClient.getRole(READ_TOKEN_ROLE)`: a null role makes `grantRole` throw on `role.getId()`.
            let role = crate::admin::roles::client_role(&roles, &client.id, READ_TOKEN_ROLE)
                .ok_or(Stop::Thrown(Thrown::NullPointer))?
                .id
                .clone();
            let user = crate::users::by_username(&realm.id, &username)
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            // A user of a storage provider without import (`f:<provider>:<id>`) keeps its mappings in the federated
            // storage (`AbstractUserAdapterFederatedStorage.grantRole` / `deleteRoleMapping`).
            if crate::providers::custom_storage::storage_id(&user.id).is_some() {
                let mapped = super::federated_storage::role_mappings(&user.id)
                    .await?
                    .contains(&role);
                if grant && !mapped {
                    super::federated_storage::grant_role(realm, &user.id, &role).await?;
                } else if !grant && mapped {
                    store::backend()
                        .execute(&[Write::Delete {
                            table: "fed_user_role_mapping",
                            key: vec![("role_id", json!(role)), ("user_id", json!(user.id))],
                        }])
                        .await?;
                }
                return Ok(Answer::Nothing);
            }
            let key = vec![("role_id", json!(role)), ("user_id", json!(user.id))];
            let mapped = store::backend()
                .select("user_role_mapping", &key)
                .await?
                .first()
                .is_some();
            // `UserAdapter.grantRole` returns early on a direct mapping; `deleteRoleMapping` deletes what is there.
            let write = match (grant, mapped) {
                (true, false) => Some(Write::Insert {
                    table: "user_role_mapping",
                    values: key,
                }),
                (false, true) => Some(Write::Delete {
                    table: "user_role_mapping",
                    key,
                }),
                _ => None,
            };
            if let Some(w) = write {
                commit(realm, vec![w]).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::AutoLink(alias) => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.add_flow("AutoLink", Some("AutoLink"), BASIC_FLOW, true, false);
            f.add_raw_execution(
                &flow,
                Some("idp-create-user-if-unique"),
                ALTERNATIVE,
                1,
                None,
                None,
            );
            f.add_raw_execution(&flow, Some("idp-auto-link"), ALTERNATIVE, 2, None, None);
            f.push(idp_flow(
                &idp_id(realm, &alias)?,
                FIRST_BROKER_COLUMN,
                Some(&flow),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::ConfirmOverrideLink(alias) => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.add_flow(
                "ConfirmOverrideLinkFlow",
                Some("ConfirmOverride"),
                BASIC_FLOW,
                true,
                false,
            );
            for (priority, authenticator) in [
                (1, "idp-detect-existing-broker-user"),
                (2, "idp-confirm-override-link"),
                (3, "idp-auto-link"),
            ] {
                f.add_raw_execution(&flow, Some(authenticator), REQUIRED, priority, None, None);
            }
            f.push(idp_flow(
                &idp_id(realm, &alias)?,
                FIRST_BROKER_COLUMN,
                Some(&flow),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::HardcodedSessionNote => {
            let consumer =
                crate::realm::realm("consumer").ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let user = crate::users::by_username(&consumer.id, "testuser")
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let sessions =
                crate::oidc::session::user_sessions(&consumer.id, &user.id, false).await?;
            let first = sessions.first().ok_or(Thrown::NoValuePresent)?;
            let note = first
                .session
                .notes
                .get("user-session-attr")
                .and_then(|v| v.as_str());
            if note != Some("sessionvalue") {
                // `Assert.assertEquals(Object, Object)`; a null actual is not a `ComparisonFailure`.
                return Err(Thrown::Assertion(format!(
                    "expected:<sessionvalue> but was:<{}>",
                    note.unwrap_or("null")
                ))
                .into());
            }
            Ok(Answer::Nothing)
        }
        Lambda::RemoveExpiredSessions => {
            crate::oidc::session::remove_expired(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::CopyFirstBrokerLogin(alias) => {
            // `copyFirstBrokerLoginFlow` restores no default binding (no `checkAndRestoreDefaultFlow`).
            crate::admin::authentication::flow_util_copy_flow(
                realm,
                FIRST_BROKER_LOGIN,
                &alias,
                None,
            )
            .await?
            .ok_or_else(|| {
                super::flow_util::flow_util_exception(&format!(
                    "Can't copy flow: {FIRST_BROKER_LOGIN} does not exist"
                ))
            })?;
            Ok(Answer::Nothing)
        }
        Lambda::CopyBrowser(alias) => {
            crate::admin::authentication::flow_util_copy_flow(
                realm,
                "browser",
                &alias,
                Some(super::flow_util::BROWSER_BINDING),
            )
            .await?
            .ok_or_else(|| {
                super::flow_util::flow_util_exception("Can't copy flow: browser does not exist")
            })?;
            Ok(Answer::Nothing)
        }
        Lambda::ReAuthPasswordForm { flow, idp } => {
            let mut f = FlowUtil::load(realm).await?;
            let selected = f.select_flow(&flow)?;
            let sub = f.in_flow(&format!(
                "{flow} Verify Existing Account by Re-authentication"
            ))?;
            let mut at = Cursor::at(&sub);
            // `removeExecution(0)`, then `updateExecution(0, exec -> exec.setPriority(30))` on the same cached list.
            let before = f.executions(&sub);
            f.remove_execution_at(&mut at, 0)?;
            let next = before.get(1).ok_or(Thrown::ListIndexOutOfBounds {
                index: 0,
                length: 0,
            })?;
            f.push(Write::Update {
                table: "authentication_execution",
                key: vec![("id", json!(next.id))],
                set: vec![("priority", json!(30))],
            });
            f.add_execution_at(&sub, &mut at.max, REQUIRED, "idp-auto-link", 10, None);
            f.add_execution_at(&sub, &mut at.max, REQUIRED, "auth-password-form", 20, None);
            f.push(idp_flow(
                &idp_id(realm, &idp)?,
                FIRST_BROKER_COLUMN,
                Some(&selected),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::ReAuthPasswordOrOtp { flow, idp } => {
            let mut f = FlowUtil::load(realm).await?;
            let selected = f.select_flow(&flow)?;
            let sub = f.in_flow(&format!(
                "{flow} Verify Existing Account by Re-authentication"
            ))?;
            let mut at = Cursor::at(&sub);
            f.clear(&sub);
            f.add_execution(&sub, &mut at.max, REQUIRED, "idp-auto-link", None);
            // `addSubFlowExecution(createFlowModel("password or otp", "basic-flow", desc, false, true), REQUIRED, …)`.
            let priority = at.max + 10;
            at.max = priority;
            let inner = f.add_flow(
                "password or otp",
                Some("Flow to authenticate user with password or otp"),
                BASIC_FLOW,
                false,
                true,
            );
            f.add_raw_execution(&sub, None, REQUIRED, priority, Some(&inner), None);
            let mut inside = Cursor::at(&inner);
            f.add_execution(
                &inner,
                &mut inside.max,
                ALTERNATIVE,
                "auth-password-form",
                None,
            );
            f.add_execution(&inner, &mut inside.max, ALTERNATIVE, "auth-otp-form", None);
            f.push(idp_flow(
                &idp_id(realm, &idp)?,
                FIRST_BROKER_COLUMN,
                Some(&selected),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::DefaultIdpConfig { flow, config } => {
            let mut f = FlowUtil::load(realm).await?;
            let selected = f.select_flow(&flow)?;
            let list = executions(realm, &selected).await?;
            let index = list
                .iter()
                .position(|(_, a)| a.as_deref() == Some(IDP_REDIRECTOR));
            // `assertTrue("Identity Provider Redirector execution not found", index >= 0)`.
            let Some(index) = index else {
                return Err(Thrown::Assertion(
                    "Identity Provider Redirector execution not found".into(),
                )
                .into());
            };
            let id = crate::crypto::uuid_v4();
            let alias = format!("cfg{}", super::flow_util::java_hash_code(&id));
            let config_id = f.add_config(Some(id), &alias, &config);
            f.push(Write::Update {
                table: "authentication_execution",
                key: vec![("id", json!(list[index].0))],
                set: vec![("auth_config", json!(config_id))],
            });
            f.define_as_browser_flow(&selected);
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::BrokerAppSessions(after_removal) => {
            let client = realm
                .client_by_client_id("broker-app")
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let sessions =
                crate::oidc::session::client_user_sessions(&realm.id, &client.id, false).await?;
            if after_removal {
                hamcrest::has_size("", sessions.len(), 1)?;
                let valid = crate::oidc::verify::is_session_valid(
                    realm,
                    &sessions[0].session,
                    crate::clock::current_time_millis(),
                );
                hamcrest::is_bool("", valid, false)?;
            } else {
                hamcrest::has_size("", sessions.len(), 0)?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::FederatedToken {
            realm: named,
            username,
            alias,
        } => {
            // `getRealmByName(realmName)` or the context's realm, then `getUserByUsername`: a missing user is the
            // `NullPointerException` of the next call.
            let named_realm;
            let target: &Realm = match named {
                Some(name) => {
                    named_realm =
                        crate::realm::realm(&name).ok_or(Stop::Thrown(Thrown::NullPointer))?;
                    &named_realm
                }
                None => realm,
            };
            let user = crate::users::by_username(&target.id, &username)
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let mut key = vec![("user_id", json!(user.id))];
            if let Some(alias) = &alias {
                key.push(("identity_provider", json!(alias)));
            }
            let rows = store::backend().select("federated_identity", &key).await?;
            let row = rows.first();
            // A missing identity is null for `findFirst().orElse(null)`, a `NullPointerException` for the named one.
            if row.is_none() && alias.is_some() {
                return Err(Stop::Thrown(Thrown::NullPointer));
            }
            Ok(match row.and_then(|r| r.opt("token")) {
                Some(token) => {
                    Answer::Json(serde_json::Value::String(token.to_owned()).to_string())
                }
                None => Answer::Nothing,
            })
        }
        Lambda::EmptyFederatedIdentities => {
            let user = crate::users::by_username(&realm.id, "child")
                .await?
                .ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let rows = store::backend()
                .select(
                    "federated_identity",
                    &[("realm_id", json!(realm.id)), ("user_id", json!(user.id))],
                )
                .await?;
            let links: Vec<String> = rows
                .iter()
                .map(|r| r.str("identity_provider").to_owned())
                .collect();
            junit4::assert_equals(0, links.len() as i64)?;
            let parent = links.iter().any(|l| l == PARENT_IDP);
            junit4::assert_null(parent.then_some("org.keycloak.models.FederatedIdentityModel"))?;
            Ok(Answer::Nothing)
        }
        Lambda::NoFederatedIdentities(username) => {
            // `session.users().getUserByUsername` goes through the storage providers (the user may be a federated
            // one), whose links are `broker_link` rows.
            let user =
                match crate::providers::custom_storage::user_by_username(&realm.id, &username)
                    .await?
                {
                    Some(user) => user,
                    None => crate::users::by_username(&realm.id, &username)
                        .await?
                        .ok_or(Stop::Thrown(Thrown::NullPointer))?,
                };
            let mut links = 0;
            for table in ["federated_identity", "broker_link"] {
                links += store::backend()
                    .select(table, &[("user_id", json!(user.id))])
                    .await?
                    .iter()
                    .count();
            }
            junit4::assert_equals(0, links as i64)?;
            Ok(Answer::Nothing)
        }
        Lambda::PostBrokerClientScope { scope, negate, idp } => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = match f.flow_by_alias("post-broker") {
                Some(id) => id,
                None => f.add_flow(
                    "post-broker",
                    Some("post-broker flow with client-scope condition and OTP"),
                    BASIC_FLOW,
                    true,
                    false,
                ),
            };
            let mut at = Cursor::at(&flow);
            f.clear(&flow);
            f.add_execution(
                &flow,
                &mut at.max,
                REQUIRED,
                "allow-access-authenticator",
                None,
            );
            let sub = f.add_sub_flow(
                &flow,
                &mut at.max,
                "OTP requested when client scope",
                CONDITIONAL,
            );
            let mut inside = Cursor::at(&sub);
            // The config initializer replaces the map and the alias.
            let config_id = f.add_config(
                None,
                "condition - client scope",
                &[
                    ("client_scope".to_owned(), scope),
                    ("negate".to_owned(), negate.to_string()),
                ],
            );
            inside.max = inside.max.max(10);
            f.add_raw_execution(
                &sub,
                Some("conditional-client-scope"),
                REQUIRED,
                10,
                None,
                Some(&config_id),
            );
            f.add_execution(&sub, &mut inside.max, REQUIRED, "auth-otp-form", None);
            f.push(idp_flow(
                &idp_id(realm, &idp)?,
                POST_BROKER_COLUMN,
                Some(&flow),
            ));
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AddLdapUser {
            realm: name,
            username,
            email,
        } => {
            // `LDAPTestContext.init(session, realmName, null)`: the realm's first LDAP provider.
            let target = crate::realm::realm(&name).ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let p =
                crate::ldap::first_provider(&target).ok_or(Stop::Thrown(Thrown::NullPointer))?;
            let done = p.remove_users(crate::ldap::Removal::All).await;
            crate::ldap::session::clear();
            done?;
            let dn = p
                .add_test_entry(&username, Some("f"), Some("l"), Some(&email), &[])
                .await?;
            p.update_test_password(&dn, "Password1").await?;
            Ok(Answer::Nothing)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::Str(v.to_owned())
    }

    #[test]
    fn util_lambdas_are_recognised_with_their_captures() {
        assert_eq!(
            recognise(UTIL, "lambda$grantReadTokenRole$9a40844c$1", &[s("u")]),
            Some(Lambda::ReadTokenRole("u".into(), true))
        );
        assert_eq!(
            recognise(
                UTIL,
                "lambda$configureBrokerFlowToReAuthenticationWithPasswordForm$be1cb1ec$1",
                &[s("flow"), s("idp")]
            ),
            Some(Lambda::ReAuthPasswordForm {
                flow: "flow".into(),
                idp: "idp".into()
            })
        );
        assert_eq!(
            recognise(UTIL, "lambda$assertHardCodedSessionNote$f7432996$1", &[]),
            Some(Lambda::HardcodedSessionNote)
        );
        // Wrong arity or another class: not ours.
        assert_eq!(
            recognise(UTIL, "lambda$grantReadTokenRole$9a40844c$1", &[]),
            None
        );
        assert_eq!(
            recognise(
                OIDC_BROKER_TEST,
                "lambda$grantReadTokenRole$9a40844c$1",
                &[s("u")]
            ),
            None
        );
    }

    #[test]
    fn the_stored_token_lambdas_are_recognised() {
        assert_eq!(
            recognise(
                KC_OIDC_FIRST_LOGIN_TEST,
                "lambda$testRefreshTokenSentOnlyOnFirstLogin$31756be2$1",
                &[]
            ),
            Some(Lambda::FederatedToken {
                realm: None,
                username: "brucewayne".into(),
                alias: None
            })
        );
        assert_eq!(
            recognise(
                KC_OIDC_FIRST_LOGIN_TEST,
                "lambda$testRefreshTokenFetchExternalIdpTokenSuccess$7294318$1",
                &[s("consumer"), s("brucewayne"), s("idp")]
            ),
            Some(Lambda::FederatedToken {
                realm: Some("consumer".into()),
                username: "brucewayne".into(),
                alias: Some("idp".into())
            })
        );
    }

    #[test]
    fn the_provider_removal_lambda_is_recognised() {
        assert_eq!(
            recognise(
                ACCOUNT_LINK_TEST,
                "lambda$testDeleteFederatedUserFederatedIdentityOnProviderRemoval$950b900a$1",
                &[s("fed-user1")]
            ),
            Some(Lambda::NoFederatedIdentities("fed-user1".into()))
        );
    }

    #[test]
    fn method_reference_is_recognised() {
        assert_eq!(
            recognise(ACCOUNT_LINK_TEST, "checkEmptyFederatedIdentities", &[]),
            Some(Lambda::EmptyFederatedIdentities)
        );
    }
}
