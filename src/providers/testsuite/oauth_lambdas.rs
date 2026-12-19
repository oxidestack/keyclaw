//! The old suite's OAuth/OIDC/RAR run-on-server lambdas, matched by capturing class and synthetic
//! method name (`javap -p -c` over `integration-arquillian-tests-base-26.5.3-tests.jar`; captured arguments in the
//! order javac captures them, the order of first use in the body):
//!
//! - `runonserver.ServerVersion` (`LoginStatusIframeEndpointTest.checkIframeCache`): `Version.RESOURCES_VERSION`.
//! - `oauth.OfflineTokenTest` / `oauth.RefreshTokenTest` (`clientId`, `userSessionId`[, `clientSessionId`]): the
//!   client session's id (`EmbeddedClientSessionKey.toId`: `<userSessionId>::<clientUuid>`), the 0/1/2 existence
//!   probe, the removal of the `startedAt` notes, an offline session's id from a captured `RefreshToken`, and the
//!   not-before reset of `test-user@localhost`.
//! - `FlowUtil` builds (`oidc.AuthenticationMethodReferenceTest`, `oidc.AcrAuthFlowTest`,
//!   `forms.LevelOfAssuranceFlowTest.configureStepUpFlow`): [`FlowUtil`] over the realm's flow rows.
//! - `oauth.OfflineTokenMigrationTest$1`: the captured converter lambda rewrites an offline token in Keycloak 14's
//!   form (`sid` replaced by `session_state`) and signs it again.
//! - `oauth.rar.AbstractRARParserTest.fetchAuthorizationRequestContextHolder`: `ClientScopeAuthorizationRequestParser
//!   .parseScopes` of the login's client session `scope` note, as the test's `AuthorizationRequestContextHolder`.
//!
//! A body that throws a test class's exception (`FlowUtil.FlowUtilException`) or a Keycloak one answers 500 here (no
//! serialized form is kept for them), where Keycloak serializes the exception.

use serde_json::{Map, Value as Json, json};

use crate::java::jser::Value;
use crate::json::json_string;
use crate::oidc::session::StoredSession;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;
use crate::store::{self, Write};

use super::flow_util::{
    CONDITIONAL, FlowUtil, REQUIRED, flow_util_exception, random_sub_flow_alias,
};

const SERVER_VERSION: &str = "org.keycloak.testsuite.runonserver.ServerVersion";
const CLIENT_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.ClientStorageTest";
const OFFLINE_TOKEN_TEST: &str = "org.keycloak.testsuite.oauth.OfflineTokenTest";
const REFRESH_TOKEN_TEST: &str = "org.keycloak.testsuite.oauth.RefreshTokenTest";
const AMR_TEST: &str = "org.keycloak.testsuite.oidc.AuthenticationMethodReferenceTest";
const ACR_TEST: &str = "org.keycloak.testsuite.oidc.AcrAuthFlowTest";
const LOA_TEST: &str = "org.keycloak.testsuite.forms.LevelOfAssuranceFlowTest";
const MIGRATION_WRAPPER: &str = "org.keycloak.testsuite.oauth.OfflineTokenMigrationTest$1";
const MIGRATION_TEST: &str = "org.keycloak.testsuite.oauth.OfflineTokenMigrationTest";
const RAR_TEST: &str = "org.keycloak.testsuite.oauth.rar.AbstractRARParserTest";

/// `AcrAuthFlowTest.PASSWORD_FLOW_ALIAS` / `PASSWORD_OTP_FLOW_ALIAS` (static fields, read, not captured).
const PASSWORD_FLOW: &str = "password-flow";
const PASSWORD_OTP_FLOW: &str = "password-otp-flow";
/// `LevelOfAssuranceFlowTest.FLOW_ALIAS`.
const LOA_FLOW: &str = "browser -  Level of Authentication FLow";

const USERNAME_PASSWORD_FORM: &str = "auth-username-password-form";
const OTP_FORM: &str = "auth-otp-form";
const CONDITIONAL_LOA: &str = "conditional-level-of-authentication";
const PUSH_BUTTON: &str = "push-button-authenticator";
/// `ConditionalLoaAuthenticator.LEVEL` / `MAX_AGE`.
const LOA_LEVEL: &str = "loa-condition-level";
const LOA_MAX_AGE: &str = "loa-max-age";

/// What a recognised lambda does.
#[derive(Debug, Clone, PartialEq)]
enum Lambda {
    ServerVersion,
    /// `get(Offline)ClientSessionUuid(userSessionId, clientId)`.
    ClientSessionId {
        offline: bool,
        client_id: String,
        session_id: String,
    },
    /// `checkIfUserAndClientSessionExist(userSessionId, clientId, clientSessionId)`.
    SessionsExist {
        offline: bool,
        client_id: String,
        session_id: String,
        client_session_id: String,
    },
    /// `OfflineTokenTest.removeClientSessionStartedAtNote(userSessionId, clientId)`.
    RemoveStartedAtNotes {
        client_id: String,
        session_id: String,
    },
    /// `browserOfflineTokenLogoutFollowedByLoginSameSession`: the offline session of the token's `sid`, its id.
    OfflineSessionId(Option<String>),
    /// `refreshTokenAfterUserAdminLogoutEndpointAndLoginAgain`'s `finally`: `setNotBeforeForUser(realm, user, 0)`.
    ResetNotBefore,
    /// `FlowUtil.inCurrentRealm(session).copyBrowserFlow(alias)`.
    CopyBrowserFlow(String),
    /// `FlowUtil.inCurrentRealm(session).selectFlow(alias).defineAsBrowserFlow()`.
    DefineAsBrowserFlow(String),
    /// `AuthenticationMethodReferenceTest.configureStepUpFlow(alias)`'s second lambda.
    AmrStepUp(String),
    /// `AcrAuthFlowTest.createPasswordFlow` / `createOTPFlow`'s second lambda: the first three executions removed,
    /// the forms reduced to the given `REQUIRED` authenticators.
    AcrFlow {
        alias: &'static str,
        authenticators: &'static [&'static str],
    },
    /// `LevelOfAssuranceFlowTest.configureStepUpFlow(testingClient, maxAge1, maxAge2, maxAge3)`'s second lambda.
    LoaStepUp([i64; 3]),
    /// `OfflineTokenMigrationTest`'s converter applied to the captured offline token.
    MigrateOfflineToken(String),
    /// `AbstractRARParserTest.fetchAuthorizationRequestContextHolder(userId)`.
    RarContext(String),
    /// `getCache(USER_SESSION_CACHE_NAME).clear()` (when `user_sessions`) and `getCache(CLIENT_SESSION_CACHE_NAME)
    /// .clear()`.
    ClearSessionCaches {
        user_sessions: bool,
    },
    /// `assertThat(getCache(USER_SESSION_CACHE_NAME).size(), greaterThan(0))`, then the same of
    /// `CLIENT_SESSION_CACHE_NAME`.
    SessionCachesFilled,
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

/// A boxed `int` (`java.lang.Integer`).
fn integer(v: &Value) -> Option<i64> {
    match v {
        Value::Object { class, .. } if class == "java.lang.Integer" => match v.field("value")? {
            Value::Int(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// `RefreshToken.getSessionId()` of a serialized token: the `sid` field (`IDToken.sessionId`), `None` when null.
fn refresh_token_session(v: &Value) -> Option<Option<String>> {
    match v {
        Value::Object { class, .. } if class == "org.keycloak.representations.RefreshToken" => {
            Some(v.field("sessionId").and_then(text))
        }
        _ => None,
    }
}

/// The converter `OfflineTokenMigrationTest$1` captured: a serialized lambda of the test class.
fn is_migration_converter(v: &Value) -> bool {
    let class = match v.field("capturingClass") {
        Some(Value::Class(c)) => c.as_str(),
        _ => return false,
    };
    class == MIGRATION_TEST
        && v.field("implMethodName").and_then(Value::as_str)
            == Some("lambda$testOfflineTokenMigrationFromKeycloak14$5fd9d27e$1")
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Lambda> {
    let s = |i: usize| args.get(i).and_then(text);
    let lambda = match (capturing, method, args.len()) {
        (SERVER_VERSION, "lambda$getRunOnServer$ead5bf38$1", 0) => Lambda::ServerVersion,
        (OFFLINE_TOKEN_TEST, "lambda$getOfflineClientSessionUuid$21cdfccf$1", 2)
        | (REFRESH_TOKEN_TEST, "lambda$getClientSessionUuid$21cdfccf$1", 2) => {
            Lambda::ClientSessionId {
                offline: capturing == OFFLINE_TOKEN_TEST,
                client_id: s(0)?,
                session_id: s(1)?,
            }
        }
        (
            OFFLINE_TOKEN_TEST | REFRESH_TOKEN_TEST,
            "lambda$checkIfUserAndClientSessionExist$84693d5c$1",
            3,
        ) => Lambda::SessionsExist {
            offline: capturing == OFFLINE_TOKEN_TEST,
            client_id: s(0)?,
            session_id: s(1)?,
            client_session_id: s(2)?,
        },
        (OFFLINE_TOKEN_TEST, "lambda$removeClientSessionStartedAtNote$9bd3468e$1", 2) => {
            Lambda::RemoveStartedAtNotes {
                client_id: s(0)?,
                session_id: s(1)?,
            }
        }
        (
            OFFLINE_TOKEN_TEST,
            "lambda$browserOfflineTokenLogoutFollowedByLoginSameSession$cb043bc4$1",
            1,
        )
        // `ClientStorageTest.testRefreshWithOfflineToken`: the same fetch of the offline session's id.
        | (
            CLIENT_STORAGE_TEST,
            "lambda$testRefreshWithOfflineToken$2ad62695$1",
            1,
        ) => Lambda::OfflineSessionId(refresh_token_session(&args[0])?),
        (
            REFRESH_TOKEN_TEST,
            "lambda$refreshTokenAfterUserAdminLogoutEndpointAndLoginAgain$26a8868a$1",
            0,
        ) => Lambda::ResetNotBefore,
        (AMR_TEST, "lambda$setBrowserFlow$ed1a70ec$1", 1) => Lambda::DefineAsBrowserFlow(s(0)?),
        (AMR_TEST, "lambda$configureStepUpFlow$e8275ae8$1", 1) => Lambda::CopyBrowserFlow(s(0)?),
        (AMR_TEST, "lambda$configureStepUpFlow$e8275ae8$2", 1) => Lambda::AmrStepUp(s(0)?),
        (ACR_TEST, "lambda$createPasswordFlow$26a8868a$1", 0) => {
            Lambda::CopyBrowserFlow(PASSWORD_FLOW.into())
        }
        (ACR_TEST, "lambda$createOTPFlow$26a8868a$1", 0) => {
            Lambda::CopyBrowserFlow(PASSWORD_OTP_FLOW.into())
        }
        (ACR_TEST, "lambda$createPasswordFlow$26a8868a$2", 0) => Lambda::AcrFlow {
            alias: PASSWORD_FLOW,
            authenticators: &[USERNAME_PASSWORD_FORM],
        },
        (ACR_TEST, "lambda$createOTPFlow$26a8868a$2", 0) => Lambda::AcrFlow {
            alias: PASSWORD_OTP_FLOW,
            authenticators: &[USERNAME_PASSWORD_FORM, OTP_FORM],
        },
        (LOA_TEST, "lambda$configureStepUpFlow$b7b41aae$1", 0) => {
            Lambda::CopyBrowserFlow(LOA_FLOW.into())
        }
        (LOA_TEST, "lambda$configureStepUpFlow$a98209f2$1", 3) => {
            Lambda::LoaStepUp([integer(&args[0])?, integer(&args[1])?, integer(&args[2])?])
        }
        (MIGRATION_WRAPPER, "lambda$getRunOnServer$b6d2f986$1", 2)
            if is_migration_converter(&args[0]) =>
        {
            Lambda::MigrateOfflineToken(s(1)?)
        }
        (RAR_TEST, "lambda$fetchAuthorizationRequestContextHolder$b77db54f$1", 1) => {
            Lambda::RarContext(s(0)?)
        }
        (REFRESH_TOKEN_TEST, "lambda$refreshingTokenLoadsSessionIntoCache$26a8868a$1", 0)
        | (
            REFRESH_TOKEN_TEST,
            "lambda$refreshTokenClientSessionIdleTimeoutTwoClientsWithReloadingFromDatabase$26a8868a$1",
            0,
        ) => Lambda::ClearSessionCaches {
            user_sessions: true,
        },
        (REFRESH_TOKEN_TEST, "lambda$refreshingTokenLoadsSessionIntoCache$26a8868a$3", 0) => {
            Lambda::ClearSessionCaches {
                user_sessions: false,
            }
        }
        (REFRESH_TOKEN_TEST, "lambda$refreshingTokenLoadsSessionIntoCache$26a8868a$2", 0)
        | (REFRESH_TOKEN_TEST, "lambda$refreshingTokenLoadsSessionIntoCache$26a8868a$4", 0) => {
            Lambda::SessionCachesFilled
        }
        _ => return None,
    };
    Some(lambda)
}

/// The old suite's `testing/run-on-server` entry: `None` for a lambda this module does not hold, else how it ends.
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

async fn body(realm: &Realm, lambda: Lambda) -> Result<Answer, Stop> {
    match lambda {
        Lambda::ServerVersion => Ok(Answer::Json(
            json_string(&crate::theme::resources_version()),
        )),
        Lambda::ClientSessionId {
            offline,
            client_id,
            session_id,
        } => {
            let test = realm_by_name("test")?;
            let client_uuid = test
                .client_by_client_id(&client_id)
                .ok_or(Thrown::NullPointer)?
                .id
                .clone();
            // `userSession.getAuthenticatedClientSessionByClient(clientUuid).getId()`.
            let s = user_session(&test, &session_id, offline, &client_uuid)
                .await?
                .ok_or(Thrown::NullPointer)?;
            if !client_session_present(&test, &s) {
                return Err(Thrown::NullPointer.into());
            }
            Ok(Answer::Json(json_string(&client_session_id(
                &s.id,
                &client_uuid,
            ))))
        }
        Lambda::SessionsExist {
            offline,
            client_id,
            session_id,
            client_session_id: expected,
        } => {
            let test = realm_by_name("test")?;
            let client = test.client_by_client_id(&client_id);
            let s = user_session(
                &test,
                &session_id,
                offline,
                client.map_or("", |c| c.id.as_str()),
            )
            .await?;
            let Some(s) = s else {
                return Ok(Answer::Json("0".into()));
            };
            let client_uuid = &client.ok_or(Thrown::NullPointer)?.id;
            let found = client_session_present(&test, &s)
                && client_session_id(&s.id, client_uuid) == expected;
            Ok(Answer::Json(if found { "2" } else { "1" }.into()))
        }
        Lambda::RemoveStartedAtNotes {
            client_id,
            session_id,
        } => {
            let test = realm_by_name("test")?;
            let client_uuid = test
                .client_by_client_id(&client_id)
                .ok_or(Thrown::NullPointer)?
                .id
                .clone();
            if let Some(s) = user_session(&test, &session_id, true, &client_uuid).await?
                && client_session_present(&test, &s)
            {
                remove_started_at_notes(&s, &client_uuid).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::OfflineSessionId(sid) => {
            let test = realm_by_name("test")?;
            // `getOfflineUserSession(realm, null)`: the cache refuses a null key.
            let sid = sid.ok_or(Thrown::NullPointer)?;
            let s = user_session(&test, &sid, true, "")
                .await?
                .ok_or(Thrown::NullPointer)?;
            Ok(Answer::Json(json_string(&s.id)))
        }
        Lambda::ResetNotBefore => {
            let test = realm_by_name("test")?;
            let user = crate::users::by_username(&test.id, "test-user@localhost")
                .await?
                .ok_or(Thrown::NullPointer)?;
            store::backend()
                .execute(&[Write::Update {
                    table: "user_entity",
                    key: vec![("id", json!(user.id))],
                    set: vec![("not_before", json!(0))],
                }])
                .await?;
            Ok(Answer::Nothing)
        }
        Lambda::CopyBrowserFlow(alias) => {
            crate::admin::authentication::flow_util_copy_browser_flow(realm, &alias)
                .await?
                .ok_or_else(|| flow_util_exception("Can't copy flow: browser does not exist"))?;
            Ok(Answer::Nothing)
        }
        Lambda::DefineAsBrowserFlow(alias) => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.select_flow(&alias)?;
            f.define_as_browser_flow(&flow);
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AmrStepUp(alias) => {
            let mut f = FlowUtil::load(realm).await?;
            f.select_flow(&alias)?;
            let forms = f.in_forms(&alias)?;
            f.clear(&forms);
            let mut forms_max = 0;
            for (level, second) in [("1", USERNAME_PASSWORD_FORM), ("2", OTP_FORM)] {
                // `addSubFlowExecution(CONDITIONAL, subFlow -> ...)`: alias `"sf" + rand.nextInt()`.
                let sub = f.add_sub_flow(
                    &forms,
                    &mut forms_max,
                    &random_sub_flow_alias(),
                    CONDITIONAL,
                );
                let mut sub_max = 0;
                let config = vec![
                    (LOA_LEVEL.to_owned(), level.to_owned()),
                    (LOA_MAX_AGE.to_owned(), "60".to_owned()),
                ];
                f.add_execution(&sub, &mut sub_max, REQUIRED, CONDITIONAL_LOA, Some(config));
                f.add_execution(&sub, &mut sub_max, REQUIRED, second, None);
            }
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AcrFlow {
            alias,
            authenticators,
        } => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.select_flow(alias)?;
            // `removeExecution(2).removeExecution(1).removeExecution(0)` over the list read once.
            let mut list: Vec<String> = f.executions(&flow).into_iter().map(|e| e.id).collect();
            for index in [2usize, 1, 0] {
                if index >= list.len() {
                    return Err(Thrown::ListIndexOutOfBounds {
                        index,
                        length: list.len(),
                    }
                    .into());
                }
                let id = list.remove(index);
                f.remove_execution(&id);
            }
            let forms = f.in_forms(alias)?;
            f.clear(&forms);
            let mut forms_max = 0;
            for a in authenticators {
                f.add_execution(&forms, &mut forms_max, REQUIRED, a, None);
            }
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::LoaStepUp(max_ages) => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.select_flow(LOA_FLOW)?;
            let forms = f.in_forms(LOA_FLOW)?;
            f.clear(&forms);
            let mut forms_max = 0;
            let levels = [
                ("1", USERNAME_PASSWORD_FORM),
                ("2", OTP_FORM),
                ("3", PUSH_BUTTON),
            ];
            for (i, (level, second)) in levels.into_iter().enumerate() {
                let sub = f.add_sub_flow(
                    &forms,
                    &mut forms_max,
                    &format!("level{level}-subflow"),
                    CONDITIONAL,
                );
                let mut sub_max = 0;
                let config = vec![
                    (LOA_LEVEL.to_owned(), level.to_owned()),
                    (LOA_MAX_AGE.to_owned(), max_ages[i].to_string()),
                ];
                f.add_execution(&sub, &mut sub_max, REQUIRED, CONDITIONAL_LOA, Some(config));
                f.add_execution(&sub, &mut sub_max, REQUIRED, second, None);
            }
            f.define_as_browser_flow(&flow);
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::MigrateOfflineToken(token) => migrate_offline_token(realm, &token),
        Lambda::RarContext(user_id) => rar_context(&user_id).await,
        Lambda::ClearSessionCaches { user_sessions } => {
            if user_sessions {
                crate::oidc::session_cache::clear(false);
            }
            // keyclaw keeps no client session entries of their own: see [`client_sessions_cached`].
            Ok(Answer::Nothing)
        }
        Lambda::SessionCachesFilled => {
            let held = crate::oidc::session_cache::held(false);
            greater_than_zero(held.len())?;
            greater_than_zero(client_sessions_cached(&held).await?)?;
            Ok(Answer::Nothing)
        }
    }
}

fn realm_by_name(name: &str) -> Result<std::sync::Arc<Realm>, Stop> {
    // `session.realms().getRealmByName(name)`, then dereferenced.
    crate::realm::realm(name).ok_or(Stop::Thrown(Thrown::NullPointer))
}

// ---------------------------------------------------------------------------------------------------------------
// User and client sessions

/// `getUserSession` / `getOfflineUserSession(realm, id)` through the session cache, with the client session of
/// `client_uuid` (none for an empty one).
async fn user_session(
    realm: &Realm,
    id: &str,
    offline: bool,
    client_uuid: &str,
) -> Result<Option<StoredSession>, Stop> {
    let row = crate::oidc::session::load(id, offline, client_uuid).await?;
    Ok(crate::oidc::session_cache::get(realm, id, offline, row).map(|c| c.session))
}

/// `userSession.getAuthenticatedClientSessionByClient(clientUuid) != null`: the client session is stored and within
/// its idle timeout and maximum lifespan (its cache entry's lifespan, counted by `Time` once the tests set the testing
/// time service).
fn client_session_present(realm: &Realm, s: &StoredSession) -> bool {
    let Some(c) = &s.client else {
        return false;
    };
    let Some(client) = realm.client_by_id(&c.client_id) else {
        return false;
    };
    crate::oidc::refresh::client_session_valid(
        realm,
        client,
        s,
        crate::clock::current_time_millis(),
    )
}

/// Hamcrest's `assertThat(size, greaterThan(0))`.
fn greater_than_zero(size: usize) -> Result<(), Thrown> {
    if size > 0 {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "\nExpected: a value greater than <0>\n     but: <{size}> was equal to <0>"
        )))
    }
}

/// The `clientSessions` cache's size. Boundary: keyclaw keeps a cache entry per user session only, so the client
/// sessions cached are those of the user sessions held; Keycloak loads a client session into its own cache on a
/// refresh, so after the refreshes the old suite asserts on the two counts agree.
async fn client_sessions_cached(held: &[String]) -> Result<usize, Stop> {
    let mut n = 0;
    for id in held {
        n += crate::oidc::session::client_session_count(id, false).await?;
    }
    Ok(n)
}

/// `AuthenticatedClientSessionAdapter.getId()`: `EmbeddedClientSessionKey.toId()`.
fn client_session_id(user_session_id: &str, client_uuid: &str) -> String {
    format!("{user_session_id}::{client_uuid}")
}

/// `clientSession.removeNote(STARTED_AT_NOTE)` and `removeNote(USER_SESSION_STARTED_AT_NOTE)` on the offline client
/// session: its `DATA` rewritten without them.
async fn remove_started_at_notes(s: &StoredSession, client_uuid: &str) -> Result<(), Stop> {
    let key = vec![
        ("user_session_id", json!(s.id)),
        ("client_id", json!(client_uuid)),
        ("offline_flag", json!("1")),
    ];
    let rows = store::backend()
        .select("offline_client_session", &key)
        .await?;
    let Some(row) = rows.first() else {
        return Ok(());
    };
    let mut data: Json = row
        .value("data")
        .as_str()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| json!({}));
    if let Some(notes) = data.get_mut("notes").and_then(Json::as_object_mut) {
        notes.remove("startedAt");
        notes.remove("userSessionStartedAt");
    }
    let version = row.value("version").as_i64().unwrap_or(0);
    store::backend()
        .execute(&[Write::Update {
            table: "offline_client_session",
            key,
            set: vec![
                ("data", json!(data.to_string())),
                ("version", json!(version + 1)),
            ],
        }])
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// OfflineTokenMigrationTest

/// The converter: `session.tokens().decode(token, RefreshToken.class)`, its claims as a map with `sid` removed and
/// `session_state` set to `getSessionId()`, signed by the realm's active key of the token's algorithm with type `JWT`.
/// Any failure is the converter's `RuntimeException`, a server failure here.
fn migrate_offline_token(realm: &Realm, token: &str) -> Result<Answer, Stop> {
    let decoded = crate::oidc::verify::decode(realm, token).ok_or_else(|| {
        Stop::Server("java.lang.RuntimeException: java.lang.NullPointerException".into())
    })?;
    let alg = decoded
        .header
        .get("alg")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut claims: Map<String, Json> = decoded.claims.as_object().cloned().unwrap_or_default();
    // `RefreshToken.getSessionId()`: `sid`, else the `session_state` claim.
    let sid = claims
        .get("sid")
        .or_else(|| claims.get("session_state"))
        .cloned()
        .unwrap_or(Json::Null);
    claims.remove("sid");
    claims.insert("session_state".into(), sid);
    let key = realm.active_key("SIG", &alg).ok_or_else(|| {
        Stop::Server(format!(
            "java.lang.RuntimeException: no active key for {alg}"
        ))
    })?;
    let signed = crate::oidc::jose::sign(key, &alg, "JWT", &Json::Object(claims).to_string())
        .ok_or_else(|| {
            Stop::Server(format!(
                "java.lang.RuntimeException: cannot sign with {alg}"
            ))
        })?;
    Ok(Answer::Json(json_string(&signed)))
}

// ---------------------------------------------------------------------------------------------------------------
// AbstractRARParserTest

/// `STATIC_SCOPE_RAR_TYPE` / `DYNAMIC_SCOPE_RAR_TYPE`.
const STATIC_SCOPE_RAR_TYPE: &str = "https://keycloak.org/auth-type/static-oauth2-scope";
const DYNAMIC_SCOPE_RAR_TYPE: &str = "https://keycloak.org/auth-type/dynamic-oauth2-scope";

/// The lambda: realm `test`, the user's first user session, `test-app`'s client session in it, and
/// `AuthorizationContextUtil.getAuthorizationRequestContextFromScopes(session, clientSession.getNote("scope"))` as
/// `AuthorizationRequestContextHolder` (`JsonSerialization`: declared field order, nulls left out).
async fn rar_context(user_id: &str) -> Result<Answer, Stop> {
    let test = realm_by_name("test")?;
    // `session.users().getUserById(realm, userId)`: a missing user fails in `getUserSessionsStream`.
    crate::users::by_id_in(&test.id, user_id)
        .await?
        .ok_or(Thrown::NullPointer)?;
    let sessions = crate::oidc::session::user_sessions(&test.id, user_id, false).await?;
    let first = sessions.into_iter().next().ok_or(Thrown::NoValuePresent)?;
    let client = test
        .client_by_client_id("test-app")
        .ok_or(Thrown::NullPointer)?;
    let client_session = first
        .clients
        .iter()
        .find(|c| c.client_id == client.id)
        .ok_or(Thrown::NullPointer)?;
    if !crate::oidc::tokens::dynamic_scopes() {
        return Err(Stop::Server(
            "java.lang.RuntimeException: The Dynamic Scopes feature is not enabled and the AuthorizationRequestContext hasn't been generated".into(),
        ));
    }
    let scope = client_session.note("scope").map(str::to_owned);
    let holders: Vec<String> = crate::oidc::tokens::parse_scopes(&test, client, scope.as_deref())
        .into_iter()
        .map(|e| {
            let mut details = vec![];
            let dynamic = e.parameter.is_some();
            let typ = if dynamic { DYNAMIC_SCOPE_RAR_TYPE } else { STATIC_SCOPE_RAR_TYPE };
            details.push(format!("\"type\":{}", json_string(typ)));
            details.push(format!("\"access\":[{}]", json_string(&e.access)));
            if let Some(p) = &e.parameter {
                details.push(format!("\"scope_parameter\":{}", json_string(p)));
            }
            format!(
                "{{\"clientScopeRepresentation\":{},\"source\":\"SCOPE\",\"authorizationDetails\":{{{}}}}}",
                client_scope_representation(e.scope),
                details.join(",")
            )
        })
        .collect();
    Ok(Answer::Json(format!(
        "{{\"authorizationRequestHolders\":[{}]}}",
        holders.join(",")
    )))
}

/// `ModelToRepresentation.toRepresentation(ClientScopeModel)` (as `crate::admin::client_scopes` writes it).
fn client_scope_representation(scope: &crate::realm::ClientScope) -> String {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&scope.id)),
        format!("\"name\":{}", json_string(&scope.name)),
    ];
    if let Some(d) = &scope.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    if let Some(p) = &scope.protocol {
        parts.push(format!("\"protocol\":{}", json_string(p)));
    }
    let mut attributes: Vec<(&String, &String)> = scope.attributes.iter().collect();
    attributes.sort();
    parts.push(format!(
        "\"attributes\":{{{}}}",
        attributes
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
            .collect::<Vec<_>>()
            .join(",")
    ));
    if !scope.mappers.is_empty() {
        let mappers: Vec<String> = scope
            .mappers
            .iter()
            .map(|m| crate::admin::clients::mapper_rep(m, &crate::admin::clients::stored_config(m)))
            .collect();
        parts.push(format!("\"protocolMappers\":[{}]", mappers.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_session_ids_join_user_session_and_client() {
        assert_eq!(client_session_id("u", "c"), "u::c");
    }

    #[test]
    fn client_storage_test_offline_fetch_is_recognised() {
        let token = Value::Object {
            class: "org.keycloak.representations.RefreshToken".into(),
            fields: vec![("sessionId".into(), Value::Str("sid-1".into()))],
            annotations: vec![],
        };
        assert_eq!(
            recognise(
                CLIENT_STORAGE_TEST,
                "lambda$testRefreshWithOfflineToken$2ad62695$1",
                &[token]
            ),
            Some(Lambda::OfflineSessionId(Some("sid-1".into())))
        );
    }
}
