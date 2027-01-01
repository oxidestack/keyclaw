//! The old suite's SAML classes' run-on-server lambdas, matched by capturing class, synthetic method name and captured
//! values (`javap -p` over `integration-arquillian-tests-base-26.5.3{,-tests}.jar`):
//!
//! - `SOAPBindingTest.ecpFlowCreatesTransientSessions`: `lambda$ecpFlowCreatesTransientSessions$f456ecb2$1(userSessionId,
//!   session)` finds no user session of that id in the realm `demo` (`AbstractSamlTest.REALM_NAME`): the ECP profile
//!   logs in with a transient session that is never stored.
//! - `SessionStateChecker` (`ArtifactBindingTest`, `ArtifactBindingCustomResolverTest`, session-state methods): the
//!   `FetchOnServer` method reference `userSessionIdProvider::apply` that stores the user session id, and the
//!   `RunOnServer` lambda `lambda$run$eca8aa7b$1` that reads the user session of that id and applies the consumers the
//!   test chained (`expectedState`, `expectedNumberOfClientSessions`, `expectedAction`, the tests' own not-null and
//!   null checks), all of them serialized lambdas captured by the outer one. The user session's `getState()` and the
//!   client sessions' `getAction()` are the view [`UserView`] takes over the artifact logout's state
//!   (`crate::saml::artifact`, `StoredSession::logging_out`).
//!   Source: `SessionStateChecker.java:run`, `HandleArtifactStepBuilder.java:200-201`.

use crate::java::jser::Value;
use crate::providers::run_on_server::{Outcome, Thrown};

const CHECKER: &str = "org.keycloak.testsuite.util.saml.SessionStateChecker";
const ARTIFACT_STEP: &str = "org.keycloak.testsuite.util.saml.HandleArtifactStepBuilder";
const ARTIFACT_TEST: &str = "org.keycloak.testsuite.saml.ArtifactBindingTest";

const TEST: &str = "org.keycloak.testsuite.saml.SOAPBindingTest";
/// `AbstractSamlTest.REALM_NAME`.
const REALM_NAME: &str = "demo";

#[derive(Debug, PartialEq, Eq)]
enum Step {
    NoUserSession(String),
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Step> {
    match (capturing, method, args) {
        (TEST, "lambda$ecpFlowCreatesTransientSessions$f456ecb2$1", [id]) => {
            Some(Step::NoUserSession(id.as_str()?.to_owned()))
        }
        _ => None,
    }
}

pub(super) async fn run(
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Outcome, String>> {
    if capturing == CHECKER {
        match method {
            "apply" => return fetch_user_session_id(args).map(Ok),
            "lambda$run$eca8aa7b$1" => return state_check(args).await,
            _ => {}
        }
    }
    let step = recognise(capturing, method, args)?;
    Some(match step {
        Step::NoUserSession(id) => {
            // `session.realms().getRealmByName(REALM_NAME)` dereferenced by `getUserSession(realm, id)`.
            if crate::realm::realm(REALM_NAME).is_none() {
                return Some(Ok(Outcome::Exception(
                    crate::providers::run_on_server::Thrown::NullPointer.body(),
                )));
            }
            match crate::oidc::session::load(&id, false, "").await {
                Ok(None) => Ok(Outcome::Nothing),
                // `assertThat(userSession, nullValue())` failed: no serialized form of the `AssertionError` is kept.
                Ok(Some(_)) => Err(format!(
                    "java.lang.AssertionError: user session {id} exists, expected null"
                )),
                Err(e) => Err(e),
            }
        }
    })
}

/// A serialized lambda's capturing class, implementation method and captured values.
fn lambda_parts(v: &Value) -> Option<(&str, &str, &[Value])> {
    let capturing = match v.field("capturingClass")? {
        Value::Class(c) => c.as_str(),
        _ => return None,
    };
    let method = v.field("implMethodName")?.as_str()?;
    let args = match v.field("capturedArgs")? {
        Value::Array { items, .. } => items.as_slice(),
        _ => return None,
    };
    Some((capturing, method, args))
}

/// What a `SessionStateChecker` provider (`SerializableFunction<KeycloakSession, String>`) answers.
fn provider(v: &Value) -> Option<Result<Option<String>, Thrown>> {
    let (capturing, method, args) = lambda_parts(v)?;
    match (capturing, method, args) {
        // `session.singleUseObjects().get(artifact).get(USER_SESSION_ID)` / `CLIENT_SESSION_ID`: no stored artifact is
        // the `NullPointerException` of the dereferenced map.
        (ARTIFACT_STEP, "lambda$perform$e133e4c4$1", [artifact]) => Some(
            crate::saml::artifact::lookup(artifact.as_str()?)
                .map(|(user, _)| Some(user))
                .ok_or(Thrown::NullPointer),
        ),
        (ARTIFACT_STEP, "lambda$perform$e133e4c4$2", [artifact]) => Some(
            crate::saml::artifact::lookup(artifact.as_str()?)
                .map(|(_, client)| Some(client))
                .ok_or(Thrown::NullPointer),
        ),
        // `session -> userSessionId.get()`: the `AtomicReference` as it was serialized.
        (
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$4623cff0$1"
            | "lambda$testSessionStateDuringArtifactBindingLogoutWithMoreFrontChannelClients$4623cff0$1"
            | "lambda$testSessionStateDuringArtifactBindingLogoutWithMoreFrontChannelClients$4623cff0$2",
            [reference],
        ) => Some(Ok(atomic_string(reference)?)),
        _ => None,
    }
}

/// A captured `int`: boxed as a `java.lang.Integer` in the serialized lambda.
fn boxed_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(n) => Some(*n),
        Value::Object { class, .. } if class == "java.lang.Integer" => match v.field("value")? {
            Value::Int(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// `AtomicReference<String>.get()` of a serialized one.
fn atomic_string(v: &Value) -> Option<Option<String>> {
    match v.field("value")? {
        Value::Null => Some(None),
        Value::Str(s) => Some(Some(s.clone())),
        _ => None,
    }
}

/// The user session as `UserSessionModel` shows it to a consumer: its state and its client sessions' actions, by
/// client uuid.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UserView {
    state: &'static str,
    clients: Vec<(String, Option<&'static str>)>,
}

impl UserView {
    async fn of(id: &str) -> Result<Option<UserView>, String> {
        let Some(us) = crate::oidc::session::load(id, false, "").await? else {
            return Ok(None);
        };
        let stored = crate::oidc::session::state(id).await?;
        let state = if stored.as_deref() == Some("LOGGED_OUT_UNCONFIRMED") {
            "LOGGED_OUT_UNCONFIRMED"
        } else if us.logging_out {
            "LOGGING_OUT"
        } else {
            "LOGGED_IN"
        };
        let clients = crate::oidc::session::client_sessions(id, false)
            .await?
            .into_iter()
            .map(|c| {
                let action = match c.action.as_deref() {
                    Some("LOGGING_OUT") => Some("LOGGING_OUT"),
                    Some("LOGGED_OUT") => Some("LOGGED_OUT"),
                    _ => None,
                };
                (c.client_id, action)
            })
            .collect();
        Ok(Some(UserView { state, clients }))
    }

    fn client(&self, uuid: &str) -> Option<Option<&'static str>> {
        self.clients
            .iter()
            .find(|(c, _)| c == uuid)
            .map(|(_, action)| *action)
    }
}

/// A consumer failing: the `AssertionError` of a Hamcrest matcher, or a `NullPointerException`.
type Failure = Thrown;

fn assertion(expected: &str, actual: &str) -> Failure {
    Thrown::Assertion(format!("\nExpected: {expected}\n     but: was {actual}"))
}

fn shown<T: std::fmt::Debug>(v: &Option<T>) -> String {
    v.as_ref().map_or("null".into(), |v| format!("{v:?}"))
}

/// `assertThat(model, notNullValue())` and `nullValue()`.
fn not_null<T>(v: Option<&T>) -> Result<(), Failure> {
    match v {
        Some(_) => Ok(()),
        None => Err(assertion("not null", "null")),
    }
}

/// A `SerializableConsumer<UserSessionModel>` the test chained.
fn consume_user(v: &Value, user: Option<&UserView>) -> Option<Result<(), Failure>> {
    let (capturing, method, args) = lambda_parts(v)?;
    match (capturing, method, args) {
        // `expectedState(state)`.
        (CHECKER, "lambda$expectedState$bce29250$1", [Value::Enum { name, .. }, ..]) => {
            Some(not_null(user).and_then(|()| {
                let actual = user.map_or("null", |u| u.state);
                if actual == name {
                    Ok(())
                } else {
                    Err(assertion(&format!("<{name}>"), &format!("<{actual}>")))
                }
            }))
        }
        // `expectedNumberOfClientSessions(n)`: `getAuthenticatedClientSessions().keySet()` has `n` elements.
        (CHECKER, "lambda$expectedNumberOfClientSessions$5d351630$1", [n, ..]) => {
            let n = &boxed_int(n)?;
            Some(match user {
                None => Err(Thrown::NullPointer),
                Some(u) if u.clients.len() as i64 == *n => Ok(()),
                Some(u) => Err(assertion(
                    &format!("a collection with size <{n}>"),
                    &format!("collection size <{}>", u.clients.len()),
                )),
            })
        }
        // `mergeConsumers(c1, c2)`.
        (CHECKER, "lambda$mergeConsumers$fc7cd86$1", [c1, c2]) => {
            Some(match consume_user(c1, user)? {
                Ok(()) => consume_user(c2, user)?,
                err => err,
            })
        }
        // The tests' `assertThat(userSessionModel, notNullValue())` and `nullValue()`.
        (
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$25ec4883$1"
            | "lambda$testSessionStateDuringArtifactBindingLogoutWithMoreFrontChannelClients$25ec4883$1",
            [],
        ) => Some(not_null(user)),
        (
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$25ec4883$3"
            | "lambda$testSessionStateDuringArtifactBindingLogoutWithMoreFrontChannelClients$25ec4883$3",
            [],
        ) => Some(match user {
            None => Ok(()),
            Some(u) => Err(assertion("null", &format!("{u:?}"))),
        }),
        _ => None,
    }
}

/// A `SerializableConsumer<AuthenticatedClientSessionModel>`: `client` is `None` for no client session of that client,
/// else its `getAction()`.
fn consume_client(v: &Value, client: Option<Option<&'static str>>) -> Option<Result<(), Failure>> {
    let (capturing, method, args) = lambda_parts(v)?;
    match (capturing, method, args) {
        // `expectedAction(clientId, action)`.
        (CHECKER, "lambda$expectedAction$594f54a9$1", [action, ..]) => {
            Some(not_null(client.as_ref()).and_then(|()| {
                let actual = client.flatten();
                let expected = match action {
                    Value::Enum { name, .. } => Some(name.as_str()),
                    _ => None,
                };
                if actual == expected {
                    Ok(())
                } else {
                    Err(assertion(
                        &expected.map_or("null".into(), |e| format!("\"{e}\"")),
                        &actual.map_or("null".into(), |a| format!("\"{a}\"")),
                    ))
                }
            }))
        }
        // The two consumers `consumeClientSession` merged for one client.
        (CHECKER, "lambda$consumeClientSession$e19d4c07$1", [c1, c2]) => {
            Some(match consume_client(c1, client)? {
                Ok(()) => consume_client(c2, client)?,
                err => err,
            })
        }
        (
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$25ec4883$2"
            | "lambda$testSessionStateDuringArtifactBindingLogoutWithMoreFrontChannelClients$25ec4883$2",
            [],
        ) => Some(not_null(client.as_ref())),
        _ => None,
    }
}

/// `SessionStateChecker.lambda$run$eca8aa7b$1`'s captured values, in the synthetic method's parameter order.
async fn state_check(args: &[Value]) -> Option<Result<Outcome, String>> {
    let [
        user_provider,
        expected_user,
        expected_client,
        client_provider,
        realm_name,
        consume_user_session,
        consume_client_session,
    ] = args
    else {
        return None;
    };
    let user_id = match provider(user_provider)? {
        Ok(id) => id,
        Err(t) => return Some(Ok(Outcome::Exception(t.body()))),
    };
    let thrown = |t: Thrown| Some(Ok(Outcome::Exception(t.body())));
    // `assertThat(sessionId, equalTo(expectedUserSession.get()))`.
    if !matches!(expected_user, Value::Null) {
        let expected = atomic_string(expected_user)?;
        if user_id != expected {
            return thrown(assertion(&shown(&expected), &shown(&user_id)));
        }
    }
    if let Some(expected) = expected_client.as_str() {
        let actual = match provider(client_provider)? {
            Ok(c) => c,
            Err(t) => return thrown(t),
        };
        if actual.as_deref() != Some(expected) {
            return thrown(assertion(&format!("\"{expected}\""), &shown(&actual)));
        }
    }
    // `session.realms().getRealmByName(realmName)` dereferenced by `getUserSession(realm, id)`.
    if crate::realm::realm(realm_name.as_str()?).is_none() {
        return thrown(Thrown::NullPointer);
    }
    let user = match &user_id {
        Some(id) => match UserView::of(id).await {
            Ok(u) => u,
            Err(e) => return Some(Err(e)),
        },
        None => None,
    };
    if !matches!(consume_user_session, Value::Null)
        && let Err(t) = consume_user(consume_user_session, user.as_ref())?
    {
        return thrown(t);
    }
    for (client_id, consumer) in map_entries(consume_client_session)? {
        let Some(u) = user.as_ref() else {
            return thrown(Thrown::NullPointer);
        };
        if let Err(t) = consume_client(consumer, u.client(client_id))? {
            return thrown(t);
        }
    }
    Some(Ok(Outcome::Nothing))
}

/// A serialized `HashMap<String, V>` in stream order.
fn map_entries(v: &Value) -> Option<Vec<(&str, &Value)>> {
    let Value::Object {
        class, annotations, ..
    } = v
    else {
        return None;
    };
    if class != "java.util.HashMap" {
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
        .map(|kv| Some((kv[0].as_str()?, kv[1])))
        .collect()
}

/// `userSessionIdProvider::apply` as `server.fetchString(FetchOnServer)` runs it: the user session id as JSON.
fn fetch_user_session_id(args: &[Value]) -> Option<Outcome> {
    let [p] = args else {
        return None;
    };
    Some(match provider(p)? {
        Ok(Some(id)) => Outcome::Result(crate::json::json_string(&id)),
        Ok(None) => Outcome::Nothing,
        Err(t) => Outcome::Exception(t.body()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_transient_session_lambda_is_recognised_by_its_captured_id() {
        let id = [Value::Str("abc".into())];
        assert_eq!(
            recognise(
                TEST,
                "lambda$ecpFlowCreatesTransientSessions$f456ecb2$1",
                &id
            ),
            Some(Step::NoUserSession("abc".into()))
        );
        assert_eq!(
            recognise(
                TEST,
                "lambda$ecpFlowCreatesTransientSessions$f456ecb2$1",
                &[]
            ),
            None
        );
    }

    fn lambda(capturing: &str, method: &str, args: Vec<Value>) -> Value {
        Value::Object {
            class: "java.lang.invoke.SerializedLambda".into(),
            fields: vec![
                ("capturingClass".into(), Value::Class(capturing.into())),
                ("implMethodName".into(), Value::Str(method.into())),
                (
                    "capturedArgs".into(),
                    Value::Array {
                        class: "[Ljava.lang.Object;".into(),
                        items: args,
                    },
                ),
            ],
            annotations: vec![],
        }
    }

    fn enum_of(class: &str, name: &str) -> Value {
        Value::Enum {
            class: class.into(),
            name: name.into(),
        }
    }

    fn view(state: &'static str, clients: &[(&str, Option<&'static str>)]) -> UserView {
        UserView {
            state,
            clients: clients.iter().map(|(c, a)| ((*c).into(), *a)).collect(),
        }
    }

    #[test]
    fn expected_state_compares_the_view_state() {
        let state = lambda(
            CHECKER,
            "lambda$expectedState$bce29250$1",
            vec![enum_of(
                "org.keycloak.models.UserSessionModel$State",
                "LOGGED_OUT_UNCONFIRMED",
            )],
        );
        let unconfirmed = view("LOGGED_OUT_UNCONFIRMED", &[]);
        assert_eq!(consume_user(&state, Some(&unconfirmed)), Some(Ok(())));
        assert!(matches!(
            consume_user(&state, Some(&view("LOGGED_IN", &[]))),
            Some(Err(Thrown::Assertion(_)))
        ));
        assert!(matches!(
            consume_user(&state, None),
            Some(Err(Thrown::Assertion(_)))
        ));
    }

    #[test]
    fn merged_consumers_all_run_and_the_number_counts_client_sessions() {
        let count = lambda(
            CHECKER,
            "lambda$expectedNumberOfClientSessions$5d351630$1",
            vec![Value::Int(2)],
        );
        let not_null = lambda(
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$25ec4883$1",
            vec![],
        );
        let merged = lambda(
            CHECKER,
            "lambda$mergeConsumers$fc7cd86$1",
            vec![count, not_null],
        );
        let two = view("LOGGED_IN", &[("a", None), ("b", None)]);
        assert_eq!(consume_user(&merged, Some(&two)), Some(Ok(())));
        assert!(matches!(
            consume_user(&merged, Some(&view("LOGGED_IN", &[("a", None)]))),
            Some(Err(Thrown::Assertion(_)))
        ));
        assert_eq!(consume_user(&merged, None), Some(Err(Thrown::NullPointer)));
    }

    #[test]
    fn expected_action_reads_the_client_session_action() {
        let action = |name: Option<&str>| {
            lambda(
                CHECKER,
                "lambda$expectedAction$594f54a9$1",
                vec![name.map_or(Value::Null, |n| {
                    enum_of("org.keycloak.sessions.CommonClientSessionModel$Action", n)
                })],
            )
        };
        let logging_out = action(Some("LOGGING_OUT"));
        assert_eq!(
            consume_client(&logging_out, Some(Some("LOGGING_OUT"))),
            Some(Ok(()))
        );
        assert!(matches!(
            consume_client(&logging_out, Some(Some("LOGGED_OUT"))),
            Some(Err(Thrown::Assertion(_)))
        ));
        assert_eq!(consume_client(&action(None), Some(None)), Some(Ok(())));
        // No client session of that client: `assertThat(clientSession, notNullValue())` fails first.
        assert!(matches!(
            consume_client(&action(None), None),
            Some(Err(Thrown::Assertion(_)))
        ));
    }

    #[test]
    fn the_atomic_reference_provider_reads_its_value() {
        let reference = |v: Value| Value::Object {
            class: "java.util.concurrent.atomic.AtomicReference".into(),
            fields: vec![("value".into(), v)],
            annotations: vec![],
        };
        let p = lambda(
            ARTIFACT_TEST,
            "lambda$testSessionStateDuringArtifactBindingLogoutWithOneClient$4623cff0$1",
            vec![reference(Value::Str("sid".into()))],
        );
        assert_eq!(provider(&p), Some(Ok(Some("sid".into()))));
    }

    #[test]
    fn the_consumer_map_is_read_in_stream_order() {
        let map = Value::Object {
            class: "java.util.HashMap".into(),
            fields: vec![],
            annotations: vec![
                Value::Block(vec![0; 8]),
                Value::Str("c1".into()),
                lambda(ARTIFACT_TEST, "x", vec![]),
            ],
        };
        let entries = map_entries(&map).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "c1");
    }
}
