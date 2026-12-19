//! The old suite's `org.keycloak.testsuite.oidc.OIDCAdvancedRequestParamsTest` run-on-server lambdas:
//! `processClaimsQueryParam` and `processClaimsRequestParam` read the `claims` note the authorization endpoint copied
//! into the login's client session and compare it with the JSON the test sent.
//!
//! Both are static lambdas capturing `(clientId, sessionId, claimsJson)` (`javap -p -c` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`: `aload_0` is the client id, `aload_1` the session id, `aload_2`
//! the expected JSON). Their bodies differ only in how they reach the client session —
//! `getAuthenticatedClientSessions().get(clientUuid)` and `getAuthenticatedClientSessionByClient(clientUuid)` — which
//! answer the same session, or null for none.

use super::super::run_on_server::{Answer, Captured, Entry, Kind, Thrown, recognise};
use super::Stop;
use crate::java::jser::Value;
use crate::realm::Realm;

/// The test class, the lambdas' capturing class.
pub const CLASS: &str = "org.keycloak.testsuite.oidc.OIDCAdvancedRequestParamsTest";

/// Which of the two lambdas: they differ only in the client-session accessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimsNote {
    /// `processClaimsQueryParam`: `userSession.getAuthenticatedClientSessions().get(clientUuid)`.
    QueryParam,
    /// `processClaimsRequestParam`: `userSession.getAuthenticatedClientSessionByClient(clientUuid)`.
    RequestParam,
}

const ARGS: &[Kind] = &[Kind::Str, Kind::Str, Kind::Str];

/// The recognised lambdas, by capturing class and synthetic method name.
pub const TABLE: &[Entry<ClaimsNote>] = &[
    Entry {
        class: CLASS,
        method: "lambda$processClaimsQueryParam$db7944ee$1",
        args: ARGS,
        lambda: ClaimsNote::QueryParam,
    },
    Entry {
        class: CLASS,
        method: "lambda$processClaimsRequestParam$db7944ee$1",
        args: ARGS,
        lambda: ClaimsNote::RequestParam,
    },
];

/// The old suite's `testing/run-on-server` entry: `None` for a lambda this table does not hold, else how it ends.
pub async fn run(
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Answer, String>> {
    let (_, captured) = recognise(TABLE, capturing, method, args)?;
    Some(match claims_note(realm, &captured).await {
        Ok(()) => Ok(Answer::Nothing),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// The body: `session.getContext().getRealm()` is the request's realm.
async fn claims_note(realm: &Realm, captured: &[Captured]) -> Result<(), Stop> {
    let (client_id, session_id, expected) =
        (captured[0].str(), captured[1].str(), captured[2].str());
    // `realmModel.getClientByClientId(clientId).getId()`.
    let client = realm
        .client_by_client_id(client_id)
        .ok_or(Thrown::NullPointer)?;
    // `session.sessions().getUserSession(realmModel, sessionId)`: a session of another realm is none.
    crate::oidc::session::load(session_id, false, "")
        .await?
        .filter(|s| s.realm_id == realm.id)
        .ok_or(Thrown::NullPointer)?;
    let client_sessions = crate::oidc::session::client_sessions(session_id, false).await?;
    let client_session = client_sessions
        .iter()
        .find(|c| c.client_id == client.id)
        .ok_or(Thrown::NullPointer)?;
    // `clientSession.getNote(OIDCLoginProtocol.CLAIMS_PARAM)`.
    assert_equals(expected, client_session.note("claims"))?;
    Ok(())
}

/// JUnit 4's `Assert.assertEquals(Object, Object)` for a non-null expected `String`. A null actual is `failNotEquals`'
/// `AssertionError`; a different string is a `ComparisonFailure` upstream, here the same `AssertionError` text without
/// `ComparisonCompactor`'s brackets (keyclaw keeps no serialized `ComparisonFailure`).
fn assert_equals(expected: &str, actual: Option<&str>) -> Result<(), Thrown> {
    if actual == Some(expected) {
        Ok(())
    } else {
        let actual = actual.unwrap_or("null");
        Err(Thrown::Assertion(format!(
            "expected:<{expected}> but was:<{actual}>"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::Str(v.to_owned())
    }

    #[test]
    fn both_lambdas_are_recognised_with_three_strings() {
        let args = [s("test-app"), s("session"), s("{}")];
        for (method, want) in [
            (
                "lambda$processClaimsQueryParam$db7944ee$1",
                ClaimsNote::QueryParam,
            ),
            (
                "lambda$processClaimsRequestParam$db7944ee$1",
                ClaimsNote::RequestParam,
            ),
        ] {
            let (l, captured) = recognise(TABLE, CLASS, method, &args).expect(method);
            assert_eq!(*l, want);
            assert_eq!(captured[0].str(), "test-app");
            assert_eq!(captured[1].str(), "session");
            assert_eq!(captured[2].str(), "{}");
        }
    }

    #[test]
    fn other_lambdas_and_arities_are_not() {
        let args = [s("a"), s("b"), s("c")];
        assert!(recognise(TABLE, CLASS, "lambda$processClaimsParam$db7944ee$1", &args).is_none());
        assert!(
            recognise(
                TABLE,
                "org.keycloak.testsuite.Other",
                TABLE[0].method,
                &args
            )
            .is_none()
        );
        assert!(recognise(TABLE, CLASS, TABLE[0].method, &args[..2]).is_none());
    }

    #[test]
    fn the_assertion_is_junit_4s() {
        assert_eq!(assert_equals("{\"a\":1}", Some("{\"a\":1}")), Ok(()));
        assert_eq!(
            assert_equals("x", None),
            Err(Thrown::Assertion("expected:<x> but was:<null>".into()))
        );
        assert_eq!(
            assert_equals("x", Some("y")),
            Err(Thrown::Assertion("expected:<x> but was:<y>".into()))
        );
    }
}
