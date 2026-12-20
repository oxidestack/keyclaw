//! The old suite's SAML classes' run-on-server lambdas, matched by capturing class, synthetic method name and captured
//! values (`javap -p` over `integration-arquillian-tests-base-26.5.3-tests.jar`):
//!
//! - `SOAPBindingTest.ecpFlowCreatesTransientSessions`: `lambda$ecpFlowCreatesTransientSessions$f456ecb2$1(userSessionId,
//!   session)` finds no user session of that id in the realm `demo` (`AbstractSamlTest.REALM_NAME`): the ECP profile
//!   logs in with a transient session that is never stored.
//!
//! Not here: `SessionStateChecker` and its nested consumers (the artifact binding classes' session-state lambdas).

use crate::java::jser::Value;
use crate::providers::run_on_server::Outcome;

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
}
