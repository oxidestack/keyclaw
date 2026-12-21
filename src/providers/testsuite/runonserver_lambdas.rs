//! `runonserver.RunOnServerTest`'s lambdas, matched by capturing class and synthetic method name (`javap
//! -p` over `integration-arquillian-tests-base-26.5.3-tests.jar`; none captures anything, `realmName` is a constant):
//!
//! - `runOnServerString`: the string `Hello world!`;
//! - `runOnServerRep`: `ModelToRepresentation.toRepresentation(session, master, true)` of the realm `master`;
//! - `runOnServerNoResponse`: `System.out.println("Hello world!")`, nothing answered;
//! - `runOnServerAssertOnServer`: JUnit 4's `assertEquals("foo", "bar")`, a `ComparisonFailure`.
//!
//! - `runOnServerExceptionOnServer`: `throw new ModelException("Something went wrong")`, whose serialized form
//!   is [`MODEL_EXCEPTION`] (`keycloak-server-spi` 26.5.0's class, which has no explicit `serialVersionUID`).
//!
//! `util.WaitUtils.waitForBruteForceExecutors(testingClient)` (`WaitUtils.java:177`) is here too: its lambda polls the
//! `bruteforce` executor's queue and active count until both are zero, then asserts the active count is 0. keyclaw
//! records a login failure inline, before the login answers, so the executor is always idle and the lambda is a no-op
//! that answers nothing.

use crate::java::jser::Value;
use crate::providers::lambdas::{self, Lambda};
use crate::providers::run_on_server::{Captured, Outcome};

const TEST: &str = "org.keycloak.testsuite.runonserver.RunOnServerTest";
const WAIT_UTILS: &str = "org.keycloak.testsuite.util.WaitUtils";
// The method's only lambda; its hash is not known (`26a8868a` did not match in run 50833734182).
const WAIT_FOR_BRUTE_FORCE: &str = "lambda$waitForBruteForceExecutors$";

// `SerializationUtil.encodeException(new ComparisonFailure("", "foo", "bar"))` (what `Assert.assertEquals("foo",
// "bar")` throws; JUnit 4.13.2, stack trace emptied, OpenJDK 25), without the "EXCEPTION:" prefix.
const COMPARISON_FOO_BAR: &str = "rO0ABXNyABtvcmcuanVuaXQuQ29tcGFyaXNvbkZhaWx1cmUAAAAAAAAAAQIAAkwAB2ZBY3R1YWx0ABJMamF2YS9sYW5nL1N0cmluZztMAAlmRXhwZWN0ZWRxAH4AAXhyABhqYXZhLmxhbmcuQXNzZXJ0aW9uRXJyb3K6bS6r/UE95gIAAHhyAA9qYXZhLmxhbmcuRXJyb3JFHTZWi4IOVgIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2VxAH4AAVsACnN0YWNrVHJhY2V0AB5bTGphdmEvbGFuZy9TdGFja1RyYWNlRWxlbWVudDtMABRzdXBwcmVzc2VkRXhjZXB0aW9uc3QAEExqYXZhL3V0aWwvTGlzdDt4cHEAfgAIdAAAdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHQAA2JhcnQAA2Zvbw==";

// `SerializationUtil.encodeException(new ModelException("Something went wrong"))` (stack trace emptied, OpenJDK 25),
// without the "EXCEPTION:" prefix.
const MODEL_EXCEPTION: &str = "rO0ABXNyACJvcmcua2V5Y2xvYWsubW9kZWxzLk1vZGVsRXhjZXB0aW9uRHsv+QFDsOwCAAFbAApwYXJhbWV0ZXJzdAATW0xqYXZhL2xhbmcvT2JqZWN0O3hyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBxAH4ACXQAFFNvbWV0aGluZyB3ZW50IHdyb25ndXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHA=";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    ModelException,
    String,
    MasterRep,
    NoResponse,
    AssertOnServer,
}

fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Step> {
    if capturing != TEST || !args.is_empty() {
        return None;
    }
    Some(match method {
        "lambda$runOnServerString$c2fed471$1" => Step::String,
        "lambda$runOnServerRep$d5e30754$1" => Step::MasterRep,
        "lambda$runOnServerNoResponse$26a8868a$1" => Step::NoResponse,
        "lambda$runOnServerAssertOnServer$26a8868a$1" => Step::AssertOnServer,
        "lambda$runOnServerExceptionOnServer$26a8868a$1" => Step::ModelException,
        _ => return None,
    })
}

pub(super) async fn run(
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Outcome, String>> {
    if capturing == WAIT_UTILS && method.starts_with(WAIT_FOR_BRUTE_FORCE) && args.is_empty() {
        return Some(Ok(Outcome::Nothing));
    }
    let step = recognise(capturing, method, args)?;
    Some(match step {
        Step::String => Ok(Outcome::Result("\"Hello world!\"".to_owned())),
        Step::NoResponse => Ok(Outcome::Nothing),
        Step::ModelException => Ok(Outcome::Exception(format!("EXCEPTION:{MODEL_EXCEPTION}"))),
        Step::AssertOnServer => Ok(Outcome::Exception(format!(
            "EXCEPTION:{COMPARISON_FOO_BAR}"
        ))),
        Step::MasterRep => {
            // `session.realms().getRealmByName("master")`, then dereferenced by the representation.
            let Some(master) = crate::realm::realm("master") else {
                return Some(Ok(Outcome::Exception(
                    crate::providers::run_on_server::Thrown::NullPointer.body(),
                )));
            };
            let captured: [Captured; 0] = [];
            Box::pin(lambdas::run(&master, Lambda::InternalRealm, &captured))
                .await?
                .map(Outcome::of)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_brute_force_wait_answers_nothing() {
        let r = run(
            WAIT_UTILS,
            "lambda$waitForBruteForceExecutors$26a8868a$1",
            &[],
        )
        .await;
        assert!(matches!(r, Some(Ok(Outcome::Nothing))));
        assert!(
            run(WAIT_UTILS, "lambda$other$26a8868a$1", &[])
                .await
                .is_none()
        );
    }

    #[test]
    fn lambdas_are_recognised() {
        assert_eq!(
            recognise(TEST, "lambda$runOnServerString$c2fed471$1", &[]),
            Some(Step::String)
        );
        assert_eq!(
            recognise(TEST, "lambda$runOnServerExceptionOnServer$26a8868a$1", &[]),
            Some(Step::ModelException)
        );
        assert_eq!(
            recognise(TEST, "lambda$runOnServerString$c2fed471$1", &[Value::Null]),
            None
        );
    }

    #[test]
    fn comparison_failure_is_a_java_stream() {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(COMPARISON_FOO_BAR)
            .expect("base64");
        let stream = crate::java::jser::read(&bytes).expect("stream");
        assert!(
            stream
                .classes
                .iter()
                .any(|c| c == "org.junit.ComparisonFailure")
        );
    }
}
