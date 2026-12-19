//! The old suite's events run-on-server lambdas, matched by capturing class and synthetic method name
//! (`javap -p -c` over `integration-arquillian-tests-base-26.5.3-tests.jar`; none captures anything):
//!
//! - `events.EventStoreProviderTest.testEventBuilder`: a `new EventBuilder(realm, session)` in the session context's
//!   realm (the request's, `realmName1`), `LOGIN` for `session1` / `user1` / `client1`, whose clones send a
//!   `USER_NOT_FOUND` error and then a success. The event store and the realm's `event-queue-context-details` listener
//!   get both; the listener adds `context.realmName`.
//! - `events.EventMetricsProviderTest.shouldCountSingleEventWithTagsAndFilter`, four lambdas in source order: a `LOGIN`
//!   success in realm `test`; a read of its `keycloak.user` counter; after the restart with tags and an event filter,
//!   a `LOGOUT` success (filtered out), a `LOGIN` error `ERROR` from an identity provider and a `REFRESH_TOKEN` error
//!   `client_not_found`; then the number of `keycloak.user` meters and two counter reads.
//!
//! `new EventBuilder(realm, session)` takes no client connection, so its events carry no IP address.
//!
//! `Metrics.globalRegistry.counter(name, tags)` registers the counter it reads when it is missing (count 0). Here the
//! read leaves the registry as it was: no later read in the class counts the meters after such a registration (the
//! size check precedes the counter reads, and the server restarts between the two read lambdas).

use crate::http1::Request;
use crate::java::jser::Value as JValue;
use crate::oidc::event::EventBuilder;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;

const EVENT_STORE_TEST: &str = "org.keycloak.testsuite.events.EventStoreProviderTest";
const EVENT_METRICS_TEST: &str = "org.keycloak.testsuite.events.EventMetricsProviderTest";

/// `AuthRealm.TEST`.
const TEST: &str = "test";
/// `EventMetricsProviderTest.CLIENT_ID`.
const CLIENT_ID: &str = "CLIENT_ID";
/// `Details.IDENTITY_PROVIDER`.
const IDENTITY_PROVIDER: &str = "identity_provider";

/// What a recognised lambda does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lambda {
    EventBuilder,
    MetricsLogin,
    MetricsLoginCounted,
    MetricsFilteredEvents,
    MetricsFilteredCounted,
}

fn recognise(capturing: &str, method: &str, args: &[JValue]) -> Option<Lambda> {
    if !args.is_empty() {
        return None;
    }
    Some(match (capturing, method) {
        (EVENT_STORE_TEST, "lambda$testEventBuilder$26a8868a$1") => Lambda::EventBuilder,
        (EVENT_METRICS_TEST, "lambda$shouldCountSingleEventWithTagsAndFilter$26a8868a$1") => {
            Lambda::MetricsLogin
        }
        (EVENT_METRICS_TEST, "lambda$shouldCountSingleEventWithTagsAndFilter$26a8868a$2") => {
            Lambda::MetricsLoginCounted
        }
        (EVENT_METRICS_TEST, "lambda$shouldCountSingleEventWithTagsAndFilter$26a8868a$3") => {
            Lambda::MetricsFilteredEvents
        }
        (EVENT_METRICS_TEST, "lambda$shouldCountSingleEventWithTagsAndFilter$26a8868a$4") => {
            Lambda::MetricsFilteredCounted
        }
        _ => return None,
    })
}

/// Runs a recognised lambda with the request's realm as the session context's.
pub(super) async fn run(
    request: &Request,
    realm: &Realm,
    capturing: &str,
    method: &str,
    args: &[JValue],
) -> Option<Result<Answer, String>> {
    let lambda = recognise(capturing, method, args)?;
    Some(Ok(match Box::pin(body(request, realm, lambda)).await {
        Ok(()) => Answer::Nothing,
        Err(t) => Answer::Thrown(t),
    }))
}

/// `new EventBuilder(realm, session)`: no client connection, so no IP address.
fn builder(realm: &Realm, request: &Request) -> EventBuilder {
    let mut b = EventBuilder::new(realm, request);
    b.ip_address(None);
    b
}

/// `session.realms().getRealmByName(TEST)`, dereferenced by `new EventBuilder(realm, session)`.
fn test_realm() -> Result<std::sync::Arc<Realm>, Thrown> {
    crate::realm::realm(TEST).ok_or(Thrown::NullPointer)
}

async fn body(request: &Request, realm: &Realm, lambda: Lambda) -> Result<(), Thrown> {
    match lambda {
        Lambda::EventBuilder => {
            let mut event = builder(realm, request);
            event
                .event("LOGIN")
                .session(Some("session1"))
                .user(Some("user1"))
                .client(Some("client1"));
            event.send_copy(|e| e.error("user_not_found"));
            event.send_copy(EventBuilder::success);
            event.flush().await;
            Ok(())
        }
        Lambda::MetricsLogin => {
            let test = test_realm()?;
            let mut event = builder(&test, request);
            event.event("LOGIN").client(Some(CLIENT_ID));
            event.success();
            event.flush().await;
            Ok(())
        }
        Lambda::MetricsLoginCounted => {
            // The reason is built before the counter is read, from the meters as they stand.
            let reason = format!("Searching for metrics match in {}", meters_text());
            let tags = [("event", "login"), ("error", ""), ("realm", TEST)];
            assert_that(reason, count(&tags) == 1.0)
        }
        Lambda::MetricsFilteredEvents => {
            let test = test_realm()?;
            let mut logout = builder(&test, request);
            logout
                .event("LOGOUT")
                .client(Some(CLIENT_ID))
                .detail(IDENTITY_PROVIDER, Some("IDENTITY_PROVIDER"));
            logout.success();
            let mut login = builder(&test, request);
            login
                .event("LOGIN")
                .client(Some(CLIENT_ID))
                .detail(IDENTITY_PROVIDER, Some("IDENTITY_PROVIDER"));
            login.error("ERROR");
            let mut refresh = builder(&test, request);
            refresh.event("REFRESH_TOKEN").client(Some(CLIENT_ID));
            refresh.error("client_not_found");
            // Each error is sent at once in a transaction of its own; the success when the request commits.
            login.flush().await;
            refresh.flush().await;
            logout.flush().await;
            Ok(())
        }
        Lambda::MetricsFilteredCounted => {
            let size = crate::metrics::user_event_counters().len();
            // `assertThat(reason, actual, equalTo(2))`.
            if size != 2 {
                return Err(Thrown::Assertion(format!(
                    "Two metrics recorded\nExpected: <2>\n     but: was <{size}>"
                )));
            }
            let login = [
                ("event", "login"),
                ("error", "ERROR"),
                ("realm", TEST),
                ("client.id", CLIENT_ID),
                ("idp", "IDENTITY_PROVIDER"),
            ];
            assert_that(
                "Searching for login error metric".to_owned(),
                count(&login) == 1.0,
            )?;
            let refresh = [
                ("event", "refresh_token"),
                ("error", "client_not_found"),
                ("realm", TEST),
                ("client.id", "unknown"),
                ("idp", ""),
            ];
            assert_that(
                "Searching for refresh with unknown client".to_owned(),
                count(&refresh) == 1.0,
            )
        }
    }
}

/// `MatcherAssert.assertThat(reason, assertion)`: `AssertionError(reason)` when false.
fn assert_that(reason: String, assertion: bool) -> Result<(), Thrown> {
    if assertion {
        Ok(())
    } else {
        Err(Thrown::Assertion(reason))
    }
}

/// A Micrometer tag key as the registry here names it (Prometheus: `.` becomes `_`).
fn tag_key(key: &str) -> String {
    key.replace('.', "_")
}

/// `Metrics.globalRegistry.counter("keycloak.user", tags).count()`: the count of the counter with exactly these tags,
/// 0 for none. Tags are compared as a set (Micrometer sorts them by key).
fn count(tags: &[(&str, &str)]) -> f64 {
    let mut wanted: Vec<(String, String)> = tags
        .iter()
        .map(|(k, v)| (tag_key(k), (*v).to_owned()))
        .collect();
    wanted.sort();
    crate::metrics::user_event_counters()
        .into_iter()
        .find(|(labels, _)| {
            let mut l = labels.clone();
            l.sort();
            l == wanted
        })
        .map_or(0.0, |(_, n)| n)
}

/// The meters' `toString()` in the failure reason, approximated (the reason is only seen when the read fails): each
/// counter's tags and count.
fn meters_text() -> String {
    let items: Vec<String> = crate::metrics::user_event_counters()
        .into_iter()
        .map(|(labels, n)| {
            let tags: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("tag({k}={v})"))
                .collect();
            format!("keycloak.user[{}]={n}", tags.join(","))
        })
        .collect();
    format!("[{}]", items.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_the_five_lambdas_and_nothing_with_captures() {
        assert_eq!(
            recognise(EVENT_STORE_TEST, "lambda$testEventBuilder$26a8868a$1", &[]),
            Some(Lambda::EventBuilder)
        );
        for (n, l) in [
            (1, Lambda::MetricsLogin),
            (2, Lambda::MetricsLoginCounted),
            (3, Lambda::MetricsFilteredEvents),
            (4, Lambda::MetricsFilteredCounted),
        ] {
            let method = format!("lambda$shouldCountSingleEventWithTagsAndFilter$26a8868a${n}");
            assert_eq!(recognise(EVENT_METRICS_TEST, &method, &[]), Some(l));
        }
        assert_eq!(
            recognise(EVENT_STORE_TEST, "lambda$testEventBuilder$1", &[]),
            None
        );
        assert_eq!(
            recognise(
                EVENT_STORE_TEST,
                "lambda$testEventBuilder$26a8868a$1",
                &[JValue::Null]
            ),
            None
        );
    }

    #[test]
    fn micrometer_tag_keys_become_prometheus_names() {
        assert_eq!(tag_key("client.id"), "client_id");
        assert_eq!(tag_key("idp"), "idp");
    }
}
