//! Behaviour that follows a Keycloak version later than 26.5.3, which the oracle image cannot record: the scenarios
//! under `tests/fixtures/later-fixes/` run against keyclaw alone, and the steps with a `label` are asserted here.

use std::collections::HashMap;

use base64::Engine as _;
use serde_json::{Value, json};

/// The answers of a fixture scenario's labelled steps.
async fn answers(name: &str) -> HashMap<String, Value> {
    let path = super::scenarios_dir()
        .join("../fixtures/later-fixes")
        .join(format!("{name}.json"));
    let scenario: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let (started, http_bind) = super::self_url_options(&scenario, false);
    let target = super::start_rs(name, &started, http_bind).await;
    let run = super::run(name, &target, &scenario, None, None, None).await;
    target.stop().await;
    scenario["steps"]
        .as_array()
        .unwrap()
        .iter()
        .zip(run.results)
        .filter_map(|(step, result)| Some((step["label"].as_str()?.to_owned(), result)))
        .collect()
}

fn body(answers: &HashMap<String, Value>, label: &str) -> Value {
    let text = answers[label]["body"].as_str().unwrap_or_default();
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn ok(answers: &HashMap<String, Value>, label: &str) -> Value {
    assert_eq!(answers[label]["status"], 200, "{label}: {}", answers[label]);
    body(answers, label)
}

fn refused(
    answers: &HashMap<String, Value>,
    label: &str,
    status: u16,
    error: &str,
    description: &str,
) {
    assert_eq!(
        answers[label]["status"], status,
        "{label}: {}",
        answers[label]
    );
    assert_eq!(
        body(answers, label),
        json!({ "error": error, "error_description": description }),
        "{label}"
    );
}

/// The payload of the token in member `member` of an answer.
fn claims(answer: &Value, member: &str) -> Value {
    let token = answer[member].as_str().unwrap_or_default();
    let payload = token.split('.').nth(1).unwrap_or_default();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn exp(answer: &Value, member: &str) -> i64 {
    claims(answer, member)["exp"]
        .as_i64()
        .unwrap_or_else(|| panic!("no exp in {member} of {answer}"))
}

fn audiences(claims: &Value) -> Vec<&str> {
    match &claims["aud"] {
        Value::String(one) => vec![one],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Keycloak 27.0: the standard exchange's token expires no later than its subject token.
#[tokio::test(flavor = "multi_thread")]
async fn exchanged_tokens_expire_with_the_subject_token() {
    let a = answers("token_exchange_lifetime").await;
    let subject = exp(&ok(&a, "subject"), "access_token");
    let access = ok(&a, "access");
    assert_eq!(exp(&access, "access_token"), subject);
    assert_eq!(exp(&access, "id_token"), subject);
    assert!(
        access["expires_in"]
            .as_i64()
            .is_some_and(|s| s > 0 && s <= 58),
        "{access}"
    );
    assert_eq!(exp(&ok(&a, "id"), "access_token"), subject);
    assert_eq!(exp(&ok(&a, "again"), "access_token"), subject);
    assert_eq!(exp(&ok(&a, "with-refresh"), "access_token"), subject);
    // The refresh token and what it is refreshed for keep the requester's own lifetime.
    assert!(exp(&ok(&a, "refreshed"), "access_token") > subject);
    let allowed = ok(&a, "allowed");
    assert!(exp(&allowed, "access_token") > subject);
    assert!(exp(&allowed, "id_token") > subject);
}

/// Keycloak 26.8.1: the standard exchange of a requester with certificate-bound tokens needs its certificate.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_bound_requester_exchanges_with_its_certificate() {
    let a = answers("token_exchange_certificate").await;
    let missing = "Client Certification missing for MTLS HoK Token Binding";
    refused(&a, "plain-http", 400, "invalid_request", missing);
    refused(&a, "no-certificate", 400, "invalid_request", missing);
    let exchanged = ok(&a, "certificate");
    let bound = claims(&exchanged, "access_token")["cnf"]["x5t#S256"].clone();
    assert!(bound.is_string(), "{exchanged}");
    assert_eq!(
        claims(&exchanged, "refresh_token")["cnf"]["x5t#S256"],
        bound
    );
    let events = body(&a, "events");
    assert_eq!(events.as_array().map(Vec::len), Some(2), "{events}");
    assert_eq!(events[0]["error"], "invalid_request");
    assert_eq!(events[0]["details"]["reason"], missing);
    assert!(events[0].get("userId").is_none(), "{events}");
}

/// Keycloak 27.0: a link-only identity provider's tokens are not exchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_only_provider_is_not_exchanged() {
    let a = answers("token_exchange_link_only").await;
    refused(
        &a,
        "link-only",
        403,
        "access_denied",
        "Identity provider not allowed to exchange",
    );
    let events = body(&a, "events");
    assert_eq!(events[0]["error"], "not_allowed", "{events}");
    assert_eq!(
        events[0]["details"]["reason"],
        "identity provider is not allowed to perform a login"
    );
    assert_eq!(body(&a, "users"), json!([]));
    ok(&a, "allowed");
}

/// Keycloak 27.0: nor does it take the JWT authorization grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_only_provider_takes_no_jwt_grant() {
    let a = answers("jwt_grant_link_only").await;
    assert_eq!(a["link-only"]["status"], 400, "{}", a["link-only"]);
    assert_eq!(body(&a, "link-only")["error"], "invalid_grant");
    let events = body(&a, "events");
    assert_eq!(
        events[0]["details"]["reason"], "Identity Provider is not allowed to perform a login",
        "{events}"
    );
}

/// Keycloak 26.8.0: a disabled or removed client is put in no audience and no client roles, and a refreshed exchange
/// stays restricted to the audience it asked for.
#[tokio::test(flavor = "multi_thread")]
async fn disabled_clients_are_left_out_of_tokens() {
    let a = answers("disabled_client_audience").await;
    let before = claims(&ok(&a, "before"), "access_token");
    for client in ["resolved", "hard", "by-role", "custom-audience"] {
        assert!(audiences(&before).contains(&client), "{before}");
    }
    assert!(!audiences(&before).contains(&"no-such-client"), "{before}");
    for label in ["after", "refresh-after"] {
        let token = claims(&ok(&a, label), "access_token");
        assert!(
            audiences(&token).contains(&"custom-audience"),
            "{label}: {token}"
        );
        for client in ["resolved", "hard", "by-role"] {
            assert!(!audiences(&token).contains(&client), "{label}: {token}");
            assert!(
                token["resource_access"].get(client).is_none(),
                "{label}: {token}"
            );
        }
    }
    let exchanged = claims(&ok(&a, "exchange-t1"), "access_token");
    assert_eq!(audiences(&exchanged), ["t1"]);
    let refreshed = claims(&ok(&a, "refresh-t1"), "access_token");
    assert_eq!(audiences(&refreshed), ["t1"], "{refreshed}");
    assert_eq!(refreshed["scope"], exchanged["scope"]);
    assert!(
        refreshed["resource_access"].get("t2").is_none(),
        "{refreshed}"
    );
    let disabled = claims(&ok(&a, "refresh-t1-disabled"), "access_token");
    assert!(audiences(&disabled).is_empty(), "{disabled}");
    assert!(
        disabled["resource_access"].get("t1").is_none(),
        "{disabled}"
    );
}
