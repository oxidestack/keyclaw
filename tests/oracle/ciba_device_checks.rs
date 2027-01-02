//! Checks of the CIBA and device grants that follow a Keycloak version later than 26.5.3, which the oracle image cannot
//! record: the scenarios `ciba_*` and `device_*` of `tests/fixtures/later-fixes/` run against keyclaw alone, and the
//! steps with a `label` are asserted here.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use serde_json::{Value, json};

/// The answers of a fixture scenario's labelled steps.
struct Answers(HashMap<String, Value>);

impl Answers {
    async fn of(name: &str) -> Answers {
        let path = super::scenarios_dir()
            .join("../fixtures/later-fixes")
            .join(format!("{name}.json"));
        let scenario: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let (started, http_bind) = super::self_url_options(&scenario, false);
        // The server's home is named after it, and two tests may read one scenario at a time.
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let home = format!("{name}_{}", RUNS.fetch_add(1, Ordering::Relaxed));
        let target = super::start_rs(&home, &started, http_bind).await;
        let run = super::run(name, &target, &scenario, None, None, None).await;
        target.stop().await;
        Answers(
            scenario["steps"]
                .as_array()
                .unwrap()
                .iter()
                .zip(run.results)
                .filter_map(|(step, result)| Some((step["label"].as_str()?.to_owned(), result)))
                .collect(),
        )
    }

    fn status(&self, label: &str) -> u64 {
        self.0[label]["status"].as_u64().unwrap()
    }

    fn body(&self, label: &str) -> Value {
        let text = self.0[label]["body"].as_str().unwrap_or_default();
        serde_json::from_str(text).unwrap_or(Value::Null)
    }

    fn ok(&self, label: &str) -> Value {
        assert_eq!(self.status(label), 200, "{label}: {}", self.0[label]);
        self.body(label)
    }

    #[track_caller]
    fn refused(&self, label: &str, status: u64, error: &str, description: &str) {
        assert_eq!(self.status(label), status, "{label}: {}", self.0[label]);
        assert_eq!(
            self.body(label),
            json!({ "error": error, "error_description": description }),
            "{label}"
        );
    }

    /// The authentication channel received no request.
    #[track_caller]
    fn nothing_sent(&self, label: &str) {
        assert_eq!(self.status(label), 204, "{label}: {}", self.0[label]);
    }

    /// The error events of `kind`, the latest first: the client, the user, the error and its reason.
    fn errors(&self, label: &str, kind: &str) -> Vec<[Value; 4]> {
        self.ok(label)
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == kind)
            .map(|e| {
                [
                    e["clientId"].clone(),
                    e["userId"].clone(),
                    e["error"].clone(),
                    e["details"]["reason"].clone(),
                ]
            })
            .collect()
    }

    /// The `sub` of the access token in an answer.
    fn subject(&self, label: &str) -> Value {
        let answer = self.ok(label);
        let token = answer["access_token"].as_str().unwrap_or_default();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap_or_default())
            .unwrap();
        serde_json::from_slice::<Value>(&payload).unwrap()["sub"].clone()
    }
}

/// The user the requests name.
const USER: &str = "11111111-1111-4111-8111-111111111111";

/// Keycloak 26.8.2: the claims of an `auth_req_id` are no parameters of an authentication request.
#[tokio::test(flavor = "multi_thread")]
async fn ciba_parameters_named_as_claims_are_refused() {
    let a = Answers::of("ciba_reserved_names").await;
    for (label, name) in [
        ("form-sub", "sub"),
        ("form-aud", "aud"),
        ("form-azp", "azp"),
        ("form-iss", "iss"),
        ("form-jti", "jti"),
        ("form-exp", "exp"),
        ("form-iat", "iat"),
        ("form-nbf", "nbf"),
        ("form-typ", "typ"),
        ("form-auth_result_id", "auth_result_id"),
        ("form-empty", "sub"),
        ("form-duplicated", "sub"),
    ] {
        a.refused(
            label,
            400,
            "invalid_request",
            &format!(
                "Reserved protocol claim '{name}' is not allowed as a CIBA request parameter."
            ),
        );
    }
    a.nothing_sent("form-channel");
    // Any other parameter reaches the channel.
    a.ok("form-other");
    let sent = a.ok("form-other-channel")["request"].clone();
    assert_eq!(sent["user_device"], "mobile", "{sent}");
    assert_eq!(sent["SUB"], "x", "{sent}");
    assert_eq!(a.subject("form-other-tokens"), USER);
}

/// Keycloak 26.8.2: a signed request object carries such claims for its own sake, and they stay with it.
#[tokio::test(flavor = "multi_thread")]
async fn ciba_signed_request_claims_stay_with_the_request_object() {
    let a = Answers::of("ciba_reserved_names").await;
    a.ok("signed");
    assert_eq!(
        a.ok("signed-channel")["request"],
        json!({
            "scope": "openid",
            "binding_message": "signed",
            "login_hint": "first",
            "is_consent_required": false,
            "user_device": "mobile",
        })
    );
    assert_eq!(a.subject("signed-tokens"), USER);
}

/// Keycloak 26.8.3: CIBA is for clients that authenticate.
#[tokio::test(flavor = "multi_thread")]
async fn ciba_refuses_public_clients() {
    let a = Answers::of("ciba_public_client").await;
    a.ok("confidential");
    assert_eq!(a.status("made-public"), 204);
    let refusal = "Public client not allowed to use OIDC CIBA Grant";
    a.refused("public-tokens", 401, "unauthorized_client", refusal);
    for label in [
        "public-request",
        "always-public-request",
        "public-without-grant-request",
    ] {
        a.refused(label, 401, "invalid_client", "Public client not allowed");
    }
    a.nothing_sent("public-channel");
    assert_eq!(
        a.errors("events", "AUTHREQID_TO_TOKEN_ERROR"),
        [[
            json!("app"),
            Value::Null,
            json!("invalid_client"),
            json!(refusal)
        ]]
    );
    let requests = a.errors("events", "LOGIN_ERROR");
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(
        requests
            .iter()
            .all(|[_, _, error, _]| error == "invalid_client"),
        "{requests:?}"
    );
    // The request stays with its client, which redeems it once it authenticates again.
    assert_eq!(a.status("made-confidential"), 204);
    assert_eq!(a.subject("confidential-tokens"), USER);
}

/// Keycloak 26.6.5: a CIBA request for a locked user is answered as one for an unknown user.
#[tokio::test(flavor = "multi_thread")]
async fn ciba_requests_name_a_user_who_may_log_in() {
    let a = Answers::of("ciba_locked_user").await;
    a.ok("before");
    assert_eq!(a.ok("lock")["disabled"], true);
    for label in [
        "locked-request",
        "disabled-request",
        "disabled-provider-request",
        "unknown-request",
    ] {
        a.refused(label, 400, "invalid_request", "invalid_user");
    }
    a.nothing_sent("locked-channel");
    a.ok("unlocked-request");
}

/// Keycloak 26.7.5: the CIBA grant gives a locked user no tokens.
#[tokio::test(flavor = "multi_thread")]
async fn ciba_grant_refuses_a_locked_user() {
    let a = Answers::of("ciba_locked_user").await;
    assert_eq!(a.ok("lock")["disabled"], true);
    a.refused("locked-tokens", 400, "invalid_grant", "User disabled");
    let errors = a.errors("events", "AUTHREQID_TO_TOKEN_ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0][2], "user_temporarily_disabled", "{errors:?}");
    assert_eq!(a.subject("unlocked-tokens"), USER);
}

/// Each grant reads whether the user is enabled when the tokens are asked for, after the approval.
#[tokio::test(flavor = "multi_thread")]
async fn grants_refuse_a_user_disabled_after_the_approval() {
    for (scenario, kind) in [
        ("ciba_locked_user", "AUTHREQID_TO_TOKEN_ERROR"),
        ("device_locked_user", "OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR"),
    ] {
        let a = Answers::of(scenario).await;
        assert_eq!(a.status("disable"), 204, "{scenario}");
        a.refused("disabled-tokens", 400, "invalid_grant", "User disabled");
        let errors = a.errors("disabled-events", kind);
        assert_eq!(errors[0][2], "user_disabled", "{scenario}: {errors:?}");
        if scenario == "ciba_locked_user" {
            // The request outlives the refusal.
            assert_eq!(a.status("enable"), 204);
            assert_eq!(a.subject("enabled-tokens"), USER);
        }
    }
}

/// Keycloak 26.7.5: the device grant gives a locked user no tokens, and the device code is used up.
#[tokio::test(flavor = "multi_thread")]
async fn device_grant_refuses_a_locked_user() {
    let a = Answers::of("device_locked_user").await;
    for label in ["approved-a", "approved-b", "approved-c", "approved-d"] {
        assert_eq!(a.status(label), 302, "{}", a.0[label]);
    }
    assert_eq!(a.subject("before"), USER);
    assert_eq!(a.ok("lock")["disabled"], true);
    a.refused(
        "locked-tokens",
        400,
        "invalid_grant",
        "Invalid user credentials",
    );
    assert_eq!(
        a.errors("events", "OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR"),
        [[
            json!("tv"),
            json!(USER),
            json!("user_temporarily_disabled"),
            Value::Null
        ]]
    );
    a.refused(
        "locked-code-again",
        400,
        "invalid_grant",
        "Device code not valid",
    );
    assert_eq!(a.subject("unlocked-tokens"), USER);
}
