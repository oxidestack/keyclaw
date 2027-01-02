//! Who a running login flow is for: a flow keeps the user it selected until it is reset, and a finished step counts
//! only for the user who finished it. The checks are those of Keycloak 26.8.4, whose tests these follow
//! (`ResetPasswordTest`, `AuthenticationSessionUserTest`, `KcOidcBrokerTest`, `OrganizationAuthenticationTest`);
//! Keycloak 26.5.3, which the recorded scenarios follow, answers these requests differently.

mod common;
mod login_flow_support;

use login_flow_support::{Browser, Page, Server, realm, user};
use serde_json::{Value, json};

const EMAIL_SENT: &str = "You should receive an email shortly with further instructions.";

fn smtp(sink: &common::smtp::Sink) -> Value {
    json!({"host": "127.0.0.1", "port": sink.port.to_string(), "from": "auth@example.org"})
}

async fn mails(sink: &common::smtp::Sink, expected: usize) -> usize {
    sink.take(expected).await["mails"].as_array().unwrap().len()
}

/// The address of the tab `page` belongs to on another login path, as its links name it.
fn path(page: &Page, realm: &str, to: &str) -> String {
    format!(
        "/realms/{realm}/login-actions/{to}?client_id=app&tab_id={}&client_data={}",
        page.parameter("tab_id"),
        page.parameter("client_data")
    )
}

/// `ResetPasswordTest.resetPasswordTryAnotherWay`: the selection screen belongs to the execution it was opened for, and
/// the flow goes on from the email only through the email's link.
#[tokio::test]
async fn the_reset_email_is_awaited_after_the_selection_screen() {
    let server = Server::start("reset-selection").await;
    let sink = common::smtp::Sink::start().await;
    let mut alice = user("alice");
    alice["emailVerified"] = json!(false);
    server
        .create_realm(&realm(
            "login",
            json!([alice]),
            json!({
                "resetPasswordAllowed": true,
                "smtpServer": smtp(&sink),
            }),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let login = browser.login("login", "").await;
    let reset = browser.open(&login.link("reset-credentials")).await;
    reset.is(200, "login-login-reset-password");
    let select = browser.submit(&reset, &[("tryAnotherWay", "on")]).await;
    select.is(200, "login-select-authenticator");
    let sent = browser.submit(&select, &[("username", "alice")]).await;
    sent.is(200, "login-login").says(EMAIL_SENT);
    assert_eq!(mails(&sink, 1).await, 1);

    let executions = server
        .get("/login/authentication/flows/reset%20credentials/executions")
        .await;
    let email = executions
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "reset-credential-email")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let again = browser
        .open(&path(&select, "login", "reset-credentials"))
        .await;
    again.is(200, "login-login").says(EMAIL_SENT);
    let page = browser.open(&path(&select, "login", "authenticate")).await;
    let action = format!(
        "{}&execution={email}&session_code={}",
        path(&select, "login", "reset-credentials"),
        page.parameter("session_code")
    );
    let answer = browser.send("POST", &action, &[("credentialId", "")]).await;
    let answer = browser.follow(answer).await;
    assert_ne!(answer.id(), "login-login-update-password", "{answer:#?}");
    assert_eq!(server.user("login", "alice").await["emailVerified"], false);
}
