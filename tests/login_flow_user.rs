//! Who a running login flow is for: a flow keeps the user it selected until it is reset, and a finished step counts
//! only for the user who finished it. The checks are those of Keycloak 26.8.4, whose tests these follow
//! (`ResetPasswordTest`, `AuthenticationSessionUserTest`, `KcOidcBrokerTest`, `OrganizationAuthenticationTest`);
//! Keycloak 26.5.3, which the recorded scenarios follow, answers these requests differently.

mod common;
mod login_flow_support;

use login_flow_support::{Browser, Page, Server, flow, realm, user};
use serde_json::{Value, json};

const EMAIL_SENT: &str = "You should receive an email shortly with further instructions.";
const INVALID_USER: &str = "Invalid username or password.";
const DIFFERENT_USER: &str = "You are already authenticated as different user";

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

/// A passkey of `name` without a usable key: what the flow needs to offer the passkey form.
fn with_passkey(name: &str) -> Value {
    let mut user = user(name);
    user["credentials"].as_array_mut().unwrap().push(json!({
        "type": "webauthn-passwordless",
        "userLabel": "Key",
        "secretData": "{}",
        "credentialData": json!({
            "aaguid": "00000000-0000-0000-0000-000000000000",
            "credentialId": "AQIDBAUGBwgJCgsMDQ4PEA==",
            "counter": 0,
            "credentialPublicKey": "AQID",
            "attestationStatementFormat": "none",
            "transports": ["internal"],
        })
        .to_string(),
    }));
    user
}

/// `AuthenticationSessionUserTest`: a username posted to a later
/// step of the flow does not change who the finished password step was for.
#[tokio::test]
async fn a_finished_password_step_stays_with_its_user() {
    let server = Server::start("password-step").await;
    server
        .create_realm(&realm(
            "login",
            json!([with_passkey("alice"), user("bruno")]),
            json!({
                "browserFlow": "fixed",
                "authenticationFlows": [
                    flow("fixed", true, &[("ALTERNATIVE", "auth-cookie"), ("ALTERNATIVE", "flow:fixed forms")]),
                    flow("fixed forms", false, &[
                        ("REQUIRED", "auth-username-password-form"),
                        ("CONDITIONAL", "flow:fixed passkey"),
                    ]),
                    flow("fixed passkey", false, &[
                        ("REQUIRED", "conditional-user-configured"),
                        ("REQUIRED", "webauthn-authenticator-passwordless"),
                    ]),
                ],
            }),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let login = browser.login("login", "").await;
    let passkey = browser
        .submit(
            &login,
            &[("username", "alice"), ("password", "alice-password")],
        )
        .await;
    passkey.is(200, "login-webauthn-authenticate");
    let refused = browser.submit(&passkey, &[("username", "bruno")]).await;
    assert!(refused.location.is_none(), "{refused:#?}");
    // The form is alice's still.
    let again = browser.open(&path(&passkey, "login", "authenticate")).await;
    again.is(200, "login-webauthn-authenticate").says("alice");

    // "Restart login" is how another user starts over.
    let restarted = browser.open(&path(&passkey, "login", "restart")).await;
    restarted.is(200, "login-login");
    let wrong = browser
        .submit(
            &restarted,
            &[("username", "bruno"), ("password", "alice-password")],
        )
        .await;
    wrong.is(200, "login-login").says(INVALID_USER);
    let done = browser
        .submit(
            &wrong,
            &[("username", "bruno"), ("password", "bruno-password")],
        )
        .await;
    assert_eq!(browser.username("login", &done).await, "bruno");
}

/// The user chosen for a password reset is not the browser flow's: the flow starts over without a user
/// (`UsernamePasswordForm.authenticate`, `RESET_CREDENTIAL_USER_CHOSEN`).
#[tokio::test]
async fn a_user_chosen_for_a_reset_is_not_the_logins() {
    let server = Server::start("reset-then-login").await;
    let sink = common::smtp::Sink::start().await;
    server
        .create_realm(&realm(
            "login",
            json!([user("alice"), user("bruno")]),
            json!({"resetPasswordAllowed": true, "smtpServer": smtp(&sink)}),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let login = browser.login("login", "").await;
    let reset = browser.open(&login.link("reset-credentials")).await;
    let sent = browser.submit(&reset, &[("username", "alice")]).await;
    sent.is(200, "login-login").says(EMAIL_SENT);
    let back = browser.open(&path(&login, "login", "authenticate")).await;
    back.is(200, "login-login").says("name=\"username\"");
    let done = browser
        .submit(
            &back,
            &[("username", "bruno"), ("password", "bruno-password")],
        )
        .await;
    assert_eq!(browser.username("login", &done).await, "bruno");
}

/// The realm `provider` is the identity provider `kc` of the realm `consumer`; `consumer` holds alice and bruno, and the
/// provider only alice.
async fn broker(server: &Server, linked: bool, more: Value, provider: Value) {
    let mut alice = user("alice");
    alice["id"] = json!("11111111-1111-4111-8111-111111111111");
    let mut upstream = realm("provider", json!([alice]), json!({}));
    upstream["clients"] =
        json!([{"clientId": "brokerapp", "secret": "secret", "redirectUris": ["*"]}]);
    server.create_realm(&upstream).await;
    let mut alice = user("alice");
    if linked {
        alice["federatedIdentities"] = json!([{
            "identityProvider": "kc",
            "userId": "11111111-1111-4111-8111-111111111111",
            "userName": "alice",
        }]);
    }
    let mut idp = json!({
        "alias": "kc",
        "providerId": "keycloak-oidc",
        "enabled": true,
        "config": {
            "clientId": "brokerapp",
            "clientSecret": "secret",
            "clientAuthMethod": "client_secret_post",
            "authorizationUrl": format!("{}/realms/provider/protocol/openid-connect/auth", server.url()),
            "tokenUrl": format!("{}/realms/provider/protocol/openid-connect/token", server.url()),
            "validateSignature": "false",
            "syncMode": "IMPORT",
        },
    });
    for (key, value) in provider.as_object().unwrap() {
        idp[key] = value.clone();
    }
    let mut disabled = user("carla");
    disabled["enabled"] = json!(false);
    let mut more = more;
    more["identityProviders"] = json!([idp]);
    server
        .create_realm(&realm(
            "consumer",
            json!([alice, user("bruno"), disabled]),
            more,
        ))
        .await;
}

/// Logs alice in at the identity provider and follows the way back to the consumer realm.
async fn through_the_provider(browser: &mut Browser<'_>) -> Page {
    let login = browser.login("consumer", "&kc_idp_hint=kc").await;
    login.is(200, "login-login");
    browser
        .submit(
            &login,
            &[("username", "alice"), ("password", "alice-password")],
        )
        .await
}

/// `HttpBasicAuthenticator` in a post broker login flow: the header has to be of the user the provider named.
#[tokio::test]
async fn a_basic_header_is_the_brokered_users() {
    let server = Server::start("post-broker-basic").await;
    broker(
        &server,
        true,
        json!({
            "authenticationFlows": [flow("after", true, &[("REQUIRED", "http-basic-authenticator")])],
        }),
        json!({"postBrokerLoginFlowAlias": "after"}),
    )
    .await;
    let mut browser = Browser::new(&server);
    browser.basic = Some(("bruno", "bruno-password"));
    let refused = through_the_provider(&mut browser).await;
    refused.is(400, "login-error").says(INVALID_USER);
    assert!(server.events("consumer", "LOGIN").await.is_empty());

    let mut browser = Browser::new(&server);
    browser.basic = Some(("alice", "alice-password"));
    let done = through_the_provider(&mut browser).await;
    browser.basic = None;
    assert_eq!(browser.username("consumer", &done).await, "alice");
}

/// A browser flow that asks for the username first, then for the password.
fn names_first() -> Value {
    json!([
        flow(
            "names",
            true,
            &[
                ("ALTERNATIVE", "identity-provider-redirector"),
                ("ALTERNATIVE", "flow:names forms"),
            ]
        ),
        flow(
            "names forms",
            false,
            &[
                ("REQUIRED", "auth-username-form"),
                ("REQUIRED", "auth-password-form"),
            ]
        ),
    ])
}

/// `AuthenticationSessionUtils.validateUserChange`: an identity provider's login in a tab whose flow selected a user has
/// to be that user's.
#[tokio::test]
async fn a_provider_does_not_change_the_selected_user() {
    let server = Server::start("provider-user").await;
    broker(
        &server,
        true,
        json!({"browserFlow": "names", "authenticationFlows": names_first()}),
        json!({}),
    )
    .await;
    for name in ["bruno", "alice"] {
        let mut browser = Browser::new(&server);
        let names = browser.login("consumer", "").await;
        names.is(200, "login-login-username");
        browser
            .submit(&names, &[("username", name)])
            .await
            .is(200, "login-login-password");
        let code = browser_code(&mut browser, &names).await;
        let to_provider = path(&names, "consumer", "authenticate")
            .replace("login-actions/authenticate", "broker/kc/login");
        let login = browser
            .open(&format!("{to_provider}&session_code={code}"))
            .await;
        login.is(200, "login-login");
        let answer = browser
            .submit(
                &login,
                &[("username", "alice"), ("password", "alice-password")],
            )
            .await;
        if name == "alice" {
            assert_eq!(browser.username("consumer", &answer).await, "alice");
        } else {
            answer.is(502, "login-error");
            assert!(server.events("consumer", "LOGIN").await.is_empty());
        }
    }
}

/// The session code of the tab's current form.
async fn browser_code(browser: &mut Browser<'_>, page: &Page) -> String {
    browser
        .open(&path(page, "consumer", "authenticate"))
        .await
        .parameter("session_code")
}

/// `LoginActionsServiceChecks.checkIsUserValid`: a link is opened for its own user; in a tab where another one is
/// logging in it is refused, and that login goes on.
#[tokio::test]
async fn a_link_does_not_change_the_selected_user() {
    let server = Server::start("link-user").await;
    let sink = common::smtp::Sink::start().await;
    server
        .create_realm(&realm(
            "login",
            json!([user("alice"), user("bruno")]),
            json!({
                "resetPasswordAllowed": true,
                "smtpServer": smtp(&sink),
                "browserFlow": "names",
                "authenticationFlows": names_first(),
            }),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let names = browser.login("login", "").await;
    let reset = browser
        .open(&path(&names, "login", "reset-credentials"))
        .await;
    browser.submit(&reset, &[("username", "alice")]).await;
    let mail = common::capture::mail_text(&sink.take(1).await).to_string();
    let link = &mail[mail
        .find("/realms/login/login-actions/action-token")
        .unwrap()..];
    let link = link[..link.find(['\\', '"', ' ', '<']).unwrap()].replace("&amp;", "&");

    let names = browser.open(&path(&names, "login", "authenticate")).await;
    names.is(200, "login-login-username");
    let password = browser.submit(&names, &[("username", "bruno")]).await;
    password.is(200, "login-login-password");
    let answer = browser.open(&link).await;
    assert_eq!(answer.status, 500, "{answer:#?}");
    let done = browser
        .submit(&password, &[("password", "bruno-password")])
        .await;
    assert_eq!(browser.username("login", &done).await, "bruno");
}

/// A finished post broker login flow counts for the user it finished for: the tab keeps that user, and another one posted
/// to the browser flow's form is not who finished it.
#[tokio::test]
async fn a_finished_post_broker_login_is_its_users() {
    let server = Server::start("post-broker").await;
    broker(
        &server,
        true,
        json!({
            "browserFlow": "names",
            "authenticationFlows": [
                flow("after", true, &[("REQUIRED", "auth-password-form")]),
                flow("names", true, &[
                    ("ALTERNATIVE", "identity-provider-redirector"),
                    ("ALTERNATIVE", "flow:names forms"),
                ]),
                flow("names forms", false, &[
                    ("REQUIRED", "auth-username-form"),
                    ("REQUIRED", "auth-password-form"),
                ]),
            ],
        }),
        json!({"postBrokerLoginFlowAlias": "after"}),
    )
    .await;
    let mut browser = Browser::new(&server);
    let password = through_the_provider(&mut browser).await;
    password.is(200, "login-login-password");
    let finished = browser
        .send(
            "POST",
            &password.action(),
            &[("password", "alice-password")],
        )
        .await;
    let after = finished.location.clone().unwrap();
    assert!(
        after.contains("/broker/after-post-broker-login"),
        "{finished:#?}"
    );

    let names = browser
        .open(&path(&password, "consumer", "authenticate"))
        .await;
    names.is(200, "login-login-username");
    let other = browser.submit(&names, &[("username", "bruno")]).await;
    let again = browser
        .open(&path(&password, "consumer", "authenticate"))
        .await;
    let after = format!(
        "{}&session_code={}",
        path(&password, "consumer", "authenticate").replace(
            "login-actions/authenticate",
            "broker/after-post-broker-login"
        ),
        again.parameter("session_code")
    );
    let answer = browser.open(&after).await;
    if answer.location.is_some() {
        assert_eq!(browser.username("consumer", &answer).await, "alice");
    }
    other.is(400, "login-error").says(INVALID_USER);
    let errors = server.events("consumer", "LOGIN_ERROR").await;
    assert_eq!(errors[0]["error"], "invalid_user_credentials");
}

/// The `kc` links of a consumer user.
async fn links(server: &Server, name: &str) -> usize {
    let id = server.user("consumer", name).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let links = server
        .get(&format!("/consumer/users/{id}/federated-identity"))
        .await;
    links.as_array().unwrap().len()
}

/// A server whose first broker login asks for the account's password right after the confirmation, and the page that
/// asks for it (`KcOidcBrokerTest.startAccountLinking`).
async fn linking<'a>(server: &'a Server, sink: &common::smtp::Sink) -> (Browser<'a>, Page) {
    broker(
        server,
        false,
        json!({
            "resetPasswordAllowed": true,
            "smtpServer": smtp(sink),
            "firstBrokerLoginFlow": "linking",
            "authenticationFlows": [
                flow("linking", true, &[
                    ("ALTERNATIVE", "idp-create-user-if-unique"),
                    ("ALTERNATIVE", "flow:linking existing"),
                ]),
                flow("linking existing", false, &[
                    ("REQUIRED", "idp-confirm-link"),
                    ("REQUIRED", "idp-username-password-form"),
                ]),
            ],
        }),
        json!({}),
    )
    .await;
    let mut browser = Browser::new(server);
    let confirm = through_the_provider(&mut browser).await;
    confirm.is(200, "login-login-idp-link-confirm");
    let login = browser
        .submit(&confirm, &[("submitAction", "linkAccount")])
        .await;
    login.is(200, "login-login").says("value=\"alice\"");
    (browser, login)
}

/// `KcOidcBrokerTest.testLinkAccountByPasswordCanChooseSuggestedOrDifferentUser`.
#[tokio::test]
async fn an_account_is_linked_to_whoever_gives_their_password() {
    for (name, reset) in [
        ("alice", false),
        ("bruno", false),
        ("alice", true),
        ("bruno", true),
    ] {
        let server = Server::start(&format!("linking-{name}-{reset}")).await;
        let sink = common::smtp::Sink::start().await;
        let (mut browser, mut login) = linking(&server, &sink).await;
        if reset {
            let linking = path(&login, "consumer", "first-broker-login");
            let page = browser.open(&login.link("reset-credentials")).await;
            page.is(200, "login-login-reset-password");
            let sent = browser.submit(&page, &[("username", "alice")]).await;
            sent.is(200, "login-login").says(EMAIL_SENT);
            assert_eq!(mails(&sink, 1).await, 1);
            let confirm = browser.open(&linking).await;
            confirm.is(200, "login-login-idp-link-confirm");
            login = browser
                .submit(&confirm, &[("submitAction", "linkAccount")])
                .await;
            login.is(200, "login-login").says("value=\"alice\"");
        }
        let wrong = browser
            .submit(&login, &[("username", "alice"), ("password", "wrong")])
            .await;
        wrong.is(200, "login-login").says(INVALID_USER);
        assert_eq!(
            (links(&server, "alice").await, links(&server, "bruno").await),
            (0, 0)
        );
        let done = browser
            .submit(
                &wrong,
                &[
                    ("username", name),
                    ("password", &format!("{name}-password")),
                ],
            )
            .await;
        assert_eq!(browser.username("consumer", &done).await, name);
        let expected = (usize::from(name == "alice"), usize::from(name == "bruno"));
        assert_eq!(
            (links(&server, "alice").await, links(&server, "bruno").await),
            expected
        );
    }
}

/// `KcOidcBrokerTest.testInvalidPasswordResetUsernameDoesNotSendEmailToSelectedBrokerUser`.
#[tokio::test]
async fn a_reset_for_nobody_sends_nothing_to_the_selected_user() {
    for name in ["nobody", "carla"] {
        let server = Server::start(&format!("reset-{name}")).await;
        let sink = common::smtp::Sink::start().await;
        let (mut browser, login) = linking(&server, &sink).await;
        let reset = browser.open(&login.link("reset-credentials")).await;
        reset.is(200, "login-login-reset-password");
        let sent = browser.submit(&reset, &[("username", name)]).await;
        sent.is(200, "login-login")
            .says(EMAIL_SENT)
            .says("name=\"username\"");
        assert_eq!(mails(&sink, 0).await, 0);
        assert_eq!(
            (links(&server, "alice").await, links(&server, "bruno").await),
            (0, 0)
        );
    }
}

/// `OrganizationAuthenticationTest`: what the identity cookie established counts for
/// the cookie's user only.
#[tokio::test]
async fn a_single_sign_on_is_its_users() {
    let server = Server::start("sso-user").await;
    server
        .create_realm(&realm(
            "login",
            json!([user("alice"), user("bruno")]),
            json!({
                "organizationsEnabled": true,
                "resetPasswordAllowed": true,
                "organizations": [
                    {"name": "One", "alias": "one", "domains": [{"name": "one.org"}],
                     "members": [{"username": "alice"}, {"username": "bruno"}]},
                    {"name": "Two", "alias": "two", "domains": [{"name": "two.org"}],
                     "members": [{"username": "alice"}]},
                ],
            }),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let first = browser.login("login", "&scope=openid").await;
    let password = browser.submit(&first, &[("username", "alice")]).await;
    let done = browser
        .submit(&password, &[("password", "alice-password")])
        .await;
    assert_eq!(browser.username("login", &done).await, "alice");
    let identity = browser.cookie("KEYCLOAK_IDENTITY");

    browser.forget_cookies();
    let name = browser.login("login", "&scope=openid+organization").await;
    name.is(200, "login-login-username");
    browser.set_cookie(identity);
    let select = browser.open(&path(&name, "login", "restart")).await;
    select.is(200, "login-select-organization");
    browser.drop_cookie("KEYCLOAK_IDENTITY");
    let reset = browser
        .open(&path(&name, "login", "reset-credentials"))
        .await;
    let sent = browser.submit(&reset, &[("username", "nobody")]).await;
    sent.is(200, "login-login").says(EMAIL_SENT);
    let again = browser.open(&path(&name, "login", "authenticate")).await;
    let answer = browser.submit(&again, &[("username", "bruno")]).await;
    let logins = server.events("login", "LOGIN").await;
    assert_eq!(logins.len(), 1, "{answer:#?}");
    assert!(answer.location.is_none(), "{answer:#?}");
}

/// `AuthenticationProcessor.attachSession`: a login that ends in a browser where another user's session is active is
/// refused and that session stays.
#[tokio::test]
async fn a_login_does_not_replace_another_users_session() {
    let server = Server::start("another-session").await;
    server
        .create_realm(&realm(
            "login",
            json!([user("alice"), user("bruno")]),
            json!({}),
        ))
        .await;
    let mut browser = Browser::new(&server);
    let one = browser.login("login", "").await;
    let two = browser.login("login", "").await;
    let done = browser
        .submit(
            &one,
            &[("username", "alice"), ("password", "alice-password")],
        )
        .await;
    done.code();
    let refused = browser
        .submit(
            &two,
            &[("username", "bruno"), ("password", "bruno-password")],
        )
        .await;
    refused
        .is(400, "login-error")
        .says(DIFFERENT_USER)
        .says("alice");
    let errors = server.events("login", "LOGIN_ERROR").await;
    assert_eq!(errors[0]["error"], "different_user_authenticated");
    let alice = server.user("login", "alice").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(errors[0]["details"]["existing_user"], json!(alice));
    let sessions = server.get(&format!("/login/users/{alice}/sessions")).await;
    assert_eq!(sessions.as_array().unwrap().len(), 1);
    assert_eq!(browser.username("login", &done).await, "alice");
}

/// `AuthCookieAndPasswordLoginTest.cookieAndPasswordLogin`: a flow that asks the single sign-on user for the password
/// again goes on with that user's session.
#[tokio::test]
async fn the_same_user_signs_in_again_on_the_session() {
    let server = Server::start("same-session").await;
    server
        .create_realm(&realm("login", json!([user("alice")]), json!({})))
        .await;
    let mut browser = Browser::new(&server);
    let login = browser.login("login", "").await;
    browser
        .submit(
            &login,
            &[("username", "alice"), ("password", "alice-password")],
        )
        .await
        .code();
    let password = browser.login("login", "&prompt=login").await;
    let done = browser
        .submit(&password, &[("password", "alice-password")])
        .await;
    assert_eq!(browser.username("login", &done).await, "alice");
    let alice = server.user("login", "alice").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sessions = server.get(&format!("/login/users/{alice}/sessions")).await;
    assert_eq!(sessions.as_array().unwrap().len(), 1);
}

/// The sessions of a consumer user.
async fn sessions(server: &Server, name: &str) -> Vec<Value> {
    let id = server.user("consumer", name).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sessions = server.get(&format!("/consumer/users/{id}/sessions")).await;
    sessions.as_array().unwrap().clone()
}

/// `AuthenticationProcessor.attachSession`: a brokered login goes on with the session the browser's identity cookie
/// names when that is the same user's, and is refused when it is another's.
#[tokio::test]
async fn a_brokered_login_is_attached_to_the_browsers_session() {
    for name in ["alice", "bruno"] {
        let server = Server::start(&format!("brokered-session-{name}")).await;
        broker(&server, true, json!({}), json!({})).await;
        let mut browser = Browser::new(&server);
        let login = browser.login("consumer", "").await;
        browser
            .submit(
                &login,
                &[
                    ("username", name),
                    ("password", &format!("{name}-password")),
                ],
            )
            .await
            .code();
        let before = sessions(&server, name).await;
        assert_eq!(before.len(), 1);
        let cookies =
            ["KEYCLOAK_IDENTITY", "KEYCLOAK_SESSION"].map(|cookie| browser.cookie(cookie));
        browser.forget_cookies();
        let provider = browser.login("consumer", "&kc_idp_hint=kc").await;
        for cookie in cookies {
            browser.set_cookie(cookie);
        }
        let answer = browser
            .submit(
                &provider,
                &[("username", "alice"), ("password", "alice-password")],
            )
            .await;
        if name == "alice" {
            assert_eq!(browser.username("consumer", &answer).await, "alice");
        } else {
            answer
                .is(400, "login-error")
                .says(DIFFERENT_USER)
                .says("bruno");
            assert!(sessions(&server, "alice").await.is_empty());
        }
        let after = sessions(&server, name).await;
        assert_eq!(after.len(), 1);
        assert_eq!(after[0]["id"], before[0]["id"]);
    }
}
