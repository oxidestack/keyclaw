//! The reset-credentials ("Forgot Password") flow: `GET|POST /realms/{realm}/login-actions/
//! reset-credentials` (`LoginActionsService.resetCredentialsGET`, `resetCredentialsPOST`, `resetCredentials`,
//! `processResetCredentials`) and the continuation of the flow from its action token
//! (`ResetCredentialsActionTokenHandler.handleToken`, [`continue_after_token`]).
//!
//! The flow is the realm's `reset_credentials_flow` as `DefaultAuthenticationFlow` runs it, with the authenticators
//! of the built-in flow: `reset-credentials-choose-user` (`ResetCredentialChooseUser`: the identity cookie's user, or
//! `login-reset-password.ftl` and its username), `reset-credential-email` (`ResetCredentialEmail`: the
//! `password-reset.ftl` mail with a `reset-credentials` action token, then the fork of the authentication session to
//! the browser login with `emailSentMessage`; with the token's user, a success), `reset-password` (`ResetPassword`:
//! the `UPDATE_PASSWORD` required action) and the conditional OTP sub-flow, skipped for a user without OTP. When the
//! flow completes, the required actions follow (`required_actions::after_authentication_in`). Any other
//! authenticator fails the request; the application link without `client_id` uses `_system` when `account` is
//! disabled, created on first use; `reset-otp` itself ([`Run::reset_otp`]) removes none, all, or the one the user
//! picks on `login-reset-otp.ftl` of the user's OTP credentials and adds `CONFIGURE_TOTP`.
//!
//! `ForkFlowException` (`AuthenticationProcessor.handleBrowserException`, `clone`): a new tab of the same root session
//! with the client, redirect URI and client notes, the `FORKED_FROM` note, and the browser flow's first form with the
//! success message; the forked tab keeps none of the auth notes, so its events carry no `auth_type`.
//!
//! What an `AuthenticationSessionModel` keeps beside [`AuthSession`] (execution statuses, auth notes, the user) lives
//! in the tab's [`TabState`].

use std::collections::{BTreeMap, HashMap};

use serde_json::json;

pub(super) mod webauthn_assertion;

use super::required_actions::{self, TabState};
use super::session_checks::{self, Lookup};
use super::session_limits;
use crate::http1::{Request, Response};
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::selection::{Walk, resolve, view};
use crate::oidc::browser::{self, FormState, Headers, NO_BACK_BUTTON};
use crate::oidc::conditional_otp;
use crate::oidc::cookies::Cookies;
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::{Params, form, identity};
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::{Client, Execution};
use crate::store::{self, Write};
use crate::theme::login_forms::{
    AttributeValue, AuthView, FormMessage, LoginForms, MessageType, Page, RealmView, SelectionView,
    WebAuthnAuthenticatorView,
};
use crate::theme::messages::locale;
use crate::users::User;
use crate::users::boxed;

/// `LoginActionsService.RESET_CREDENTIALS_PATH`.
pub const PATH: &str = "reset-credentials";
/// `ResetCredentialChooseUser.PROVIDER_ID`, `ResetCredentialEmail.PROVIDER_ID`, `ResetPassword.PROVIDER_ID`.
const CHOOSE_USER: &str = "reset-credentials-choose-user";
const SEND_EMAIL: &str = "reset-credential-email";
const RESET_PASSWORD: &str = "reset-password";
/// `ResetOTP.PROVIDER_ID`, `ConditionalUserConfiguredAuthenticatorFactory.PROVIDER_ID`.
const RESET_OTP: &str = "reset-otp";
/// `AllowAccessAuthenticator`, `DenyAccessAuthenticator` and `OTPFormAuthenticator` in a custom reset flow.
const ALLOW_ACCESS: &str = "allow-access-authenticator";
const DENY_ACCESS: &str = "deny-access-authenticator";
const OTP_FORM: &str = "auth-otp-form";
const PASSWORD_FORM: &str = "auth-password-form";
const USER_CONFIGURED: &str = "conditional-user-configured";
/// Authenticators the walker runs for a flow that holds them: the ones that attempt without their
/// input, the ones that set up a credential, the username form, the direct grant ones.
const COOKIE: &str = "auth-cookie";
const UNKNOWN_USER_EXCEPTION: &str =
    "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER";
/// The error of an execution that threw an exception no catch handles (the text is in the run's `thrown`):
/// `handleBrowserException`'s 400 page.
const THROWN: &str = "thrown";
/// `AuthenticationFlowException(INVALID_USER)`.
const INVALID_USER_EXCEPTION: &str =
    "org.keycloak.authentication.AuthenticationFlowException: INVALID_USER";
const USER_CONFLICT_EXCEPTION: &str =
    "org.keycloak.authentication.AuthenticationFlowException: USER_CONFLICT";
/// `forkWithSuccessMessage(EMAIL_SENT)` of an action.
const FORK_EMAIL_SENT: &str = "fork: email sent";
const IDP_REDIRECTOR: &str = "identity-provider-redirector";
const HTTP_BASIC: &str = "http-basic-authenticator";
const X509_USERNAME: &str = "auth-x509-client-username-form";
const SESSION_LIMITS: &str = "user-session-limits";
const ORGANIZATION: &str = "organization";
const IDP_ADD_ORGANIZATION_MEMBER: &str = "idp-add-organization-member";
/// The `AbstractIdpAuthenticator`s that attempt without a brokered identity in the authentication session.
const IDP_BROKER: [&str; 6] = [
    "idp-review-profile",
    "idp-create-user-if-unique",
    "idp-confirm-link",
    "idp-email-verification",
    "idp-username-password-form",
    "idp-auto-link",
];
const IDP_DETECT_EXISTING: &str = "idp-detect-existing-broker-user";
const CONDITIONAL_OTP_FORM: &str = conditional_otp::PROVIDER_ID;
const WEBAUTHN: &str = "webauthn-authenticator";
const WEBAUTHN_PASSWORDLESS: &str = "webauthn-authenticator-passwordless";
const RECOVERY_CODES: &str = "auth-recovery-authn-code-form";
const SPNEGO: &str = "auth-spnego";
const USERNAME_FORM: &str = "auth-username-form";
const USERNAME_PASSWORD_FORM: &str = "auth-username-password-form";
/// `AbstractUsernameFormAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH` (the tab state's note).
const USER_SET_BEFORE: &str = "USER_SET_BEFORE_USERNAME_PASSWORD_AUTH";
const DIRECT_GRANT_USERNAME: &str = "direct-grant-validate-username";
const DIRECT_GRANT_PASSWORD: &str = "direct-grant-validate-password";
const DIRECT_GRANT_OTP: &str = "direct-grant-validate-otp";
/// The test providers' click-through authenticator (`crate::providers::click_through`): a form any flow can hold.
const CLICK_THROUGH: &str = crate::providers::click_through::PROVIDER_ID;
/// The tab state's note of the credential types the flow validated (`password`, `otp`), comma separated.
const USED_CREDENTIALS: &str = "reset_used_credentials";
/// `ResetCredentialEmail.FORCE_LOGIN`, `FEDERATED_OPTION`.
const FORCE_LOGIN: &str = "force-login";
const FEDERATED_OPTION: &str = "only-federated";
/// `ResetOTP.ACTION_ON_OTP_RESET_FLAG` and its options.
const ACTION_ON_OTP_RESET: &str = "action_on_otp_reset_flag";
const REMOVE_ONE: &str = "Remove one";
const REMOVE_ALL: &str = "Remove all";
/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;
/// `AbstractIdpAuthenticator.EXISTING_USER_INFO`.
const EXISTING_USER_INFO: &str = "EXISTING_USER_INFO";
/// `SystemClientUtil.SYSTEM_CLIENT_ID`.
const SYSTEM_CLIENT: &str = "_system";
/// `ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN`: the flow's user is the one a password reset was asked for,
/// which no other flow goes on with (Keycloak 26.8.4).
pub const USER_CHOSEN: &str = "RESET_CREDENTIAL_USER_CHOSEN";
/// `AuthenticationProcessor.FORKED_FROM`.
pub const FORKED_FROM: &str = "FORKED_FROM";
/// `DefaultActionTokenKey.ACTION_TOKEN_USER_ID`.
const ACTION_TOKEN_USER: &str = "ACTION_TOKEN_USER";
/// The tab-state note with the executions of the reset flow whose status is `SUCCESS`, comma-separated.
const COMPLETED: &str = "reset.completed.executions";
/// A tab without the `AUTH_TYPE` auth note the authorization endpoint sets (one `createAuthenticationSessionForClient`
/// made).
const NO_AUTH_TYPE: &str = "reset.no.auth_type";
/// `Messages.EMAIL_SENT`.
const EMAIL_SENT: &str = "emailSentMessage";
/// `AuthenticationExecutionModel.Requirement` ordinals.
/// A `RuntimeException` of the flow (a missing factory, a condition without its configuration): the walk answers
/// the 400 error page `unexpectedErrorHandlingRequestMessage`.
const RUNTIME_EXCEPTION: &str = session_limits::RUNTIME_EXCEPTION;

const REQUIRED: i64 = 0;
const CONDITIONAL: i64 = 1;
const ALTERNATIVE: i64 = 2;
const DISABLED: i64 = 3;

/// The answer for `GET|POST /realms/{realm}/login-actions/reset-credentials`, or `None` for any other request.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/reset-credentials"
        || !matches!(request.method.as_str(), "GET" | "POST")
    {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    // `RealmsResource.resolveRealmAndUpdateSession`: a realm `frontendUrl` that does not build fails the resource.
    if let Some(e) = crate::oidc::uri_failure(request, &realm) {
        crate::oidc::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    let q = super::query(request);
    // `resetCredentialsPOST` with a `key`: `handleActionToken`, as `login-actions/action-token` does.
    if request.method == "POST" && q.first("key").is_some() {
        return Some(
            crate::stack::debug_boxed(|| crate::oidc::action_token::handle_key(request, &realm))
                .await,
        );
    }
    let mut event = EventBuilder::new(&realm, request);
    let answer = match boxed(|| process(request, &realm, &q, &mut event)).await {
        Ok(r) => r,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// `resetCredentialsGET` / `resetCredentialsPOST` without a key.
async fn process(
    request: &Request,
    realm: &Realm,
    q: &Params,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let mut cookies = Cookies::new(request, realm);
    if request.method == "GET" {
        // `getCurrentAuthenticationSession(realm, client, tabId)`, `processLocaleParam(authSession)`.
        let current = match q
            .first("client_id")
            .and_then(|c| realm.any_client_by_client_id(c))
        {
            Some(client) => {
                boxed(|| current_tab(request, realm, client, q.first("tab_id"))).await?
            }
            None => None,
        };
        if let Some(tab) = &current {
            browser::process_locale_param(
                realm,
                q.first(locale::KC_LOCALE_PARAM),
                tab,
                &mut cookies,
            );
        }
        event.event("RESET_PASSWORD");
        // "we allow applications to link to reset credentials without going through OAuth or SAML handshakes"
        if current.is_none()
            && q.first("session_code").is_none()
            && q.first("client_data").is_none()
        {
            if !realm.column_bool("reset_password_allowed") {
                event.error("not_allowed");
                return Ok(session_checks::error_page(
                    request,
                    realm,
                    None,
                    "resetCredentialNotAllowedMessage",
                ));
            }
            return boxed(|| app_link(request, realm, q, cookies, event)).await;
        }
    } else {
        event.event("RESET_PASSWORD");
    }
    boxed(|| reset_credentials(request, realm, q, cookies, event)).await
}

/// The flow restarted from an expired action token with an authentication session (`processFlowFromPath`): the first
/// form of the reset-credentials flow, with the message the session's state forwards.
pub(crate) async fn restart(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = super::query(request);
    boxed(|| process(request, realm, &q, event)).await
}

/// The tab of `tab_id` and `client` in the cookie's root session.
async fn current_tab(
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab_id: Option<&str>,
) -> Result<Option<AuthSession>, String> {
    let Some(root) =
        crate::stack::debug_boxed(|| crate::oidc::authorize::current_root(request, realm)).await?
    else {
        return Ok(None);
    };
    Ok(root
        .tabs
        .iter()
        .find(|t| Some(t.tab_id.as_str()) == tab_id && t.client_uuid == client.id)
        .cloned())
}

/// `SystemClientUtil.getSystemClient`'s fallback: the warning, then `realm.addClient("_system")` and
/// `setName("_system")` (the bare `ClientEntity`); the realm's model as it is afterwards.
pub(crate) async fn create_system_client(realm: &Realm) -> Result<std::sync::Arc<Realm>, String> {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.models.utils.SystemClientUtil",
        logger_class: "org.jboss.logging.Logger",
        thread_id: 0,
        thread: &crate::realm::import::log_thread(),
        message: &format!(
            "Client 'account' not available. Creating system client '{SYSTEM_CLIENT}' for system operations"
        ),
    });
    let writes = vec![Write::Insert {
        table: "client",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(SYSTEM_CLIENT)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("secret", serde_json::Value::Null),
            ("base_url", serde_json::Value::Null),
            ("bearer_only", json!(false)),
            ("management_url", serde_json::Value::Null),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm.id)),
            ("protocol", serde_json::Value::Null),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", json!(SYSTEM_CLIENT)),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", serde_json::Value::Null),
            ("root_url", serde_json::Value::Null),
            ("description", serde_json::Value::Null),
            ("registration_token", serde_json::Value::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    }];
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    crate::stack::debug_boxed(|| crate::realm::apply_writes(&realm.id, &writes)).await?;
    crate::realm::realm_by_id(&realm.id).ok_or_else(|| format!("the realm {} is gone", realm.id))
}

/// `createAuthenticationSessionForClient(clientId, redirectUri)`, then `processResetCredentials(false, ...)`: a new
/// root session for the client (the system client without `client_id`), its redirect URI checked; without one the
/// session ends after the required actions.
async fn app_link(
    request: &Request,
    realm: &Realm,
    q: &Params,
    mut cookies: Cookies<'_>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let error = |message: &str, parameter: Option<&str>| {
        let mut r = crate::theme::resources::error_page_with(
            realm,
            request,
            None,
            400,
            message,
            parameter.as_slice(),
        );
        r.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        r
    };
    let base = crate::oidc::verify::realm_base(request, realm);
    let (client, redirect_uri) = match q.first("client_id") {
        None => {
            if q.first("redirect_uri").is_some() {
                return Ok(error("missingParameterMessage", Some("client_id")));
            }
            // `SystemClientUtil.getSystemClient`: `account` while enabled, else `_system`, created when missing.
            let system = realm
                .client_by_client_id("account")
                .filter(|c| c.enabled)
                .or_else(|| realm.client_by_client_id(SYSTEM_CLIENT));
            let Some(system) = system else {
                let fresh = crate::stack::debug_boxed(|| create_system_client(realm)).await?;
                return Box::pin(app_link(request, &fresh, q, cookies, event)).await;
            };
            (system, Some(base.join("/account/")))
        }
        Some(id) => {
            let Some(client) = realm.any_client_by_client_id(id) else {
                return Ok(error("clientNotFoundMessage", None));
            };
            if !client.enabled {
                return Ok(error("clientDisabledMessage", None));
            }
            let redirect_uri = match q.first("redirect_uri") {
                Some(r) => match crate::admin::redirect_uri::verify(request, realm, client, r) {
                    Some(v) => Some(v),
                    None => return Ok(error("invalidParameterMessage", Some("redirect_uri"))),
                },
                None => None,
            };
            (client, redirect_uri)
        }
    };
    let mut root = auth_session::create_root(realm);
    let value =
        crate::stack::debug_boxed(|| auth_session::signed_cookie_value(realm, &root.id)).await?;
    cookies.set("AUTH_SESSION_ID", &value);
    cookies.set_with(
        "KC_AUTH_SESSION_HASH",
        &auth_session::id_hash(&root.id),
        Some(60),
        crate::oidc::cookies::Scope::FederationJs,
    );
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone().unwrap_or_default(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: auth_session::client_data(redirect_uri.as_deref(), Some("code"), None, None),
    };
    tab.set_note("response_type", "code");
    tab.set_note("iss", &crate::oidc::verify::realm_url(request, realm));
    let mut state = TabState::default();
    state.set_note(NO_AUTH_TYPE, "true");
    match &redirect_uri {
        Some(r) => tab.set_note("redirect_uri", r),
        None => state.set_note(required_actions::END_AFTER_REQUIRED_ACTIONS, "true"),
    }
    root.tabs.push(tab.clone());
    auth_session::store(root.clone());
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let run = Run {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user: None,
        cookies,
        headers,
        action: false,
        replace_history: false,
        form_data: BTreeMap::new(),
        configs: HashMap::new(),
        group_roles: (String::new(), Vec::new()),
        flow_executions: HashMap::new(),
        top_executions: Vec::new(),
        org_page: None,
        thrown: None,
        org_select: None,
        no_auth_method: None,
        reset_flow: Vec::new(),
    };
    crate::stack::debug_boxed(|| run.process_flow(None, None, event)).await
}

/// `AuthorizationEndpoint.buildForgotCredential` (`GET|POST .../protocol/openid-connect/forgot-credentials`): the
/// identity cookie expired, the `APP_INITIATED_FLOW` client note set, and the realm's reset-credentials flow run in
/// the authentication session the endpoint created (its first form).
#[allow(clippy::too_many_arguments)]
pub async fn start(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    mut cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    cookies.expire(identity::IDENTITY);
    cookies.expire(identity::SESSION);
    tab.set_note("APP_INITIATED_FLOW", PATH);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.set_note(session_checks::CURRENT_FLOW_PATH, PATH);
    required_actions::put_state(&root.id, &tab.tab_id, state.clone());
    root.tabs.push(tab.clone());
    auth_session::store(root.clone());
    let client = realm
        .any_client_by_id(&client.id)
        .ok_or_else(|| "client vanished".to_owned())?;
    let run = Run {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user: None,
        cookies,
        headers,
        action: false,
        replace_history: false,
        form_data: BTreeMap::new(),
        configs: HashMap::new(),
        group_roles: (String::new(), Vec::new()),
        flow_executions: HashMap::new(),
        top_executions: Vec::new(),
        org_page: None,
        thrown: None,
        org_select: None,
        no_auth_method: None,
        reset_flow: Vec::new(),
    };
    crate::stack::debug_boxed(|| run.process_flow(None, None, event)).await
}

/// `resetCredentials(...)`: `SessionCodeChecks` (`initialVerify`, `verifyActiveAndValidAction(AUTHENTICATE)`),
/// reset password allowed, then `processResetCredentials`.
async fn reset_credentials(
    request: &Request,
    realm: &Realm,
    q: &Params,
    cookies: Cookies<'_>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let (mut root, mut tab) =
        match boxed(|| session_checks::auth_session(request, realm, q, event)).await? {
            Lookup::Found(root, tab) => (root, tab),
            Lookup::Answer(response) => return Ok(response),
        };
    let Some(client) = realm.any_client_by_id(&tab.client_uuid) else {
        event.error("client_not_found");
        return Ok(crate::theme::resources::error_page(
            realm,
            request,
            400,
            "clientNotFoundMessage",
        ));
    };
    event
        .detail("code_id", Some(&root.id))
        .client(Some(&client.client_id));
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let execution = q.first("execution");
    // "Transition between flows" (the login form's link), applied after the `not_allowed` check: that error page
    // leaves the tab as it was (scenario `reset_credentials_session_timestamp`, case e).
    let mut transition = false;
    let action_request = match q.first("session_code") {
        None => {
            // The move itself is `transition`.
            transition = execution.is_none()
                && session_checks::flow_path(&state, &tab) != PATH
                && tab.action == "AUTHENTICATE";
            // Another execution is page expired unless it is `CHALLENGED` (`SessionCodeChecks.java:297`).
            let other = match execution {
                Some(e) if Some(e) != tab.execution.as_deref() => {
                    let flow = boxed(|| reset_flow(realm)).await?;
                    !session_checks::challenged_stored(&state, &flow, tab.execution.as_deref(), e)
                }
                _ => false,
            };
            if other {
                headers.cookies(cookies);
                let response = crate::stack::debug_boxed(|| {
                    session_checks::page_expired(
                        request, realm, client, &root.id, &tab, headers, false,
                    )
                })
                .await;
                save_tab_untouched(&mut root, &tab);
                return Ok(response);
            }
            false
        }
        Some(code) => {
            // `verifyCode`: the active code is used up whether it matches or not.
            let valid = tab.active_code.as_deref() == Some(code);
            tab.active_code = None;
            save_tab_untouched(&mut root, &tab);
            if !valid {
                if execution == tab.execution.as_deref() {
                    // "Invalid action code, but execution matches": the current step again, with its message.
                    state.set_note(
                        session_checks::FORWARDED_ERROR_MESSAGE,
                        "expiredActionMessage",
                    );
                    required_actions::put_state(&root.id, &tab.tab_id, state.clone());
                    let path = session_checks::flow_path(&state, &tab);
                    let location = session_checks::flow_url(request, realm, &tab, &path, execution);
                    headers.cookies(cookies);
                    return Ok(headers.redirect(realm, &location, request.method == "POST"));
                }
                headers.cookies(cookies);
                return Ok(crate::stack::debug_boxed(|| {
                    session_checks::page_expired(
                        request, realm, client, &root.id, &tab, headers, false,
                    )
                })
                .await);
            }
            true
        }
    };
    // `verifyActiveAndValidAction(AUTHENTICATE, USER)`: the action's lifespan first (`isActionActive`).
    if let Some(response) = session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::User,
        event,
    ) {
        return Ok(response);
    }
    if tab.action != "AUTHENTICATE" {
        headers.cookies(cookies);
        if tab.action == required_actions::REQUIRED_ACTIONS {
            let response = crate::stack::debug_boxed(|| {
                session_checks::page_expired(request, realm, client, &root.id, &tab, headers, false)
            })
            .await;
            save_tab_untouched(&mut root, &tab);
            return Ok(response);
        }
        return Ok(with_cache_control(
            crate::theme::resources::session_error_page(
                realm,
                request,
                Some(client),
                400,
                "expiredCodeMessage",
                locale::requested(&tab.tab_id),
            ),
        ));
    }
    if !realm.column_bool("reset_password_allowed") {
        event.error("not_allowed");
        save_tab_untouched(&mut root, &tab);
        headers.cookies(cookies);
        return Ok(crate::stack::debug_boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                headers,
                false,
                400,
                "resetCredentialNotAllowedMessage",
                &[],
            )
        })
        .await);
    }
    if transition {
        // `resetFlow`: the other flow's execution statuses are gone.
        browser::selection::reset(&mut state);
        state.set_note(session_checks::CURRENT_FLOW_PATH, PATH);
        required_actions::put_state(&root.id, &tab.tab_id, state.clone());
        tab.execution = None;
    }
    // `SHOULD_UPDATE_BROWSER_HISTORY`: a refresh of a page the flow rendered already.
    let replace_history = action_request
        || (q.first("session_code").is_none()
            && execution.is_none()
            && tab.execution.is_some()
            && tab.active_code.is_some());
    let user = boxed(|| authenticated_user(realm, &state)).await?;
    let posted = Params(form(request));
    let mut form_data = BTreeMap::new();
    for (k, v) in &posted.0 {
        form_data.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let run = Run {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
        cookies,
        headers,
        action: action_request,
        replace_history,
        form_data,
        configs: HashMap::new(),
        group_roles: (String::new(), Vec::new()),
        flow_executions: HashMap::new(),
        top_executions: Vec::new(),
        org_page: None,
        thrown: None,
        org_select: None,
        no_auth_method: None,
        reset_flow: Vec::new(),
    };
    crate::stack::debug_boxed(|| {
        run.process_flow(
            action_request.then_some(execution).flatten(),
            Some(&posted),
            event,
        )
    })
    .await
}

/// `ResetCredentialsActionTokenHandler.handleToken`: `processFlow(false, RESET_CREDENTIALS_PATH, ...)` in the
/// token's authentication session, whose state holds the token's user (`ACTION_TOKEN_USER_ID`).
#[allow(clippy::too_many_arguments)]
pub async fn continue_after_token(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    let user = crate::stack::debug_boxed(|| authenticated_user(realm, &state)).await?;
    let run = Run {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
        cookies,
        headers,
        action: false,
        replace_history: false,
        form_data: BTreeMap::new(),
        configs: HashMap::new(),
        group_roles: (String::new(), Vec::new()),
        flow_executions: HashMap::new(),
        top_executions: Vec::new(),
        org_page: None,
        thrown: None,
        org_select: None,
        no_auth_method: None,
        reset_flow: Vec::new(),
    };
    crate::stack::debug_boxed(|| run.process_flow(None, None, event)).await
}

/// `BrowserHistoryHelper.saveResponseAndRedirect` for the fork's page: `getLastExecutionUrl` of the clone, which has
/// no `CURRENT_FLOW_PATH` auth note (`AuthenticationProcessor.clone` copies only the client notes), so its path is
/// the `APP_INITIATED_FLOW` client note when the tab was started by `buildRegister` (`registration`), else
/// `authenticate` (scenario registration_other_user_in_context).
fn app_initiated_history(
    request: &Request,
    realm: &Realm,
    clone: &AuthSession,
    mut response: Response,
) -> Response {
    let Some(path) = clone
        .note(session_checks::APP_INITIATED_FLOW)
        .filter(|p| *p != session_checks::AUTHENTICATE_PATH)
    else {
        return response;
    };
    let authenticate = browser::action_url(request, realm, clone, None, browser::AUTHENTICATE_PATH);
    let from = format!("\"some title\", \"{authenticate}\"");
    let to = from.replacen(
        "/login-actions/authenticate?",
        &format!("/login-actions/{path}?"),
        1,
    );
    if let Ok(html) = std::str::from_utf8(&response.body)
        && html.contains(&from)
    {
        response.body = html.replacen(&from, &to, 1).into_bytes();
        if let Some(h) = response
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            h.1 = response.body.len().to_string();
        }
    }
    response
}

/// The tab's authenticated user (`getAuthenticatedUser`).
async fn authenticated_user(realm: &Realm, state: &TabState) -> Result<Option<User>, String> {
    Ok(match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    })
}

fn save_tab(root: &mut RootSession, tab: &AuthSession) {
    match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        Some(t) => *t = tab.clone(),
        None => root.tabs.push(tab.clone()),
    }
    auth_session::store(root.clone());
}

/// [`save_tab`] keeping the root session's timestamp (a used-up code, the page-expired page, error pages: no code is generated).
fn save_tab_untouched(root: &mut RootSession, tab: &AuthSession) {
    match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        Some(t) => *t = tab.clone(),
        None => root.tabs.push(tab.clone()),
    }
    auth_session::store_untouched(root.clone());
}

fn with_cache_control(mut r: Response) -> Response {
    r.headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    r
}

/// The realm's reset-credentials flow (`RealmModel.getResetCredentialsFlow`), sub-flows nested, by priority.
async fn reset_flow(realm: &Realm) -> Result<Vec<Execution>, String> {
    let flow_id = realm
        .column_str("reset_credentials_flow")
        .ok_or("the realm has no reset credentials flow")?
        .to_owned();
    crate::stack::debug_boxed(|| browser::flow_of(&flow_id)).await
}

/// What an authenticator needs of a user's credentials (`Authenticator.requiresUser`, `configuredFor`,
/// `AuthenticatorFactory.isUserSetupAllowed` and `setRequiredActions`).
struct Credential {
    /// The stored credential type the user must hold.
    kind: &'static str,
    requires_user: bool,
    /// The required action `setRequiredActions` adds (`isUserSetupAllowed`).
    setup: Option<&'static str>,
}

/// Whether the server has an authenticator provider of this id (the catalog recorded from the oracle).
fn known_authenticator(id: &str) -> bool {
    static KNOWN: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    KNOWN
        .get_or_init(|| {
            let catalog: serde_json::Value =
                serde_json::from_str(include_str!("../../admin/authentication/catalog.json"))
                    .unwrap_or_default();
            catalog["factories"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter(|(_, f)| {
                            !matches!(f["kind"].as_str(), Some("form-action" | "client"))
                        })
                        .map(|(id, _)| id.clone())
                        .collect()
                })
                .unwrap_or_default()
        })
        .contains(id)
}

/// Authenticators the walker runs that the admin catalog does not list (the test providers').
fn is_handled(id: &str) -> bool {
    id == CLICK_THROUGH && crate::providers::click_through::is(Some(CLICK_THROUGH))
        || id == browser::PASSTHROUGH && crate::oidc::password::test_providers_deployed()
        || browser::is_fire_error_event(Some(id))
        || super::script_authenticator::is_deployed(id)
}

/// `AbstractUsernameFormAuthenticator.SESSION_INVALID`: the note set when a form's user was found locked.
const SESSION_INVALID: &str = "SESSION_INVALID";
/// The tab state's note of the executions that ended `ATTEMPTED` (the organization authenticator's).
const ORG_ATTEMPTED: &str = "reset_attempted";

/// `WebAuthnConstants.AUTH_CHALLENGE_NOTE`.
const WEBAUTHN_CHALLENGE_NOTE: &str = "WEBAUTH_CHALLENGE_NOTE";

/// `WebAuthnAuthenticatorsBean`'s entry of a stored passkey credential.
pub(super) fn webauthn_authenticator_view(
    c: &crate::users::Credential,
) -> WebAuthnAuthenticatorView {
    let data: serde_json::Value = serde_json::from_str(&c.credential_data).unwrap_or_default();
    // `Transport.getByMapperName` of each transport; the `HashSet` iteration order of the display properties is
    // the order of their buckets (`String.hashCode` spread into 16 buckets).
    let known: Vec<(&str, &str, &str, usize)> = vec![
        ("usb", "usb", "kcWebAuthnUSB", 5),
        ("nfc", "nfc", "kcWebAuthnNFC", 10),
        ("ble", "bluetooth", "kcWebAuthnBLE", 4),
        ("internal", "internal", "kcWebAuthnInternal", 2),
    ];
    let mut found: Vec<&(&str, &str, &str, usize)> = Vec::new();
    for t in data["transports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_str())
    {
        if let Some(k) = known.iter().find(|k| k.0 == t)
            && !found.iter().any(|f| f.0 == k.0)
        {
            found.push(k);
        }
    }
    let (transport_names, icon_class) = match found.len() {
        0 => (vec![String::new()], "kcWebAuthnUnknownIcon".to_owned()),
        1 => (vec![found[0].1.to_owned()], found[0].2.to_owned()),
        _ => {
            found.sort_by_key(|f| f.3);
            (
                found.iter().map(|f| f.1.to_owned()).collect(),
                "kcWebAuthnDefaultIcon".to_owned(),
            )
        }
    };
    WebAuthnAuthenticatorView {
        credential_id: data["credentialId"].as_str().unwrap_or_default().to_owned(),
        label: c
            .user_label
            .clone()
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "label missing".to_owned()),
        created_at: java_medium_date_time(c.created_date.unwrap_or_default()),
        transport_names,
        icon_class,
    }
}

/// `DateTimeFormatterUtil.getDefaultDateFormat(Locale.ENGLISH)`: `DateFormat.getDateTimeInstance(MEDIUM, SHORT)` (the
/// JVM's zone is GMT, the CLDR 42 pattern `MMM d, y, h:mm a` with a narrow no-break space before the day period).
fn java_medium_date_time(millis: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let c = crate::crypto::civil(millis.div_euclid(1000));
    let (hour, period) = match c.hour {
        0 => (12, "AM"),
        1..=11 => (c.hour, "AM"),
        12 => (12, "PM"),
        h => (h - 12, "PM"),
    };
    format!(
        "{} {}, {}, {}:{:02}\u{202f}{}",
        MONTHS[(c.month - 1) as usize],
        c.day,
        c.year,
        hour,
        c.minute,
        period
    )
}

/// `RecoveryAuthnCodesFormAuthenticator.action`: the posted `recoveryCodeInput` (dashes dropped) must be the user's
/// next code, which is then used up; a locked user (brute force) is refused, a blank input or a locked session
/// answers the invalid-code message without a counted failure. Shared by the reset-credentials walker and the browser
/// flow; `state` holds the tab's `SESSION_INVALID` note.
pub(crate) async fn recovery_codes_action(
    realm: &Realm,
    request: &Request,
    state: &mut TabState,
    user: &mut User,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Option<Vec<FormMessage>>, String> {
    let message = |field: &str, text: &str| {
        Some(vec![FormMessage {
            field: Some(field.into()),
            message: text.into(),
            parameters: Vec::new(),
        }])
    };
    let invalid = || message("recoveryCodeInput", "recovery-codes-error-invalid");
    event.detail("credential_type", Some("recovery-authn-codes"));
    event.user(Some(&user.id));
    // `isDisabledByBruteForce`: the event, and (kept unless a later forced challenge replaces it) the form with
    // `invalidUserMessage` on the username field.
    let disabled = crate::admin::attack_detection::disabled_error(realm, user);
    let mut locked_answer = None;
    if let Some(error) = disabled {
        event.error(error);
        locked_answer = message("username", "invalidUserMessage");
    }
    let input = posted
        .first("recoveryCodeInput")
        .unwrap_or_default()
        .to_owned();
    let session_invalid = state.note(SESSION_INVALID) == Some("true");
    if input.trim().is_empty() || session_invalid {
        if disabled.is_none() {
            state.remove_note(SESSION_INVALID);
        } else {
            // `forceChallenge` of the invalid-code form: the error event of the form replaces the lock's.
            event.error("invalid_user_credentials");
            return Ok(invalid());
        }
    }
    if disabled.is_some() {
        state.set_note(SESSION_INVALID, "true");
        return Ok(locked_answer);
    }
    let valid = crate::stack::debug_boxed(|| use_recovery_code(user, &input)).await?;
    if !valid {
        event.error("invalid_user_credentials");
        // `failureChallenge`: `logFailure`.
        crate::stack::debug_boxed(|| {
            crate::admin::attack_detection::failed_login_after(realm, request, &user.id, event)
        })
        .await?;
        return Ok(invalid());
    }
    Ok(None)
}

/// `RecoveryAuthnCodesCredentialProvider.isValid` and the authenticator's follow-up: the input is the next code,
/// which is removed; the last one removes the credential and queues `CONFIGURE_RECOVERY_AUTHN_CODES` (also on `user`).
async fn use_recovery_code(user: &mut User, input: &str) -> Result<bool, String> {
    use base64::Engine;
    use sha2::{Digest, Sha512};
    // Two requests with the same code: the database serialises their updates of the credential row, so the later
    // one reads what the earlier left and the code is gone for it. The credential is read again under the lock.
    static USING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _serial = crate::stack::debug_boxed(|| USING.lock()).await;
    if let Some(fresh) = crate::stack::debug_boxed(|| crate::users::by_id(&user.id)).await? {
        user.credentials = fresh.credentials;
    }
    let Some(credential) = recovery_credential(user).cloned() else {
        return Ok(false);
    };
    let mut secret: serde_json::Value =
        serde_json::from_str(&credential.secret_data).map_err(|e| e.to_string())?;
    let codes = secret["codes"].as_array().cloned().unwrap_or_default();
    let Some(next) = codes.first() else {
        return Ok(false);
    };
    let hashed = base64::engine::general_purpose::STANDARD
        .encode(Sha512::digest(input.replace('-', "").as_bytes()));
    if next["encodedHashedValue"].as_str() != Some(hashed.as_str()) {
        return Ok(false);
    }
    let remaining: Vec<serde_json::Value> = codes[1..].to_vec();
    let mut writes = Vec::new();
    if remaining.is_empty() {
        writes.push(Write::Delete {
            table: "credential",
            key: vec![("id", json!(credential.id))],
        });
        writes.push(Write::Insert {
            table: "user_required_action",
            values: vec![
                ("user_id", json!(user.id)),
                ("required_action", json!("CONFIGURE_RECOVERY_AUTHN_CODES")),
            ],
        });
        user.credentials.retain(|c| c.id != credential.id);
        if !user
            .required_actions
            .iter()
            .any(|a| a == "CONFIGURE_RECOVERY_AUTHN_CODES")
        {
            user.required_actions
                .push("CONFIGURE_RECOVERY_AUTHN_CODES".into());
        }
    } else {
        let mut data: serde_json::Value =
            serde_json::from_str(&credential.credential_data).map_err(|e| e.to_string())?;
        data["remainingCodes"] = json!(remaining.len());
        secret["codes"] = serde_json::Value::Array(remaining);
        writes.push(Write::Update {
            table: "credential",
            key: vec![("id", json!(credential.id))],
            set: vec![
                ("secret_data", json!(secret.to_string())),
                ("credential_data", json!(data.to_string())),
                ("version", json!(credential.version + 1)),
            ],
        });
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    Ok(true)
}

/// The user's recovery authentication codes credential.
pub(crate) fn recovery_credential(user: &User) -> Option<&crate::users::Credential> {
    user.credentials
        .iter()
        .find(|c| c.kind == "recovery-authn-codes")
}

/// `RecoveryAuthnCodesCredentialModel.getNextRecoveryAuthnCode().getNumber()`.
pub(crate) fn next_recovery_code_number(secret_data: &str) -> Option<i64> {
    let secret: serde_json::Value = serde_json::from_str(secret_data).ok()?;
    secret["codes"].as_array()?.first()?["number"].as_i64()
}

/// `RealmAdapter.getWebAuthnPolicy(attributePrefix)`'s attribute `webAuthnPolicy<name>`, with the suffix
/// `Passwordless` for the passwordless policy (as `realm_settings` imports it), when set and not empty: the WebAuthn
/// login forms here and the registration actions' `webauthn_register::Policy::of` read the policy through it.
pub(crate) fn webauthn_policy_attribute(
    realm: &Realm,
    passwordless: bool,
    name: &str,
) -> Option<String> {
    let suffix = if passwordless { "Passwordless" } else { "" };
    realm
        .attribute(&format!("webAuthnPolicy{name}{suffix}"))
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn credential_of(authenticator: &str) -> Option<Credential> {
    let (kind, requires_user, setup) = match authenticator {
        OTP_FORM | CONDITIONAL_OTP_FORM => ("otp", true, Some("CONFIGURE_TOTP")),
        // `PasswordForm`: `requiresUser`, `configuredFor` the user's password, no setup action.
        PASSWORD_FORM => ("password", true, None),
        WEBAUTHN => ("webauthn", true, Some("webauthn-register")),
        RECOVERY_CODES => (
            "recovery-authn-codes",
            true,
            Some("CONFIGURE_RECOVERY_AUTHN_CODES"),
        ),
        WEBAUTHN_PASSWORDLESS => ("webauthn-passwordless", false, None),
        DIRECT_GRANT_OTP => ("otp", true, None),
        _ => return None,
    };
    Some(Credential {
        kind,
        requires_user,
        setup,
    })
}

/// `KeycloakModelUtils.getRoleFromString`: a client role for the first split at a dot (from the last one, at most 25
/// tries) whose prefix names a client, else a realm role; the role's id.
fn role_id_from_string(realm: &Realm, name: &str) -> Option<String> {
    let mut end = name.len();
    let mut tries = 0;
    while let Some(i) = name[..end].rfind('.') {
        tries += 1;
        if tries > 25 {
            return None;
        }
        if let Some(client) = realm.client_by_client_id(&name[..i]) {
            let role = &name[i + 1..];
            return realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role)
                .map(|r| r.id.clone());
        }
        if i == 0 {
            break;
        }
        end = i;
    }
    realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == name)
        .map(|r| r.id.clone())
}

/// The first execution of `id` in the flow, sub-flows included.
fn execution<'a>(flow: &'a [Execution], id: &str) -> Option<&'a Execution> {
    flow.iter().find_map(|e| {
        if e.id == id {
            Some(e)
        } else {
            execution(&e.children, id)
        }
    })
}

/// `AuthenticationProcessor.handleBrowserException`'s answer to a lent first broker login authenticator's
/// `AuthenticationFlowException`, from the text after its prefix (`<KIND>` or `<KIND>: <message>`, as
/// `first_broker_login::flow_exception` writes it). Recorded from 26.5.3: one event error each.
fn lent_flow_exception(kind_and_message: &str) -> Next {
    let kind = kind_and_message
        .split_once(':')
        .map_or(kind_and_message, |(k, _)| k);
    match kind {
        "USER_DISABLED" => Next::FlowError {
            event: "user_disabled",
            message: "accountDisabledMessage",
        },
        "INVALID_USER" => Next::FlowError {
            event: "user_not_found",
            message: "invalidUserMessage",
        },
        _ => Next::Failed,
    }
}

/// Where the flow stopped.
enum Next {
    /// An execution challenged with its form (and the form's error messages).
    Challenge(String, Vec<FormMessage>),
    /// `ForkFlowException` with the success message.
    Fork(&'static str),
    /// `context.failure(ACCESS_DENIED)` of the deny access authenticator: the 401 error page.
    Denied,
    /// `context.attempted()`: the execution neither succeeded nor stopped the flow.
    Attempted,
    /// `AuthenticationFlowException(CREDENTIAL_SETUP_REQUIRED)`: the 400 error page (`credentialSetupRequired`), or, in
    /// an alternative, an attempt.
    SetupRequired,
    /// The flow ended unsuccessful (`authenticateOnly`: `isSuccessful()` false): `handleBrowserException`'s generic
    /// answer, the 400 error page `invalidUserMessage`.
    Failed,
    /// `handleBrowserException` of a lent first broker login authenticator's `AuthenticationFlowException` whose kind
    /// it tells apart: `USER_DISABLED` (`user_disabled`, `accountDisabledMessage`) or `INVALID_USER` (`user_not_found`,
    /// `invalidUserMessage`); any other kind is [`Next::Failed`].
    FlowError {
        event: &'static str,
        message: &'static str,
    },
    /// `SpnegoAuthenticator.authenticate` with no Kerberos set up: 401, `WWW-Authenticate: Negotiate`.
    Negotiate,
    /// A deployed script authenticator's `failure`, `forkWith*Message` or `challenge`.
    Script(String, super::script_authenticator::Stop),
    /// The direct grant authenticators' `errorResponse(401, "invalid_grant", "Invalid user credentials")`.
    DirectGrantFailure,
    /// The execution names no authenticator provider of the server (`AuthenticationFlowException` of the missing
    /// factory): the 400 error page `unexpectedErrorHandlingRequestMessage`.
    UnknownAuthenticator,
    /// `IdentityProviderAuthenticator.redirect`: the `303` to the broker login.
    Redirect(String),
    /// `UserSessionLimitsAuthenticator`'s `Deny new session`: the 403 error page with the configured message, and
    /// the number of `generic_authentication_error` events the denials send.
    SessionLimit(String, u8),
    /// `HttpBasicAuthenticator`'s failure: 401 with `WWW-Authenticate: Basic realm="..."` and no body.
    BasicFailure,
    /// `handleBrowserException` of an exception (its `Throwable.toString`) no catch handles: `failedAuthentication`, the
    /// event `invalid_user_credentials` and the 400 error page `unexpectedErrorHandlingRequestMessage`.
    Thrown(String),
    /// The organization authenticator's error page: the status, message and message parameters.
    OrgError(u16, &'static str, Vec<String>),
    /// A brokered authenticator's own page (`idp-review-profile`'s form, a duplicate user's error page) and its
    /// execution.
    Page(String, Response),
    /// A brokered authenticator's final answer, the tab gone (`cancelLogin`).
    Answer(Response),
    /// Every execution succeeded.
    Complete,
}

/// How one level of the flow ended: stopped by a challenge or a fork, or ran through (successful or not).
enum Level {
    Stop(Next),
    Done(bool),
}

/// A future boxed at a call boundary. In a debug build an `async fn`'s future is a temporary in its caller's frame,
/// so each level of nesting adds the callee's whole state to the frame: the flow engine's entry points return this
/// instead, and the request path stays within the 2 MiB a worker thread gets (ci-w132: the 1.5 MiB the oracle harness
/// gives keyclaw overflowed on Linux, in `session limits` -> `backchannel_logout_all`).
type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// One run of the reset-credentials flow over a tab (`AuthenticationProcessor` with `ResetCredsAuthenticationProcessor`).
struct Run<'a> {
    request: &'a Request,
    realm: &'a Realm,
    client: &'a Client,
    root: RootSession,
    tab: AuthSession,
    state: TabState,
    user: Option<User>,
    cookies: Cookies<'a>,
    headers: Headers,
    /// `processFlow(action, ...)`: the request posts the form of the current execution.
    action: bool,
    /// `BrowserHistoryHelper`: the page's history entry is replaced.
    replace_history: bool,
    /// The request's form parameters (the `login` bean of a page the request renders), first values.
    form_data: BTreeMap<String, String>,
    /// The executions' authenticator configurations, loaded by [`Run::prepare`].
    configs: HashMap<String, HashMap<String, String>>,
    /// The role ids the user's groups map (their parents' too), for the user id they were loaded for.
    group_roles: (String, Vec<String>),
    /// The execution of each sub-flow of the realm by the sub-flow's alias (`conditional-sub-flow-executed`).
    flow_executions: HashMap<String, String>,
    /// The ids of every execution of the reset credentials flow (`getTopLevelFlow()`), sub-flows expanded.
    top_executions: Vec<String>,
    /// The identity-first page the organization authenticator challenged with (its error, brokers, login hint).
    org_page: Option<crate::oidc::organization::IdentityFirst>,
    /// The exception (its `Throwable.toString`) an execution threw that [`THROWN`] stands for.
    thrown: Option<String>,
    /// The organization authenticator's selection page: the user's organizations (alias, name) and the username.
    org_select: Option<(Vec<(String, String)>, String)>,
    /// The event as it stood before the `auth_method` detail: the brokered authenticators' error events drop it.
    no_auth_method: Option<EventBuilder>,
    /// The reset credentials flow's executions (a brokered authenticator reads which others succeeded).
    reset_flow: Vec<Execution>,
}

/// The statuses of a reset credentials run, for the selection resolver (`SUCCESS` only: nothing here is attempted).
struct ResetWalk<'r, 'a>(&'r Run<'a>);

impl Walk for ResetWalk<'_, '_> {
    fn processed(&self, e: &Execution) -> bool {
        // `isProcessed`: `SUCCESS` or `ATTEMPTED` (the executions that recorded an attempt: the brokered ones).
        self.0.completed().contains(&e.id) || self.0.attempted().contains(&e.id)
    }

    fn conditional_enabled(&self, e: &Execution) -> Option<bool> {
        if e.authenticator.is_some() {
            return Some(true);
        }
        self.0.subflow_applies(e).ok()
    }

    fn user_known(&self) -> bool {
        self.0.user.is_some()
    }

    fn credentialed(&self, e: &Execution) -> bool {
        // `CredentialValidator` types: the password form validates `password`, the OTP form and `reset-otp` `otp`.
        let kind = match e.authenticator.as_deref() {
            Some("auth-password-form") => "password",
            Some("webauthn-authenticator") => "webauthn",
            Some("webauthn-authenticator-passwordless") => "webauthn-passwordless",
            _ => "otp",
        };
        self.0
            .user
            .as_ref()
            .is_some_and(|u| u.credentials.iter().any(|c| c.kind == kind))
    }
}

impl Run<'_> {
    /// Loads what the conditions read synchronously.
    async fn prepare(&mut self) -> Result<(), String> {
        if self.configs.is_empty() {
            self.configs =
                crate::stack::debug_boxed(|| browser::execution_configs(self.realm)).await?;
        }
        if self.flow_executions.is_empty() {
            let rows = crate::store::backend()
                .select("authentication_flow", &[("realm_id", json!(self.realm.id))])
                .await?;
            let aliases: HashMap<String, String> = rows
                .iter()
                .map(|f| (f.str("id").to_owned(), f.str("alias").to_owned()))
                .collect();
            for (id, alias) in aliases {
                for e in crate::store::backend()
                    .select("authentication_execution", &[("auth_flow_id", json!(id))])
                    .await?
                    .iter()
                {
                    self.flow_executions
                        .insert(alias.clone(), e.str("id").to_owned());
                }
            }
        }
        if self.top_executions.is_empty() {
            fn ids(flow: &[Execution], out: &mut Vec<String>) {
                for e in flow {
                    out.push(e.id.clone());
                    ids(&e.children, out);
                }
            }
            let mut all = Vec::new();
            ids(
                &crate::stack::debug_boxed(|| reset_flow(self.realm)).await?,
                &mut all,
            );
            self.top_executions = all;
        }
        crate::stack::debug_boxed(|| self.load_group_roles()).await
    }

    /// The roles of the user's groups (`RoleUtils.hasRoleFromGroup`: the groups' parents' too), loaded once per user.
    async fn load_group_roles(&mut self) -> Result<(), String> {
        let Some(user) = &self.user else {
            return Ok(());
        };
        if self.group_roles.0 == user.id {
            return Ok(());
        }
        let mut roles = Vec::new();
        for g in &user.groups {
            roles.extend(
                crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g)).await?,
            );
        }
        self.group_roles = (user.id.clone(), roles);
        Ok(())
    }

    fn save(&mut self) {
        save_tab(&mut self.root, &self.tab);
        required_actions::put_state(&self.root.id, &self.tab.tab_id, self.state.clone());
    }

    fn completed(&self) -> Vec<String> {
        self.state
            .note(COMPLETED)
            .map(|c| {
                c.split(',')
                    .filter(|e| !e.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The executions that ended `ATTEMPTED` (the organization authenticator's; others are run again).
    fn attempted(&self) -> Vec<String> {
        self.state
            .note(ORG_ATTEMPTED)
            .map(|c| c.split(',').map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn mark_attempted(&mut self, id: &str) {
        let mut all = self.attempted();
        if !all.iter().any(|a| a == id) {
            all.push(id.to_owned());
        }
        self.state.set_note(ORG_ATTEMPTED, &all.join(","));
    }

    /// `OrganizationAuthenticator.authenticate` (`posted`: `None`) or `action` over the tab's copy: `None` when it
    /// succeeded.
    async fn organization(
        &mut self,
        e: &Execution,
        posted: Option<&Params>,
        event: &mut EventBuilder,
    ) -> Result<Option<Next>, String> {
        use crate::oidc::organization as org;
        let configs = crate::stack::debug_boxed(|| browser::execution_configs(self.realm)).await?;
        let requires_membership = configs
            .get(&e.id)
            .and_then(|c| c.get(org::REQUIRES_USER_MEMBERSHIP))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let mut copy = org::Tab {
            tab: self.tab.clone(),
            state: self.state.clone(),
        };
        let outcome = match posted {
            None => {
                let inputs = org::Inputs {
                    requires_membership,
                    selected: None,
                };
                boxed(|| org::authenticate(self.realm, &mut copy, &inputs)).await?
            }
            Some(p) => {
                let inputs = org::Inputs {
                    requires_membership,
                    selected: p.first("kc.org"),
                };
                boxed(|| org::action(self.realm, &mut copy, &inputs, p.first("username"))).await?
            }
        };
        self.tab = copy.tab;
        self.state = copy.state;
        if self.user.as_ref().map(|u| &u.id) != self.state.user_id.as_ref() {
            self.user = match self.state.user_id.clone() {
                Some(id) => crate::stack::debug_boxed(|| crate::users::by_id(&id)).await?,
                None => None,
            };
        }
        Ok(match outcome {
            org::Outcome::Success => None,
            org::Outcome::Attempted => {
                self.mark_attempted(&e.id);
                Some(Next::Attempted)
            }
            org::Outcome::InvalidUser => {
                event.error("user_not_found");
                Some(Next::Failed)
            }
            org::Outcome::Thrown(exception) => Some(Next::Thrown(exception)),
            org::Outcome::NotMember {
                organization,
                user_id,
                ..
            } => {
                event.rollback();
                crate::stack::debug_boxed(|| {
                    crate::admin::attack_detection::failed_login_after(
                        self.realm,
                        self.request,
                        &user_id,
                        event,
                    )
                })
                .await?;
                // `context.failure(challenge)`: the failing execution is the tab's current one.
                self.tab.execution = Some(e.id.clone());
                Some(match organization {
                    Some(o) => Next::OrgError(403, "notMemberOfOrganization", vec![o.name]),
                    None => Next::OrgError(403, "notMemberOfAnyOrganization", Vec::new()),
                })
            }
            org::Outcome::IdentityFirst(page) => {
                let errors = page
                    .error
                    .iter()
                    .map(|(field, message)| FormMessage {
                        field: (field != "global").then(|| field.clone()),
                        message: message.clone(),
                        parameters: Vec::new(),
                    })
                    .collect();
                self.org_page = Some(page);
                Some(Next::Challenge(e.id.clone(), errors))
            }
            org::Outcome::Redirect { alias, login_hint } => {
                event.rollback();
                self.tab.execution = Some(e.id.clone());
                Some(Next::Redirect(browser::broker_location(
                    self.request,
                    self.realm,
                    &mut self.tab,
                    &alias,
                    login_hint.as_deref(),
                )))
            }
            org::Outcome::SelectOrganization {
                organizations,
                username,
            } => {
                self.org_select = Some((organizations, username));
                Some(Next::Challenge(e.id.clone(), Vec::new()))
            }
        })
    }

    /// A brokered authenticator ([`crate::oidc::first_broker_login::run_in`]) in this flow: its success is the
    /// execution's, and the user it created is the flow's.
    async fn brokered(
        &mut self,
        e: &Execution,
        posted: bool,
        event: &mut EventBuilder,
    ) -> Result<Option<Next>, String> {
        use crate::oidc::first_broker_login::{Lent, Other, run_in};
        let (completed, attempted) = (self.completed(), self.attempted());
        let lent = Lent {
            request: self.request,
            realm: self.realm,
            client: self.client,
            root_id: self.root.id.clone(),
            tab: &mut self.tab,
            state: &mut self.state,
            configs: &self.configs,
            flow: &self.reset_flow,
            event,
            no_auth_method: self.no_auth_method.clone(),
            path: PATH,
            replace_history: posted || self.replace_history || self.action,
            completed,
            attempted,
        };
        let outcome = match Box::pin(run_in(lent, e, posted)).await {
            Ok(outcome) => outcome,
            // `handleBrowserException` of an `AuthenticationFlowException`: the 400 page by the exception's kind.
            Err(m) if m.starts_with("AuthenticationFlowException: ") => {
                return Ok(Some(lent_flow_exception(
                    &m["AuthenticationFlowException: ".len()..],
                )));
            }
            Err(m) => return Err(m),
        };
        let user =
            crate::stack::debug_boxed(|| authenticated_user(self.realm, &self.state)).await?;
        if user.is_some() {
            self.set_user(user);
        }
        Ok(match outcome {
            Other::Successful => {
                self.succeeded(&e.id);
                None
            }
            Other::Attempted => {
                self.mark_attempted(&e.id);
                Some(Next::Attempted)
            }
            Other::Page(id, response) => Some(Next::Page(id, response)),
            Other::Answer(response) => Some(Next::Answer(response)),
            Other::Reset => {
                // `AuthenticationProcessor.resetFlow`: the statuses and the user go, the flow starts over.
                self.state.remove_note(COMPLETED);
                self.state.remove_note(ORG_ATTEMPTED);
                self.set_user(None);
                self.tab.execution = None;
                let flow = self.reset_flow.clone();
                Some(crate::stack::debug_boxed(|| self.walk(&flow, event)).await?)
            }
        })
    }

    /// `setExecutionStatus(execution, SUCCESS)`.
    fn succeeded(&mut self, id: &str) {
        let mut done = self.completed();
        if !done.iter().any(|e| e == id) {
            done.push(id.to_owned());
        }
        self.state.set_note(COMPLETED, &done.join(","));
        // `SUCCESS` replaces `CHALLENGED`.
        browser::selection::unmark_challenged(&mut self.state, id);
    }

    /// `setAuthenticatedUser`: the flow's user from here on; another than the one it selected already is
    /// `USER_CONFLICT`.
    fn select_user(&mut self, user: User) -> Result<(), String> {
        if self.state.has_other_user(&user.id) {
            return Err(USER_CONFLICT_EXCEPTION.into());
        }
        self.set_user(Some(user));
        Ok(())
    }

    fn set_user(&mut self, user: Option<User>) {
        self.state.user_id = user.as_ref().map(|u| u.id.clone());
        self.user = user;
    }

    /// `processFlow`: the forwarded error of the previous request, the event's flow details, then
    /// `authenticationAction(execution)` for a form post or `authenticate()`.
    /// Boxed at the boundary (see [`Boxed`]): the future of the whole flow walk stays out of the frames of
    /// `reset_credentials`, `process` and `handle` above it.
    fn process_flow<'a>(
        self,
        action: Option<&'a str>,
        posted: Option<&'a Params>,
        event: &'a mut EventBuilder,
    ) -> Boxed<'a, Result<Response, String>>
    where
        Self: 'a,
    {
        Box::pin(self.process_flow_inner(action, posted, event))
    }

    async fn process_flow_inner(
        mut self,
        action: Option<&str>,
        posted: Option<&Params>,
        event: &mut EventBuilder,
    ) -> Result<Response, String> {
        boxed(|| self.prepare()).await?;
        let forwarded = self
            .state
            .note(session_checks::FORWARDED_ERROR_MESSAGE)
            .map(str::to_owned);
        if forwarded.is_some() {
            self.state
                .remove_note(session_checks::FORWARDED_ERROR_MESSAGE);
        }
        let flow = boxed(|| reset_flow(self.realm)).await?;
        self.reset_flow = flow.clone();
        // `authenticateOnly` / `authenticationAction`: the client, redirect URI, protocol and the `AUTH_TYPE` note.
        event
            .client(Some(&self.tab.client_id))
            .detail("redirect_uri", Some(&self.tab.redirect_uri));
        self.no_auth_method = Some(event.clone());
        event.detail(details::AUTH_METHOD, Some("openid-connect"));
        // A first broker login started with `resetFlow`, whose `clearAuthNotes` dropped `AUTH_TYPE`.
        if self.state.note(FORKED_FROM).is_none()
            && self.state.note(NO_AUTH_TYPE).is_none()
            && self
                .state
                .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
                .is_none()
        {
            event.detail("auth_type", Some("code"));
        }
        let next = if self.action {
            let current = self.tab.execution.clone();
            if action.is_none() || action != current.as_deref() {
                // "Current execution does not equal executed execution. Might be a page refresh"
                self.save();
                let headers = std::mem::take(&mut self.headers);
                let mut headers = headers;
                headers.cookies(self.cookies);
                return Ok(crate::stack::debug_boxed(|| {
                    session_checks::page_expired(
                        self.request,
                        self.realm,
                        self.client,
                        &self.root.id,
                        &self.tab,
                        headers,
                        true,
                    )
                })
                .await);
            }
            let id = action.unwrap_or_default().to_owned();
            let Some(e) = execution(&flow, &id) else {
                return Err(format!(
                    "the execution {id} is not in the reset credentials flow"
                ));
            };
            let empty = Params(Vec::new());
            let posted = posted.unwrap_or(&empty);
            // `DefaultAuthenticationFlow.processAction`: the try another way link and a selected authenticator come
            // before the authenticator's own action.
            if posted.first("tryAnotherWay").is_some() {
                self.state
                    .set_note(browser::selection::SELECTOR_SCREEN, &id);
                return boxed(|| self.challenge(&id, Vec::new())).await;
            }
            if let Some(chosen) = posted.first("authenticationExecution") {
                self.state.remove_note(browser::selection::SELECTOR_SCREEN);
                let offered = self.selections(&flow).into_iter().any(|o| o.id == chosen);
                let Some(next) = execution(&flow, chosen).filter(|_| offered) else {
                    // "Requested authentication execution is not allowed": `handleBrowserException` answers
                    // `invalidUserMessage`.
                    event.error("invalid_user_credentials");
                    // The tab's next action code is generated on the way (the refresh of the page it shows
                    // replaces its history entry: scenario `reset_credentials_try_another_way`).
                    self.tab
                        .active_code
                        .get_or_insert_with(auth_session::new_code);
                    self.save();
                    let history = self.action_url(None);
                    let mut headers = std::mem::take(&mut self.headers);
                    headers.cookies(self.cookies);
                    return Ok(crate::stack::debug_boxed(|| {
                        browser::tab_error_page_with(
                            self.request,
                            self.realm,
                            self.client,
                            &self.root.id,
                            &self.tab,
                            headers,
                            true,
                            400,
                            "invalidUserMessage",
                            &[],
                            true,
                            Some(&history),
                        )
                    })
                    .await);
                };
                let ran = match boxed(|| self.leaf(next, event)).await {
                    Err(e) if e == USER_CONFLICT_EXCEPTION => Some(Next::Failed),
                    other => other?,
                };
                let next = match ran {
                    Some(next) if !matches!(next, Next::Attempted) => next,
                    _ => {
                        self.tab.execution = None;
                        boxed(|| self.walk(&flow, event)).await?
                    }
                };
                return boxed(|| self.finish(next, forwarded, event)).await;
            }
            // `OrganizationAuthenticator.action`: its outcome is the walk's next step (an attempt is processed).
            if e.authenticator.as_deref() == Some(ORGANIZATION) {
                let next = match boxed(|| self.organization(e, Some(posted), event)).await? {
                    None => {
                        self.succeeded(&id);
                        self.tab.execution = None;
                        boxed(|| self.walk(&flow, event)).await?
                    }
                    Some(Next::Attempted) => {
                        self.tab.execution = None;
                        boxed(|| self.walk(&flow, event)).await?
                    }
                    Some(next) => next,
                };
                return boxed(|| self.finish(next, forwarded, event)).await;
            }
            if e.authenticator
                .as_deref()
                .is_some_and(crate::oidc::first_broker_login::lends)
                && self
                    .state
                    .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
                    .is_some()
            {
                let next = match boxed(|| self.brokered(e, true, event)).await? {
                    None => {
                        self.tab.execution = None;
                        boxed(|| self.walk(&flow, event)).await?
                    }
                    Some(next) => next,
                };
                return boxed(|| self.finish(next, forwarded, event)).await;
            }
            if super::script_authenticator::is_deployed(
                e.authenticator.as_deref().unwrap_or_default(),
            ) {
                use super::script_authenticator::Ran;
                let user = self.user.clone();
                let ran = crate::stack::debug_boxed(|| {
                    super::script_authenticator::invoke(
                        "action",
                        e,
                        self.request,
                        self.realm,
                        self.client,
                        &self.tab,
                        user.as_ref(),
                        posted,
                    )
                })
                .await;
                let next = match ran {
                    Ran::Success => {
                        self.succeeded(&id);
                        self.tab.execution = None;
                        boxed(|| self.walk(&flow, event)).await?
                    }
                    Ran::Attempted => Next::Failed,
                    Ran::Stop(stop) => Next::Script(id.clone(), stop),
                };
                return boxed(|| self.finish(next, forwarded, event)).await;
            }
            let action = match boxed(|| self.action_of(e, posted, event)).await {
                // `handleBrowserException` of `AuthenticationFlowException(UNKNOWN_USER)`.
                Err(m) if m == UNKNOWN_USER_EXCEPTION => {
                    self.tab.execution = None;
                    return boxed(|| self.finish(Next::Failed, forwarded, event)).await;
                }
                // `context.failure(INVALID_USER)`.
                Err(m) if m == INVALID_USER_EXCEPTION => {
                    let next = lent_flow_exception("INVALID_USER");
                    return boxed(|| self.finish(next, forwarded, event)).await;
                }
                // `setAutheticatedUser` throws inside the authenticator's action: the execution stays the tab's.
                Err(m) if m == USER_CONFLICT_EXCEPTION => {
                    return boxed(|| self.finish(Next::Failed, forwarded, event)).await;
                }
                Err(m) if m == FORK_EMAIL_SENT => {
                    return boxed(|| self.finish(Next::Fork(EMAIL_SENT), forwarded, event)).await;
                }
                Err(m) if m == THROWN => {
                    let exception = self.thrown.take().unwrap_or_default();
                    return boxed(|| self.finish(Next::Thrown(exception), forwarded, event)).await;
                }
                other => other?,
            };
            match action {
                Some(errors) => Next::Challenge(id, errors),
                None => {
                    self.succeeded(&id);
                    // The credential the form validated (`conditional-credential` reads the used ones).
                    let used = match e.authenticator.as_deref() {
                        Some(PASSWORD_FORM) => Some("password"),
                        Some(OTP_FORM | CONDITIONAL_OTP_FORM) => Some("otp"),
                        Some(RECOVERY_CODES) => Some("recovery-authn-codes"),
                        _ => None,
                    };
                    if let Some(used) = used {
                        let mut all = self.used_credentials();
                        all.retain(|u| u != "none" && u != used);
                        all.push(used.to_owned());
                        self.state.set_note(USED_CREDENTIALS, &all.join(","));
                    }
                    // `continueAuthenticationAfterSuccessfulAction`.
                    self.tab.execution = None;
                    boxed(|| self.walk(&flow, event)).await?
                }
            }
        } else {
            boxed(|| self.walk(&flow, event)).await?
        };
        boxed(|| self.finish(next, forwarded, event)).await
    }

    /// The response of where the flow stopped.
    fn finish<'a>(
        self,
        next: Next,
        forwarded: Option<String>,
        event: &'a mut EventBuilder,
    ) -> Boxed<'a, Result<Response, String>>
    where
        Self: 'a,
    {
        Box::pin(self.finish_inner(next, forwarded, event))
    }

    async fn finish_inner(
        mut self,
        next: Next,
        forwarded: Option<String>,
        event: &mut EventBuilder,
    ) -> Result<Response, String> {
        match next {
            Next::Challenge(id, mut errors) => {
                if let Some(f) = forwarded {
                    errors.insert(0, FormMessage::new(&f));
                }
                crate::stack::debug_boxed(|| self.challenge(&id, errors)).await
            }
            Next::Fork(message) => {
                crate::stack::debug_boxed(|| self.fork(message.to_owned(), None, event)).await
            }
            Next::Script(id, stop) => {
                crate::stack::debug_boxed(|| self.script_stop(&id, stop, event)).await
            }
            Next::Denied => {
                crate::stack::debug_boxed(|| self.error_page(401, "access-denied", false)).await
            }
            // `handleBrowserException`: the generic answer, `INVALID_USER_CREDENTIALS`.
            Next::Failed | Next::Attempted => {
                event.error("invalid_user_credentials");
                crate::stack::debug_boxed(|| self.error_page(400, "invalidUserMessage", false))
                    .await
            }
            Next::FlowError {
                event: error,
                message,
            } => {
                event.error(error);
                crate::stack::debug_boxed(|| self.error_page(400, message, false)).await
            }
            Next::SetupRequired => {
                event.error("invalid_user_credentials");
                crate::stack::debug_boxed(|| self.error_page(400, "credentialSetupRequired", false))
                    .await
            }
            Next::Negotiate => {
                crate::stack::debug_boxed(|| self.error_page(401, "kerberosNotSetUp", true)).await
            }
            Next::SessionLimit(message, denials) => {
                // One `context.getEvent().error(...)` per `handleLimitExceeded` denial (2 for a realm limit, 1 for a
                // client limit), as in the browser flow; the flow's failure adds none (recorded from 26.5.3).
                for _ in 0..denials {
                    event.error("generic_authentication_error");
                }
                crate::stack::debug_boxed(|| self.error_page(403, &message, false)).await
            }
            Next::Redirect(location) => {
                event.rollback();
                self.save();
                let mut headers = std::mem::take(&mut self.headers);
                headers.cookies(self.cookies);
                Ok(headers.redirect_with(self.realm, 303, &location, self.action))
            }
            Next::BasicFailure => {
                self.save();
                let mut headers = std::mem::take(&mut self.headers);
                headers.cookies(self.cookies);
                let mut response = headers.redirect_with(self.realm, 401, "", self.request);
                response.headers.retain(|(k, _)| *k != "Location");
                let at = response
                    .headers
                    .iter()
                    .position(|(k, _)| {
                        *k > "WWW-Authenticate" && k.starts_with(|c: char| c.is_ascii_uppercase())
                    })
                    .unwrap_or(response.headers.len());
                response.headers.insert(
                    at,
                    (
                        "WWW-Authenticate",
                        format!("Basic realm=\"{}\"", self.realm.name),
                    ),
                );
                Ok(response)
            }
            Next::OrgError(status, message, parameters) => {
                crate::stack::debug_boxed(|| {
                    self.error_page_with(status, message, &parameters, false)
                })
                .await
            }
            Next::UnknownAuthenticator => {
                crate::stack::debug_boxed(|| {
                    self.error_page(400, "unexpectedErrorHandlingRequestMessage", false)
                })
                .await
            }
            Next::Thrown(exception) => {
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Warn,
                    category: "org.keycloak.services",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "executor-thread-1",
                    thread_id: 0,
                    message: &format!("KC-SERVICES0013: Failed authentication: {exception}"),
                });
                event.error("invalid_user_credentials");
                crate::stack::debug_boxed(|| {
                    self.error_page(400, "unexpectedErrorHandlingRequestMessage", false)
                })
                .await
            }
            Next::DirectGrantFailure => {
                event.error("invalid_user_credentials");
                self.direct_grant_failure()
            }
            Next::Page(id, response) => {
                // A challenge sends no event in a reset credentials flow.
                self.tab.execution = Some(id);
                self.save();
                let mut response = response;
                // The cookies follow the `Cache-Control` the page starts with.
                let mut cookies = Headers::default();
                cookies.cookies(self.cookies);
                let at = usize::from(
                    response
                        .headers
                        .first()
                        .is_some_and(|(k, _)| *k == "Cache-Control"),
                );
                for (i, (k, v)) in cookies.0.into_iter().enumerate() {
                    response.headers.insert(at + i, (k, v));
                }
                Ok(response)
            }
            Next::Answer(response) => Ok(response),
            Next::Complete => crate::stack::debug_boxed(|| self.complete(event)).await,
        }
    }

    /// The options of the try another way link of the tab's current execution ([`resolve`] over this run).
    fn selections<'f>(&self, flow: &'f [Execution]) -> Vec<&'f Execution> {
        match self.tab.execution.as_deref() {
            Some(id) => resolve(flow, &ResetWalk(self), id),
            None => Vec::new(),
        }
    }

    /// `DefaultAuthenticationFlow.processFlow` from the top: the executions not yet successful, in order.
    async fn walk(&mut self, flow: &[Execution], event: &mut EventBuilder) -> Result<Next, String> {
        crate::stack::debug_boxed(|| self.prepare()).await?;
        let level = match crate::stack::debug_boxed(|| self.level(flow, event)).await {
            Err(e) if e == RUNTIME_EXCEPTION => return Ok(Next::UnknownAuthenticator),
            Err(e) if e == USER_CONFLICT_EXCEPTION => return Ok(Next::Failed),
            other => other?,
        };
        Ok(match level {
            Level::Stop(next) => next,
            // `authenticateOnly`: a flow that set no user is `UNKNOWN_USER`.
            Level::Done(true) if self.user.is_none() => Next::Failed,
            Level::Done(true) => Next::Complete,
            Level::Done(false) => Next::Failed,
        })
    }

    /// `processFlow` of one level (a flow or sub-flow, at any depth): the `REQUIRED` and `CONDITIONAL` executions
    /// all have to succeed (a conditional sub-flow whose conditions do not match is left out); without them the first
    /// `ALTERNATIVE` that succeeds is enough; alternatives beside required executions are ignored
    /// (`fillListsOfExecutions`).
    fn level<'s, 'f>(
        &'s mut self,
        executions: &'f [Execution],
        event: &'s mut EventBuilder,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Level, String>> + Send + 's>>
    where
        'f: 's,
    {
        Box::pin(async move {
            // `fillListsOfExecutions` asks every enabled authenticator's factory (`isConditionalAuthenticator`): one
            // the server has not fails the level before anything runs.
            if executions.iter().any(|e| {
                e.requirement != DISABLED
                    && e.children.is_empty()
                    && e.authenticator
                        .as_deref()
                        .is_some_and(|a| !known_authenticator(a) && !is_handled(a))
            }) {
                return Ok(Level::Stop(Next::UnknownAuthenticator));
            }
            let listed: Vec<&Execution> = executions
                .iter()
                .filter(|e| e.requirement != DISABLED)
                .filter(|e| {
                    !e.authenticator
                        .as_deref()
                        .is_some_and(|a| a.starts_with("conditional-"))
                })
                .collect();
            let required: Vec<&Execution> = listed
                .iter()
                .copied()
                .filter(|e| e.requirement == REQUIRED || e.requirement == CONDITIONAL)
                .collect();
            if !required.is_empty() {
                let mut successful = true;
                let mut ran = false;
                for e in required {
                    let is_flow = e.authenticator.is_none() || !e.children.is_empty();
                    // "If the flow has been processed before it will not be removed to consider its status."
                    if e.requirement == CONDITIONAL && is_flow && !self.completed().contains(&e.id)
                    {
                        crate::stack::debug_boxed(|| self.load_group_roles()).await?;
                    }
                    if e.requirement == CONDITIONAL
                        && is_flow
                        && !self.completed().contains(&e.id)
                        && !self.subflow_applies(e)?
                    {
                        continue;
                    }
                    ran = true;
                    match crate::stack::debug_boxed(|| self.single(e, is_flow, event)).await? {
                        Level::Stop(next) => return Ok(Level::Stop(next)),
                        Level::Done(ok) => successful &= ok,
                    }
                    if !successful {
                        break;
                    }
                }
                // Every required execution a disabled conditional sub-flow: nothing succeeded (the alternatives beside
                // them are ignored, `fillListsOfExecutions`).
                return Ok(Level::Done(successful && ran));
            }
            let alternatives: Vec<&Execution> = listed
                .into_iter()
                .filter(|e| e.requirement == ALTERNATIVE)
                .collect();
            // An alternative that succeeded already ends the level (a return after an action).
            if alternatives
                .iter()
                .any(|e| self.completed().contains(&e.id))
            {
                return Ok(Level::Done(true));
            }
            for e in alternatives {
                let is_flow = e.authenticator.is_none() || !e.children.is_empty();
                let mut e = e;
                if !is_flow {
                    // `processSingleFlowExecutionModel` (`calledFromFlow`): the first option of the selection list
                    // that is no flow and not processed replaces the execution; none left moves to the next one.
                    let flow = crate::stack::debug_boxed(|| reset_flow(self.realm)).await?;
                    let options = resolve(&flow, &ResetWalk(self), &e.id);
                    if !options.is_empty() {
                        let first = options.into_iter().find(|o| {
                            o.authenticator.is_some()
                                && !self.completed().contains(&o.id)
                                && !self.attempted().contains(&o.id)
                        });
                        let Some(first) = first else { continue };
                        let Some(found) = executions.iter().find(|x| x.id == first.id) else {
                            continue;
                        };
                        e = found;
                    }
                }
                match crate::stack::debug_boxed(|| self.single(e, is_flow, event)).await? {
                    // An alternative's `CREDENTIAL_SETUP_REQUIRED` is consumed (`ATTEMPTED`, collected in the flow's
                    // exception list): the next alternative runs.
                    Level::Stop(Next::SetupRequired) => {}
                    Level::Stop(next) => return Ok(Level::Stop(next)),
                    Level::Done(true) => return Ok(Level::Done(true)),
                    Level::Done(false) => {}
                }
            }
            Ok(Level::Done(false))
        })
    }

    /// `processSingleFlowExecutionModel`: a processed execution is left, a sub-flow is walked (its success is its
    /// status), an authenticator runs.
    async fn single(
        &mut self,
        e: &Execution,
        is_flow: bool,
        event: &mut EventBuilder,
    ) -> Result<Level, String> {
        if self.completed().contains(&e.id) {
            return Ok(Level::Done(true));
        }
        // `isProcessed`: an attempted execution is not run again.
        if self.attempted().contains(&e.id) {
            return Ok(Level::Done(false));
        }
        if is_flow {
            return Ok(
                match crate::stack::debug_boxed(|| self.level(&e.children, event)).await? {
                    Level::Stop(next) => Level::Stop(next),
                    Level::Done(true) => {
                        self.succeeded(&e.id);
                        Level::Done(true)
                    }
                    Level::Done(false) => Level::Done(false),
                },
            );
        }
        Ok(
            match crate::stack::debug_boxed(|| self.leaf(e, event)).await? {
                Some(Next::Attempted) => Level::Done(false),
                Some(next) => Level::Stop(next),
                None => Level::Done(true),
            },
        )
    }

    /// One authenticator of the flow: `Some` where it stops the flow (its form, the fork), `None` when it succeeded.
    /// An `AuthenticationFlowException(UNKNOWN_USER)` (an authenticator that requires a user, none set) is
    /// `handleBrowserException`'s answer: the 400 error page `invalidUserMessage`.
    async fn leaf(
        &mut self,
        e: &Execution,
        event: &mut EventBuilder,
    ) -> Result<Option<Next>, String> {
        // A brokered authenticator of a tab that holds the identity is lent out before the big match below: its own
        // frames are deep (a form page), and the request has to stay within the stack a real start gives.
        if e.authenticator
            .as_deref()
            .is_some_and(crate::oidc::first_broker_login::lends)
            && self
                .state
                .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
                .is_some()
        {
            return crate::stack::debug_boxed(|| self.brokered(e, false, event)).await;
        }
        match crate::stack::debug_boxed(|| self.leaf_unchecked(e, event)).await {
            Err(m) if m == UNKNOWN_USER_EXCEPTION => Ok(Some(Next::Failed)),
            // `sendChallenge`: the failing execution is the tab's current one (the page a later request expires to).
            Ok(Some(Next::DirectGrantFailure)) => {
                self.tab.execution = Some(e.id.clone());
                Ok(Some(Next::DirectGrantFailure))
            }
            other => other,
        }
    }

    fn leaf_unchecked<'a>(
        &'a mut self,
        e: &'a Execution,
        event: &'a mut EventBuilder,
    ) -> Boxed<'a, Result<Option<Next>, String>> {
        Box::pin(self.leaf_unchecked_inner(e, event))
    }

    async fn leaf_unchecked_inner(
        &mut self,
        e: &Execution,
        event: &mut EventBuilder,
    ) -> Result<Option<Next>, String> {
        let auth = e.authenticator.as_deref().unwrap_or_default();
        // `ScriptBasedAuthenticator.authenticate` of a deployed script: `user` is null before the flow
        // chose one.
        if super::script_authenticator::is_deployed(auth) {
            use super::script_authenticator::Ran;
            let user = self.user.clone();
            let params = Params(Vec::new());
            let ran = boxed(|| {
                super::script_authenticator::invoke(
                    "authenticate",
                    e,
                    self.request,
                    self.realm,
                    self.client,
                    &self.tab,
                    user.as_ref(),
                    &params,
                )
            })
            .await;
            return Ok(match ran {
                Ran::Success => {
                    self.succeeded(&e.id);
                    None
                }
                Ran::Attempted => {
                    self.mark_attempted(&e.id);
                    Some(Next::Attempted)
                }
                Ran::Stop(stop) => Some(Next::Script(e.id.clone(), stop)),
            });
        }
        if let Some(c) = credential_of(auth) {
            // `processSingleFlowExecutionModel`: `requiresUser` without a user is `UNKNOWN_USER`; an authenticator not
            // configured for the user is `SETUP_REQUIRED` (a required one that may set up) or
            // `CREDENTIAL_SETUP_REQUIRED`.
            let user = match &self.user {
                Some(u) => Some(u),
                None if c.requires_user => {
                    return Err(
                        "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER"
                            .into(),
                    );
                }
                None => None,
            };
            if let Some(user) = user
                && !user.credentials.iter().any(|x| x.kind == c.kind)
            {
                // `ConditionalOtpFormAuthenticator.setRequiredActions`: `CONFIGURE_TOTP` only where the realm's
                // conditional OTP configurations require an OTP for the user.
                if auth == CONDITIONAL_OTP_FORM
                    && crate::stack::debug_boxed(|| self.has_config(e)).await?
                    && e.requirement == REQUIRED
                {
                    if crate::stack::debug_boxed(|| self.conditional_otp_required(user)).await? {
                        self.state.add_required_action("CONFIGURE_TOTP");
                    }
                    self.succeeded(&e.id);
                    return Ok(None);
                }
                return match c.setup {
                    Some(action) if e.requirement == REQUIRED => {
                        self.state.add_required_action(action);
                        self.succeeded(&e.id);
                        Ok(None)
                    }
                    _ => Ok(Some(Next::SetupRequired)),
                };
            }
            if !matches!(
                auth,
                OTP_FORM
                    | CONDITIONAL_OTP_FORM
                    | PASSWORD_FORM
                    | DIRECT_GRANT_OTP
                    | RECOVERY_CODES
                    | WEBAUTHN
                    | WEBAUTHN_PASSWORDLESS
            ) {
                return Err(format!(
                    "the reset credentials authenticator {auth} of a user with its credential is not supported"
                ));
            }
            if auth == CONDITIONAL_OTP_FORM
                && let Some(user) = &self.user
                && let Some(config) = self.configs.get(&e.id).filter(|c| !c.is_empty())
                && !self.conditional_otp_decision(user, config)
            {
                self.succeeded(&e.id);
                return Ok(None);
            }
        }
        match auth {
            // `CookieAuthenticator.authenticate`: without an identity cookie, `attempted()`; with one the cookie's user
            // is set, then a re-authentication (`prompt=login`, `max_age`) or a step-up is `attempted()`, an
            // organization's scope `attempted()` too, else the SSO session is the login (`SSO_AUTH`, `success()`).
            COOKIE => {
                let flow = crate::stack::debug_boxed(|| reset_flow(self.realm)).await?;
                let cookie = boxed(|| {
                    crate::oidc::authorize::cookie_authenticate(
                        self.request,
                        self.realm,
                        &flow,
                        &self.root.id,
                        &self.tab,
                        &mut self.cookies,
                    )
                })
                .await?;
                let (user, sso) = match cookie {
                    crate::oidc::authorize::CookieAuth::None => {
                        return Ok(Some(Next::Attempted));
                    }
                    crate::oidc::authorize::CookieAuth::Reauthenticate { user, .. } => {
                        (user, false)
                    }
                    crate::oidc::authorize::CookieAuth::Sso(sso) => (sso.user, true),
                };
                let user_id = user.id.clone();
                // `Result.setUser`: another user already set is `USER_CONFLICT`.
                self.select_user(user)?;
                if !sso
                    || crate::stack::debug_boxed(|| {
                        crate::oidc::organization::is_organization_context(self.realm, &self.tab)
                    })
                    .await?
                {
                    return Ok(Some(Next::Attempted));
                }
                self.state.set_note(crate::oidc::acr::SSO_AUTH, &user_id);
                self.succeeded(&e.id);
            }
            // `IdentityProviderAuthenticator.authenticate`: no `kc_idp_hint` and no default provider: `attempted()`.
            IDP_REDIRECTOR => {
                // The request's `kc_idp_hint` is not read here (the tab of the reset page carries none): the
                // execution's `defaultProvider` only.
                let location = boxed(|| {
                    browser::idp_redirect_location(self.request, self.realm, &mut self.tab, e, None)
                })
                .await?;
                return Ok(Some(match location {
                    Some(location) => {
                        self.tab.execution = Some(e.id.clone());
                        Next::Redirect(location)
                    }
                    None => Next::Attempted,
                }));
            }
            HTTP_BASIC => {
                if let Some(next) = boxed(|| self.http_basic(event)).await? {
                    return Ok(Some(next));
                }
                self.succeeded(&e.id);
            }
            X509_USERNAME => return Ok(Some(Next::Attempted)),
            SESSION_LIMITS => {
                if !crate::stack::debug_boxed(|| self.has_config(e)).await? {
                    return Ok(Some(Next::Attempted));
                }
                if let Some(next) = boxed(|| self.session_limits(e, event)).await? {
                    self.tab.execution = Some(e.id.clone());
                    return Ok(Some(next));
                }
                self.succeeded(&e.id);
            }
            // `OrganizationAuthenticator` of a realm without organizations, the `AbstractIdpAuthenticator`s without a
            // brokered identity: `attempted()`.
            ORGANIZATION => return boxed(|| self.organization(e, None, event)).await,
            a if (IDP_BROKER.contains(&a) || a == IDP_DETECT_EXISTING)
                && self
                    .state
                    .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
                    .is_none() =>
            {
                return Ok(Some(Next::Attempted));
            }
            IDP_ADD_ORGANIZATION_MEMBER
                if self
                    .state
                    .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
                    .is_none() =>
            {
                self.succeeded(&e.id);
            }
            // `SpnegoAuthenticator.authenticate`: no Kerberos federation: the 401 `Negotiate` page.
            SPNEGO if self.request.header("authorization").is_none() => {
                self.tab.execution = Some(e.id.clone());
                return Ok(Some(Next::Negotiate));
            }
            // With an `Authorization` header and no Kerberos federation the authenticator is attempted.
            SPNEGO => return Ok(Some(Next::Attempted)),
            // `UsernameForm.authenticate` with the user already set: the form is skipped.
            USERNAME_FORM if self.user.is_some() => self.succeeded(&e.id),
            // `UsernameForm.authenticate` and `UsernamePasswordForm.authenticate`: the form. A user set before the
            // password form is only asked for the password.
            USERNAME_FORM | USERNAME_PASSWORD_FORM => {
                if auth == USERNAME_PASSWORD_FORM && self.user.is_some() {
                    self.state.set_note(USER_SET_BEFORE, "true");
                }
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // `ValidateUsername.authenticate`: the posted `username` is looked up; without it, or for an unknown or
            // disabled user, `errorResponse(401, "invalid_grant", ...)`.
            DIRECT_GRANT_USERNAME => {
                let Some(username) = self.form_data.get("username").cloned() else {
                    return Ok(Some(Next::DirectGrantFailure));
                };
                let mut user =
                    boxed(|| crate::users::by_username(&self.realm.id, username.trim())).await?;
                if user.is_none()
                    && self.realm.column_bool("login_with_email_allowed")
                    && username.contains('@')
                {
                    user = boxed(|| crate::users::by_email(&self.realm.id, username.trim()))
                        .await?
                        .map_err(|()| {
                            format!(
                                "org.keycloak.models.ModelDuplicateException: Multiple users are using the email {username}"
                            )
                        })?;
                }
                match user.filter(|u| u.enabled) {
                    Some(u) => {
                        self.tab.attempted_username = Some(username);
                        self.select_user(u)?;
                        self.succeeded(&e.id);
                    }
                    None => return Ok(Some(Next::DirectGrantFailure)),
                }
            }
            // `ValidatePassword`: `requiresUser`; the posted `password` (`retrievePassword`) is checked with
            // `isValid`, without the brute force check; a wrong or missing one is `errorResponse(401, "invalid_grant")`
            // and a counted failure.
            DIRECT_GRANT_PASSWORD => {
                let Some(user) = self.user.clone() else {
                    return Err(
                        "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER"
                            .into(),
                    );
                };
                let valid = match self.form_data.get("password").cloned() {
                    None => false,
                    Some(pass) => {
                        let (valid, rehash) = boxed(|| {
                            crate::oidc::password::validate_password(self.realm, &user, Some(&pass))
                        })
                        .await?;
                        if valid && let Some(w) = rehash {
                            store::backend().execute(&[w]).await?;
                        }
                        valid
                    }
                };
                if !valid {
                    event.user(Some(&user.id));
                    event.error("invalid_user_credentials");
                    boxed(|| {
                        crate::admin::attack_detection::failed_login_after(
                            self.realm,
                            self.request,
                            &user.id,
                            event,
                        )
                    })
                    .await?;
                    return Ok(Some(Next::DirectGrantFailure));
                }
                required_actions::set_password_validated(&self.root.id, &self.tab.tab_id);
                self.succeeded(&e.id);
            }
            // `ValidateOTP.authenticate` (the user holds an OTP credential, `credential_of` above): the posted `otp`
            // (else `totp`) is checked against the user's default OTP credential; a missing or wrong one is
            // `errorResponse(401, "invalid_grant")` and a counted failure.
            DIRECT_GRANT_OTP => {
                let Some(user) = self.user.clone() else {
                    return Err(UNKNOWN_USER_EXCEPTION.into());
                };
                let valid = match (
                    self.form_data.get("otp").or(self.form_data.get("totp")),
                    user.otp(),
                ) {
                    (Some(otp), Some(credential)) => {
                        boxed(|| super::otp_form::is_valid(self.realm, &user, &credential.id, otp))
                            .await?
                    }
                    _ => false,
                };
                if !valid {
                    event.user(Some(&user.id));
                    event.error("invalid_user_credentials");
                    boxed(|| {
                        crate::admin::attack_detection::failed_login_after(
                            self.realm,
                            self.request,
                            &user.id,
                            event,
                        )
                    })
                    .await?;
                    return Ok(Some(Next::DirectGrantFailure));
                }
                self.succeeded(&e.id);
            }
            CHOOSE_USER => {
                if !boxed(|| self.choose_user(event)).await? {
                    return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
                }
                self.succeeded(&e.id);
            }
            SEND_EMAIL => match boxed(|| self.send_email(e, event)).await? {
                Some(message) => return Ok(Some(Next::Fork(message))),
                None => self.succeeded(&e.id),
            },
            RESET_PASSWORD => {
                let Some(user) = &self.user else {
                    return Err(
                        "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER"
                            .into(),
                    );
                };
                // `ResetPassword.authenticate`.
                if e.requirement == REQUIRED
                    || (e.requirement == CONDITIONAL && user.password().is_some())
                {
                    self.state.add_required_action("UPDATE_PASSWORD");
                }
                self.succeeded(&e.id);
            }
            RESET_OTP => {
                if boxed(|| self.reset_otp(e)).await? {
                    return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
                }
                self.succeeded(&e.id);
            }
            ALLOW_ACCESS => self.succeeded(&e.id),
            DENY_ACCESS => {
                // `DenyAccessAuthenticator.authenticate`: `ACCESS_DENIED`, answered by `handleBrowserException`.
                event.error("access_denied");
                self.tab.execution = Some(e.id.clone());
                return Ok(Some(Next::Denied));
            }
            // `PasswordForm.authenticate`: `createLoginPassword`; the form needs the user (`requiresUser`).
            PASSWORD_FORM => {
                if self.user.is_none() {
                    return Err(
                        "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER"
                            .into(),
                    );
                }
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // `WebAuthnAuthenticator.authenticate`: the user holds a passkey credential (`credential_of` above).
            WEBAUTHN | WEBAUTHN_PASSWORDLESS => {
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // `RecoveryAuthnCodesFormAuthenticator.authenticate`: the user holds recovery codes (`credential_of` above).
            RECOVERY_CODES => {
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // The user is configured for OTP here (`credential_of` above).
            OTP_FORM | CONDITIONAL_OTP_FORM => {
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // `ClickThroughAuthenticator.authenticate` challenges with its terms form.
            CLICK_THROUGH if crate::providers::click_through::is(Some(CLICK_THROUGH)) => {
                return Ok(Some(Next::Challenge(e.id.clone(), Vec::new())));
            }
            // The test providers' `PassThroughAuthenticator`: `setUser` of the user its static username
            // names, then `success`; an unknown user (`UNKNOWN_USER`) or another than the flow's (`USER_CONFLICT`) is
            // `handleBrowserException`'s generic answer.
            browser::PASSTHROUGH if crate::oidc::password::test_providers_deployed() => {
                let current = self.user.as_ref().map(|u| u.id.clone());
                let found = match boxed(|| {
                    browser::pass_through_user(self.realm, current.as_deref())
                })
                .await
                {
                    Ok(found) => found,
                    // `findUserByNameOrEmail` throws `ModelDuplicateException`: `handleBrowserException`.
                    Err(crate::users::UserError::Duplicate(d)) => {
                        crate::ldap::log_model_duplicate(&d);
                        return Ok(Some(Next::Thrown(d.to_string())));
                    }
                    Err(crate::users::UserError::Failed(e)) => return Err(e),
                };
                let Some(user) = found else {
                    return Ok(Some(Next::Failed));
                };
                self.select_user(user)?;
                self.succeeded(&e.id);
            }
            // The test providers' `ErrorEventAuthenticator`: an error event of the fake user at once, then `success`.
            a if browser::is_fire_error_event(Some(a)) => {
                use browser::{FIRE_ERROR_EVENT_ERROR, FIRE_ERROR_EVENT_USER};
                event.user(Some(FIRE_ERROR_EVENT_USER));
                event.error(FIRE_ERROR_EVENT_ERROR);
                self.succeeded(&e.id);
            }
            other => {
                return Err(format!(
                    "the reset credentials authenticator {other} is not supported"
                ));
            }
        }
        Ok(None)
    }

    /// `UserSessionLimitsAuthenticator.authenticate` for a user (without one it succeeds); the authenticator itself is
    /// [`session_limits`], shared with the browser and direct grant flows.
    async fn session_limits(
        &mut self,
        e: &Execution,
        event: &mut EventBuilder,
    ) -> Result<Option<Next>, String> {
        let Some(user) = self.user.clone() else {
            return Ok(None);
        };
        let config = self.configs.get(&e.id).cloned().unwrap_or_default();
        // `authenticateIdentityCookie`: an SSO session makes the user session (and, when it holds a session of this
        // client, the client session) an existing one.
        let sso = crate::stack::debug_boxed(|| {
            identity::authenticate(self.request, self.realm, &mut self.cookies)
        })
        .await?;
        let (outcome, denials) = crate::stack::debug_boxed(|| {
            session_limits::authenticate_counted(
                self.request,
                self.realm,
                &self.client.id,
                &user.id,
                &config,
                sso.as_ref().map(|sso| sso.session.id.as_str()),
                event,
            )
        })
        .await?;
        Ok(match outcome {
            session_limits::Outcome::Passed => None,
            session_limits::Outcome::Denied(message) => Some(Next::SessionLimit(message, denials)),
        })
    }

    /// `UserModel.hasRole`: a role the user or its groups map, composites included.
    fn has_role_id(&self, user: &User, role: &str) -> bool {
        let mut has: Vec<&str> = Vec::new();
        let mut stack: Vec<&str> = user
            .role_ids
            .iter()
            .chain(&self.group_roles.1)
            .map(String::as_str)
            .collect();
        while let Some(id) = stack.pop() {
            if has.contains(&id) {
                continue;
            }
            has.push(id);
            if let Some(r) = self.realm.roles.get(id) {
                stack.extend(r.composites.iter().map(String::as_str));
            }
        }
        has.contains(&role)
    }

    /// `ConditionalOtpFormAuthenticator.authenticate` over the execution's configuration: true shows the OTP form.
    fn conditional_otp_decision(&self, user: &User, config: &HashMap<String, String>) -> bool {
        conditional_otp::show(self.conditional_otp_votes(user, config), config)
    }

    /// `ConditionalOtpFormAuthenticator.isOTPRequired`: whether any conditional OTP configuration of the realm
    /// requires an OTP for the user (the setup action of a user without one).
    async fn conditional_otp_required(&self, user: &User) -> Result<bool, String> {
        let configs = crate::stack::debug_boxed(|| browser::execution_configs(self.realm)).await?;
        Ok(conditional_otp::required(configs.values(), |config| {
            self.conditional_otp_votes(user, config)
        }))
    }

    /// [`conditional_otp::votes`] with this request's headers and `getRoleFromString` over the realm.
    fn conditional_otp_votes(
        &self,
        user: &User,
        config: &HashMap<String, String>,
    ) -> [Option<bool>; 3] {
        let has_role = |r: &str| {
            role_id_from_string(self.realm, r).is_some_and(|id| self.has_role_id(user, &id))
        };
        conditional_otp::votes(user, has_role, &self.request.headers, config)
    }

    /// `HttpBasicAuthenticator.authenticate`: `attempted()`, then the `Authorization: Basic` credentials decide: a valid
    /// password of an enabled user succeeds with the user set, a wrong one or a disabled user fails with the 401
    /// challenge. A header with no `Basic ` value is a `RuntimeException` (the credentials are null).
    async fn http_basic(&mut self, event: &mut EventBuilder) -> Result<Option<Next>, String> {
        use base64::Engine;
        let Some(header) = self.request.header("authorization") else {
            return Ok(Some(Next::Attempted));
        };
        let mut credentials = None;
        for h in std::iter::once(header) {
            if h.starts_with("Basic ") {
                let parts: Vec<&str> = h.split_whitespace().collect();
                if parts.len() != 2 {
                    return Ok(Some(Next::Attempted));
                }
                credentials = Some(parts[1].to_owned());
            }
        }
        let Some(credentials) = credentials else {
            return Err(RUNTIME_EXCEPTION.into());
        };
        // `Base64.getMimeDecoder()`: characters outside the alphabet are skipped.
        let clean: String = credentials
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "+/".contains(*c))
            .collect();
        let padded = credentials.chars().filter(|c| *c == '=').count();
        let Ok(raw) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean) else {
            return Err(RUNTIME_EXCEPTION.into());
        };
        if padded > 2 {
            return Err(RUNTIME_EXCEPTION.into());
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (username, password) = match text.split_once(':') {
            Some((u, p)) => (u.to_owned(), Some(p.to_owned())),
            None => (text.clone(), None),
        };
        let user =
            crate::stack::debug_boxed(|| crate::users::by_username(&self.realm.id, &username))
                .await?;
        event.detail("username", Some(&username));
        self.tab.attempted_username = Some(username);
        let Some(user) = user else {
            return Ok(Some(Next::Attempted));
        };
        // `usernameAndPassword[1]` of a header without a colon is an `ArrayIndexOutOfBoundsException`.
        let Some(password) = password else {
            return Err(RUNTIME_EXCEPTION.into());
        };
        let (valid, rehash) = crate::stack::debug_boxed(|| {
            crate::oidc::password::validate_password(self.realm, &user, Some(&password))
        })
        .await?;
        if !valid {
            event.user(Some(&user.id));
            event.error("invalid_user_credentials");
            return Ok(Some(Next::BasicFailure));
        }
        if let Some(w) = rehash {
            store::backend().execute(&[w]).await?;
        }
        if let Some(message) = self.brute_force_message(&user, event) {
            let _ = message;
            return Ok(Some(Next::BasicFailure));
        }
        if !user.enabled {
            event.user(Some(&user.id));
            event.error("user_disabled");
            return Ok(Some(Next::BasicFailure));
        }
        self.select_user(user)?;
        Ok(None)
    }

    /// `isConditionalSubflowDisabled` negated: a `CONDITIONAL` sub-flow runs when it holds an enabled condition and
    /// every one matches (`conditionalNotMatched`); one without a condition is disabled. A condition (or the
    /// authenticator a `conditional-user-configured` asks about) this walk cannot evaluate is an error.
    fn subflow_applies(&self, flow: &Execution) -> Result<bool, String> {
        // A `REQUIRED` or `ALTERNATIVE` sub-flow always runs: its conditions are not evaluated.
        if flow.requirement != CONDITIONAL {
            return Ok(true);
        }
        let enabled: Vec<&Execution> = flow
            .children
            .iter()
            .filter(|e| e.requirement != DISABLED)
            .collect();
        let conditions: Vec<&Execution> = enabled
            .iter()
            .copied()
            .filter(|e| {
                e.authenticator
                    .as_deref()
                    .is_some_and(|a| a.starts_with("conditional-"))
            })
            .collect();
        if conditions.is_empty() {
            return Ok(false);
        }
        for c in conditions {
            if !self.condition_matches(c, &enabled)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `ConditionalAuthenticator.matchCondition` of the ported conditions.
    fn condition_matches(&self, c: &Execution, siblings: &[&Execution]) -> Result<bool, String> {
        let auth = c.authenticator.as_deref().unwrap_or_default();
        let config = self.configs.get(&c.id).filter(|c| !c.is_empty());
        let flag = |name: &str| {
            config
                .and_then(|c| c.get(name))
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        };
        match auth {
            // `ConditionalUserConfiguredAuthenticator.matchCondition`: the flow's required authenticators all
            // configured for the user, else any of its alternatives, else true; without a user nothing matches.
            USER_CONFIGURED => {
                let others: Vec<&&Execution> = siblings
                    .iter()
                    .filter(|e| {
                        e.authenticator
                            .as_deref()
                            .is_some_and(|a| !a.starts_with("conditional-"))
                    })
                    .collect();
                let required: Vec<&&&Execution> = others
                    .iter()
                    .filter(|e| e.requirement == REQUIRED)
                    .collect();
                let alternatives: Vec<&&&Execution> = others
                    .iter()
                    .filter(|e| e.requirement == ALTERNATIVE)
                    .collect();
                let matched = if !required.is_empty() {
                    let mut all = true;
                    for e in required {
                        all &= self.configured_for(e)?;
                    }
                    all
                } else if !alternatives.is_empty() {
                    let mut any = false;
                    for e in alternatives {
                        any |= self.configured_for(e)?;
                    }
                    any
                } else {
                    true
                };
                Ok(matched && self.user.is_some())
            }
            // `ConditionalUserAttributeValue.matchCondition`.
            "conditional-user-attribute" => {
                let Some(config) = config else {
                    return Err(RUNTIME_EXCEPTION.into());
                };
                let Some(user) = &self.user else {
                    return Err(
                        "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER"
                            .into(),
                    );
                };
                let name = config
                    .get("attribute_name")
                    .map(String::as_str)
                    .unwrap_or_default();
                let expected = config
                    .get("attribute_expected_value")
                    .map(String::as_str)
                    .unwrap_or_default();
                let values: Vec<&str> = match name {
                    "username" => vec![user.username.as_str()],
                    "email" => user.email.as_deref().into_iter().collect(),
                    "firstName" => user.first_name.as_deref().into_iter().collect(),
                    "lastName" => user.last_name.as_deref().into_iter().collect(),
                    _ => user
                        .attributes
                        .iter()
                        .filter(|(k, _)| k == name)
                        .map(|(_, v)| v.as_str())
                        .collect(),
                };
                let regex = flag("regex")
                    .then(|| regex::Regex::new(&format!("^(?:{expected})$")))
                    .transpose()
                    .map_err(|e| format!("the reset credentials condition's regex: {e}"))?;
                let matches = |v: &str| match &regex {
                    Some(r) => r.is_match(v),
                    None => v == expected,
                };
                let mut result = values.iter().any(|v| matches(v));
                // `KeycloakModelUtils.resolveAttribute(user, name, true)`: the user's and every group's values.
                if !result && flag("include_group_attributes") {
                    result = user
                        .resolve_attribute(name, true)
                        .iter()
                        .flatten()
                        .any(|v| matches(v));
                }
                Ok(flag("not") != result)
            }
            // `ConditionalRoleAuthenticator.matchCondition`: the user has the role (`hasRole`: composites included).
            "conditional-user-role" => {
                let (Some(config), Some(user)) = (config, &self.user) else {
                    return Err(format!(
                        "the reset credentials condition {auth} without a configuration or a user is not supported"
                    ));
                };
                let has = match config
                    .get("condUserRole")
                    .and_then(|r| role_id_from_string(self.realm, r))
                {
                    Some(role) => self.has_role_id(user, &role),
                    None => return Ok(false),
                };
                Ok(flag("negate") != has)
            }
            // `ConditionalClientScopeAuthenticator.matchCondition`: the scope is among the client's requested scopes.
            "conditional-client-scope" => {
                let Some(name) = config.and_then(|c| c.get("client_scope")) else {
                    return Ok(false);
                };
                let Some(target) = self.realm.client_scope_by_name(name) else {
                    return Ok(false);
                };
                let Some(user) = &self.user else {
                    return Err(
                        "the reset credentials condition conditional-client-scope without a user is not supported"
                            .into(),
                    );
                };
                let mut role_ids = user.role_ids.clone();
                role_ids.extend(self.group_roles.1.iter().cloned());
                let ctx = crate::oidc::tokens::Context::new(
                    self.realm,
                    self.client,
                    user,
                    &role_ids,
                    self.tab.note("scope"),
                    "na",
                );
                let present = ctx.allowed.iter().any(|s| s.id() == target.id);
                Ok(flag("negate") != present)
            }
            // `ConditionalCredentialAuthenticator.matchCondition`: a configured credential type among the ones
            // used so far (`none` when the flow used none).
            "conditional-credential" => {
                let wanted: Vec<&str> = config
                    .and_then(|c| c.get("credentials"))
                    .map(|c| c.split("##").collect())
                    .unwrap_or_default();
                let used = self.used_credentials();
                let hit = wanted.iter().any(|w| used.iter().any(|u| u == w));
                Ok(if flag("included") { hit } else { !hit })
            }
            // `ConditionalLoaAuthenticator.matchCondition`: the flow has reached no level of authentication yet (the
            // reset flow runs before any authentication of this tab), so `currentAuthenticationLoa < MINIMUM_LOA`.
            "conditional-level-of-authentication" => {
                // `context.getAuthenticatorConfig().getAlias()` of the trace message: no configuration is an NPE.
                if config.is_none() {
                    return Err(RUNTIME_EXCEPTION.into());
                }
                Ok(true)
            }
            // `ConditionalSubFlowExecutedAuthenticator.matchCondition`: the sub-flow's execution in the top-level flow
            // ended `SUCCESS` (`executed`, the default) or did not (`not-executed`); no configuration is `false`.
            "conditional-sub-flow-executed" => {
                let Some(config) = config else {
                    return Ok(false);
                };
                let executed =
                    config.get("check_result").map(String::as_str) != Some("not-executed");
                let status = config
                    .get("flow_to_check")
                    .and_then(|alias| self.flow_executions.get(alias))
                    .filter(|id| self.top_executions.contains(id));
                let Some(id) = status else {
                    return Ok(!executed);
                };
                let success = self.completed().contains(id);
                Ok(if executed { success } else { !success })
            }
            other => Err(format!(
                "the condition {other} of the reset credentials flow is not supported"
            )),
        }
    }

    /// `Authenticator.configuredFor` of the authenticators a `conditional-user-configured` can ask about.
    fn configured_for(&self, e: &Execution) -> Result<bool, String> {
        let user = self.user.as_ref();
        let auth = e.authenticator.as_deref().unwrap_or_default();
        Ok(match auth {
            RESET_OTP => user.is_some_and(|u| u.otp().is_some()),
            // An authenticator that needs no credential.
            CLICK_THROUGH
            | ALLOW_ACCESS
            | DENY_ACCESS
            | COOKIE
            | IDP_REDIRECTOR
            | SPNEGO
            | browser::PASSTHROUGH => true,
            a if browser::is_fire_error_event(Some(a)) => true,
            PASSWORD_FORM => user.is_some_and(|u| u.password().is_some()),
            a => match credential_of(a) {
                Some(c) => user.is_some_and(|u| u.credentials.iter().any(|x| x.kind == c.kind)),
                None => {
                    return Err(format!(
                        "the reset credentials authenticator {a} is not supported"
                    ));
                }
            },
        })
    }

    /// The credential types the flow validated so far (`none` for none).
    fn used_credentials(&self) -> Vec<String> {
        let used: Vec<String> = self
            .state
            .note(USED_CREDENTIALS)
            .map(|c| c.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        if used.is_empty() {
            vec!["none".to_owned()]
        } else {
            used
        }
    }

    /// `ResetOTP.authenticate`: the execution's `action_on_otp_reset_flag` (no config is the legacy `Remove none`);
    /// `Remove all` removes every stored OTP credential (`removeStoredCredentialById`), then `CONFIGURE_TOTP` is
    /// added to the session's required actions. `Remove one` with OTP credentials challenges with
    /// `login-reset-otp.ftl` (`createOtpReset`; [`Run::reset_otp_action`]): `true`.
    async fn reset_otp(&mut self, e: &Execution) -> Result<bool, String> {
        let Some(user) = self.user.clone() else {
            return Err(
                "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER".into(),
            );
        };
        let configs = crate::stack::debug_boxed(|| browser::execution_configs(self.realm)).await?;
        let option = configs
            .get(&e.id)
            .and_then(|c| c.get(ACTION_ON_OTP_RESET))
            .cloned();
        let otps: Vec<&crate::users::Credential> = user
            .credentials
            .iter()
            .filter(|c| c.kind == "otp")
            .collect();
        match option.as_deref() {
            Some(REMOVE_ALL) => {
                let writes = removal_writes(&user.credentials, otps.iter().map(|c| c.id.as_str()));
                if !writes.is_empty() {
                    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
                }
                if let Some(u) = &mut self.user {
                    u.credentials.retain(|c| c.kind != "otp");
                }
            }
            Some(REMOVE_ONE) if !otps.is_empty() => return Ok(true),
            _ => {}
        }
        // "To ensure backwards compatability, the required action has to be set even if no configuration is
        // available."
        self.state.add_required_action("CONFIGURE_TOTP");
        Ok(false)
    }

    /// `OTPFormAuthenticator.action` (`validateOTP`): the error on the code field to challenge again, `None` on success.
    async fn otp_form_action(
        &mut self,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        let Some(user) = self.user.clone() else {
            return Err(
                "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER".into(),
            );
        };
        // `otp_form::action` keeps its `SESSION_INVALID` note in the stored state: store the run's first, read it back.
        required_actions::put_state(&self.root.id, &self.tab.tab_id, self.state.clone());
        let outcome = crate::stack::debug_boxed(|| {
            super::otp_form::action(
                self.request,
                self.realm,
                &self.root.id,
                &self.tab.tab_id,
                &user,
                posted,
                event,
            )
        })
        .await?;
        self.state = required_actions::state(&self.root.id, &self.tab.tab_id);
        Ok(match outcome {
            super::otp_form::Outcome::Success => None,
            super::otp_form::Outcome::Challenge { message, selected } => {
                if message.is_none() {
                    event.rollback();
                }
                self.form_data
                    .insert("selectedCredentialId".into(), selected);
                Some(
                    message
                        .map(|m| {
                            vec![FormMessage {
                                field: Some("totp".into()),
                                message: m.into(),
                                parameters: Vec::new(),
                            }]
                        })
                        .unwrap_or_default(),
                )
            }
        })
    }

    /// `WebAuthnAuthenticator.fillContextForm` and `createErrorResponse`: the challenge (kept in the tab's state), the
    /// policy's relying party id, timeout and user verification, the user's authenticators.
    fn webauthn_attributes(&mut self, forms: &mut LoginForms, page: Page, passwordless: bool) {
        let kind = if passwordless {
            "webauthn-passwordless"
        } else {
            "webauthn"
        };
        let realm = self.realm;
        let policy = move |name: &str| webauthn_policy_attribute(realm, passwordless, name);
        let authenticators: Vec<WebAuthnAuthenticatorView> = self
            .user
            .iter()
            .flat_map(|u| u.credentials.iter().filter(|c| c.kind == kind))
            .map(|c| webauthn_authenticator_view(c))
            .collect();
        if page == Page::LoginWebauthn {
            use base64::Engine;
            use rand::RngCore;
            let mut bytes = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            self.state.set_note(WEBAUTHN_CHALLENGE_NOTE, &challenge);
            let rp_id = policy("RpId").unwrap_or_else(|| {
                self.request
                    .header("host")
                    .map(|h| h.rsplit_once(':').map_or(h, |(host, _)| host).to_owned())
                    .unwrap_or_default()
            });
            let timeout = policy("CreateTimeout")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            // `WebAuthnPolicy.defaultWebAuthnPolicyPasswordless` asks for user verification.
            let verification = policy("UserVerificationRequirement").unwrap_or_else(|| {
                if passwordless {
                    "required"
                } else {
                    "not specified"
                }
                .into()
            });
            let attrs = &mut forms.attributes;
            attrs.push(("challenge".into(), AttributeValue::Str(challenge)));
            attrs.push(("rpId".into(), AttributeValue::Str(rp_id)));
            attrs.push(("createTimeout".into(), AttributeValue::Int(timeout)));
            attrs.push((
                "isUserIdentified".into(),
                AttributeValue::Str(self.user.is_some().to_string()),
            ));
            attrs.push(("userVerification".into(), AttributeValue::Str(verification)));
            attrs.push((
                "shouldDisplayAuthenticators".into(),
                // `WebAuthnPasswordlessAuthenticator.shouldDisplayAuthenticators`: never.
                AttributeValue::Bool(self.user.is_some() && !passwordless),
            ));
        }
        if self.user.is_some() {
            forms.attributes.push((
                "authenticators".into(),
                AttributeValue::WebAuthnAuthenticators(authenticators),
            ));
        }
        forms.auth.show_username = self.user.is_some();
    }

    /// `WebAuthnAuthenticator.action`: the error of the browser API, the compulsory parameters, the user handle, the
    /// credential and `WebAuthnCredentialProvider.isValid` (module `webauthn_assertion`); every failed verification is
    /// answered as `webauthn-error-auth-verification`.
    async fn webauthn_action(
        &mut self,
        passwordless: bool,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        use base64::Engine;
        let blank = |name: &str| posted.first(name).is_none_or(|v| v.trim().is_empty());
        let error = |case: &str, parameter: &str| {
            Ok(Some(vec![FormMessage {
                field: None,
                message: case.into(),
                parameters: vec![parameter.to_owned()],
            }]))
        };
        let kind = if passwordless {
            "webauthn-passwordless"
        } else {
            "webauthn"
        };
        event.detail("credential_type", Some(kind));
        // Without a user (the passwordless form first in a flow) every failure ends in `UNKNOWN_USER`.
        if self.user.is_none() {
            return Err(UNKNOWN_USER_EXCEPTION.into());
        }
        if let Some(message) = posted.first("error").filter(|v| !v.trim().is_empty()) {
            event.error("not_allowed");
            let _ = message;
            return error("webauthn-error-api-get", "");
        }
        if blank("credentialId")
            || blank("clientDataJSON")
            || blank("authenticatorData")
            || blank("signature")
        {
            event.error("not_allowed");
            return error("webauthn-error-api-get", "");
        }
        let Some(user) = self.user.clone() else {
            return Err(UNKNOWN_USER_EXCEPTION.into());
        };
        let decode = |v: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v.trim_end_matches('='))
        };
        if let Some(handle) = posted.first("userHandle").filter(|v| !v.trim().is_empty()) {
            let id = decode(handle)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or("java.lang.IllegalArgumentException: Illegal base64 character")?;
            if id != user.id {
                event.error("different_user_authenticated");
                return error("webauthn-error-different-user", "");
            }
        }
        let credential_id = posted.first("credentialId").unwrap_or_default();
        let held = user
            .credentials
            .iter()
            .filter(|c| c.kind == kind)
            .find(|c| {
                serde_json::from_str::<serde_json::Value>(&c.credential_data)
                    .ok()
                    .and_then(|d| d["credentialId"].as_str().map(str::to_owned))
                    .is_some_and(|id| {
                        id.trim_end_matches('=') == credential_id.trim_end_matches('=')
                    })
            });
        let Some(credential) = held.cloned() else {
            event.error("user_not_found");
            return error("webauthn-error-user-not-found", "");
        };
        let verified = match (
            decode(posted.first("clientDataJSON").unwrap_or_default()),
            decode(posted.first("authenticatorData").unwrap_or_default()),
            decode(posted.first("signature").unwrap_or_default()),
        ) {
            (Ok(client_data), Ok(authenticator_data), Ok(signature)) => self.verify_assertion(
                passwordless,
                &credential,
                &client_data,
                &authenticator_data,
                &signature,
            ),
            _ => Err("illegal base64 character".to_owned()),
        };
        if let Err(detail) = &verified {
            // `WebAuthnAuthenticator.action`'s catch: the error case and the verification's message.
            event.detail(
                "web_authn_authentication_error",
                Some("webauthn-error-auth-verification"),
            );
            event.detail("web_authn_authentication_error_detail", Some(detail));
            event.error("invalid_user_credentials");
            return error("webauthn-error-auth-verification", "");
        }
        // `WebAuthnCredentialProvider.isValid`: the stored counter (when it counts) grows by one, whatever the
        // authenticator presented.
        let mut data: serde_json::Value =
            serde_json::from_str(&credential.credential_data).map_err(|e| e.to_string())?;
        let stored = data["counter"].as_u64().unwrap_or(0);
        if stored > 0 {
            data["counter"] = json!(stored + 1);
            let writes = [Write::Update {
                table: "credential",
                key: vec![("id", json!(credential.id))],
                set: vec![
                    ("credential_data", json!(data.to_string())),
                    ("version", json!(credential.version + 1)),
                ],
            }];
            crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
            if let Some(u) = self.user.as_mut()
                && let Some(c) = u.credentials.iter_mut().find(|c| c.id == credential.id)
            {
                c.credential_data = data.to_string();
                c.version += 1;
            }
        }
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(decode(credential_id).unwrap_or_default());
        event.detail(
            "web_authn_authenticator_user_verification_checked",
            Some(
                &self
                    .webauthn_user_verification_required(passwordless)
                    .to_string(),
            ),
        );
        event.detail("public_key_credential_id", Some(&encoded));
        Ok(None)
    }

    /// The realm's WebAuthn policy attribute, when set (see [`webauthn_policy_attribute`]).
    fn webauthn_policy(&self, passwordless: bool, name: &str) -> Option<String> {
        webauthn_policy_attribute(self.realm, passwordless, name)
    }

    /// `WebAuthnAuthenticator.action`'s `isUVFlagChecked`: the policy requires user verification (the passwordless
    /// default does, see `webauthn_attributes`).
    fn webauthn_user_verification_required(&self, passwordless: bool) -> bool {
        self.webauthn_policy(passwordless, "UserVerificationRequirement")
            .unwrap_or_else(|| {
                if passwordless {
                    "required"
                } else {
                    "not specified"
                }
                .into()
            })
            == "required"
    }

    /// `WebAuthnCredentialProvider.isValid` for one stored credential: the server property (the request's origin and the
    /// policy's extra origins, the relying party id, the challenge of the tab) against the posted assertion.
    fn verify_assertion(
        &self,
        passwordless: bool,
        credential: &crate::users::Credential,
        client_data_json: &[u8],
        authenticator_data: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        use base64::Engine;
        let data: serde_json::Value =
            serde_json::from_str(&credential.credential_data).map_err(|e| e.to_string())?;
        let mut origins = vec![crate::hostname::origin_of(self.request)];
        origins.extend(
            self.webauthn_policy(passwordless, "ExtraOrigins")
                .iter()
                .flat_map(|v| v.split(',').map(str::to_owned)),
        );
        let rp_id = self
            .webauthn_policy(passwordless, "RpId")
            .unwrap_or_else(|| {
                self.request
                    .header("host")
                    .map(|h| h.rsplit_once(':').map_or(h, |(host, _)| host).to_owned())
                    .unwrap_or_default()
            });
        let challenge = self
            .state
            .note(WEBAUTHN_CHALLENGE_NOTE)
            .and_then(|c| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(c)
                    .ok()
            })
            .ok_or("no challenge")?;
        webauthn_assertion::verify(
            &webauthn_assertion::Expected {
                origins: &origins,
                rp_id: &rp_id,
                challenge: &challenge,
                user_verification_required: self.webauthn_user_verification_required(passwordless),
            },
            &webauthn_assertion::Stored {
                credential_public_key: data["credentialPublicKey"].as_str().unwrap_or_default(),
                counter: data["counter"].as_u64().unwrap_or(0),
            },
            &webauthn_assertion::Assertion {
                authenticator_data,
                client_data_json,
                signature,
            },
        )
    }

    /// `RecoveryAuthnCodesFormAuthenticator.action` for the reset flow's user ([`recovery_codes_action`]).
    async fn recovery_codes_action(
        &mut self,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        let Some(mut user) = self.user.clone() else {
            return Err(UNKNOWN_USER_EXCEPTION.into());
        };
        let answer = crate::stack::debug_boxed(|| {
            recovery_codes_action(
                self.realm,
                self.request,
                &mut self.state,
                &mut user,
                posted,
                event,
            )
        })
        .await?;
        self.user = Some(user);
        Ok(answer)
    }

    /// `PasswordForm.action` (`validatePassword` without clearing the user): the error on the password field to
    /// challenge again, `None` on success.
    async fn password_form_action(
        &mut self,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        let Some(user) = self.user.clone() else {
            return Err(
                "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER".into(),
            );
        };
        crate::stack::debug_boxed(|| {
            self.validate_password(&user, posted, event, "invalidPasswordMessage")
        })
        .await
    }

    /// `AbstractUsernameFormAuthenticator.validatePassword`: `invalid_message` is `getDefaultChallengeMessage`.
    async fn validate_password(
        &mut self,
        user: &User,
        posted: &Params,
        event: &mut EventBuilder,
        invalid_message: &str,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        use crate::admin::attack_detection;
        use crate::oidc::password;
        let invalid = || {
            Some(vec![FormMessage {
                field: Some("password".into()),
                message: invalid_message.into(),
                parameters: Vec::new(),
            }])
        };
        let pass = posted.first("password").unwrap_or_default();
        // `badPasswordHandler` of an empty password: a forced challenge, no failure counted.
        if pass.is_empty() {
            event.user(Some(&user.id));
            event.error("invalid_user_credentials");
            return Ok(invalid());
        }
        if let Some(message) = self.brute_force_message(user, event) {
            return Ok(Some(vec![message]));
        }
        let (valid, rehash) =
            crate::stack::debug_boxed(|| password::validate_password(self.realm, user, Some(pass)))
                .await?;
        if !valid {
            event.user(Some(&user.id));
            event.error("invalid_user_credentials");
            // `failureChallenge`: `logFailure`.
            crate::stack::debug_boxed(|| {
                attack_detection::failed_login_after(self.realm, self.request, &user.id, event)
            })
            .await?;
            return Ok(invalid());
        }
        if let Some(w) = rehash {
            store::backend().execute(&[w]).await?;
        }
        required_actions::set_password_validated(&self.root.id, &self.tab.tab_id);
        Ok(None)
    }

    /// `isDisabledByBruteForce`: the event, and the message on the username field.
    fn brute_force_message(&self, user: &User, event: &mut EventBuilder) -> Option<FormMessage> {
        let error = crate::admin::attack_detection::disabled_error(self.realm, user)?;
        event.user(Some(&user.id));
        event.error(error);
        let message = if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        };
        Some(FormMessage {
            field: Some("username".into()),
            message: message.into(),
            parameters: Vec::new(),
        })
    }

    /// `UsernameForm.action` (`validateUser`) and `UsernamePasswordForm.action` (`validateUserAndPassword`): the user
    /// from the form (or the one set before the password form), the password, then the user's state.
    async fn username_form_action(
        &mut self,
        with_password: bool,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        use crate::oidc::password;
        let set_before = with_password && self.state.note(USER_SET_BEFORE) == Some("true");
        let default_message = match (with_password, set_before) {
            (true, true) => "invalidPasswordMessage",
            (true, false) => "invalidUserMessage",
            (false, _) if self.realm.column_bool("login_with_email_allowed") => {
                "invalidUsernameOrEmailMessage"
            }
            (false, _) => "invalidUsernameMessage",
        };
        let challenge = |field: Option<&str>, message: &str| {
            Some(vec![FormMessage {
                field: field.map(str::to_owned),
                message: message.into(),
                parameters: Vec::new(),
            }])
        };
        let user = if set_before {
            // `getUser`: the user set before this form; `testInvalidUser`.
            let Some(user) = self.user.clone() else {
                password::dummy_hash(self.realm);
                event.error("user_not_found");
                return Ok(challenge(Some("username"), default_message));
            };
            user
        } else {
            // `getUserFromForm`.
            let username = posted.first("username").unwrap_or_default();
            if username.is_empty() {
                event.error("user_not_found");
                return Ok(challenge(Some("username"), default_message));
            }
            let username = username.trim().to_owned();
            event.detail(details::USERNAME, Some(&username));
            self.tab.attempted_username = Some(username.clone());
            match crate::stack::debug_boxed(|| password::find_user(self.realm, &username)).await? {
                Ok(Some(u)) => u,
                Ok(None) => {
                    password::dummy_hash(self.realm);
                    event.error("user_not_found");
                    return Ok(challenge(Some("username"), default_message));
                }
                Err(()) => {
                    event.error("email_in_use");
                    return Ok(challenge(None, "emailExistsMessage"));
                }
            }
        };
        if self.state.has_other_user(&user.id) {
            return Err(USER_CONFLICT_EXCEPTION.into());
        }
        if with_password {
            let failed = crate::stack::debug_boxed(|| {
                self.validate_password(&user, posted, event, default_message)
            })
            .await?;
            if failed.is_some() {
                return Ok(failed);
            }
        }
        // `validateUser`: `enabledUser`, then remember me.
        if !with_password && let Some(message) = self.brute_force_message(&user, event) {
            return Ok(Some(vec![message]));
        }
        if !user.enabled {
            event.user(Some(&user.id));
            event.error("user_disabled");
            return Ok(challenge(None, "accountDisabledMessage"));
        }
        let remember = self.realm.column_bool("remember_me")
            && posted
                .first("rememberMe")
                .is_some_and(|v| v.eq_ignore_ascii_case("on"));
        if remember {
            event.detail("remember_me", Some("true"));
        }
        browser::set_remember_me(&self.root.id, &self.tab.tab_id, remember);
        self.select_user(user)?;
        Ok(None)
    }

    /// The tab's error page (`ErrorPage.error`): `denied` and the flow failures.
    async fn error_page(
        self,
        status: u16,
        message: &str,
        negotiate: bool,
    ) -> Result<Response, String> {
        crate::stack::debug_boxed(|| self.error_page_with(status, message, &[], negotiate)).await
    }

    /// [`Run::error_page`] with the message's parameters.
    async fn error_page_with(
        mut self,
        status: u16,
        message: &str,
        parameters: &[String],
        negotiate: bool,
    ) -> Result<Response, String> {
        let parameters: Vec<&str> = parameters.iter().map(String::as_str).collect();
        self.save();
        let history = self.action_url(None);
        let mut headers = std::mem::take(&mut self.headers);
        headers.cookies(self.cookies);
        let mut response = crate::stack::debug_boxed(|| {
            browser::tab_error_page_with(
                self.request,
                self.realm,
                self.client,
                &self.root.id,
                &self.tab,
                headers,
                self.action,
                status,
                message,
                &parameters,
                true,
                Some(&history),
            )
        })
        .await;
        if negotiate {
            // `Response.status(401).header(WWW_AUTHENTICATE, "Negotiate")`: among the sorted trailing headers.
            let at = response
                .headers
                .iter()
                .position(|(k, _)| {
                    *k > "WWW-Authenticate" && k.starts_with(|c: char| c.is_ascii_uppercase())
                })
                .unwrap_or(response.headers.len());
            response
                .headers
                .insert(at, ("WWW-Authenticate", "Negotiate".to_owned()));
        }
        Ok(response)
    }

    /// `AbstractDirectGrantAuthenticator.errorResponse(401, "invalid_grant", "Invalid user credentials")`.
    fn direct_grant_failure(mut self) -> Result<Response, String> {
        self.save();
        let mut headers = std::mem::take(&mut self.headers);
        headers.cookies(self.cookies);
        Ok(headers.json(
            self.request,
            self.realm,
            401,
            r#"{"error":"invalid_grant","error_description":"Invalid user credentials"}"#
                .to_owned(),
        ))
    }

    /// `ResetOTP.action`: the posted `selectedCredentialId` is removed (`removeStoredCredentialById`) and
    /// `CONFIGURE_TOTP` added; without one, the page again with `error-reset-otp-missing-id`.
    async fn reset_otp_action(
        &mut self,
        posted: &Params,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        let Some(user) = self.user.clone() else {
            return Err(
                "org.keycloak.authentication.AuthenticationFlowException: UNKNOWN_USER".into(),
            );
        };
        let Some(id) = posted
            .first("selectedCredentialId")
            .filter(|i| !i.is_empty())
        else {
            return Ok(Some(vec![FormMessage::new("error-reset-otp-missing-id")]));
        };
        let writes = removal_writes(&user.credentials, std::iter::once(id));
        if !writes.is_empty() {
            crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
        }
        if let Some(u) = &mut self.user {
            u.credentials.retain(|c| c.id != id);
        }
        self.state.add_required_action("CONFIGURE_TOTP");
        Ok(None)
    }

    /// `ResetCredentialChooseUser.authenticate`: the action token's user, or the identity cookie's (its username the
    /// attempted one); `false` for the form.
    async fn choose_user(&mut self, _event: &mut EventBuilder) -> Result<bool, String> {
        // "Forget-password triggered when reauthenticating user after first broker login": the existing user, and
        // the form prefilled with it.
        if let Some(id) = self.state.note(EXISTING_USER_INFO).and_then(|info| {
            serde_json::from_str::<serde_json::Value>(info)
                .ok()?
                .get("existingUserId")?
                .as_str()
                .map(str::to_owned)
        }) {
            let user =
                crate::stack::debug_boxed(|| crate::users::by_id_in(&self.realm.id, &id)).await?;
            if let Some(user) = user {
                self.select_user(user)?;
            }
            return Ok(false);
        }
        if let Some(id) = self.state.note(ACTION_TOKEN_USER).map(str::to_owned) {
            if let Some(user) = crate::stack::debug_boxed(|| crate::users::by_id(&id)).await? {
                self.select_user(user)?;
            }
            return Ok(true);
        }
        if let Some(sso) = crate::stack::debug_boxed(|| {
            identity::authenticate(self.request, self.realm, &mut self.cookies)
        })
        .await?
        {
            self.tab.attempted_username = Some(sso.user.username.clone());
            self.select_user(sso.user)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// The `action` of the posted execution: `Some` with the form's errors to challenge again, `None` on success.
    async fn action_of(
        &mut self,
        e: &Execution,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        match e.authenticator.as_deref().unwrap_or_default() {
            CHOOSE_USER => {
                crate::stack::debug_boxed(|| self.choose_user_action(posted, event)).await
            }
            RESET_OTP => crate::stack::debug_boxed(|| self.reset_otp_action(posted)).await,
            OTP_FORM | CONDITIONAL_OTP_FORM => {
                crate::stack::debug_boxed(|| self.otp_form_action(posted, event)).await
            }
            RECOVERY_CODES => {
                crate::stack::debug_boxed(|| self.recovery_codes_action(posted, event)).await
            }
            WEBAUTHN | WEBAUTHN_PASSWORDLESS => {
                crate::stack::debug_boxed(|| {
                    self.webauthn_action(
                        e.authenticator.as_deref() == Some(WEBAUTHN_PASSWORDLESS),
                        posted,
                        event,
                    )
                })
                .await
            }
            PASSWORD_FORM => {
                crate::stack::debug_boxed(|| self.password_form_action(posted, event)).await
            }
            USERNAME_FORM | USERNAME_PASSWORD_FORM => {
                crate::stack::debug_boxed(|| {
                    self.username_form_action(
                        e.authenticator.as_deref() == Some(USERNAME_PASSWORD_FORM),
                        posted,
                        event,
                    )
                })
                .await
            }
            // `ClickThroughAuthenticator.action`: `cancel` challenges again, anything else succeeds.
            CLICK_THROUGH => Ok(crate::providers::click_through::cancelled(posted).then(Vec::new)),
            SEND_EMAIL => {
                // `ResetCredentialEmail.action`: only the user whose link was opened (`ACTION_TOKEN_USER_ID`) goes on,
                // with a verified email; anyone else is `context.failure(INVALID_USER)` (Keycloak 26.8.4).
                let opened = self.state.note(ACTION_TOKEN_USER);
                let Some(user) = self.user.as_mut().filter(|u| opened == Some(&u.id)) else {
                    return Err(INVALID_USER_EXCEPTION.into());
                };
                if !user.email_verified {
                    user.email_verified = true;
                    store::backend()
                        .execute(&[Write::Update {
                            table: "user_entity",
                            key: vec![("id", json!(user.id))],
                            set: vec![("email_verified", json!(true))],
                        }])
                        .await?;
                }
                Ok(None)
            }
            other => Err(format!(
                "the action of the reset credentials authenticator {other} is not supported"
            )),
        }
    }

    /// `ResetCredentialChooseUser.action`: the username (or email), trimmed, as the attempted username; an unknown or
    /// disabled user is an error event but the flow goes on without a user.
    /// An exception no catch handles ([`Next::Thrown`]): its text is kept, the error stands for it.
    fn throw(&mut self, exception: String) -> String {
        self.thrown = Some(exception);
        THROWN.to_owned()
    }

    async fn choose_user_action(
        &mut self,
        posted: &Params,
        event: &mut EventBuilder,
    ) -> Result<Option<Vec<FormMessage>>, String> {
        let Some(username) = posted.first("username").filter(|u| !u.is_empty()) else {
            event.error("username_missing");
            return Ok(Some(vec![FormMessage {
                field: Some("username".into()),
                message: "missingUsernameMessage".into(),
                parameters: Vec::new(),
            }]));
        };
        let username = username.trim().to_owned();
        // `getUserByUsername`, then `getUserByEmail`: neither is caught, a `ModelDuplicateException` (two local users
        // with the email, or an `ldap` import's) ends the flow in `handleBrowserException`.
        let mut user = match crate::stack::debug_boxed(|| {
            crate::users::lookup_username(&self.realm.id, &username)
        })
        .await
        {
            Ok(user) => user,
            Err(crate::users::UserError::Duplicate(d)) => return Err(self.throw(d.to_string())),
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
        if user.is_none()
            && self.realm.column_bool("login_with_email_allowed")
            && username.contains('@')
        {
            user = match crate::stack::debug_boxed(|| {
                crate::users::lookup_email(&self.realm.id, &username)
            })
            .await
            {
                Ok(Ok(u)) => u,
                Ok(Err(())) => {
                    return Err(self.throw(format!(
                        "org.keycloak.models.ModelDuplicateException: Multiple users are using the email {username}"
                    )));
                }
                Err(crate::users::UserError::Duplicate(d)) => {
                    return Err(self.throw(d.to_string()));
                }
                Err(crate::users::UserError::Failed(e)) => return Err(e),
            };
        }
        self.tab.attempted_username = Some(username.clone());
        match user {
            None => {
                event.send_copy(|c| {
                    c.detail(details::USERNAME, Some(&username));
                    c.error("user_not_found");
                });
                self.no_user()?;
            }
            Some(u) if !u.enabled => {
                event.send_copy(|c| {
                    c.detail(details::USERNAME, Some(&username))
                        .user(Some(&u.id));
                    c.error("user_disabled");
                });
                self.no_user()?;
            }
            // `setAutheticatedUser` -> `validateUser`: a service account is `AuthenticationFlowException(UNKNOWN_USER)`
            // thrown inside the authenticator's action: like the conflict, the execution stays the tab's (recorded:
            // `reset_credentials_service_account`).
            Some(u) if u.service_account_client_link.is_some() => {
                self.state.set_note(
                    session_checks::CURRENT_FLOW_PATH,
                    session_checks::AUTHENTICATE_PATH,
                );
                return Err(USER_CONFLICT_EXCEPTION.into());
            }
            // `setAutheticatedUser`: another user than the one the flow set before (the browser flow's username form)
            // is `AuthenticationFlowException(USER_CONFLICT)`, `handleBrowserException`'s generic answer.
            Some(u) => {
                self.select_user(u)?;
                self.state.set_note(USER_CHOSEN, "true");
            }
        }
        Ok(None)
    }

    /// A username that names no usable user: the flow goes on without one. A user it selected already is not cleared:
    /// the answer is the same, in a browser flow of its own (Keycloak 26.8.4).
    fn no_user(&self) -> Result<(), String> {
        if self.user.is_some() {
            return Err(FORK_EMAIL_SENT.into());
        }
        Ok(())
    }

    /// `ResetCredentialEmail.authenticate`: `Some` with the success message of the fork, `None` on success (the
    /// token's own user).
    async fn send_email(
        &mut self,
        e: &Execution,
        event: &mut EventBuilder,
    ) -> Result<Option<&'static str>, String> {
        let Some(user) = self.user.clone() else {
            return Ok(Some(EMAIL_SENT));
        };
        let username = self.tab.attempted_username.clone();
        if self.state.note(ACTION_TOKEN_USER) == Some(user.id.as_str()) {
            if crate::stack::debug_boxed(|| self.force_login(e, &user)).await? {
                self.state
                    .set_note(required_actions::END_AFTER_REQUIRED_ACTIONS, "true");
            }
            return Ok(None);
        }
        let Some(email) = user.email.clone().filter(|m| !m.trim().is_empty()) else {
            event
                .user(Some(&user.id))
                .detail(details::USERNAME, username.as_deref());
            event.error("invalid_email");
            return Ok(Some(EMAIL_SENT));
        };
        let lifespan = self.lifespan();
        let expiration = crate::clock::current_time() + lifespan;
        let compound = format!(
            "{}.{}.{}",
            self.root.id, self.tab.tab_id, self.tab.client_uuid
        );
        let issuer = crate::oidc::verify::realm_url(self.request, self.realm);
        let token = crate::action_token::ResetCredentials {
            user_id: &user.id,
            email: Some(&email),
            expiration,
            compound_session_id: &compound,
            client_id: &self.tab.client_id,
        }
        .serialize(self.realm, &issuer)?;
        // `AuthenticationFlowContext.getActionTokenUrl`.
        let enc = crate::theme::login_forms::encode_query;
        let link = format!(
            "{}?key={}&execution={}&client_id={}&tab_id={}&client_data={}",
            crate::oidc::verify::realm_base(self.request, self.realm)
                .join("/login-actions/action-token"),
            enc(&token),
            enc(&e.id),
            enc(&self.tab.client_id),
            enc(&self.tab.tab_id),
            enc(&self.tab.client_data)
        );
        let minutes = lifespan / 60;
        let sent =
            crate::stack::debug_boxed(|| self.send_mail(&user, &email, &link, minutes)).await?;
        let root_id = self.root.id.clone();
        match sent {
            Ok(()) => event.send_copy(|c| {
                c.event("SEND_RESET_PASSWORD")
                    .user(Some(&user.id))
                    .detail(details::USERNAME, username.as_deref())
                    .detail("email", Some(&email))
                    .detail("code_id", Some(&root_id));
                c.success();
            }),
            Err((message, cause)) => {
                event.send_copy(|c| {
                    c.event("SEND_RESET_PASSWORD")
                        .detail(details::REASON, Some(&message))
                        .detail(details::USERNAME, username.as_deref())
                        .user(Some(&user.id));
                    c.error("email_send_failed");
                });
                // The error event is sent at once, so its line comes before KC-SERVICES0026.
                crate::stack::debug_boxed(|| event.log_errors_now()).await;
                crate::admin::log_error_in(
                    "org.keycloak.services",
                    &format!("KC-SERVICES0026: Failed to send password reset email: {cause}"),
                );
            }
        }
        Ok(Some(EMAIL_SENT))
    }

    /// `realm.getActionTokenGeneratedByUserLifespan("reset-credentials")`: the token type's own attribute, else the
    /// realm's, else `accessCodeLifespanUserAction`.
    /// Whether the execution has an authenticator configuration (`context.getAuthenticatorConfig() != null`).
    async fn has_config(&self, e: &Execution) -> Result<bool, String> {
        Ok(
            crate::stack::debug_boxed(|| browser::execution_configs(self.realm))
                .await?
                .get(&e.id)
                .is_some_and(|c| !c.is_empty()),
        )
    }

    fn lifespan(&self) -> i64 {
        let attr = |name: &str| {
            self.realm
                .attribute(name)
                .and_then(|v| v.trim().parse::<i64>().ok())
        };
        attr(&format!(
            "actionTokenGeneratedByUserLifespan.{}",
            crate::action_token::RESET_CREDENTIALS
        ))
        .or_else(|| attr("actionTokenGeneratedByUserLifespan"))
        .unwrap_or_else(|| match self.realm.column_i64("user_action_lifespan") {
            n if n > 0 => n,
            _ => 300,
        })
    }

    /// `ResetCredentialEmail.forceLogin`: the execution's `force-login` (default `only-federated`: a user of a
    /// federation provider or of a user storage).
    async fn force_login(&self, e: &Execution, user: &User) -> Result<bool, String> {
        let configs = crate::stack::debug_boxed(|| browser::execution_configs(self.realm)).await?;
        let value = configs.get(&e.id).and_then(|c| c.get(FORCE_LOGIN)).cloned();
        match value.as_deref() {
            None => Ok(user.federation_link.is_some() || user.id.starts_with("f:")),
            Some(v) if v.eq_ignore_ascii_case(FEDERATED_OPTION) => {
                Ok(user.federation_link.is_some() || user.id.starts_with("f:"))
            }
            Some(v) if v.eq_ignore_ascii_case("true") => Ok(true),
            Some(v) if v.eq_ignore_ascii_case("false") => Ok(false),
            Some(v) => Err(format!(
                "org.keycloak.authentication.AuthenticationFlowException: Invalid value for force-login option: {v}"
            )),
        }
    }

    /// `EmailTemplateProvider.setRealm(realm).setUser(user).setAuthenticationSession(authSession)
    /// .sendPasswordReset(link, minutes)`: `Ok(Err((message, cause)))` for an `EmailException`.
    async fn send_mail(
        &self,
        user: &User,
        email: &str,
        link: &str,
        minutes: i64,
    ) -> Result<Result<(), (String, String)>, String> {
        let view =
            crate::stack::debug_boxed(|| crate::email::templates::realm_view(self.realm)).await?;
        // `session.getContext().resolveLocale(user)` with the authentication session.
        let mut forms = LoginForms::new(RealmView::of(self.realm));
        forms.locale_inputs = browser::locale_inputs(self.request, Some(&self.tab), Some(user));
        let locale = forms.locale();
        let templates = crate::email::templates::EmailTemplates::new(
            view,
            crate::email::templates::EmailUser::of(user),
            locale,
        );
        let rendered = match templates.password_reset(link, minutes) {
            Ok(m) => m,
            Err(f) => {
                let cause = format!(
                    "org.keycloak.email.EmailException: {}: {}",
                    f.message, f.cause
                );
                return Ok(Err((f.message, cause)));
            }
        };
        let config =
            crate::email::SmtpConfig::from_pairs(self.realm.rows.smtp.iter().map(|(k, v)| (k, v)));
        let realm = crate::email::RealmContext {
            id: &self.realm.id,
            name: &self.realm.name,
        };
        let sent = crate::outgoing::blocking(|| {
            crate::email::send_traced(
                &config,
                &realm,
                email,
                &rendered.subject,
                Some(&rendered.text),
                Some(&rendered.html),
            )
        });
        match sent {
            Ok(()) => Ok(Ok(())),
            Err(failure) => match &failure.error {
                crate::email::Error::Email(message) => {
                    Ok(Err((message.clone(), crate::email::failure_text(&failure))))
                }
                crate::email::Error::Unexpected(m) => Err(m.clone()),
            },
        }
    }

    /// The challenge of `id`: the tab's new code and current execution, then `login-reset-otp.ftl` for `reset-otp`
    /// (`createOtpReset` with `configuredOtpCredentials`), else `login-reset-password.ftl` (`createPasswordReset`).
    fn challenge<'a>(
        self,
        id: &'a str,
        errors: Vec<FormMessage>,
    ) -> Boxed<'a, Result<Response, String>>
    where
        Self: 'a,
    {
        Box::pin(self.challenge_inner(id, errors))
    }

    async fn challenge_inner(
        mut self,
        id: &str,
        errors: Vec<FormMessage>,
    ) -> Result<Response, String> {
        let flow = crate::stack::debug_boxed(|| reset_flow(self.realm)).await?;
        let selector = browser::selection::selector_shown(
            self.state.note(browser::selection::SELECTOR_SCREEN),
            id,
        );
        if !selector {
            self.state.remove_note(browser::selection::SELECTOR_SCREEN);
        }
        let page = match execution(&flow, id).and_then(|e| e.authenticator.as_deref()) {
            _ if selector => Page::SelectAuthenticator,
            _ if self.org_select.is_some() => Page::SelectOrganization,
            Some(RESET_OTP) => Page::LoginResetOtp,
            Some(OTP_FORM | CONDITIONAL_OTP_FORM) => Page::LoginTotp,
            Some(WEBAUTHN | WEBAUTHN_PASSWORDLESS)
                if errors
                    .iter()
                    .any(|m| m.message.starts_with("webauthn-error-")) =>
            {
                Page::LoginWebauthnError
            }
            Some(WEBAUTHN | WEBAUTHN_PASSWORDLESS) => Page::LoginWebauthn,
            Some(RECOVERY_CODES) => Page::LoginRecoveryAuthnCodeInput,
            Some(ORGANIZATION) => Page::LoginUsername,
            Some(PASSWORD_FORM) => Page::LoginPassword,
            Some(USERNAME_FORM) => Page::LoginUsername,
            Some(USERNAME_PASSWORD_FORM) => Page::Login,
            Some(CLICK_THROUGH) => Page::Terms,
            _ => Page::LoginResetPassword,
        };
        let code = self
            .tab
            .active_code
            .clone()
            .unwrap_or_else(auth_session::new_code);
        self.tab.active_code = Some(code.clone());
        self.tab.execution = Some(id.to_owned());
        self.state.set_note(session_checks::CURRENT_FLOW_PATH, PATH);
        // `createPasswordReset`: the login hint is the attempted username.
        if let Some(hint) = self.tab.note("login_hint").filter(|h| !h.is_empty()) {
            self.tab.attempted_username = Some(hint.to_owned());
        }
        let mut forms = LoginForms::new(RealmView::of(self.realm));
        forms.realm.localization_texts = crate::stack::debug_boxed(|| {
            crate::email::templates::localization_texts(&self.realm.id)
        })
        .await?;
        forms.locale_inputs = browser::locale_inputs(self.request, Some(&self.tab), None);
        forms.request_path = Some(self.request.path().to_owned());
        forms.client = Some(browser::client_view_for(
            self.request,
            self.realm,
            self.client,
        ));
        forms.tab_id = Some(self.tab.tab_id.clone());
        forms.client_data = Some(self.tab.client_data.clone());
        forms.access_code = Some(code.clone());
        forms.execution = Some(id.to_owned());
        forms.action_uri = Some(self.action_url(Some(&code)));
        // An authenticator's own `createForm` (the click-through's terms page) puts no `authenticationSession` bean.
        if page != Page::Terms && page != Page::SelectOrganization {
            forms.auth_session_id = Some(self.root.id.clone());
        }
        forms.identity_providers = browser::login_providers(self.realm);
        // `context.setAuthenticationSelections(createAuthenticationSelectionList(model))`: the try another way link, or
        // (after `tryAnotherWay`) the select-authenticator page over the execution's options. A form that challenges
        // is `CHALLENGED`.
        let options: Vec<SelectionView> = self
            .selections(&flow)
            .into_iter()
            .map(|e| view(e))
            .collect();
        if !selector {
            browser::selection::mark_challenged(&mut self.state, &flow, id);
        }
        forms.auth = AuthView {
            show_try_another_way_link: !selector && options.len() > 1,
            authentication_selections: if selector { options } else { Vec::new() },
            // `AuthenticationContextBean.getAttemptedUsername`: the note, else the context's user.
            attempted_username: self
                .tab
                .attempted_username
                .clone()
                .or_else(|| self.user.as_ref().map(|u| u.username.clone())),
            ..AuthView::default()
        };
        if page == Page::Terms || page == Page::SelectAuthenticator || page == Page::LoginPassword {
            // `AuthenticationContextBean.showUsername`: the context's user.
            forms.auth.show_username = self.user.is_some();
        }
        if page == Page::Login || page == Page::LoginUsername {
            // `UsernameForm.challenge` and `UsernamePasswordForm.challenge`: the posted form's data.
            forms.form_data = self
                .form_data
                .iter()
                .filter(|(k, _)| k.as_str() != "password")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if forms.form_data.is_empty()
                && let Some(hint) = self.tab.note("login_hint").filter(|h| !h.is_empty())
            {
                forms.form_data.insert("username".into(), hint.to_owned());
            }
            forms.auth.show_username = self.user.is_some() && page == Page::Login;
            // `UsernamePasswordForm.authenticate` with a user already set: `usernameHidden`, `registrationDisabled`.
            if page == Page::Login && self.state.note(USER_SET_BEFORE) == Some("true") {
                forms.form_data.clear();
                forms
                    .attributes
                    .push(("usernameHidden".into(), AttributeValue::Bool(true)));
                forms
                    .attributes
                    .push(("registrationDisabled".into(), AttributeValue::Bool(true)));
            }
        }
        if page == Page::LoginTotp {
            // `createLoginTotp`: the user's OTP credentials, the posted one selected.
            let selected = self.form_data.get("selectedCredentialId").cloned();
            forms.otp_login = self
                .user
                .as_ref()
                .map(|u| super::otp_form::login_view(u, selected.as_deref()));
            forms.auth.show_username = self.user.is_some();
        }
        if let Some((organizations, username)) = self.org_select.take() {
            // `shouldUserSelectOrganization`: the selection page shows the attempted username.
            forms.user_organizations = Some(organizations);
            forms.auth.show_username = true;
            forms.auth.attempted_username = Some(username);
        }
        if let Some(org_page) = self.org_page.take().filter(|_| page == Page::LoginUsername) {
            // The organization authenticator's identity-first page: its login hint, and the realm's brokers or the
            // organization's public ones.
            forms.form_data.clear();
            if let Some(hint) = org_page.login_hint {
                forms.form_data.insert("username".into(), hint);
            }
            if let Some(posted) = self.form_data.get("username") {
                forms.form_data.insert("username".into(), posted.clone());
            }
            forms.auth.show_username = false;
            forms.identity_providers = match &org_page.organization_brokers {
                Some(org) => {
                    forms.realm.registration_allowed = false;
                    crate::oidc::organization::login_providers(self.realm, Some(org), true)
                }
                None => browser::login_providers(self.realm),
            };
        }
        if matches!(page, Page::LoginWebauthn | Page::LoginWebauthnError) {
            let passwordless = execution(&flow, id).and_then(|e| e.authenticator.as_deref())
                == Some(WEBAUTHN_PASSWORDLESS);
            self.webauthn_attributes(&mut forms, page, passwordless);
        }
        if page == Page::LoginRecoveryAuthnCodeInput {
            // `RecoveryAuthnCodeInputLoginBean`: the number of the next code; `AuthenticationContextBean.showUsername`.
            forms.recovery_input_number = self
                .user
                .as_ref()
                .and_then(|u| recovery_credential(u))
                .and_then(|c| next_recovery_code_number(&c.secret_data));
            forms.auth.show_username = self.user.is_some();
        }
        if page == Page::LoginResetOtp {
            forms.otp_login = self
                .user
                .as_ref()
                .map(|u| super::otp_form::login_view(u, None));
            // `AuthenticationContextBean.showUsername`: the context's user (always set for `reset-otp`).
            forms.auth.show_username = self.user.is_some();
        }
        if !errors.is_empty() {
            forms.messages = errors;
            forms.message_type = MessageType::Error;
        }
        let language = forms.locale().to_language_tag();
        let rendered = render_form(self.realm, &forms, page);
        self.save();
        let history = (self.replace_history || self.action).then(|| self.action_url(None));
        let mut headers = std::mem::take(&mut self.headers);
        headers.cookies(self.cookies);
        Ok(match rendered {
            Ok(mut html) => {
                if let Some(url) = history {
                    html = browser::with_history_replace(&html, &url);
                }
                headers.page(self.realm, 200, &language, html)
            }
            Err(r) => r,
        })
    }

    /// `AuthenticationProcessor.getActionUrl` of the reset-credentials path.
    fn action_url(&self, code: Option<&str>) -> String {
        let enc = crate::theme::login_forms::encode_query;
        let mut params = Vec::new();
        if let Some(code) = code {
            params.push(format!("session_code={}", enc(code)));
        }
        if let Some(e) = &self.tab.execution {
            params.push(format!("execution={}", enc(e)));
        }
        params.push(format!("client_id={}", enc(&self.tab.client_id)));
        params.push(format!("tab_id={}", enc(&self.tab.tab_id)));
        params.push(format!("client_data={}", enc(&self.tab.client_data)));
        if let Some(id) =
            browser::signed_auth_session_param(self.request, self.realm, &self.tab.tab_id)
        {
            params.push(format!("auth_session_id={}", enc(&id)));
        }
        // The flow path note `authenticate` (a service account refused in the action, recorded) names the browser flow.
        let path = match self.state.note(session_checks::CURRENT_FLOW_PATH) {
            Some(session_checks::AUTHENTICATE_PATH) => session_checks::AUTHENTICATE_PATH,
            _ => PATH,
        };
        format!(
            "{}?{}",
            crate::oidc::verify::realm_base(self.request, self.realm)
                .join(&format!("/login-actions/{path}")),
            params.join("&")
        )
    }

    /// `ForkFlowException` in `handleBrowserException`: the tab is cloned (`AuthenticationProcessor.clone`) and the
    /// clone runs the browser flow with the success message (its first form).
    async fn fork(
        mut self,
        message: String,
        error: Option<(String, String)>,
        event: &mut EventBuilder,
    ) -> Result<Response, String> {
        self.tab.execution = None;
        self.save();
        let mut clone = AuthSession {
            tab_id: auth_session::new_tab_id(),
            client_uuid: self.tab.client_uuid.clone(),
            client_id: self.tab.client_id.clone(),
            redirect_uri: self.tab.redirect_uri.clone(),
            action: "AUTHENTICATE".into(),
            client_notes: self.tab.client_notes.clone(),
            active_code: None,
            execution: None,
            attempted_username: None,
            client_data: self.tab.client_data.clone(),
        };
        let mut state = TabState::default();
        state.set_note(FORKED_FROM, &self.tab.tab_id);
        if let Some(end) = self
            .state
            .note(required_actions::END_AFTER_REQUIRED_ACTIONS)
        {
            state.set_note(required_actions::END_AFTER_REQUIRED_ACTIONS, end);
        }
        state.set_note(
            session_checks::CURRENT_FLOW_PATH,
            session_checks::AUTHENTICATE_PATH,
        );
        if let Some(n) = self.state.note(NO_AUTH_TYPE) {
            state.set_note(NO_AUTH_TYPE, n);
        }
        required_actions::put_state(&self.root.id, &clone.tab_id, state);
        let mut headers = std::mem::take(&mut self.headers);
        headers.cookies(self.cookies);
        let flow = crate::stack::debug_boxed(|| browser::browser_flow_for(self.realm, self.client))
            .await?;
        let response = match browser::start(&flow)? {
            browser::Step::Challenge(e, form) => {
                clone.execution = Some(e.id.clone());
                let state = FormState {
                    success: error.is_none().then(|| message.clone()),
                    error,
                    replace_history: self.action,
                    form_data: std::mem::take(&mut self.form_data),
                    ..FormState::default()
                };
                crate::stack::debug_boxed(|| {
                    browser::form_page(
                        self.request,
                        self.realm,
                        self.client,
                        &self.root.id,
                        &mut clone,
                        form,
                        state,
                        headers,
                    )
                })
                .await
            }
            browser::Step::NoUser => {
                crate::stack::debug_boxed(|| {
                    browser::unknown_user_page(
                        self.request,
                        self.realm,
                        self.client,
                        &self.root.id,
                        &clone,
                        headers,
                        self.action,
                        event,
                    )
                })
                .await
            }
        };
        save_tab(&mut self.root, &clone);
        Ok(app_initiated_history(
            self.request,
            self.realm,
            &clone,
            response,
        ))
    }

    /// The end of the request a deployed script's `failure`, `forkWith*Message` or `challenge` makes.
    async fn script_stop(
        mut self,
        id: &str,
        stop: super::script_authenticator::Stop,
        event: &mut EventBuilder,
    ) -> Result<Response, String> {
        use super::script_authenticator::Stop;
        match stop {
            Stop::Error {
                event: error,
                message,
            } => {
                event.error(error);
                crate::stack::debug_boxed(|| self.error_page(400, message, false)).await
            }
            Stop::Fork {
                field,
                message,
                success,
                ..
            } => {
                let error = (!success).then(|| (field, message.clone()));
                crate::stack::debug_boxed(|| self.fork(message, error, event)).await
            }
            Stop::Challenge { response, code, .. } => {
                if let Some(code) = code {
                    self.tab.active_code = Some(code);
                }
                let response =
                    super::script_authenticator::challenge_response(self.realm, response);
                crate::stack::debug_boxed(|| {
                    self.finish(Next::Page(id.to_owned(), response), None, event)
                })
                .await
            }
        }
    }

    /// `authenticationComplete()` (`ResetCredsAuthenticationProcessor`, no first broker login): the required actions,
    /// or the end of the login.
    fn complete<'a>(self, event: &'a mut EventBuilder) -> Boxed<'a, Result<Response, String>>
    where
        Self: 'a,
    {
        Box::pin(self.complete_inner(event))
    }

    async fn complete_inner(mut self, event: &mut EventBuilder) -> Result<Response, String> {
        // A first broker login in progress: `FIRST_BROKER_LOGIN_SUCCESS` with the provider, then
        // `redirectToAfterBrokerLoginEndpoint` with a new code.
        if let Some(alias) = self
            .state
            .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
            .map(|c| {
                serde_json::from_str::<serde_json::Value>(c)
                    .ok()
                    .and_then(|v| v.get("identityProviderId")?.as_str().map(str::to_owned))
                    .unwrap_or_default()
            })
        {
            crate::oidc::first_broker_login::set_finished(
                &mut self.state,
                crate::oidc::first_broker_login::FIRST_BROKER_LOGIN_SUCCESS,
                &alias,
            );
            self.tab.execution = None;
            let code = auth_session::new_code();
            self.tab.active_code = Some(code.clone());
            self.save();
            let enc = crate::theme::login_forms::encode_query;
            let location = format!(
                "{}?session_code={}&client_id={}&tab_id={}&client_data={}",
                crate::oidc::verify::realm_base(self.request, self.realm)
                    .join("/broker/after-first-broker-login"),
                enc(&code),
                crate::oidc::browser::form_encode(&self.tab.client_id),
                enc(&self.tab.tab_id),
                enc(&self.tab.client_data),
            );
            let mut headers = std::mem::take(&mut self.headers);
            headers.cookies(self.cookies);
            return Ok(headers.redirect(self.realm, &location, self.action));
        }
        let Some(user) = self.user.clone() else {
            self.save();
            let mut headers = std::mem::take(&mut self.headers);
            headers.cookies(self.cookies);
            return Ok(crate::stack::debug_boxed(|| {
                browser::unknown_user_page(
                    self.request,
                    self.realm,
                    self.client,
                    &self.root.id,
                    &self.tab,
                    headers,
                    self.action,
                    event,
                )
            })
            .await);
        };
        self.tab.execution = None;
        let executions = self.completed();
        self.save();
        let headers = std::mem::take(&mut self.headers);
        crate::stack::debug_boxed(|| {
            required_actions::after_authentication_in(
                self.request,
                self.realm,
                self.client,
                self.root,
                self.tab,
                user,
                executions,
                self.cookies,
                headers,
                event,
                self.action,
            )
        })
        .await
    }
}

/// `removeStoredCredentialById` of each of `ids`, in order (`JpaUserCredentialStore.removeCredentialEntity`): the
/// user's credentials after a removed one move up a place, their version going up with it.
fn removal_writes<'a>(
    credentials: &[crate::users::Credential],
    ids: impl Iterator<Item = &'a str>,
) -> Vec<Write> {
    let mut left: Vec<crate::users::Credential> = credentials.to_vec();
    let mut writes = Vec::new();
    for id in ids {
        let Some(at) = left.iter().position(|c| c.id == id) else {
            continue;
        };
        let current = left.remove(at).priority;
        for c in left.iter_mut().filter(|c| c.priority > current) {
            c.priority -= PRIORITY_DIFFERENCE;
            c.version += 1;
            writes.push(Write::Update {
                table: "credential",
                key: vec![("id", json!(c.id))],
                set: vec![
                    ("priority", json!(c.priority)),
                    ("version", json!(c.version)),
                ],
            });
        }
        writes.push(Write::Delete {
            table: "credential",
            key: vec![("id", json!(id))],
        });
    }
    writes
}

/// `createResponse(LOGIN_RESET_PASSWORD)` (`createPasswordReset()`, `login-reset-password.ftl`) or
/// `createResponse(LOGIN_RESET_OTP)` (`createOtpReset()`, `login-reset-otp.ftl`).
fn render_form(realm: &Realm, forms: &LoginForms, page: Page) -> Result<String, Response> {
    forms
        .render(page)
        .map_err(|e| browser::template_failure(realm, page, &e))
}
