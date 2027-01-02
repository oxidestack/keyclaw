//! The identity provider's post broker login flow: what `IdentityBrokerService` runs after a broker
//! login when the provider names a `post_broker_login_flow_id`.
//!
//! - [`redirect`] (`finishOrRedirectToPostBrokerLogin`): the brokered identity saved in the tab's
//!   `PBL_BROKERED_IDENTITY_CONTEXT` note, whether first broker login ran before, and a `302` to
//!   `login-actions/post-broker-login`; called by `broker::authenticated` (a linked user) and
//!   `afterFirstBrokerLogin` (a user first broker login created or linked).
//! - `GET|POST /realms/{realm}/login-actions/post-broker-login` ([`handle`], `LoginActionsService.brokerLoginFlow`
//!   with `POST_BROKER_LOGIN_PATH`): the provider's flow over the authenticated user; at its end the
//!   `PBL_AUTH_STATE.{alias}` flag and a `302` to `broker/after-post-broker-login`.
//! - `GET /realms/{realm}/broker/after-post-broker-login` ([`after_post_broker_login`],
//!   `IdentityBrokerService.afterPostBrokerLoginFlow`): the flag checked, the notes removed, then
//!   `finishBrokerAuthentication`.
//!
//! The flow runs on the first broker login walker ([`super::drive`] over a [`super::Run`] with this path and the
//! `PBL_BROKERED_IDENTITY_CONTEXT` note): `user-session-limits` (`UserSessionLimitsAuthenticator`,
//! KcOidcUserSessionLimitsBrokerTest: a denial is the 403 error page, `Terminate oldest session` logs the oldest
//! sessions out), `allow-access-authenticator`, `auth-otp-form` (the challenge, its action, `CONFIGURE_TOTP` for a user
//! without one) and `CONDITIONAL` sub-flows (`conditional-client-scope`, KcOidcPostBrokerLoginTest).
//! Any other authenticator is not ported: it answers the server error page. A flow that ends while another provider's
//! first broker login is in progress (`firstBrokerLoginInProgress`) resumes `afterFirstBrokerLogin`.

use std::collections::HashMap;

use serde_json::Value;

use super::{Context, Run, Walked, provider, read_context_at, save_tab, save_untouched};
use crate::http1::{Request, Response};
use crate::oidc::Params;
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, Headers, NO_BACK_BUTTON};
use crate::oidc::event::EventBuilder;
use crate::oidc::login_actions::required_actions::{self, TabState};
use crate::oidc::login_actions::session_checks::{self, Lookup};
use crate::oidc::login_actions::session_limits;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::{Client, Execution};

/// `LoginActionsService.POST_BROKER_LOGIN_PATH`.
pub(super) const PATH: &str = "post-broker-login";
/// The event type of `brokerLoginFlow` on this path.
const EVENT: &str = "IDENTITY_PROVIDER_POST_LOGIN";
/// `PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT`.
pub(super) const CONTEXT_NOTE: &str = "PBL_BROKERED_IDENTITY_CONTEXT";
/// `PostBrokerLoginConstants.PBL_AFTER_FIRST_BROKER_LOGIN`.
const PBL_AFTER_FIRST_BROKER_LOGIN: &str = "PBL_AFTER_FIRST_BROKER_LOGIN";
/// `PostBrokerLoginConstants.PBL_AUTH_STATE_PREFIX`, followed by the provider alias.
const PBL_AUTH_STATE_PREFIX: &str = "PBL_AUTH_STATE.";

/// `finishOrRedirectToPostBrokerLogin` with a post broker login flow: the root session's timestamp renewed, the
/// brokered identity and `wasFirstBrokerLogin` saved, and the `302` to `login-actions/post-broker-login` (with the
/// new session's cookies, when the broker endpoint created it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn redirect(
    request: &Request,
    realm: &Realm,
    root: &mut RootSession,
    tab: AuthSession,
    mut state: TabState,
    context: &Value,
    was_first_broker_login: bool,
    cookies: Option<crate::oidc::cookies::Cookies<'_>>,
) -> Response {
    state.set_note(CONTEXT_NOTE, &context.to_string());
    state.set_note(
        PBL_AFTER_FIRST_BROKER_LOGIN,
        if was_first_broker_login {
            "true"
        } else {
            "false"
        },
    );
    required_actions::put_state(&root.id, &tab.tab_id, state);
    let location = session_checks::flow_url(request, realm, &tab, PATH, None);
    // `authSession.getParentSession().setTimestamp(Time.currentTime())`.
    save_tab(root, tab);
    let mut headers = Headers::default();
    if let Some(cookies) = cookies {
        headers.cookies(cookies);
    }
    headers.redirect(realm, &location, false)
}

/// The answer for `login-actions/post-broker-login` of realm `name` with its authentication session, or `None`
/// (`session_checks::handle` answers a request without one).
pub(super) async fn handle(request: &Request, name: &str) -> Option<Response> {
    let realm = crate::realm::realm(&percent_decode(name))?;
    if crate::oidc::uri_failure(request, &realm).is_some() {
        return None;
    }
    let q = crate::oidc::login_actions::query(request);
    let mut event = EventBuilder::new(&realm, request);
    event.event(EVENT);
    let answer = match crate::stack::debug_boxed(|| {
        session_checks::auth_session(request, &realm, &q, &mut event)
    })
    .await
    {
        Ok(Lookup::Answer(r)) => {
            event.error("Failed to verify login action");
            r
        }
        Ok(Lookup::Found(root, tab)) => {
            match Box::pin(process(request, &realm, &q, root, tab, &mut event)).await {
                Ok(r) => r,
                Err(e) => {
                    crate::oidc::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            }
        }
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// The failure message prefix of a `user-session-limits` denial: [`session_limits`] leaves the walk with it, and
/// [`process`] answers `processFlow`'s catch, the 403 page.
pub(super) const DENIED: &str = "post broker login denied: ";

/// `brokerLoginFlow` once the authentication session is found: `checksForCode`, the serialized context, the flow,
/// then `processFlow` (the first broker login walker over the provider's post broker login flow).
async fn process(
    request: &Request,
    realm: &Realm,
    q: &Params,
    mut root: RootSession,
    mut tab: AuthSession,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    let (root_at_start, tab_at_start) = (root.clone(), tab.clone());
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let execution = q.first("execution");
    let action_request = match q.first("session_code") {
        // `SessionCodeChecks.initialVerify` without a code: a refresh of the current execution's page or of a
        // `CHALLENGED` one, anything else has expired.
        None if execution.is_some_and(|e| {
            tab.execution.as_deref() != Some(e)
                && !super::state_challenged(&root.id, &tab.tab_id, e)
        }) =>
        {
            event.detail("code_id", Some(&root.id));
            event.error("Failed to verify login action");
            return Ok(Box::pin(session_checks::page_expired(
                request, realm, &client, &root.id, &tab, headers, false,
            ))
            .await);
        }
        None => false,
        Some(code) => {
            // `verifyCode`: the active code is used up whether it matches or not.
            let valid = tab.active_code.as_deref() == Some(code);
            tab.active_code = None;
            save_untouched(&mut root, tab.clone());
            if !valid {
                if execution == tab.execution.as_deref() {
                    // "Invalid action code, but execution matches": the current step again, with its message
                    // (`SessionCodeChecks.verifyCode`'s `redirectToExistingFlow`).
                    let mut state = required_actions::state(&root.id, &tab.tab_id);
                    state.set_note(
                        session_checks::FORWARDED_ERROR_MESSAGE,
                        "expiredActionMessage",
                    );
                    required_actions::put_state(&root.id, &tab.tab_id, state);
                    event.detail("code_id", Some(&root.id));
                    event.error("Failed to verify login action");
                    let location = session_checks::flow_url(request, realm, &tab, PATH, execution);
                    return Ok(headers.redirect(realm, &location, request.method == "POST"));
                }
                return Ok(Box::pin(session_checks::page_expired(
                    request, realm, &client, &root.id, &tab, headers, false,
                ))
                .await);
            }
            true
        }
    };
    if let Some(r) = session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::Login,
        event,
    ) {
        return Ok(r);
    }
    if tab.action != "AUTHENTICATE" {
        return Ok(Box::pin(session_checks::page_expired(
            request, realm, &client, &root.id, &tab, headers, false,
        ))
        .await);
    }
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    if state.note(crate::oidc::login_actions::reset_credentials::USER_CHOSEN) == Some("true") {
        // The flow needs the user the provider named; the one chosen for a password reset is not: `restartFlow` at the
        // browser flow (Keycloak 26.8.4).
        event
            .event("RESTART_AUTHENTICATION")
            .detail("code_id", Some(&root.id));
        session_checks::reset_flow(&root, &mut tab, session_checks::AUTHENTICATE_PATH);
        let location = session_checks::flow_url(
            request,
            realm,
            &tab,
            session_checks::AUTHENTICATE_PATH,
            None,
        );
        save_tab(&mut root, tab);
        event.success();
        return Ok(headers.redirect(realm, &location, false));
    }
    // `initialVerify`: the transition from the flow the tab was on.
    if execution.is_none() && session_checks::flow_path(&state, &tab) != PATH {
        state.set_note(session_checks::CURRENT_FLOW_PATH, PATH);
        tab.execution = None;
    }
    let Some(mut context) = read(&state) else {
        let message = "Not found serialized context in authenticationSession.";
        event.error(message);
        return Ok(crate::theme::resources::error_page_with(
            realm,
            request,
            Some(&client),
            400,
            message,
            &[],
        ));
    };
    let alias = context.alias();
    let Some(flow_id) = provider(realm, &alias).and_then(|i| i.post_broker_login_flow_id) else {
        let message = "Flow not configured for identity provider";
        event.error(message);
        return Ok(crate::theme::resources::error_page_with(
            realm,
            request,
            Some(&client),
            400,
            message,
            &[],
        ));
    };
    event
        .detail("code_id", Some(&root.id))
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail("identity_provider", Some(&alias))
        .detail(
            "identity_provider_identity",
            context.broker_username().as_deref(),
        )
        .detail(
            "identity_provider_broker_session_id",
            context.text("brokerSessionId").as_deref(),
        );
    let no_auth_method = event.clone();
    event.detail("auth_method", Some(tab.protocol()));
    // `AUTH_TYPE` is the OIDC authorization request's note, which first broker login's `resetFlow` cleared (also while
    // that flow is in progress: a re-authentication with another provider).
    if tab.protocol() == "openid-connect"
        && state.note(PBL_AFTER_FIRST_BROKER_LOGIN) != Some("true")
        && state
            .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
            .is_none()
    {
        event.detail("auth_type", Some("code"));
    }
    let flow = Box::pin(browser::flow_of(&flow_id)).await?;
    let configs = Box::pin(browser::execution_configs(realm)).await?;
    // "Allow refresh, but rewrite browser history": no `execution` in the request, the flow was not changed.
    let refresh_history = !action_request && execution.is_none() && tab.execution.is_some();
    let mut history = super::History::Keep;
    let mut run = Run {
        request,
        realm,
        client: &client,
        root_id: root.id.clone(),
        tab: &mut tab,
        state: &mut state,
        context: &mut context,
        configs: &configs,
        flow: &flow,
        event,
        no_auth_method,
        replace_history: false,
        refresh_history,
        challenge_once: false,
        path: PATH,
        flow_exceptions: Vec::new(),
        set_cookies: Vec::new(),
        forwarded_info: None,
        pending_error: None,
        ldap_email_refused: false,
    };
    let result = Box::pin(super::drive(
        &mut run,
        &mut root,
        &flow,
        execution,
        action_request,
        &mut history,
        headers,
        &alias,
    ))
    .await;
    let cookies = std::mem::take(&mut run.set_cookies);
    let answer = match result {
        Err(failure) if failure.starts_with(DENIED) => {
            // `processFlow` catches the failure (`handleBrowserException`): its challenge, the 403 page.
            let message = failure[DENIED.len()..].to_owned();
            required_actions::put_state(&root.id, &tab.tab_id, state);
            let mut headers = Headers::default();
            headers.push("Cache-Control", NO_BACK_BUTTON);
            let page = Box::pin(browser::tab_error_page(
                request,
                realm,
                &client,
                &root.id,
                &tab,
                headers,
                false,
                403,
                &message,
                &[],
            ))
            .await;
            save_untouched(&mut root, tab);
            Ok(page)
        }
        Err(failure) if super::is_browser_exception(&failure) => {
            // `processFlow` catches the exception: the authentication session keeps what the flow set before it, and
            // `handleBrowserException` answers (the first broker login's wrapper).
            if let super::History::Flow = history {
                tab.execution = None;
            }
            context.save(&mut state);
            required_actions::put_state(&root.id, &tab.tab_id, state);
            save_tab(&mut root, tab.clone());
            match Box::pin(super::answer_exception(
                request,
                realm,
                event,
                &failure,
                &history,
                &root_at_start,
                &tab_at_start,
                PATH,
            ))
            .await
            {
                Some(page) => Ok(page),
                None => Err(failure),
            }
        }
        other => other,
    };
    answer.map(|r| super::with_cookies(r, cookies))
}

/// `authenticationComplete`: the `PBL_AUTH_STATE.{alias}` flag, then `redirectToAfterBrokerLoginEndpoint` with a new
/// code.
pub(super) fn complete(
    run: &mut Run<'_>,
    root: &mut RootSession,
    headers: Headers,
    alias: &str,
) -> Response {
    super::set_finished(run.state, &format!("{PBL_AUTH_STATE_PREFIX}{alias}"), alias);
    // The executions' statuses stay (`authenticationComplete` clears none): an account linking's second post broker
    // login flow with the same executions finds them successful.
    required_actions::put_state(&run.root_id, &run.tab.tab_id, run.state.clone());
    run.tab.execution = None;
    // `ClientSessionCode.getOrGenerateCode`: a refresh of the finished flow keeps the code already handed out.
    let code = run
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    run.tab.active_code = Some(code.clone());
    let location = after_url(run.request, run.realm, run.tab, &code);
    run.event.success();
    save_tab(root, run.tab.clone());
    headers.redirect(run.realm, &location, run.request.method == "POST")
}

/// `ConditionalClientScopeAuthenticator.matchCondition`: the configured client scope is among the requested ones
/// (`TokenManager.getRequestedClientScopes` of the tab's `scope` note), `negate` inverts; no configuration, no scope
/// named or a scope the realm lacks is no match.
pub(super) fn client_scope_matches(run: &Run<'_>, condition: &Execution) -> bool {
    let Some(config) = run.configs.get(&condition.id) else {
        return false;
    };
    let Some(name) = config.get("client_scope") else {
        return false;
    };
    let negate = config
        .get("negate")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if run.realm.client_scope_by_name(name).is_none() {
        return false;
    }
    let present = crate::user_profile::form::requested_scope_names(
        run.realm,
        run.client,
        run.tab.note("scope"),
    )
    .iter()
    .any(|s| s == name);
    negate != present
}

/// `user-session-limits` as an execution of the walk: it succeeds (and is not run again), or the walk leaves with
/// [`DENIED`] and the error page's message.
pub(super) async fn session_limits(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let config = run.configs.get(&e.id).ok_or_else(|| {
        "java.lang.NullPointerException: user-session-limits without its configuration".to_owned()
    })?;
    let user_id = run
        .state
        .user_id
        .clone()
        .ok_or("the post broker login flow without its user")?;
    if let Some(message) = Box::pin(session_limits_step(
        run.request,
        run.realm,
        run.client,
        &user_id,
        config,
        run.event,
    ))
    .await?
    {
        return Err(format!("{DENIED}{message}"));
    }
    super::mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `UserSessionLimitsAuthenticator.authenticate` over the flow's user: `Some` with the error page's message when it
/// denies, the events sent (one `IDENTITY_PROVIDER_POST_LOGIN_ERROR` per `handleLimitExceeded` denial, then the
/// flow's own).
async fn session_limits_step(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user_id: &str,
    config: &HashMap<String, String>,
    event: &mut EventBuilder,
) -> Result<Option<String>, String> {
    let mut cookies = crate::oidc::cookies::Cookies::new(request, realm);
    let sso = crate::stack::debug_boxed(|| {
        crate::oidc::identity::authenticate(request, realm, &mut cookies)
    })
    .await?;
    let (outcome, denials) = crate::stack::debug_boxed(|| {
        session_limits::authenticate_counted(
            request,
            realm,
            &client.id,
            user_id,
            config,
            sso.as_ref().map(|sso| sso.session.id.as_str()),
            event,
        )
    })
    .await?;
    Ok(match outcome {
        session_limits::Outcome::Passed => None,
        session_limits::Outcome::Denied(message) => {
            for _ in 0..=denials {
                event.error("generic_authentication_error");
            }
            Some(message)
        }
    })
}

/// `Urls.identityProviderAfterPostBrokerLogin`: `broker/after-post-broker-login` with the code and the tab.
fn after_url(request: &Request, realm: &Realm, tab: &AuthSession, code: &str) -> String {
    let enc = crate::theme::login_forms::encode_query;
    format!(
        "{}?session_code={}&client_id={}&client_data={}&tab_id={}",
        crate::oidc::verify::realm_base(request, realm).join("/broker/after-post-broker-login"),
        enc(code),
        browser::form_encode(&tab.client_id),
        enc(&tab.client_data),
        enc(&tab.tab_id),
    )
}

fn read(state: &TabState) -> Option<Context> {
    read_context_at(state, CONTEXT_NOTE)
}

/// `IdentityBrokerService.afterPostBrokerLoginFlow`.
pub async fn after_post_broker_login(request: &Request, realm: &Realm) -> Response {
    let mut event = EventBuilder::new(realm, request);
    event.event("IDENTITY_PROVIDER_LOGIN");
    let answer = match Box::pin(after(request, realm, &mut event)).await {
        Ok(r) => r,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    answer
}

async fn after(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = crate::oidc::login_actions::query(request);
    let (root, tab) = match crate::stack::debug_boxed(|| {
        crate::oidc::broker::parse_session_code(request, realm, &q, event)
    })
    .await?
    {
        crate::oidc::broker::Parsed::Found(root, tab) => (root, tab),
        // The resource method has no `@NoCache`: the checks' error pages go out without the header.
        crate::oidc::broker::Parsed::Answer(mut r) => {
            r.headers.retain(|(k, _)| *k != "Cache-Control");
            return Ok(r);
        }
    };
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    // `redirectToErrorPage(INTERNAL_SERVER_ERROR, IDENTITY_PROVIDER_UNEXPECTED_ERROR, e)`.
    let failure = |event: &mut EventBuilder, e: &str| {
        crate::oidc::log_uncaught(&format!(
            "org.keycloak.broker.provider.IdentityBrokerException: {e}"
        ));
        event.error("identityProviderUnexpectedErrorMessage");
        crate::theme::resources::error_page_with(
            realm,
            request,
            Some(&client),
            500,
            "identityProviderUnexpectedErrorMessage",
            &[],
        )
    };
    let Some(context) = read(&state) else {
        return Ok(failure(
            event,
            "Not found serialized context in clientSession. Note PBL_BROKERED_IDENTITY_CONTEXT was null",
        ));
    };
    let was_first_broker_login = state.note(PBL_AFTER_FIRST_BROKER_LOGIN) == Some("true");
    let alias = context.alias();
    if !super::is_finished(&state, &format!("{PBL_AUTH_STATE_PREFIX}{alias}"), &alias) {
        return Ok(failure(
            event,
            "Invalid request. Not found the flag that post-broker-login flow was finished",
        ));
    }
    state.remove_note(CONTEXT_NOTE);
    state.remove_note(PBL_AFTER_FIRST_BROKER_LOGIN);
    // `afterPostBrokerLoginFlowSuccess`: a login that re-authenticated with a broker while linking another goes back
    // to `afterFirstBrokerLogin`.
    if !was_first_broker_login
        && state
            .note(crate::oidc::broker::BROKERED_CONTEXT_NOTE)
            .is_some()
    {
        return Box::pin(super::resume_after_nested(
            request, realm, event, root, tab, client, state, true,
        ))
        .await;
    }
    let user = match &state.user_id {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id(id)).await?,
        None => None,
    };
    let Some(user) = user else {
        return Err("the post broker login's user is gone".into());
    };
    event
        .user(Some(&user.id))
        .detail("username", Some(&user.username));
    crate::stack::debug_boxed(|| {
        super::finish(
            request, realm, &client, root, tab, state, &context, user, event,
        )
    })
    .await
    .map(super::no_cache)
}
