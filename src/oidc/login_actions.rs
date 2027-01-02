//! `GET` and `POST /realms/{realm}/login-actions/authenticate` (`LoginActionsService.authenticate`): the login form's
//! post, and the current form again (the language links: `kc_locale`, `LocaleUtil.processLocaleParam`).
//! The authentication session is the one the `AUTH_SESSION_ID` cookie and the `tab_id` name (`SessionCodeChecks`);
//! the username/password form validates the user (`AbstractUsernameFormAuthenticator`), a failure renders the form
//! again with its error, a success ends the flow (`browser::finish`).

use std::collections::BTreeMap;

use super::auth_session::{self, AuthSession};
use super::browser::{self, Authenticated, Form, FormState, Headers, NO_BACK_BUTTON, Walked};
use super::cookies::{self, Cookies};
use super::event::{EventBuilder, details};
use super::{Params, form, password};
use crate::admin::attack_detection;
use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::store;
use crate::theme::messages::locale;
use crate::theme::resources::error_page;
use crate::users::User;

pub mod client_data;
pub mod consent;
pub mod detached_info;
mod identity_first;
pub mod otp_form;
pub mod passkeys;
pub mod recovery_codes;
pub mod required_actions;
pub mod reset_credentials;
pub(crate) mod script_authenticator;
pub mod session_checks;
pub mod session_limits;

use session_checks::Lookup;

/// The answer for `/realms/{realm}/login-actions/authenticate`, or `None` for any other path or method.
pub async fn handle(request: &Request) -> Option<Response> {
    if let Some(r) = form_refused(request) {
        return Some(r);
    }
    if let Some(r) = boxed(|| reset_credentials::handle(request)).await {
        return Some(r);
    }
    // First broker login with its authentication session.
    if let Some(r) = boxed(|| super::first_broker_login::handle(request)).await {
        return Some(r);
    }
    if let Some(r) = boxed(|| session_checks::handle(request)).await {
        return Some(r);
    }
    if let Some(r) = boxed(|| consent::handle(request)).await {
        return Some(r);
    }
    if let Some(r) = boxed(|| required_actions::handle(request)).await {
        return Some(r);
    }
    if let Some(r) = boxed(|| detached_info::handle(request)).await {
        return Some(r);
    }
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/authenticate" || !matches!(request.method.as_str(), "POST" | "GET") {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    // `RealmsResource.resolveRealmAndUpdateSession`: a realm `frontendUrl` that does not build fails the resource.
    if let Some(e) = super::uri_failure(request, &realm) {
        super::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    let mut event = EventBuilder::new(&realm, request);
    let answer = match boxed(|| process(request, &realm, &mut event)).await {
        Ok(r) => r,
        Err(e) => {
            super::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// The form limits of `LoginActionsService`'s `POST` resource methods, once the realm is resolved and
/// before the method reads anything: `None` for any other request.
fn form_refused(request: &Request) -> Option<Response> {
    if request.method != "POST" {
        return None;
    }
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let resource = tail.strip_prefix("login-actions/")?;
    let resource = resource.strip_suffix('/').unwrap_or(resource);
    if !matches!(
        resource,
        "authenticate"
            | "registration"
            | "reset-credentials"
            | "required-action"
            | "first-broker-login"
            | "post-broker-login"
            | "consent"
    ) {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    // The no-back-button cache control `LoginActionsService` set before the exception, kept on its answer.
    let mut r = super::form_refused(request, &realm)?;
    r.headers.insert(
        0,
        ("Cache-Control", super::browser::NO_BACK_BUTTON.to_owned()),
    );
    Some(r)
}

/// `AuthenticationProcessor.resetFlow` of a tab and `LoginActionsService.processFlowFromPath` with an error message
/// (an expired action token with an authentication session): for the `authenticate` path the browser flow's first
/// form with the message, for the `reset-credentials` path the reset flow's. `None` for the `registration` path, which
/// this does not restart.
pub async fn restart_flow_with_message(
    request: &Request,
    realm: &Realm,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    message: &str,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let path = tab
        .note(session_checks::APP_INITIATED_FLOW)
        .unwrap_or(session_checks::AUTHENTICATE_PATH)
        .to_owned();
    if path != session_checks::AUTHENTICATE_PATH && path != reset_credentials::PATH {
        return Ok(None);
    }
    session_checks::reset_flow(&root, &mut tab, &path);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.set_note(session_checks::FORWARDED_ERROR_MESSAGE, message);
    required_actions::put_state(&root.id, &tab.tab_id, state);
    save(&mut root, tab);
    // `processAuthentication(false, null, authSession, errorMessage)`: the request names the tab (`client_id`,
    // `tab_id`) and no `session_code` or `execution`, so it renders the flow's current form.
    // `processFlowFromPath` works on the authentication session, not on the request's `execution`: a link's
    // `execution` (the step the mail was sent from) would make the walk answer page expired.
    let target = match request.target.split_once('?') {
        Some((path, query)) => {
            let kept: Vec<&str> = query
                .split(crate::realm::http::QUERY_SEPARATORS)
                .filter(|p| !p.is_empty())
                .filter(|p| {
                    let name = p.split('=').next().unwrap_or("");
                    !matches!(name, "execution" | "session_code" | "key")
                })
                .collect();
            format!("{path}?{}", kept.join("&"))
        }
        None => request.target.clone(),
    };
    let restarted = Request {
        method: "GET".to_owned(),
        target,
        headers: request.headers.clone(),
        body: Vec::new(),
        peer: request.peer,
        forwarded_for: request.forwarded_for.clone(),
    };
    if path == reset_credentials::PATH {
        // `processResetCredentials(false, null, authSession, errorMessage)`.
        return crate::stack::debug_boxed(|| reset_credentials::restart(&restarted, realm, event))
            .await
            .map(Some);
    }
    crate::stack::debug_boxed(|| process(&restarted, realm, event))
        .await
        .map(Some)
}

/// The JAX-RS answer for a `/realms/{realm}/login-actions/...` request no resource method of `LoginActionsService`
/// serves (after every login-actions handler declined): `OPTIONS` the automatic `200` with every method the resource
/// has, `GET`, `HEAD` and `POST` a `404` (`HEAD` without length or body), any other method a `405`; each after the no-back-button cache control.
pub fn unmatched(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    tail.strip_prefix("login-actions/")?;
    let realm = crate::realm::realm(&percent_decode(name))?;
    let mut r = match request.method.as_str() {
        "OPTIONS" => {
            let r = crate::http1::Response::new(200)
                .header("Cache-Control", NO_BACK_BUTTON)
                .header("Allow", "HEAD, POST, GET, OPTIONS");
            return Some(
                crate::realm::http::security_headers(r, Some(&realm), false)
                    .header("content-length", "0"),
            );
        }
        // HEAD carries neither the length nor the body.
        "HEAD" => crate::realm::http::security_headers(
            crate::http1::Response::new(404).header("Content-Type", "application/json"),
            Some(&realm),
            true,
        ),
        "GET" | "POST" => {
            crate::realm::http::json(Some(&realm), 404, r#"{"error":"HTTP 404 Not Found"}"#)
        }
        _ => crate::realm::http::json(
            Some(&realm),
            405,
            r#"{"error":"HTTP 405 Method Not Allowed"}"#,
        ),
    };
    r.headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    Some(r)
}

pub(super) fn query(request: &Request) -> Params {
    let q = request.target.split_once('?').map_or("", |(_, q)| q);
    Params(
        q.split(crate::realm::http::QUERY_SEPARATORS)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (
                    percent_decode(&k.replace('+', " ")),
                    percent_decode(&v.replace('+', " ")),
                )
            })
            .collect(),
    )
}

/// The outcome of the username/password form.
enum Outcome {
    Success(User),
    /// The form again with an error on a field (`None`: the page's global message).
    Challenge {
        field: Option<&'static str>,
        message: &'static str,
    },
    /// An exception (its `Throwable.toString`) no catch handles: `handleBrowserException`'s 400 page.
    Thrown(String),
    /// The form names another user than the flow's (`USER_CONFLICT`): `handleBrowserException`'s generic answer.
    Conflict,
}

/// Every await below goes through [`boxed`]: inline, a debug build kept a slot for each callee's future in this poll
/// frame (465 KB), and an expired action token's flow restart (`restart_flow_with_message`) overflowed the worker's
/// stack.
async fn process(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = query(request);
    event.event("LOGIN");
    // `SessionCodeChecks.initialVerifyAuthSession`: the tab of the cookie's root session, else the restart cookie.
    let (mut root, mut tab) =
        match boxed(|| session_checks::auth_session(request, realm, &q, event)).await? {
            Lookup::Found(root, tab) => (root, tab),
            Lookup::Answer(response) => return Ok(response),
        };
    let Some(client) = realm.any_client_by_id(&tab.client_uuid) else {
        event.error("client_not_found");
        return Ok(error_page(realm, request, 400, "clientNotFoundMessage"));
    };
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut cookies = Cookies::new(request, realm);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let execution = q.first("execution");
    // `SessionCodeChecks.initialVerify`.
    let action_request = match q.first("session_code") {
        None => {
            // A move from another flow (the registration form's "back to login"): the browser flow from its start.
            let path = session_checks::flow_path(&state, &tab);
            if execution.is_none()
                && tab.action == "AUTHENTICATE"
                && state.note(reset_credentials::USER_CHOSEN) == Some("true")
            {
                // `UsernamePasswordForm.authenticate`: the user chosen for a password reset is not this flow's, which
                // starts over without one (Keycloak 26.8.4).
                session_checks::reset_flow(&root, &mut tab, session_checks::AUTHENTICATE_PATH);
                state = required_actions::state(&root.id, &tab.tab_id);
            } else if execution.is_none()
                && path != session_checks::AUTHENTICATE_PATH
                && tab.action == "AUTHENTICATE"
            {
                state.set_note(
                    session_checks::CURRENT_FLOW_PATH,
                    session_checks::AUTHENTICATE_PATH,
                );
                required_actions::put_state(&root.id, &tab.tab_id, state.clone());
                tab.execution = None;
            }
            // `SessionCodeChecks.initialVerify`: another execution is page expired unless it is `CHALLENGED`.
            let mut from_top = false;
            let other = match execution {
                Some(e) if Some(e) != tab.execution.as_deref() => {
                    let flow = boxed(|| {
                        browser::browser_flow_for_tab(realm, client, &root.id, &tab.tab_id)
                    })
                    .await?;
                    let challenged = session_checks::challenged_stored(
                        &state,
                        &flow,
                        tab.execution.as_deref(),
                        e,
                    );
                    // An authenticator left through try another way: `authenticate()` runs the flow from its top
                    // (the selector screen when one is displayed), whichever execution the request names.
                    from_top = challenged
                        && !browser::selection::selector_shown(
                            state.note(browser::selection::SELECTOR_SCREEN),
                            tab.execution.as_deref().unwrap_or_default(),
                        )
                        && browser::form_of(&flow, e).is_some();
                    if from_top {
                        let completed = completed_executions(&root.id, &tab.tab_id);
                        let done: Vec<&str> = completed.iter().map(String::as_str).collect();
                        match state.user_id.as_deref() {
                            None => {
                                if let Some(browser::Step::Challenge(first, _)) =
                                    browser::first_step(&flow, &done)
                                {
                                    tab.execution = Some(first.id.clone());
                                }
                            }
                            // `authenticate()` with the user set (the OTP form after the password): `processFlow`
                            // over the flow's statuses, which picks the first alternative left.
                            Some(user_id) => {
                                if let Some(user) = crate::stack::debug_boxed(|| {
                                    crate::users::by_id_in(&realm.id, user_id)
                                })
                                .await?
                                {
                                    let configs = crate::stack::debug_boxed(|| {
                                        browser::execution_configs(realm)
                                    })
                                    .await?;
                                    let facts = browser::UserFacts::of(realm, &user, &["password"]);
                                    let ctx = browser::Ctx {
                                        completed: &done,
                                        user: Some(&facts),
                                        configs: &configs,
                                        organizations: Some(
                                            realm.attribute("organizationsEnabled") == Some("true"),
                                        ),
                                        redirector: None,
                                        organization: None,
                                        headers: Some(&request.headers),
                                        pass_through: None,
                                    };
                                    if let Some(Walked::Challenge(first, _)) =
                                        browser::walk_flow(&flow, &ctx)
                                    {
                                        tab.execution = Some(first.id.clone());
                                    }
                                }
                            }
                        }
                    }
                    !challenged
                }
                _ => false,
            };
            let _ = from_top;
            if other {
                browser::process_locale_param(
                    realm,
                    q.first(locale::KC_LOCALE_PARAM),
                    &tab,
                    &mut cookies,
                );
                headers.cookies(cookies);
                let response = boxed(|| {
                    session_checks::page_expired(
                        request, realm, client, &root.id, &tab, headers, false,
                    )
                })
                .await;
                save_untouched(&mut root, tab);
                return Ok(response);
            }
            false
        }
        Some(code) => {
            // `verifyCode`: the active code is used up whether it matches or not.
            let valid = tab.active_code.as_deref() == Some(code);
            tab.active_code = None;
            save_untouched(&mut root, tab.clone());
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
                    return Ok(headers.redirect(realm, &location, request.method == "POST"));
                }
                browser::process_locale_param(
                    realm,
                    q.first(locale::KC_LOCALE_PARAM),
                    &tab,
                    &mut cookies,
                );
                headers.cookies(cookies);
                return Ok(boxed(|| {
                    session_checks::page_expired(
                        request, realm, client, &root.id, &tab, headers, false,
                    )
                })
                .await);
            }
            // An action request names its execution as the last processed one.
            if let Some(e) = execution {
                state.set_note(required_actions::LAST_PROCESSED_EXECUTION, e);
                required_actions::put_state(&root.id, &tab.tab_id, state.clone());
            }
            true
        }
    };
    // `verifyActiveAndValidAction(AUTHENTICATE, LOGIN)`: the action's lifespan first (`isActionActive`).
    if let Some(response) = session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::Login,
        event,
    ) {
        return Ok(response);
    }
    // A tab at its required actions has left the login form (`isValidAction`).
    if tab.action != "AUTHENTICATE" {
        browser::process_locale_param(realm, q.first(locale::KC_LOCALE_PARAM), &tab, &mut cookies);
        if tab.action == required_actions::REQUIRED_ACTIONS {
            headers.cookies(cookies);
            let response = boxed(|| {
                session_checks::page_expired(request, realm, client, &root.id, &tab, headers, false)
            })
            .await;
            save(&mut root, tab);
            return Ok(response);
        }
        // `ErrorPage.error(session, authSession, ...)`: a page of the authentication session.
        let mut r = crate::theme::resources::session_error_page(
            realm,
            request,
            Some(client),
            400,
            "expiredCodeMessage",
            locale::requested(&tab.tab_id),
        );
        r.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        return Ok(r);
    }
    event.detail("code_id", Some(&root.id));
    browser::process_locale_param(realm, q.first(locale::KC_LOCALE_PARAM), &tab, &mut cookies);
    // `processFlow`: the error a previous request forwarded.
    let forwarded = state
        .note(session_checks::FORWARDED_ERROR_MESSAGE)
        .map(str::to_owned);
    if forwarded.is_some() {
        state.remove_note(session_checks::FORWARDED_ERROR_MESSAGE);
        required_actions::put_state(&root.id, &tab.tab_id, state.clone());
    }
    let posted = Params(form(request));
    if !action_request {
        // `processor.authenticate()`: the flow's current form again, or its first one after a restart.
        // `SHOULD_UPDATE_BROWSER_HISTORY` when the flow already rendered a step (it then holds an active code; a
        // PAR redirect's tab has its first execution chosen but not rendered).
        let replace_history =
            execution.is_none() && tab.execution.is_some() && tab.active_code.is_some();
        // `authenticateOnly`: the event's details, then `validateUser` of the authenticated user.
        flow_details(event, &tab);
        if let Some(response) = boxed(|| {
            disabled_user_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                &mut headers,
                &mut cookies,
                replace_history,
                event,
            )
        })
        .await?
        {
            save(&mut root, tab);
            return Ok(response);
        }
        // `CookieAuthenticator`'s forwarded info message for a restarted flow's first form.
        let mut restarted_info = None;
        if tab.execution.is_none() {
            let mut fresh = required_actions::state(&root.id, &tab.tab_id);
            browser::selection::reset(&mut fresh);
            required_actions::put_state(&root.id, &tab.tab_id, fresh);
            let flow =
                boxed(|| browser::browser_flow_for_tab(realm, client, &root.id, &tab.tab_id))
                    .await?;
            // `CookieAuthenticator` of the flow run from its start (a pushed request's redirect): the SSO session,
            // in an organization's scope through the organization authenticator.
            let cookie = boxed(|| {
                super::authorize::cookie_authenticate(
                    request,
                    realm,
                    &flow,
                    &root.id,
                    &tab,
                    &mut cookies,
                )
            })
            .await?;
            let (sso, reauthenticate) = match cookie {
                super::authorize::CookieAuth::None => (None, None),
                super::authorize::CookieAuth::Sso(sso) => (Some(sso), None),
                super::authorize::CookieAuth::Reauthenticate {
                    user,
                    step_up,
                    store,
                } => (None, Some((user, step_up, store))),
            };
            if let Some(sso) = sso {
                let org_step =
                    match boxed(|| super::organization::is_organization_context(realm, &tab))
                        .await?
                    {
                        true => {
                            boxed(|| {
                                super::organization::step(
                                    realm,
                                    &flow,
                                    &root.id,
                                    &tab,
                                    None,
                                    Some((&sso.user, true)),
                                )
                            })
                            .await?
                        }
                        false => None,
                    };
                let walked = match &org_step {
                    None => Some(Walked::Successful),
                    Some(step) => {
                        let facts = browser::UserFacts::of(realm, &sso.user, &[]);
                        let configs = boxed(|| browser::execution_configs(realm)).await?;
                        let ctx = browser::Ctx {
                            completed: &[],
                            user: Some(&facts),
                            configs: &configs,
                            organizations: Some(true),
                            redirector: None,
                            organization: Some(step),
                            headers: Some(&request.headers),
                            pass_through: None,
                        };
                        browser::walk_flow(&flow, &ctx)
                    }
                };
                match walked {
                    Some(Walked::Successful) => {
                        if let Some(step) = &org_step {
                            boxed(|| super::organization::commit(step, &root.id, &mut tab, None))
                                .await?;
                        }
                        // `updateAuthenticationSessionAfterSuccessfulAuthentication`: the restart cookie goes with the
                        // root session.
                        if auth_session::success_removes_root(realm, &root.id, &tab.tab_id) {
                            cookies.expire(cookies::AUTH_RESTART);
                        }
                        root.tabs.retain(|t| t.tab_id != tab.tab_id);
                        return boxed(|| {
                            super::authorize::cookie_login(
                                request, realm, client, root, tab, sso, cookies, headers, event,
                            )
                        })
                        .await;
                    }
                    Some(Walked::Challenge(e, Form::Organization)) => {
                        let step = org_step
                            .as_ref()
                            .expect("the organization authenticator's step");
                        boxed(|| super::organization::commit(step, &root.id, &mut tab, None))
                            .await?;
                        tab.execution = Some(e.id.clone());
                        headers.cookies(cookies);
                        let response = boxed(|| {
                            super::organization::respond(
                                request,
                                realm,
                                client,
                                &root.id,
                                &mut tab,
                                &step.outcome,
                                BTreeMap::new(),
                                headers,
                                event,
                                replace_history,
                            )
                        })
                        .await;
                        save(&mut root, tab);
                        return Ok(response);
                    }
                    _ => {}
                }
            }
            // `CookieAuthenticator` attempted: the flow on with the cookie's user (a re-authentication or a step-up)
            // and the authentication's step-up state, else without a user.
            let (cookie_user, step_up, mut acr_store) = match reauthenticate {
                Some((user, step_up, store)) => (Some(user), step_up, store),
                None => (None, false, browser::acr_store(&root.id, &tab)),
            };
            if let Some(user) = &cookie_user
                && state.has_other_user(&user.id)
            {
                // `Result.setUser`: another user already set is `USER_CONFLICT`.
                headers.cookies(cookies);
                let response = boxed(|| {
                    browser::unknown_user_page(
                        request, realm, client, &root.id, &tab, headers, false, event,
                    )
                })
                .await;
                save(&mut root, tab);
                return Ok(response);
            }
            let org_step = boxed(|| {
                super::organization::step(
                    realm,
                    &flow,
                    &root.id,
                    &tab,
                    None,
                    cookie_user.as_ref().map(|u| (u, false)),
                )
            })
            .await?;
            let facts = cookie_user
                .as_ref()
                .map(|u| browser::UserFacts::of(realm, u, &[]));
            let started = boxed(|| {
                browser::start_with_organization(
                    realm,
                    &flow,
                    org_step.as_ref(),
                    facts.as_ref(),
                    &mut acr_store,
                    Some(&request.headers),
                )
            })
            .await?;
            browser::save_acr_store(&root.id, &tab.tab_id, &acr_store);
            let step = match started {
                browser::Started::Step(step) => step,
                browser::Started::WithUser { successful: false } => browser::Step::NoUser,
                browser::Started::WithUser { successful: true } => {
                    return Err("a browser flow that succeeds for the cookie's user without a form is not supported".into());
                }
            };
            match step {
                browser::Step::Challenge(e, Form::IdpRedirect) => {
                    // `IdentityProviderAuthenticator.redirect`: `forceChallenge` with a `303` to the broker.
                    tab.execution = Some(e.id.clone());
                    let Some(location) =
                        boxed(|| browser::idp_redirect_location(request, realm, &mut tab, e, None))
                            .await?
                    else {
                        return Err("identity provider redirector without a target".into());
                    };
                    headers.cookies(cookies);
                    save(&mut root, tab);
                    event.rollback();
                    return Ok(headers.redirect_with(realm, 303, &location, request));
                }
                browser::Step::Challenge(e, Form::Organization) => {
                    let Some(step) = org_step.as_ref() else {
                        return Err("organization authenticator without a decision".into());
                    };
                    boxed(|| super::organization::commit(step, &root.id, &mut tab, None)).await?;
                    tab.execution = Some(e.id.clone());
                    headers.cookies(cookies);
                    let response = boxed(|| {
                        super::organization::respond(
                            request,
                            realm,
                            client,
                            &root.id,
                            &mut tab,
                            &step.outcome,
                            BTreeMap::new(),
                            headers,
                            event,
                            replace_history,
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    return Ok(response);
                }
                browser::Step::Challenge(e, form) => {
                    if let Some(step) = org_step.as_ref() {
                        boxed(|| super::organization::commit(step, &root.id, &mut tab, Some(form)))
                            .await?;
                    }
                    tab.execution = Some(e.id.clone());
                    if let Some(user) = &cookie_user {
                        // The first form for the cookie's user, with `CookieAuthenticator`'s forwarded message.
                        if matches!(form, Form::Otp | Form::RecoveryCodes) {
                            let mut state = required_actions::state(&root.id, &tab.tab_id);
                            state.user_id = Some(user.id.clone());
                            required_actions::put_state(&root.id, &tab.tab_id, state);
                        } else {
                            browser::set_user_before_password_form(&root.id, &tab.tab_id, user);
                        }
                        restarted_info = super::authorize::forwarded_info(&tab, step_up);
                    }
                }
                browser::Step::NoUser => {
                    headers.cookies(cookies);
                    let response = boxed(|| {
                        browser::unknown_user_page(
                            request, realm, client, &root.id, &tab, headers, false, event,
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    return Ok(response);
                }
            }
        }
        // `processor.authenticate()` runs the organization authenticator again for the form it showed: the identity-first
        // page of the organization the session remembers (`kc.org`), not the realm's.
        if restarted_info.is_none()
            && let Some(current) = tab.execution.clone()
        {
            let flow =
                boxed(|| browser::browser_flow_for_tab(realm, client, &root.id, &tab.tab_id))
                    .await?;
            if browser::form_of(&flow, &current) == Some(Form::Organization)
                && let Some(step) =
                    boxed(|| super::organization::step(realm, &flow, &root.id, &tab, None, None))
                        .await?
                && let super::organization::Outcome::IdentityFirst(page) = &step.outcome
            {
                step.reached
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                headers.cookies(cookies);
                boxed(|| super::organization::commit(&step, &root.id, &mut tab, None)).await?;
                // The error a previous request forwarded (`processFlow`) shows on the page.
                let outcome = super::organization::Outcome::IdentityFirst(
                    super::organization::IdentityFirst {
                        error: forwarded
                            .clone()
                            .map(|m| ("global".to_owned(), m))
                            .or_else(|| page.error.clone()),
                        organization_brokers: page.organization_brokers.clone(),
                        login_hint: page.login_hint.clone(),
                    },
                );
                let response = boxed(|| {
                    super::organization::respond(
                        request,
                        realm,
                        client,
                        &root.id,
                        &mut tab,
                        &outcome,
                        BTreeMap::new(),
                        headers,
                        event,
                        replace_history,
                    )
                })
                .await;
                save(&mut root, tab);
                event.rollback();
                return Ok(response);
            }
        }
        headers.cookies(cookies);
        let state = FormState {
            error: forwarded.map(|m| ("global".to_owned(), m)),
            info: restarted_info,
            replace_history,
            ..FormState::default()
        };
        let response =
            boxed(|| render(request, realm, client, &root.id, &mut tab, state, headers)).await;
        save(&mut root, tab);
        event.rollback();
        return Ok(response);
    }
    // `authenticationAction`: a post for another execution (a page refresh) shows the page expired.
    if execution.is_none() || execution != tab.execution.as_deref() {
        headers.cookies(cookies);
        let response = boxed(|| {
            session_checks::page_expired(request, realm, client, &root.id, &tab, headers, true)
        })
        .await;
        save(&mut root, tab);
        event.rollback();
        return Ok(response);
    }

    // `authenticationAction`: `validateUser` of the authenticated user, then the event's details.
    if let Some(response) = boxed(|| {
        disabled_user_page(
            request,
            realm,
            client,
            &root.id,
            &tab,
            &mut headers,
            &mut cookies,
            true,
            event,
        )
    })
    .await?
    {
        save(&mut root, tab);
        return Ok(response);
    }
    flow_details(event, &tab);

    let flow =
        boxed(|| browser::browser_flow_for_tab(realm, client, &root.id, &tab.tab_id)).await?;
    let current = tab.execution.clone().unwrap_or_default();
    // `DefaultAuthenticationFlow.processAction`: the try another way link and a selected authenticator come before
    // the authenticator's own action.
    if posted.first("tryAnotherWay").is_some() || posted.first("authenticationExecution").is_some()
    {
        return boxed(|| {
            select_authenticator(
                request, realm, client, root, tab, &flow, &posted, cookies, headers, event,
            )
        })
        .await;
    }
    // `ScriptBasedAuthenticator.action` of a deployed script authenticator's challenge.
    if script_authenticator::find(&flow, &current).is_some() {
        return boxed(|| {
            script_authenticator::run_action(
                request, realm, client, root, tab, &flow, &posted, cookies, headers, event,
            )
        })
        .await;
    }
    match browser::form_of(&flow, &current) {
        Some(form @ (Form::ClickThrough | Form::PushButton)) => {
            return boxed(|| {
                click_through(
                    request,
                    realm,
                    client,
                    root,
                    tab,
                    &flow,
                    form,
                    &posted,
                    cookies,
                    headers,
                    event,
                    Ending::LOGIN_ACTIONS,
                )
            })
            .await;
        }
        Some(Form::Negotiate) => {
            return boxed(|| {
                negotiate_action(
                    request, realm, client, root, tab, &flow, cookies, headers, event,
                )
            })
            .await;
        }
        Some(Form::X509) => {
            return boxed(|| {
                x509_confirmation(
                    request,
                    realm,
                    client,
                    root,
                    tab,
                    &flow,
                    &posted,
                    cookies,
                    headers,
                    event,
                    Ending::LOGIN_ACTIONS,
                )
            })
            .await;
        }
        Some(form @ (Form::Otp | Form::RecoveryCodes)) => {
            return boxed(|| {
                second_factor(
                    request, realm, client, root, tab, &flow, form, &posted, cookies, headers,
                    event,
                )
            })
            .await;
        }
        Some(form @ (Form::WebAuthn | Form::WebAuthnPasswordless)) => {
            return boxed(|| {
                webauthn(
                    request, realm, client, root, tab, &flow, form, &posted, cookies, headers,
                    event,
                )
            })
            .await;
        }
        Some(Form::Organization) => {
            return boxed(|| {
                organization(
                    request, realm, client, root, tab, &flow, &posted, cookies, headers, event,
                )
            })
            .await;
        }
        Some(Form::Username) => {
            return boxed(|| {
                identity_first::username_form(
                    request, realm, client, root, tab, &flow, &posted, cookies, headers, event,
                )
            })
            .await;
        }
        Some(Form::Password) => {
            return boxed(|| {
                identity_first::password_form(
                    request, realm, client, root, tab, &flow, &posted, cookies, headers, event,
                )
            })
            .await;
        }
        _ => {}
    }

    let mut form_data: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &posted.0 {
        form_data.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let mut writes = Vec::new();
    // The credential type the form authenticated with (`context.success(type)`).
    let mut credential = "password";
    let mut passkey_error = false;
    let mut typed_user = false;
    let outcome = if passkeys::enabled(realm)
        && passkeys::posted(&posted)
        && browser::form_of(&flow, &current) == Some(Form::UsernamePassword)
    {
        // `UsernamePasswordForm.action`: a passkey form submission goes to the webauthn authenticator.
        let tab_state = required_actions::state(&root.id, &tab.tab_id);
        let selected = match tab_state.user_id.as_deref() {
            Some(id) => boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
            None => None,
        };
        let had_user = selected.is_some();
        let failed =
            boxed(|| passkeys::action(request, realm, &tab_state, &posted, event, selected))
                .await?;
        match failed {
            passkeys::Action::Success(user) => {
                credential = passkeys::PASSWORDLESS;
                Outcome::Success(*user)
            }
            failure @ (passkeys::Action::Failed(_) | passkeys::Action::FailedUser(..)) => {
                let (message, typed) = match failure {
                    passkeys::Action::Failed(case) => (case, None),
                    passkeys::Action::FailedUser(case, user) => (case, Some(user)),
                    _ => unreachable!(),
                };
                if let Some(user) = &typed {
                    // `processor.logFailure` against the user the typed username set.
                    crate::stack::debug_boxed(|| {
                        attack_detection::failed_login_after(realm, request, &user.id, event)
                    })
                    .await?;
                }
                // The oracle answers the conflict of two users, and any failure of a typed user that holds no
                // passkey, with a bare 500 (its error response is built on a user the conditional UI cannot fill
                // the form for).
                let no_passkey = typed.as_ref().is_some_and(|u| {
                    !u.credentials
                        .iter()
                        .any(|c| c.kind == passkeys::PASSWORDLESS)
                });
                if message == "webauthn-error-different-user" || no_passkey {
                    save(&mut root, tab);
                    let body = r#"{"error":"HTTP 500 Internal Server Error","error_description":"For more on this error consult the server log."}"#;
                    let r = Response::new(500)
                        .header("Cache-Control", "no-store, must-revalidate, max-age=0")
                        .header("content-length", body.len().to_string())
                        .header("Content-Type", "application/json");
                    return Ok(
                        crate::realm::http::security_headers(r, Some(realm), true).body(body)
                    );
                }
                if let Some(user) = &typed {
                    // `validateUser` set the context's user and the attempted username before the assertion failed:
                    // the login form again is the one of a flow with a user.
                    let mut state = required_actions::state(&root.id, &tab.tab_id);
                    state.user_id = Some(user.id.clone());
                    required_actions::put_state(&root.id, &tab.tab_id, state);
                    typed_user = true;
                    if !had_user
                        && let Some(name) = posted
                            .first("username")
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                    {
                        tab.attempted_username = Some(name.to_owned());
                    }
                }
                // `setError(errorCase, "")`: the message's `{0}` is the empty string.
                passkey_error = true;
                Outcome::Challenge {
                    field: None,
                    message,
                }
            }
            passkeys::Action::Attempted(_) => {
                // `context.attempted()` on a required form: the flow ends without a user, its execution reset.
                tab.execution = None;
                headers.cookies(cookies);
                let response = boxed(|| {
                    browser::unknown_user_page(
                        request, realm, client, &root.id, &tab, headers, true, event,
                    )
                })
                .await;
                save(&mut root, tab);
                return Ok(response);
            }
        }
    } else {
        boxed(|| {
            validate(
                request,
                realm,
                &root.id,
                &posted,
                &mut tab,
                event,
                &mut writes,
            )
        })
        .await?
    };
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    match outcome {
        Outcome::Thrown(exception) => {
            headers.cookies(cookies);
            let response = boxed(|| {
                browser::thrown_page(
                    request, realm, client, &root.id, &tab, headers, true, event, &exception,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        Outcome::Conflict => {
            headers.cookies(cookies);
            let response = boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root.id, &tab, headers, true, event,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        Outcome::Challenge { field, message } => {
            // `AbstractUsernameFormAuthenticator.challenge`: with the username hidden, errors go to the password.
            let hidden = required_actions::state(&root.id, &tab.tab_id)
                .note(super::organization::USERNAME_HIDDEN)
                == Some("true");
            let field = if hidden { Some("password") } else { field };
            let state = FormState {
                error: Some((field.unwrap_or("global").to_owned(), message.to_owned())),
                error_parameters: if passkey_error {
                    vec![String::new()]
                } else {
                    Vec::new()
                },
                form_data,
                attempted_username: tab.attempted_username.clone(),
                // `AuthenticationContextBean.showUsername`: the flow has a user (the typed one).
                show_username: typed_user,
                replace_history: true,
                ..FormState::default()
            };
            headers.cookies(cookies);
            let response =
                boxed(|| render(request, realm, client, &root.id, &mut tab, state, headers)).await;
            save(&mut root, tab);
            Ok(response)
        }
        Outcome::Success(user) => {
            // The deployed scripts that ended before the login form count among the executions that ended.
            let mut executions = script_authenticator::scripts_done(&root.id, &tab.tab_id);
            executions.extend(tab.execution.iter().cloned());
            boxed(|| {
                continue_flow(
                    request, realm, client, root, tab, &flow, user, credential, &posted,
                    executions, cookies, headers, event,
                )
            })
            .await
        }
    }
}

/// `processFlow` on with the user an execution of the browser flow just authenticated (`credential` the credential type
/// it validated): the scripts and the session limits that follow in the flow's order, then the next challenge (the OTP
/// form) or the flow's end.
#[allow(clippy::too_many_arguments)]
async fn continue_flow(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    user: User,
    credential: &str,
    posted: &Params,
    mut executions: Vec<String>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    unmark_challenged(&root.id, &tab);
    // `processFlow` on with the user: the next challenge (the OTP form) or the flow's end.
    let configs = boxed(|| browser::execution_configs(realm)).await?;
    let used: &[&str] = if credential.is_empty() {
        &[]
    } else {
        std::slice::from_ref(&credential)
    };
    let facts = browser::UserFacts::of(realm, &user, used);
    // `UserSessionLimitsAuthenticator` of the flow: in the flow's order, so here only
    // when no challenge of the user precedes it, else after that challenge's answer.
    if !browser::limits_after_challenge(&flow, &facts) {
        if let Some((status, message)) = crate::stack::debug_boxed(|| {
            session_limits_gate(
                request,
                realm,
                client,
                &flow,
                &configs,
                &user,
                &mut cookies,
                event,
            )
        })
        .await?
        {
            headers.cookies(cookies);
            let response = crate::stack::debug_boxed(|| {
                limits_page(
                    request, realm, client, &mut root, tab, headers, status, &message,
                )
            })
            .await;
            return Ok(response);
        }
    }
    // Deployed script authenticators after the form: `authenticate` in the flow's order, up
    // to the next challenge of the user (an OTP form), which the walk below shows.
    let gated = crate::stack::debug_boxed(|| {
        script_authenticator::gate(
            flow,
            request,
            realm,
            client,
            &tab,
            Some(&user),
            posted,
            &executions,
            Some(&root.id),
        )
    })
    .await;
    executions.extend(gated.done);
    if let Some(stop) = gated.stop {
        return Ok(crate::stack::debug_boxed(|| {
            script_authenticator::stop_page(
                request,
                realm,
                client,
                flow,
                root,
                tab,
                headers,
                cookies,
                event,
                Some(&user),
                &executions,
                stop,
                false,
                false,
            )
        })
        .await);
    }
    // The test providers' pass-through after this form: decided ahead of the walk for the flow's user.
    let pass = boxed(|| browser::pass_through(realm, flow, Some(&user.id))).await?;
    // A duplicate the pass-through's lookup throws ends the flow once the walk reaches it ([`browser::thrown_probe`]).
    let probe = browser::thrown_probe(&pass);
    let mut done: Vec<&str> = executions.iter().map(String::as_str).collect();
    done.extend(pass.attempted.iter().map(String::as_str));
    let ctx = browser::Ctx {
        completed: &done,
        user: Some(&facts),
        configs: &configs,
        organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
        redirector: None,
        organization: None,
        headers: Some(&request.headers),
        pass_through: probe.as_ref(),
    };
    let (walked, top) = walk_with_loa(&root.id, &tab, &flow, &ctx, &user);
    if probe
        .as_ref()
        .is_some_and(browser::PassThroughUser::reached)
    {
        return Ok(crate::stack::debug_boxed(|| {
            thrown_response(
                request, realm, client, root, tab, cookies, headers, event, &pass,
            )
        })
        .await);
    }
    if let Err(details) = &top {
        return boxed(|| {
            acr_not_fulfilled(
                request, realm, client, root, tab, cookies, headers, event, details,
            )
        })
        .await;
    }
    let setup = browser::setup_required(&flow, &ctx);
    // `SetUserAttributeAuthenticator` of the executions the walk ran (the test providers'), after their conditions.
    if walked.is_some() {
        let stop = match &walked {
            Some(Walked::Challenge(e, _)) => Some(e.id.as_str()),
            _ => None,
        };
        let reached = browser::set_attribute_executions(&flow, &ctx, stop);
        crate::stack::debug_boxed(|| {
            identity_first::set_attributes(realm, &user, &reached, &configs)
        })
        .await?;
    }
    match walked {
        Some(Walked::Challenge(
            e,
            form @ (Form::Otp
            | Form::RecoveryCodes
            | Form::ClickThrough
            | Form::PushButton
            | Form::WebAuthn
            | Form::WebAuthnPasswordless
            | Form::Username
            | Form::Password),
        )) => {
            let mut state = required_actions::state(&root.id, &tab.tab_id);
            state.user_id = Some(user.id.clone());
            state.set_note(COMPLETED_EXECUTIONS, &executions.join(","));
            required_actions::put_state(&root.id, &tab.tab_id, state);
            tab.execution = Some(e.id.clone());
            event.rollback();
            headers.cookies(cookies);
            let state = match form {
                Form::Otp | Form::RecoveryCodes => {
                    second_factor_state(form, &tab, &user, None, None, true)
                }
                _ => FormState {
                    replace_history: true,
                    ..FormState::default()
                },
            };
            let response = boxed(|| {
                browser::form_page(
                    request, realm, client, &root.id, &mut tab, form, state, headers,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        Some(Walked::Successful) => {
            set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
            boxed(|| {
                authenticated(
                    request, realm, client, root, tab, user, executions, cookies, headers, event,
                )
            })
            .await
        }
        Some(Walked::Challenge(e, Form::DenyAccess)) => {
            // `DenyAccessAuthenticator.authenticate`: `context.failure(ACCESS_DENIED, <401 error page>)`.
            event.error("access_denied");
            let message = configs
                .get(&e.id)
                .and_then(|c| c.get("denyErrorMessage"))
                .filter(|m| !m.is_empty())
                .cloned()
                .unwrap_or_else(|| "access-denied".to_owned());
            headers.cookies(cookies);
            let response = boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    &tab,
                    headers,
                    true,
                    401,
                    &message,
                    &[],
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        Some(Walked::NotSuccessful) if !pass.attempted.is_empty() => {
            // The pass-through's `failure(UNKNOWN_USER)` or `USER_CONFLICT`: `handleBrowserException`.
            boxed(|| {
                pass_through_failed(request, realm, client, root, tab, cookies, headers, event)
            })
            .await
        }
        Some(Walked::Challenge(_, Form::CredentialSetupRequired)) => {
            // `handleBrowserException` of `CREDENTIAL_SETUP_REQUIRED`; the flow has no current execution.
            event.error("invalid_user_credentials");
            tab.execution = None;
            headers.cookies(cookies);
            let response = boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    &tab,
                    headers,
                    true,
                    400,
                    "credentialSetupRequired",
                    &[],
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        Some(Walked::NotSuccessful) => {
            // `authenticateOnly`: the flow ended unsuccessful (a required sub-flow whose conditional executions were all
            // left out): `AuthenticationFlowException` without flow exceptions, `handleBrowserException`'s generic
            // answer.
            tab.execution = None;
            headers.cookies(cookies);
            let response = boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root.id, &tab, headers, true, event,
                )
            })
            .await;
            save(&mut root, tab);
            Ok(response)
        }
        _ => {
            if user.otp().is_some() && browser::find_execution(flow, "auth-otp-form").is_some() {
                return Err("the OTP form of the browser flow is not supported".into());
            }
            boxed(|| {
                authenticated(
                    request, realm, client, root, tab, user, executions, cookies, headers, event,
                )
            })
            .await
        }
    }
}

/// The flow stops at a form after the test providers' pass-through set its user (at the authorization or
/// SAML endpoint): the user is the tab's from here on, and a second factor's form is that user's.
pub(crate) fn pass_through_form(
    root_id: &str,
    tab: &AuthSession,
    user: &User,
    form: Form,
) -> FormState {
    let mut state = required_actions::state(root_id, &tab.tab_id);
    state.user_id = Some(user.id.clone());
    required_actions::put_state(root_id, &tab.tab_id, state);
    let mut form_state = FormState::default();
    if matches!(form, Form::Otp | Form::RecoveryCodes) {
        form_state = second_factor_state(form, tab, user, None, None, false);
        // `AuthenticationContextBean.getAttemptedUsername`: without the `ATTEMPTED_USERNAME` note, the user's.
        form_state
            .attempted_username
            .get_or_insert_with(|| user.username.clone());
    }
    form_state
}

/// A browser flow the test providers' pass-through completed without a form (the SAML endpoint): the
/// executions the walk left `SETUP_REQUIRED` for its user, then the end of the authentication with the generic
/// security headers (as at the authorization endpoint).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pass_through_login(
    request: &Request,
    realm: &Realm,
    client: &Client,
    flow: &[crate::realm::model::Execution],
    root: auth_session::RootSession,
    tab: AuthSession,
    user: User,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
    let facts = browser::UserFacts::of(realm, &user, &[]);
    let ctx = browser::Ctx {
        completed: &[],
        user: Some(&facts),
        configs: &configs,
        organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
        redirector: None,
        organization: None,
        headers: Some(&request.headers),
        pass_through: None,
    };
    let setup = browser::setup_required(flow, &ctx);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.user_id = Some(user.id.clone());
    required_actions::put_state(&root.id, &tab.tab_id, state);
    set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
    let ending = Ending {
        generic_headers: true,
        broker_event: false,
    };
    boxed(|| {
        authenticated_with(
            request,
            realm,
            client,
            root,
            tab,
            user,
            Vec::new(),
            cookies,
            headers,
            event,
            ending,
        )
    })
    .await
}

/// The test providers' pass-through failed after an action (`UNKNOWN_USER`, `USER_CONFLICT`):
/// `handleBrowserException`'s `invalidUserMessage` error page, the tab saved.
#[allow(clippy::too_many_arguments)]
async fn pass_through_failed(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    // A thrown `AuthenticationFlowException`: the page's history URL names no execution.
    tab.execution = None;
    headers.cookies(cookies);
    let response = crate::stack::debug_boxed(|| {
        browser::unknown_user_page(request, realm, client, &root.id, &tab, headers, true, event)
    })
    .await;
    save(&mut root, tab);
    Ok(response)
}

/// The details `authenticateOnly` and `authenticationAction` give the login event.
fn flow_details(event: &mut EventBuilder, tab: &AuthSession) {
    event.detail(details::AUTH_METHOD, Some(tab.protocol()));
    // `AUTH_TYPE` is the OIDC authorization request's note; a SAML tab has none.
    if tab.protocol() == "openid-connect" {
        event.detail("auth_type", Some("code"));
    }
    event.detail("redirect_uri", Some(&tab.redirect_uri));
}

/// `AuthenticationProcessor.validateUser` of the tab's authenticated user: a disabled one (a permanent lockout on the
/// OTP form among others) is `USER_DISABLED`, which `handleBrowserException` answers with the error page.
#[allow(clippy::too_many_arguments)]
async fn disabled_user_page<'r>(
    request: &'r Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: &mut Headers,
    cookies: &mut Cookies<'r>,
    replace_history: bool,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let state = required_actions::state(root_id, &tab.tab_id);
    let Some(id) = state.user_id.as_deref() else {
        return Ok(None);
    };
    let Some(user) = crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?
    else {
        return Ok(None);
    };
    if user.enabled {
        return Ok(None);
    }
    event
        .user(Some(&user.id))
        .detail(details::USERNAME, Some(&user.username));
    event.error("user_disabled");
    let mut h = std::mem::take(headers);
    h.cookies(std::mem::replace(cookies, Cookies::new(request, realm)));
    Ok(Some(
        crate::stack::debug_boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                root_id,
                tab,
                h,
                replace_history,
                400,
                "accountDisabledMessage",
                &[],
            )
        })
        .await,
    ))
}

/// `AuthenticationProcessor.logFailure` after a failure challenge: the failure counted against
/// `lookupUserForBruteForceLog`, the tab's authenticated user or else the user of the attempted username.
async fn log_failure(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    tab: &AuthSession,
    event: &mut EventBuilder,
) -> Result<(), crate::users::UserError> {
    // `logFailure` looks nobody up in a realm without brute-force protection.
    if !attack_detection::brute_force_protected(realm) {
        return Ok(());
    }
    let state = required_actions::state(root_id, &tab.tab_id);
    let user = match (state.user_id.as_deref(), tab.attempted_username.as_deref()) {
        (Some(id), _) => {
            crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?
        }
        (None, Some(name)) => crate::stack::debug_boxed(|| password::find_user(realm, name))
            .await?
            .ok()
            .flatten(),
        (None, None) => None,
    };
    if let Some(user) = user {
        crate::stack::debug_boxed(|| {
            attack_detection::failed_login_after(realm, request, &user.id, event)
        })
        .await?;
    }
    Ok(())
}

/// `UserSessionLimitsAuthenticator.authenticate` as a step of the browser flow: `None` to carry
/// on, or the status and message key of the error page the flow ends with, the events sent. A denial is the 403 page
/// of `context.failure(GENERIC_AUTHENTICATION_ERROR, ...)` (two `LOGIN_ERROR` events: the authenticator's own and the
/// flow's); an execution without configuration throws `AuthenticationFlowException(INTERNAL_ERROR)` and a non-numeric
/// limit a `RuntimeException`, both ending in `handleBrowserException` (`AuthenticationProcessor.java:822-905`).
#[allow(clippy::too_many_arguments)]
async fn session_limits_gate(
    request: &Request,
    realm: &Realm,
    client: &Client,
    flow: &[crate::realm::model::Execution],
    configs: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    user: &User,
    cookies: &mut Cookies<'_>,
    event: &mut EventBuilder,
) -> Result<Option<(u16, String)>, String> {
    let Some(limits) = browser::find_execution(flow, "user-session-limits") else {
        return Ok(None);
    };
    let Some(config) = configs.get(&limits.id) else {
        event.error("invalid_user_credentials");
        return Ok(Some((400, "invalidUserMessage".to_owned())));
    };
    let sso = crate::stack::debug_boxed(|| super::identity::authenticate(request, realm, cookies))
        .await?;
    let outcome = crate::stack::debug_boxed(|| {
        session_limits::authenticate_counted(
            request,
            realm,
            &client.id,
            &user.id,
            config,
            sso.as_ref().map(|sso| sso.session.id.as_str()),
            event,
        )
    })
    .await;
    match outcome {
        Ok((session_limits::Outcome::Passed, _)) => Ok(None),
        Ok((session_limits::Outcome::Denied(message), denials)) => {
            // One `context.getEvent().error(...)` per `handleLimitExceeded` denial (2 for a realm limit, 1 for a
            // client limit); the flow's failure adds none (scenarios `session_limits_flows`,
            // `session_limits_client_deny`).
            for _ in 0..denials {
                event.error("generic_authentication_error");
            }
            Ok(Some((403, message)))
        }
        Err(e) if e == session_limits::RUNTIME_EXCEPTION => {
            event.error("invalid_user_credentials");
            Ok(Some((
                400,
                "unexpectedErrorHandlingRequestMessage".to_owned(),
            )))
        }
        Err(e) => Err(e),
    }
}

/// The error page that ends the flow after [`session_limits_gate`], the tab saved.
#[allow(clippy::too_many_arguments)]
async fn limits_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &mut auth_session::RootSession,
    tab: AuthSession,
    headers: Headers,
    status: u16,
    message: &str,
) -> Response {
    // A thrown exception (`handleBrowserException`) leaves no execution on the page's action URL, a failure does
    // (recorded from 26.5.3).
    let mut shown = tab.clone();
    if status == 400 {
        shown.execution = None;
    }
    let response = crate::stack::debug_boxed(|| {
        browser::tab_error_page(
            request,
            realm,
            client,
            &root.id,
            &shown,
            headers,
            true,
            status,
            message,
            &[],
        )
    })
    .await;
    save(root, tab);
    response
}

/// A top flow's `onTopFlowSuccess` callback failed: the event's `authentication_error_detail` and the error page's
/// message.
type TopFailure = (String, &'static str);

/// `processFlow` on with the authentication's step-up state (`AcrStore`): the walk, the store saved into the tab's
/// state, and `onTopFlowSuccess` when the flow is successful (`Err`: `ACR_NOT_FULFILLED` with its event details).
fn walk_with_loa<'f>(
    root_id: &str,
    tab: &AuthSession,
    flow: &'f [crate::realm::model::Execution],
    ctx: &browser::Ctx<'_>,
    user: &User,
) -> (Option<Walked<'f>>, Result<(), TopFailure>) {
    let mut store = browser::acr_store(root_id, tab);
    // `getRequestedLevelOfAuthentication` with the flow's user set: the `kc_action`'s level too.
    store.kc_action = Some(super::acr::kc_action_level(tab, user, flow, ctx.configs));
    let loa = std::cell::RefCell::new(store);
    let walked = browser::walk_flow_loa(flow, ctx, &loa);
    let mut store = loa.into_inner();
    let top = match walked {
        // `executeTopFlowSuccessCallbacks`: in the order the callbacks registered (the step-up conditions' sub-flows
        // succeed before the flow the custom callback sits in, where the old suite puts it).
        Some(Walked::Successful) => store
            .on_top_flow_success()
            .map_err(|d| (d, "acrNotFulfilled"))
            .and_then(|()| {
                if browser::custom_callback_reached() {
                    // `AuthenticationFlowException(GENERIC_AUTHENTICATION_ERROR, "detail", message)`.
                    Err(("detail".to_owned(), browser::CUSTOM_CALLBACK_MESSAGE))
                } else {
                    Ok(())
                }
            }),
        _ => Ok(()),
    };
    browser::save_acr_store(root_id, &tab.tab_id, &store);
    (walked, top)
}

/// `handleBrowserException` of `ConditionalLoaAuthenticator.onTopFlowSuccess`'s `GENERIC_AUTHENTICATION_ERROR`: the
/// event's `authentication_error_detail` and the error page `acrNotFulfilled`.
#[allow(clippy::too_many_arguments)]
async fn acr_not_fulfilled(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    (details, message): &TopFailure,
) -> Result<Response, String> {
    // `continueAuthenticationAfterSuccessfulAction` removed `CURRENT_AUTHENTICATION_EXECUTION` before the top flow's
    // callbacks ran: the page's history URL names no execution.
    tab.execution = None;
    event.detail("authentication_error_detail", Some(details));
    event.error("generic_authentication_error");
    headers.cookies(cookies);
    let response = crate::stack::debug_boxed(|| {
        browser::tab_error_page(
            request,
            realm,
            client,
            &root.id,
            &tab,
            headers,
            true,
            400,
            message,
            &[],
        )
    })
    .await;
    save(&mut root, tab);
    Ok(response)
}

/// The tab-state note with the browser flow's completed executions (the required-action phase's name for it).
const COMPLETED_EXECUTIONS: &str = "completed.executions";

/// The executions the tab's flow has completed so far.
pub(crate) fn completed_executions(root_id: &str, tab_id: &str) -> Vec<String> {
    required_actions::state(root_id, tab_id)
        .note(COMPLETED_EXECUTIONS)
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The OTP form's state: the user's OTP credentials, the attempted username shown, and an error on the code field.
pub(crate) fn otp_state(
    tab: &AuthSession,
    user: &User,
    selected: Option<&str>,
    error: Option<&str>,
    replace_history: bool,
) -> FormState {
    FormState {
        error: error.map(|m| ("totp".to_owned(), m.to_owned())),
        // `AuthenticationContextBean.getAttemptedUsername`: without the note (a re-authentication's password-only
        // form sets none), the user's username.
        attempted_username: tab
            .attempted_username
            .clone()
            .or_else(|| Some(user.username.clone())),
        replace_history,
        otp_login: Some(otp_form::login_view(user, selected)),
        show_username: true,
        ..FormState::default()
    }
}

/// The state of a second-factor form for the flow's user: the OTP form ([`otp_state`], `error` on the `totp` field,
/// `selected` credential) or the recovery-code form (`error` on the `recoveryCodeInput` field, the number of the
/// user's next code).
pub(crate) fn second_factor_state(
    form: Form,
    tab: &AuthSession,
    user: &User,
    selected: Option<&str>,
    error: Option<(&str, &str)>,
    replace_history: bool,
) -> FormState {
    if form == Form::RecoveryCodes {
        return FormState {
            error: error.map(|(f, m)| (f.to_owned(), m.to_owned())),
            // `AuthenticationContextBean.getAttemptedUsername`: without the note, the user's username.
            attempted_username: tab
                .attempted_username
                .clone()
                .or_else(|| Some(user.username.clone())),
            replace_history,
            recovery_input_number: reset_credentials::recovery_credential(user)
                .and_then(|c| reset_credentials::next_recovery_code_number(&c.secret_data)),
            show_username: true,
            ..FormState::default()
        };
    }
    otp_state(tab, user, selected, error.map(|(_, m)| m), replace_history)
}

/// `OTPFormAuthenticator.action` and `RecoveryAuthnCodesFormAuthenticator.action`: a wrong code renders the form again
/// with its error; a valid one completes the execution and the flow goes on to its end.
#[allow(clippy::too_many_arguments)]
async fn second_factor(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    form: Form,
    posted: &Params,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    let user = match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let Some(mut user) = user else {
        return Err("the second factor form's tab has no authenticated user".into());
    };
    // The form again: the field and message of its error, the selected OTP credential.
    let retry: Option<(&str, Option<String>, Option<String>)> = if form == Form::RecoveryCodes {
        let mut state = state;
        let answer = crate::stack::debug_boxed(|| {
            reset_credentials::recovery_codes_action(
                realm, request, &mut state, &mut user, posted, event,
            )
        })
        .await?;
        required_actions::put_state(&root.id, &tab.tab_id, state);
        answer.map(|messages| {
            let first = messages.into_iter().next();
            let field = match first.as_ref().and_then(|m| m.field.as_deref()) {
                Some("username") => "username",
                _ => "recoveryCodeInput",
            };
            (field, first.map(|m| m.message), None)
        })
    } else {
        match crate::stack::debug_boxed(|| {
            otp_form::action(request, realm, &root.id, &tab.tab_id, &user, posted, event)
        })
        .await?
        {
            otp_form::Outcome::Challenge { message, selected } => {
                Some(("totp", message.map(str::to_owned), Some(selected)))
            }
            otp_form::Outcome::Success => None,
        }
    };
    if let Some((field, message, selected)) = retry {
        if message.is_none() {
            event.rollback();
        }
        headers.cookies(cookies);
        let error = message.as_deref().map(|m| (field, m));
        let state = second_factor_state(form, &tab, &user, selected.as_deref(), error, true);
        let response = crate::stack::debug_boxed(|| {
            browser::form_page(
                request, realm, client, &root.id, &mut tab, form, state, headers,
            )
        })
        .await;
        save(&mut root, tab);
        return Ok(response);
    }
    {
        {
            unmark_challenged(&root.id, &tab);
            let mut executions = completed_executions(&root.id, &tab.tab_id);
            executions.extend(tab.execution.iter().cloned());
            // Deployed script authenticators after this challenge in the flow's order.
            let gated = crate::stack::debug_boxed(|| {
                script_authenticator::gate(
                    flow,
                    request,
                    realm,
                    client,
                    &tab,
                    Some(&user),
                    posted,
                    &executions,
                    Some(&root.id),
                )
            })
            .await;
            executions.extend(gated.done);
            if let Some(stop) = gated.stop {
                return Ok(crate::stack::debug_boxed(|| {
                    script_authenticator::stop_page(
                        request,
                        realm,
                        client,
                        flow,
                        root,
                        tab,
                        headers,
                        cookies,
                        event,
                        Some(&user),
                        &executions,
                        stop,
                        false,
                        false,
                    )
                })
                .await);
            }
            let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
            let used = if form == Form::RecoveryCodes {
                "recovery-authn-codes"
            } else {
                "otp"
            };
            let facts = browser::UserFacts::of(realm, &user, &["password", used]);
            let done: Vec<&str> = executions.iter().map(String::as_str).collect();
            let ctx = browser::Ctx {
                completed: &done,
                user: Some(&facts),
                configs: &configs,
                organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
                redirector: None,
                organization: None,
                headers: Some(&request.headers),
                pass_through: None,
            };
            let (walked, top) = walk_with_loa(&root.id, &tab, flow, &ctx, &user);
            if let Err(details) = &top {
                return crate::stack::debug_boxed(|| {
                    acr_not_fulfilled(
                        request, realm, client, root, tab, cookies, headers, event, details,
                    )
                })
                .await;
            }
            let setup = browser::setup_required(flow, &ctx);
            match walked {
                Some(Walked::Successful) => {
                    set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
                    // `user-session-limits` after this challenge in the flow's order.
                    if browser::limits_after_challenge(flow, &facts) {
                        if let Some((status, message)) = crate::stack::debug_boxed(|| {
                            session_limits_gate(
                                request,
                                realm,
                                client,
                                flow,
                                &configs,
                                &user,
                                &mut cookies,
                                event,
                            )
                        })
                        .await?
                        {
                            headers.cookies(cookies);
                            return Ok(crate::stack::debug_boxed(|| {
                                limits_page(
                                    request, realm, client, &mut root, tab, headers, status,
                                    &message,
                                )
                            })
                            .await);
                        }
                    }
                    let _ = &mut cookies;
                    crate::stack::debug_boxed(|| {
                        authenticated(
                            request, realm, client, root, tab, user, executions, cookies, headers,
                            event,
                        )
                    })
                    .await
                }
                // The next challenge after the second factor (the LoA flow's level 3 push button).
                Some(Walked::Challenge(
                    e,
                    next
                    @ (Form::Otp | Form::RecoveryCodes | Form::ClickThrough | Form::PushButton),
                )) => {
                    let mut state = required_actions::state(&root.id, &tab.tab_id);
                    state.set_note(COMPLETED_EXECUTIONS, &executions.join(","));
                    required_actions::put_state(&root.id, &tab.tab_id, state);
                    tab.execution = Some(e.id.clone());
                    event.rollback();
                    headers.cookies(cookies);
                    let state = match next {
                        Form::Otp | Form::RecoveryCodes => {
                            second_factor_state(next, &tab, &user, None, None, true)
                        }
                        _ => FormState {
                            replace_history: true,
                            ..FormState::default()
                        },
                    };
                    let response = crate::stack::debug_boxed(|| {
                        browser::form_page(
                            request, realm, client, &root.id, &mut tab, next, state, headers,
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    Ok(response)
                }
                // `DenyAccessAuthenticator.authenticate` after the second factor: `context.failure(ACCESS_DENIED, <401 error
                // page>)`; the failure event carries no user.
                Some(Walked::Challenge(e, Form::DenyAccess)) => {
                    event.user(None);
                    event.error("access_denied");
                    let message = configs
                        .get(&e.id)
                        .and_then(|c| c.get("denyErrorMessage"))
                        .filter(|m| !m.is_empty())
                        .cloned()
                        .unwrap_or_else(|| "access-denied".to_owned());
                    headers.cookies(cookies);
                    let response = boxed(|| {
                        browser::tab_error_page(
                            request,
                            realm,
                            client,
                            &root.id,
                            &tab,
                            headers,
                            true,
                            401,
                            &message,
                            &[],
                        )
                    })
                    .await;
                    save(&mut root, tab);
                    Ok(response)
                }
                _ => Err("the browser flow after the second factor form is not supported".into()),
            }
        }
    }
}

/// `WebAuthnAuthenticator.action` (the second factor) and `WebAuthnPasswordlessAuthenticator.action` (the passwordless
/// alternative): a refused assertion answers `webauthn-error.ftl`, a verified one completes the execution and the flow
/// goes on; the passwordless form's empty post is `attempted` (the next alternative) and its `cancel` ends the login.
#[allow(clippy::too_many_arguments)]
async fn webauthn(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    form: Form,
    posted: &Params,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let passwordless = form == Form::WebAuthnPasswordless;
    let tab_state = required_actions::state(&root.id, &tab.tab_id);
    let tab_user = match tab_state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    if passwordless && posted.first("cancel").is_some() {
        return Ok(cancel_login(request, realm, &mut root, &tab, event));
    }
    let action = if passwordless {
        crate::stack::debug_boxed(|| {
            passkeys::passwordless_action(
                request,
                realm,
                &tab_state,
                posted,
                event,
                tab_user.clone(),
            )
        })
        .await?
    } else {
        let Some(user) = tab_user.clone() else {
            return Err("the webauthn form's tab has no authenticated user".into());
        };
        crate::stack::debug_boxed(|| {
            passkeys::second_factor_action(request, realm, &tab_state, posted, event, user)
        })
        .await?
    };
    let used = passkeys::credential_type(passwordless);
    let (user, mut executions) = match action {
        failed @ (passkeys::Action::Failed(_) | passkeys::Action::FailedUser(..)) => {
            let case = match &failed {
                passkeys::Action::Failed(case) | passkeys::Action::FailedUser(case, _) => *case,
                _ => unreachable!(),
            };
            if let passkeys::Action::FailedUser(_, user) = failed {
                // `processor.logFailure` against the context's user.
                crate::stack::debug_boxed(|| {
                    attack_detection::failed_login_after(realm, request, &user.id, event)
                })
                .await?;
                // `validateUser` set the context's user (and the attempted username) before the assertion failed.
                let mut state = required_actions::state(&root.id, &tab.tab_id);
                state.user_id = Some(user.id.clone());
                required_actions::put_state(&root.id, &tab.tab_id, state);
                if tab_user.is_none()
                    && let Some(typed) = posted
                        .first("username")
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                {
                    tab.attempted_username = Some(typed.to_owned());
                }
            }
            headers.cookies(cookies);
            let state = FormState {
                webauthn_error: Some(case),
                replace_history: true,
                ..FormState::default()
            };
            let response = crate::stack::debug_boxed(|| {
                browser::form_page(
                    request, realm, client, &root.id, &mut tab, form, state, headers,
                )
            })
            .await;
            save(&mut root, tab);
            return Ok(response);
        }
        passkeys::Action::Attempted(_) => {
            // `context.attempted()`: `processFlow` on over the other alternatives.
            let mut done = completed_executions(&root.id, &tab.tab_id);
            done.push(format!(
                "{}{}",
                browser::ATTEMPTED,
                tab.execution.clone().unwrap_or_default()
            ));
            let done: Vec<&str> = done.iter().map(String::as_str).collect();
            let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
            let facts = tab_user
                .as_ref()
                .map(|u| browser::UserFacts::of(realm, u, &["password"]));
            let ctx = browser::Ctx {
                completed: &done,
                user: facts.as_ref(),
                configs: &configs,
                organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
                redirector: None,
                organization: None,
                headers: Some(&request.headers),
                pass_through: None,
            };
            headers.cookies(cookies);
            let response = match browser::walk_flow(flow, &ctx) {
                Some(Walked::Challenge(e, next)) => {
                    tab.execution = Some(e.id.clone());
                    event.rollback();
                    let state = FormState {
                        replace_history: true,
                        ..FormState::default()
                    };
                    crate::stack::debug_boxed(|| {
                        browser::form_page(
                            request, realm, client, &root.id, &mut tab, next, state, headers,
                        )
                    })
                    .await
                }
                Some(_) if tab_user.is_none() => {
                    tab.execution = None;
                    crate::stack::debug_boxed(|| {
                        browser::unknown_user_page(
                            request, realm, client, &root.id, &tab, headers, true, event,
                        )
                    })
                    .await
                }
                _ => {
                    return Err(
                        "the browser flow after an attempted WebAuthn form is not supported".into(),
                    );
                }
            };
            save(&mut root, tab);
            return Ok(response);
        }
        passkeys::Action::Success(user) => {
            let mut executions = completed_executions(&root.id, &tab.tab_id);
            executions.extend(tab.execution.iter().cloned());
            (*user, executions)
        }
    };
    unmark_challenged(&root.id, &tab);
    // Deployed script authenticators after this challenge in the flow's order.
    let gated = crate::stack::debug_boxed(|| {
        script_authenticator::gate(
            flow,
            request,
            realm,
            client,
            &tab,
            Some(&user),
            posted,
            &executions,
            Some(&root.id),
        )
    })
    .await;
    executions.extend(gated.done);
    if let Some(stop) = gated.stop {
        return Ok(crate::stack::debug_boxed(|| {
            script_authenticator::stop_page(
                request,
                realm,
                client,
                flow,
                root,
                tab,
                headers,
                cookies,
                event,
                Some(&user),
                &executions,
                stop,
                false,
                false,
            )
        })
        .await);
    }
    let credentials: Vec<&str> = if passwordless && tab_user.is_none() {
        vec![used]
    } else {
        vec!["password", used]
    };
    let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
    let facts = browser::UserFacts::of(realm, &user, &credentials);
    let done: Vec<&str> = executions.iter().map(String::as_str).collect();
    let ctx = browser::Ctx {
        completed: &done,
        user: Some(&facts),
        configs: &configs,
        organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
        redirector: None,
        organization: None,
        headers: Some(&request.headers),
        pass_through: None,
    };
    let (walked, top) = walk_with_loa(&root.id, &tab, flow, &ctx, &user);
    if let Err(details) = &top {
        return crate::stack::debug_boxed(|| {
            acr_not_fulfilled(
                request, realm, client, root, tab, cookies, headers, event, details,
            )
        })
        .await;
    }
    let setup = browser::setup_required(flow, &ctx);
    match walked {
        Some(Walked::Successful) => {
            set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
            // `user-session-limits` after this challenge in the flow's order.
            if browser::limits_after_challenge(flow, &facts) {
                if let Some((status, message)) = crate::stack::debug_boxed(|| {
                    session_limits_gate(
                        request,
                        realm,
                        client,
                        flow,
                        &configs,
                        &user,
                        &mut cookies,
                        event,
                    )
                })
                .await?
                {
                    headers.cookies(cookies);
                    return Ok(crate::stack::debug_boxed(|| {
                        limits_page(
                            request, realm, client, &mut root, tab, headers, status, &message,
                        )
                    })
                    .await);
                }
            }
            let _ = &mut cookies;
            executions.dedup();
            crate::stack::debug_boxed(|| {
                authenticated(
                    request, realm, client, root, tab, user, executions, cookies, headers, event,
                )
            })
            .await
        }
        _ => Err("the browser flow after the WebAuthn form is not supported".into()),
    }
}

/// `AuthenticationFlowContext.cancelLogin`: the `rejected_by_user` error and the `access_denied` redirect to the
/// client (`OIDCLoginProtocol.sendError`), the tab removed with the restart cookie.
fn cancel_login(
    request: &Request,
    realm: &Realm,
    root: &mut auth_session::RootSession,
    tab: &AuthSession,
    event: &mut EventBuilder,
) -> Response {
    event.error("rejected_by_user");
    let mut cookies = Cookies::new(request, realm);
    cookies.expire(cookies::AUTH_RESTART);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    headers.cookies(cookies);
    auth_session::remove_tab(&root.id, &tab.tab_id);
    required_actions::remove_state(&root.id, &tab.tab_id);
    let issuer = super::verify::realm_url(request, realm);
    let fragment = matches!(tab.note("response_mode"), Some("fragment"));
    let mut params: Vec<(&str, &str)> = vec![("error", "access_denied")];
    if let Some(s) = tab.note("state") {
        params.push(("state", s));
    }
    params.push(("iss", &issuer));
    let location = browser::redirect_with(&tab.redirect_uri, fragment, &params);
    headers.redirect(realm, &location, request)
}

/// `OrganizationAuthenticator.action` (`crate::oidc::organization`): the identity-first page again, the broker
/// redirect or an error page; attempted, the flow goes on to its next challenge (the password form).
#[allow(clippy::too_many_arguments)]
async fn organization(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let username = posted.first("username");
    let selected = posted.first(super::organization::ORGANIZATION_ATTRIBUTE);
    let Some(step) = boxed(|| {
        super::organization::step(
            realm,
            flow,
            &root.id,
            &tab,
            Some((username, selected)),
            None,
        )
    })
    .await?
    else {
        return Err("the organization authenticator is not in the browser flow".into());
    };
    step.reached
        .store(true, std::sync::atomic::Ordering::Relaxed);
    if !matches!(
        step.outcome,
        super::organization::Outcome::Attempted | super::organization::Outcome::Success
    ) {
        headers.cookies(cookies);
        boxed(|| super::organization::commit(&step, &root.id, &mut tab, None)).await?;
        let mut form_data: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in &posted.0 {
            form_data.entry(k.clone()).or_insert_with(|| v.clone());
        }
        let response = boxed(|| {
            super::organization::respond(
                request,
                realm,
                client,
                &root.id,
                &mut tab,
                &step.outcome,
                form_data,
                headers,
                event,
                true,
            )
        })
        .await;
        save(&mut root, tab);
        return Ok(response);
    }
    // `processFlow` on: the next alternative's challenge.
    let user = match step.tab.state.user_id.as_deref() {
        Some(id) => boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let facts = user.as_ref().map(|u| browser::UserFacts::of(realm, u, &[]));
    let configs = boxed(|| browser::execution_configs(realm)).await?;
    let ctx = browser::Ctx {
        completed: &[],
        user: facts.as_ref(),
        configs: &configs,
        organizations: Some(super::organization::enabled(realm)),
        redirector: None,
        organization: Some(&step),
        headers: Some(&request.headers),
        pass_through: None,
    };
    match browser::walk_flow(flow, &ctx) {
        // `success` (an SSO re-authentication in an organization's scope): the flow's end for the cookie's user.
        Some(Walked::Successful) if let Some(user) = user => {
            boxed(|| super::organization::commit(&step, &root.id, &mut tab, None)).await?;
            let executions: Vec<String> = tab.execution.iter().cloned().collect();
            boxed(|| {
                authenticated(
                    request, realm, client, root, tab, user, executions, cookies, headers, event,
                )
            })
            .await
        }
        Some(Walked::Challenge(e, form)) if form != Form::Organization => {
            headers.cookies(cookies);
            boxed(|| super::organization::commit(&step, &root.id, &mut tab, Some(form))).await?;
            tab.execution = Some(e.id.clone());
            event.rollback();
            let state = FormState {
                replace_history: true,
                ..FormState::default()
            };
            let response =
                boxed(|| render(request, realm, client, &root.id, &mut tab, state, headers)).await;
            save(&mut root, tab);
            Ok(response)
        }
        _ => Err("the browser flow after the organization authenticator is not supported".into()),
    }
}

/// `AuthenticationProcessor.authenticationComplete` for the flow's user: the required-action triggers, then the
/// required actions, the consent screen, or the end of the login.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authenticated(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: auth_session::RootSession,
    tab: AuthSession,
    user: User,
    executions: Vec<String>,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    crate::stack::debug_boxed(|| {
        authenticated_with(
            request,
            realm,
            client,
            root,
            tab,
            user,
            executions,
            cookies,
            headers,
            event,
            Ending::LOGIN_ACTIONS,
        )
    })
    .await
}

/// `AuthenticationManager.logSuccess`: the user's previous login failures are cleared.
pub(crate) fn log_success(realm: &Realm, user_id: &str) {
    attack_detection::successful_login(realm, user_id);
}

/// How [`authenticated_with`] ends the login: the security headers its answers carry and the `LOGIN` event's details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ending {
    /// The answers (the required action's or consent's redirect, the final redirect) carry the generic security
    /// headers of a JAX-RS resource outside the login forms (`IdentityBrokerService`, `AuthorizationEndpoint`), not
    /// the login forms' `Content-Security-Policy` / `X-Frame-Options`.
    pub generic_headers: bool,
    /// `IdentityBrokerService.finishBrokerAuthentication`'s `LOGIN` event: without the flow's `auth_method` and
    /// `redirect_uri` details (`afterFirstBrokerLogin` removes `auth_method`).
    pub broker_event: bool,
}

impl Ending {
    /// `LoginActionsService`'s end of a flow: the login forms' headers, the flow's event details.
    pub(crate) const LOGIN_ACTIONS: Ending = Ending {
        generic_headers: false,
        broker_event: false,
    };
    /// `IdentityBrokerService.finishBrokerAuthentication`.
    pub(crate) const BROKER: Ending = Ending {
        generic_headers: true,
        broker_event: true,
    };
}

/// [`authenticated`] that ends as `ending` says.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authenticated_with(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: auth_session::RootSession,
    tab: AuthSession,
    mut user: User,
    executions: Vec<String>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    ending: Ending,
) -> Result<Response, String> {
    // `nextRequiredAction`'s `evaluateRequiredActionTriggers`, by priority, the locale last; the session's required
    // actions go to the tab's state.
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let scopes = crate::user_profile::form::requested_scope_names(realm, client, tab.note("scope"));
    crate::stack::debug_boxed(|| {
        required_actions::evaluate_triggers(realm, &mut user, &mut state, &[], scopes)
    })
    .await?;
    required_actions::put_state(&root.id, &tab.tab_id, state.clone());
    crate::stack::debug_boxed(|| {
        browser::update_user_locale(request, realm, client, &tab, &mut user, &mut cookies)
    })
    .await?;
    let mut tab = tab;
    let kc_action = tab.note(required_actions::KC_ACTION).is_some()
        && required_actions::next_with_kc_action(realm, &user, &state, &mut tab).is_some();
    if kc_action || !user.required_actions.is_empty() || !state.required_actions.is_empty() {
        // `authenticationComplete`: the required actions come first (`nextRequiredAction`).
        // A broker login's redirect is `IdentityBrokerService`'s own: the generic security headers, not the login
        // forms' `Content-Security-Policy` / `X-Frame-Options`.
        return crate::stack::debug_boxed(|| {
            required_actions::after_authentication_in(
                request,
                realm,
                client,
                root,
                tab,
                user,
                executions,
                cookies,
                headers,
                event,
                !ending.generic_headers,
            )
        })
        .await;
    }
    // `nextRequiredAction`: the consent screen (the session code is used up).
    if crate::stack::debug_boxed(|| consent::required(realm, client, &tab, &user, event)).await? {
        headers.cookies(cookies);
        event.rollback();
        return Ok(consent::redirect(
            request,
            realm,
            client,
            root,
            tab,
            user,
            &executions,
            headers,
            !ending.generic_headers,
        ));
    }
    // The tab's auth notes live until the login finishes: with required actions or consent pending the next page
    // still reads `locale_user_requested`.
    locale::forget_requested(&tab.tab_id);
    // `updateAuthenticationSessionAfterSuccessfulAuthentication`: the restart cookie goes with the root session.
    if auth_session::success_removes_root(realm, &root.id, &tab.tab_id) {
        cookies.expire(cookies::AUTH_RESTART);
    }
    let authenticated = Authenticated::Form { user, executions };
    crate::stack::debug_boxed(|| {
        browser::finish_with(
            request,
            realm,
            client,
            &root.id,
            &tab,
            authenticated,
            cookies,
            headers,
            event,
            !ending.generic_headers,
            !ending.broker_event,
        )
    })
    .await
}

/// The current execution's form again (a `GET`, a stale code or another execution).
async fn render(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &mut AuthSession,
    state: FormState,
    headers: Headers,
) -> Response {
    let form = match crate::stack::debug_boxed(|| {
        browser::browser_flow_for_tab(realm, client, root_id, &tab.tab_id)
    })
    .await
    {
        Ok(flow) => tab
            .execution
            .as_deref()
            .and_then(|e| browser::form_of(&flow, e))
            .unwrap_or(Form::UsernamePassword),
        Err(e) => {
            super::log_uncaught(&e);
            return crate::theme::resources::server_error(realm, "unknown_error");
        }
    };
    let mut state = state;
    if form == Form::UsernamePassword
        && let Some(id) = browser::user_set_before_password_form(root_id, &tab.tab_id)
    {
        // `UsernamePasswordForm.authenticate` with the user set: the password only.
        match crate::stack::debug_boxed(|| crate::users::by_id(&id)).await {
            Ok(Some(user)) => {
                state.username_hidden = true;
                state.show_username = true;
                // `AuthenticationContextBean.getAttemptedUsername`: the note, else the user's username.
                state.attempted_username = tab.attempted_username.clone().or(Some(user.username));
            }
            Ok(None) => {}
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    if matches!(form, Form::Otp | Form::RecoveryCodes) {
        // `OTPFormAuthenticator.authenticate` again, for the flow's user.
        let user = match required_actions::state(root_id, &tab.tab_id)
            .user_id
            .as_deref()
        {
            Some(id) => crate::stack::debug_boxed(|| crate::users::by_id(id)).await,
            None => Ok(None),
        };
        match user {
            Ok(Some(user)) => {
                let mut otp =
                    second_factor_state(form, tab, &user, None, None, state.replace_history);
                // `AuthenticationContextBean.getAttemptedUsername`: without the `ATTEMPTED_USERNAME` note, the user's.
                otp.attempted_username
                    .get_or_insert_with(|| user.username.clone());
                state = FormState {
                    error: state.error,
                    info: state.info,
                    ..otp
                };
            }
            Ok(None) => {}
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    crate::stack::debug_boxed(|| {
        browser::form_page(request, realm, client, root_id, tab, form, state, headers)
    })
    .await
}

/// `context.success(CLIENT_CERT)` of an authenticator whose configuration skips the confirmation page: what the
/// page's confirmation does, without the click.
#[allow(clippy::too_many_arguments)]
pub(super) async fn x509_success(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: auth_session::RootSession,
    tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    x509_confirmation(
        request,
        realm,
        client,
        root,
        tab,
        flow,
        &Params(Vec::new()),
        cookies,
        headers,
        event,
        // The authorization endpoint's answer, a JAX-RS resource outside the login forms.
        Ending {
            generic_headers: true,
            broker_event: false,
        },
    )
    .await
}

/// `X509ClientCertificateAuthenticator.action`: `cancel` resets the flow, which starts over without the certificate
/// (`SKIP_X509` of Keycloak 26.8.4: its execution is attempted) and shows its next form (the login form), and so does a
/// user who may not log in any more; anything else succeeds with the confirmed user (`CLIENT_CERT`), as a click-through's
/// answer does.
#[allow(clippy::too_many_arguments)]
async fn x509_confirmation(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    posted: &Params,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    ending: Ending,
) -> Result<Response, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    let user = match state.user_id.as_deref() {
        Some(id) => boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let may_log_in = user
        .as_ref()
        .is_some_and(|u| super::broker::user_disabled_error(realm, u).is_none());
    if posted.first("cancel").is_some() || !may_log_in {
        // `context.resetFlow(..)`; the scripts that ran before the form stand for no user.
        let mut done = script_authenticator::scripts_done(&root.id, &tab.tab_id);
        done.extend(
            tab.execution
                .iter()
                .map(|id| format!("{}{id}", browser::ATTEMPTED)),
        );
        session_checks::reset_flow(&root, &mut tab, session_checks::AUTHENTICATE_PATH);
        script_authenticator::save_scripts_done(&root.id, &tab.tab_id, &done);
        let completed: Vec<&str> = done.iter().map(String::as_str).collect();
        headers.cookies(cookies);
        let response = match browser::first_step(flow, &completed) {
            Some(browser::Step::Challenge(e, form)) => {
                tab.execution = Some(e.id.clone());
                let state = FormState {
                    replace_history: true,
                    ..FormState::default()
                };
                crate::stack::debug_boxed(|| {
                    browser::form_page(
                        request, realm, client, &root.id, &mut tab, form, state, headers,
                    )
                })
                .await
            }
            _ => {
                crate::stack::debug_boxed(|| {
                    browser::unknown_user_page(
                        request, realm, client, &root.id, &tab, headers, true, event,
                    )
                })
                .await
            }
        };
        save(&mut root, tab);
        return Ok(response);
    }
    // `recordX509CertificateAuditDataViaContextEvent`, then `context.success(CLIENT_CERT)`.
    super::password::x509::browser::record_details(event);
    if let Some(name) = &tab.attempted_username {
        event.detail("username", Some(name));
    }
    boxed(|| {
        click_through(
            request,
            realm,
            client,
            root,
            tab,
            flow,
            Form::X509,
            posted,
            cookies,
            headers,
            event,
            ending,
        )
    })
    .await
}

/// `ClickThroughAuthenticator.action` (`crate::providers::click_through`): `cancel` renders its form again; anything
/// else succeeds and the flow goes on (`processAction`, then `authenticationComplete`) to its next challenge, or to
/// its end, which without a user is `UNKNOWN_USER`. `PushButtonAuthenticator.action` (`form` [`Form::PushButton`]) always succeeds.
#[allow(clippy::too_many_arguments)]
async fn click_through(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    form: Form,
    posted: &Params,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    ending: Ending,
) -> Result<Response, String> {
    let replace = FormState {
        replace_history: true,
        ..FormState::default()
    };
    if form == Form::ClickThrough && crate::providers::click_through::cancelled(posted) {
        headers.cookies(cookies);
        let response = crate::stack::debug_boxed(|| {
            browser::form_page(
                request,
                realm,
                client,
                &root.id,
                &mut tab,
                Form::ClickThrough,
                replace,
                headers,
            )
        })
        .await;
        save(&mut root, tab);
        event.rollback();
        return Ok(response);
    }
    unmark_challenged(&root.id, &tab);
    // A tab with a user set (the click-through after the password): `processFlow` goes on with the user.
    let state = required_actions::state(&root.id, &tab.tab_id);
    let form_user = match state.user_id.as_deref() {
        Some(user_id) => {
            crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, user_id)).await?
        }
        None => None,
    };
    // The test providers' pass-through after this challenge, decided ahead of the walk: without a user
    // set before, the flow goes on with the one it sets when it ends successful.
    let pass = crate::stack::debug_boxed(|| {
        browser::pass_through(realm, flow, form_user.as_ref().map(|u| u.id.as_str()))
    })
    .await?;
    // A duplicate the pass-through's lookup throws ends the flow once the walk reaches it ([`browser::thrown_probe`]).
    let probe = browser::thrown_probe(&pass);
    let mut ended = script_authenticator::scripts_done(&root.id, &tab.tab_id);
    ended.extend(tab.execution.iter().cloned());
    let credentials: &[&str] = if form_user.is_some() {
        &["password"]
    } else {
        &[]
    };
    if form_user.is_none()
        && let Some(probe) = &probe
    {
        let done: Vec<&str> = ended.iter().map(String::as_str).collect();
        browser::first_walk(flow, &done, Some(probe));
        if probe.reached() {
            return Ok(crate::stack::debug_boxed(|| {
                thrown_response(
                    request, realm, client, root, tab, cookies, headers, event, &pass,
                )
            })
            .await);
        }
    }
    let from_pass = form_user.is_none();
    let user = match (form_user, &pass.user) {
        (Some(user), _) => Some(user),
        (None, Some(user)) => {
            // The flow goes on with the pass-through's user when the walk reaches it: to its end, or to
            // a form after it that needs the user (an OTP form).
            let mut done: Vec<&str> = ended.iter().map(String::as_str).collect();
            done.extend(pass.attempted.iter().map(String::as_str));
            let set = browser::PassThroughUser::new(browser::UserFacts::of(realm, user, &[]));
            let walked = browser::first_walk(flow, &done, Some(&set));
            (set.reached() && matches!(walked, Some(Walked::Successful | Walked::Challenge(..))))
                .then(|| user.clone())
        }
        (None, None) => None,
    };
    if let Some(user) = user {
        let mut executions = completed_executions(&root.id, &tab.tab_id);
        executions.extend(tab.execution.iter().cloned());
        // Deployed script authenticators after this challenge in the flow's order.
        let gated = crate::stack::debug_boxed(|| {
            script_authenticator::gate(
                flow,
                request,
                realm,
                client,
                &tab,
                Some(&user),
                posted,
                &executions,
                Some(&root.id),
            )
        })
        .await;
        executions.extend(gated.done);
        if let Some(stop) = gated.stop {
            return Ok(crate::stack::debug_boxed(|| {
                script_authenticator::stop_page(
                    request,
                    realm,
                    client,
                    flow,
                    root,
                    tab,
                    headers,
                    cookies,
                    event,
                    Some(&user),
                    &executions,
                    stop,
                    false,
                    false,
                )
            })
            .await);
        }
        let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
        let facts = browser::UserFacts::of(realm, &user, credentials);
        let mut done: Vec<&str> = executions.iter().map(String::as_str).collect();
        done.extend(pass.attempted.iter().map(String::as_str));
        let ctx = browser::Ctx {
            completed: &done,
            user: Some(&facts),
            configs: &configs,
            organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
            redirector: None,
            organization: None,
            headers: Some(&request.headers),
            pass_through: probe.as_ref(),
        };
        let (walked, top) = walk_with_loa(&root.id, &tab, flow, &ctx, &user);
        if probe
            .as_ref()
            .is_some_and(browser::PassThroughUser::reached)
        {
            return Ok(crate::stack::debug_boxed(|| {
                thrown_response(
                    request, realm, client, root, tab, cookies, headers, event, &pass,
                )
            })
            .await);
        }
        if let Err(details) = &top {
            return crate::stack::debug_boxed(|| {
                acr_not_fulfilled(
                    request, realm, client, root, tab, cookies, headers, event, details,
                )
            })
            .await;
        }
        let setup = browser::setup_required(flow, &ctx);
        return match walked {
            Some(Walked::Challenge(
                e,
                form @ (Form::Otp | Form::RecoveryCodes | Form::ClickThrough | Form::PushButton),
            )) => {
                let mut state = required_actions::state(&root.id, &tab.tab_id);
                if from_pass {
                    // The pass-through's user is the tab's from here on.
                    state.user_id = Some(user.id.clone());
                }
                state.set_note(COMPLETED_EXECUTIONS, &executions.join(","));
                required_actions::put_state(&root.id, &tab.tab_id, state);
                tab.execution = Some(e.id.clone());
                event.rollback();
                headers.cookies(cookies);
                let state = match form {
                    Form::Otp | Form::RecoveryCodes => {
                        second_factor_state(form, &tab, &user, None, None, true)
                    }
                    _ => replace,
                };
                let response = crate::stack::debug_boxed(|| {
                    browser::form_page(
                        request, realm, client, &root.id, &mut tab, form, state, headers,
                    )
                })
                .await;
                save(&mut root, tab);
                Ok(response)
            }
            Some(Walked::Successful) => {
                set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
                // `user-session-limits` after this challenge in the flow's order.
                if browser::limits_after_challenge(flow, &facts) {
                    if let Some((status, message)) = crate::stack::debug_boxed(|| {
                        session_limits_gate(
                            request,
                            realm,
                            client,
                            flow,
                            &configs,
                            &user,
                            &mut cookies,
                            event,
                        )
                    })
                    .await?
                    {
                        headers.cookies(cookies);
                        return Ok(crate::stack::debug_boxed(|| {
                            limits_page(
                                request, realm, client, &mut root, tab, headers, status, &message,
                            )
                        })
                        .await);
                    }
                }
                let _ = &mut cookies;
                crate::stack::debug_boxed(|| {
                    authenticated_with(
                        request, realm, client, root, tab, user, executions, cookies, headers,
                        event, ending,
                    )
                })
                .await
            }
            Some(Walked::NotSuccessful) if !pass.attempted.is_empty() => {
                crate::stack::debug_boxed(|| {
                    pass_through_failed(request, realm, client, root, tab, cookies, headers, event)
                })
                .await
            }
            _ => Err("the browser flow after the click-through is not supported".into()),
        };
    }
    headers.cookies(cookies);
    // Before the login form the executions that ended are kept with the tab, so the login form's walk resumes after
    // this one (the deployed scripts' and the expected-param outcomes are among them).
    script_authenticator::save_scripts_done(&root.id, &tab.tab_id, &ended);
    let mut done: Vec<&str> = ended.iter().map(String::as_str).collect();
    done.extend(pass.attempted.iter().map(String::as_str));
    let response = match browser::first_step(flow, &done) {
        Some(browser::Step::Challenge(e, form)) => {
            tab.execution = Some(e.id.clone());
            event.rollback();
            crate::stack::debug_boxed(|| {
                browser::form_page(
                    request, realm, client, &root.id, &mut tab, form, replace, headers,
                )
            })
            .await
        }
        Some(browser::Step::NoUser) => {
            tab.execution = None;
            crate::stack::debug_boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root.id, &tab, headers, true, event,
                )
            })
            .await
        }
        None => return Err("the browser flow after the click-through is not supported".into()),
    };
    save(&mut root, tab);
    Ok(response)
}

/// `SpnegoAuthenticator.action`: `context.attempted()`, so the flow goes on past the execution to its next challenge.
#[allow(clippy::too_many_arguments)]
async fn negotiate_action(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    unmark_challenged(&root.id, &tab);
    let mut ended = script_authenticator::scripts_done(&root.id, &tab.tab_id);
    ended.extend(completed_executions(&root.id, &tab.tab_id));
    if let Some(id) = tab.execution.as_deref() {
        ended.push(format!("{}{id}", browser::ATTEMPTED));
    }
    headers.cookies(cookies);
    script_authenticator::save_scripts_done(&root.id, &tab.tab_id, &ended);
    let done: Vec<&str> = ended.iter().map(String::as_str).collect();
    let replace = FormState {
        replace_history: true,
        ..FormState::default()
    };
    let response = match browser::first_step(flow, &done) {
        Some(browser::Step::Challenge(e, form)) => {
            tab.execution = Some(e.id.clone());
            event.rollback();
            crate::stack::debug_boxed(|| {
                browser::form_page(
                    request, realm, client, &root.id, &mut tab, form, replace, headers,
                )
            })
            .await
        }
        Some(browser::Step::NoUser) => {
            tab.execution = None;
            crate::stack::debug_boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root.id, &tab, headers, true, event,
                )
            })
            .await
        }
        None => {
            return Err("the browser flow after the Kerberos challenge is not supported".into());
        }
    };
    save(&mut root, tab);
    Ok(response)
}

/// `SETUP_REQUIRED` executions (a required OTP or recovery-code form the user has no credential for): the authenticator's
/// `setRequiredActions` adds `CONFIGURE_TOTP` / `CONFIGURE_RECOVERY_AUTHN_CODES` to the authentication session's
/// required actions.
/// `ConditionalOtpFormAuthenticator.setRequiredActions` adds `CONFIGURE_TOTP` only when `isOTPRequired` holds over the
/// walk's context `ctx` ([`browser::conditional_otp_required`]).
pub(super) fn set_up_required(
    root_id: &str,
    tab_id: &str,
    setup: &[&crate::realm::model::Execution],
    ctx: &browser::Ctx<'_>,
) {
    if setup.is_empty() {
        return;
    }
    let mut state = required_actions::state(root_id, tab_id);
    for e in setup {
        browser::selection::set_status(&mut state, &e.id, browser::selection::SETUP_REQUIRED);
        let action = match e.authenticator.as_deref() {
            Some("auth-recovery-authn-code-form") => "CONFIGURE_RECOVERY_AUTHN_CODES",
            Some("webauthn-authenticator") => "webauthn-register",
            Some(crate::oidc::conditional_otp::PROVIDER_ID)
                if !browser::conditional_otp_required(ctx) =>
            {
                continue;
            }
            _ => "CONFIGURE_TOTP",
        };
        state.add_required_action(action);
    }
    required_actions::put_state(root_id, tab_id, state);
}

/// The tab's current execution succeeded: `SUCCESS` replaces its `CHALLENGED` status.
fn unmark_challenged(root_id: &str, tab: &AuthSession) {
    if let Some(id) = tab.execution.as_deref() {
        let mut state = required_actions::state(root_id, &tab.tab_id);
        browser::selection::unmark_challenged(&mut state, id);
        required_actions::put_state(root_id, &tab.tab_id, state);
    }
}

/// `DefaultAuthenticationFlow.processAction`'s `tryAnotherWay` (the select-authenticator page over the execution's
/// options) and `authenticationExecution` (the chosen option's form; one that is not offered is an
/// `AuthenticationFlowException`, whose `handleBrowserException` answers `invalidUserMessage`).
#[allow(clippy::too_many_arguments)]
async fn select_authenticator(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[crate::realm::model::Execution],
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let current = tab.execution.clone().unwrap_or_default();
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let replace = FormState {
        replace_history: true,
        ..FormState::default()
    };
    if posted.first("tryAnotherWay").is_some() {
        state.set_note(browser::selection::SELECTOR_SCREEN, &current);
        required_actions::put_state(&root.id, &tab.tab_id, state);
    } else {
        let chosen = posted.first("authenticationExecution").unwrap_or_default();
        let (options, _, _) = crate::stack::debug_boxed(|| {
            browser::flow_selections(
                request,
                realm,
                client,
                &root.id,
                &tab.tab_id,
                &current,
                &state,
            )
        })
        .await?;
        let offered = options.iter().find(|e| e.id == chosen);
        let known = browser::form_of(flow, chosen);
        let (Some(_), Some(form)) = (offered, known) else {
            if offered.is_some() {
                return Err(
                    "an authenticator of the browser flow's selection is not supported".into(),
                );
            }
            headers.cookies(cookies);
            let response = crate::stack::debug_boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root.id, &tab, headers, true, event,
                )
            })
            .await;
            save(&mut root, tab);
            return Ok(response);
        };
        let _ = form;
        state.remove_note(browser::selection::SELECTOR_SCREEN);
        required_actions::put_state(&root.id, &tab.tab_id, state);
        tab.execution = Some(chosen.to_owned());
    }
    event.rollback();
    headers.cookies(cookies);
    let response = crate::stack::debug_boxed(|| {
        render(request, realm, client, &root.id, &mut tab, replace, headers)
    })
    .await;
    save(&mut root, tab);
    Ok(response)
}

/// `handleBrowserException` of the `ModelDuplicateException` the pass-through's lookup threw ([`browser::PassThrough::thrown`]).
#[allow(clippy::too_many_arguments)]
async fn thrown_response(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    pass: &browser::PassThrough,
) -> Response {
    headers.cookies(cookies);
    // A thrown exception: the page's history URL names no execution.
    tab.execution = None;
    let response = crate::stack::debug_boxed(|| {
        browser::thrown_page(
            request,
            realm,
            client,
            &root.id,
            &tab,
            headers,
            true,
            event,
            pass.thrown.as_deref().unwrap_or_default(),
        )
    })
    .await;
    save(&mut root, tab);
    response
}

fn save(root: &mut auth_session::RootSession, tab: AuthSession) {
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab;
    }
    auth_session::store(root.clone());
}

/// [`save`] where upstream leaves the root session's timestamp alone (a used-up code, the page-expired page).
fn save_untouched(root: &mut auth_session::RootSession, tab: AuthSession) {
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab;
    }
    auth_session::store_untouched(root.clone());
}

/// `UsernamePasswordForm.action`: `validateUserAndPassword` (the user from the form, the password, then the user's
/// state).
async fn validate(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    posted: &Params,
    tab: &mut AuthSession,
    event: &mut EventBuilder,
    writes: &mut Vec<crate::store::Write>,
) -> Result<Outcome, String> {
    const INVALID_USER: &str = "invalidUserMessage";
    // `getUser`: a user set before this form (a re-authentication) is the one; `getDefaultChallengeMessage` then
    // speaks of the password.
    if let Some(id) = browser::user_set_before_password_form(root_id, &tab.tab_id) {
        let Some(user) =
            crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, &id)).await?
        else {
            // `testInvalidUser`.
            password::dummy_hash(realm);
            event.error("user_not_found");
            return Ok(Outcome::Challenge {
                field: Some("username"),
                message: INVALID_USER,
            });
        };
        return crate::stack::debug_boxed(|| {
            validate_user_password(
                request,
                realm,
                root_id,
                posted,
                tab,
                event,
                writes,
                user,
                "invalidPasswordMessage",
            )
        })
        .await;
    }
    let username = posted.first("username").unwrap_or_default();
    if username.is_empty() {
        event.error("user_not_found");
        // `failureChallenge`: `logFailure` counts it against the username of an earlier attempt.
        crate::stack::debug_boxed(|| log_failure(request, realm, root_id, tab, event)).await?;
        return Ok(Outcome::Challenge {
            field: Some("username"),
            message: INVALID_USER,
        });
    }
    let username = username.trim();
    event.detail(details::USERNAME, Some(username));
    tab.attempted_username = Some(username.to_owned());
    // `findUserByNameOrEmail`'s `ModelDuplicateException`, from the local store (`Err(())`, two users with the email)
    // or from an `ldap` component's import (`UserError::Duplicate`): `setDuplicateUserChallenge`.
    let found = match crate::stack::debug_boxed(|| password::find_user(realm, username)).await {
        // `JpaUserProvider.ensureEmailConstraint` throws a `ModelDuplicateException` without a field name, so the
        // challenge is the username one.
        Ok(found) => found.map_err(|()| crate::ldap::Duplicate::Username),
        Err(crate::users::UserError::Duplicate(d)) => {
            crate::ldap::log_model_duplicate(&d);
            Err(d.field)
        }
        Err(crate::users::UserError::Failed(e)) => return Err(e),
    };
    let user = match found {
        Ok(Some(u)) => u,
        Ok(None) => {
            // `testInvalidUser`.
            password::dummy_hash(realm);
            event.error("user_not_found");
            return Ok(Outcome::Challenge {
                field: Some("username"),
                message: INVALID_USER,
            });
        }
        Err(crate::ldap::Duplicate::Username) => {
            event.error("username_in_use");
            // `failureChallenge`: `logFailure` looks the attempted username up again.
            return Ok(
                match crate::stack::debug_boxed(|| log_failure(request, realm, root_id, tab, event))
                    .await
                {
                    Err(crate::users::UserError::Duplicate(d)) => Outcome::Thrown(d.to_string()),
                    Err(crate::users::UserError::Failed(e)) => return Err(e),
                    Ok(()) => Outcome::Challenge {
                        field: None,
                        message: "usernameExistsMessage",
                    },
                },
            );
        }
        // `logFailure` of an email conflict finds the user the failed import left behind (`addUser` before the mapper's
        // `ModelDuplicateException`, committed with the challenge), so nothing escapes; keyclaw leaves no such user
        // (`docs/divergences.md`), and counts no failure.
        Err(crate::ldap::Duplicate::Email) => {
            event.error("email_in_use");
            return Ok(Outcome::Challenge {
                field: None,
                message: "emailExistsMessage",
            });
        }
    };
    if required_actions::state(root_id, &tab.tab_id).has_other_user(&user.id) {
        return Ok(Outcome::Conflict);
    }
    crate::stack::debug_boxed(|| {
        validate_user_password(
            request,
            realm,
            root_id,
            posted,
            tab,
            event,
            writes,
            user,
            INVALID_USER,
        )
    })
    .await
}

/// `validatePassword` then `validateUser` for the form's user; `invalid` is the challenge message of a bad password.
#[allow(clippy::too_many_arguments)]
async fn validate_user_password(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    posted: &Params,
    tab: &mut AuthSession,
    event: &mut EventBuilder,
    writes: &mut Vec<crate::store::Write>,
    mut user: User,
    invalid: &'static str,
) -> Result<Outcome, String> {
    // A user of a disabled user storage provider validates no credential (`UserCredentialManager.isValid`).
    let mut storage_disabled = false;
    if crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, &user)).await? {
        user.enabled = false;
        storage_disabled = user.federation_link.is_some();
    }
    // `validatePassword`. A service-account user is found like any other; its password never validates
    // (`UserCredentialManager.isValid`, see `password::validate_password`).
    let pass = posted.first("password").unwrap_or_default();
    if pass.is_empty() {
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        return Ok(Outcome::Challenge {
            field: Some("password"),
            message: invalid,
        });
    }
    if let Some(error) = attack_detection::disabled_error(realm, &user) {
        event.user(Some(&user.id));
        event.error(error);
        let message = if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessage"
        } else {
            "accountPermanentlyDisabledMessage"
        };
        return Ok(Outcome::Challenge {
            field: Some("username"),
            message,
        });
    }
    crate::stack::debug_boxed(|| password::kerberos_password_check(realm, &user)).await?;
    let (valid, rehash) = if storage_disabled {
        (false, None)
    } else {
        crate::stack::debug_boxed(|| password::validate_password(realm, &user, Some(pass))).await?
    };
    if !valid {
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        // `failureChallenge`: `logFailure`.
        crate::stack::debug_boxed(|| {
            attack_detection::failed_login_after(realm, request, &user.id, event)
        })
        .await?;
        return Ok(Outcome::Challenge {
            field: Some("password"),
            message: invalid,
        });
    }
    writes.extend(rehash);
    required_actions::set_password_validated(root_id, &tab.tab_id);
    // `validateUser`: `enabledUser`, then remember me (the `REMEMBER_ME` auth note).
    if !user.enabled {
        event.user(Some(&user.id));
        event.error("user_disabled");
        return Ok(Outcome::Challenge {
            field: None,
            message: "accountDisabledMessage",
        });
    }
    let remember = realm.column_bool("remember_me")
        && posted
            .first("rememberMe")
            .is_some_and(|v| v.eq_ignore_ascii_case("on"));
    if remember {
        event.detail("remember_me", Some("true"));
    }
    browser::set_remember_me(root_id, &tab.tab_id, remember);
    Ok(Outcome::Success(user))
}
