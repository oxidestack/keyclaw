//! Deployed script authenticators (`DeployedScriptAuthenticatorFactory`, ids `script-<file>`, preview feature
//! `scripts`) as executions of the browser flow: `ScriptBasedAuthenticator.authenticate` runs after the
//! username/password form identified the user, `action` when the script's own challenge is answered. The scripts see
//! `script`, `realm`, `user`, `authenticationSession`, `httpRequest`, `session` and `LOG`, and call
//! `context.success()`, `context.failure(error)` and `context.challenge(response)` (`crate::scripts`).
//!
//! Scope (docs/divergences.md, deployed-scripts row): the scripts run in flow order and each once, REQUIRED ones in
//! sequence and ALTERNATIVE ones (when no REQUIRED sibling) until one succeeds, `context.attempted()` included
//! . [`gate`] walks the flow up to its next blocking challenge (the login form for a flow without a
//! user, an OTP form of a user who holds one): the scripts before it run now (a null `user` before the login form),
//! those after it when the challenge is answered. The executions a gate ran are kept in the tab (`done`), so a later
//! gate skips them.

use super::boxed;
use super::{
    AuthSession, Client, Cookies, EventBuilder, Headers, Params, Realm, Request, Response, User,
    auth_session, completed_executions, required_actions, save, unmark_challenged,
};
use crate::oidc::browser::ATTEMPTED;
use crate::providers::scripts::{self, Kind, Script};
use crate::realm::model::Execution;
use crate::scripts::{BrowserOutcome, BrowserRequest, ScriptResponse};

/// Whether `authenticator` names a deployed script authenticator.
pub(super) fn is_script(authenticator: Option<&str>) -> bool {
    authenticator.is_some_and(|a| a.starts_with("script-"))
}

/// The deployed script of an execution, while the feature is on.
fn script_of(e: &Execution) -> Option<&'static Script> {
    let id = e.authenticator.as_deref().filter(|a| is_script(Some(a)))?;
    scripts::find(Kind::Authenticator, id).filter(|_| crate::realm::features::enabled("scripts"))
}

/// Whether `authenticator` is a deployed script authenticator that runs (the feature on).
pub(super) fn is_deployed(authenticator: &str) -> bool {
    is_script(Some(authenticator))
        && scripts::find(Kind::Authenticator, authenticator).is_some()
        && crate::realm::features::enabled("scripts")
}

/// The answer of a script's `context.challenge(response)` in a flow that adds its own cookies: the cache control
/// first, then the response's own headers.
pub(super) fn challenge_response(realm: &Realm, response: ScriptResponse) -> Response {
    let body = response.body.into_bytes();
    let mut r = Response::new(response.status)
        .header("Cache-Control", super::browser::NO_BACK_BUTTON.to_owned())
        .header("content-length", body.len().to_string())
        .header(
            "Content-Type",
            response
                .content_type
                .unwrap_or_else(|| "application/json;charset=UTF-8".to_owned()),
        );
    r = crate::realm::http::security_headers(r, Some(realm), true);
    r.body = body;
    r
}

/// The script execution `id` of the flow, if it is one.
pub(super) fn find<'a>(flow: &'a [Execution], id: &str) -> Option<&'a Execution> {
    fn visit<'a>(flow: &'a [Execution], id: &str) -> Option<&'a Execution> {
        flow.iter().find_map(|e| {
            if e.id == id && is_script(e.authenticator.as_deref()) {
                Some(e)
            } else {
                visit(&e.children, id)
            }
        })
    }
    visit(flow, id).filter(|e| script_of(e).is_some())
}

/// How a script ended the flow's step.
pub(crate) enum Stop {
    /// `handleBrowserException`: the event's error and the error page's message key.
    Error {
        event: &'static str,
        message: &'static str,
    },
    /// `context.challenge(response)`: the answer, with the execution to resume at and a freshly generated code.
    Challenge {
        execution: String,
        response: ScriptResponse,
        code: Option<String>,
    },
    /// `context.forkWithErrorMessage(message)`: the flow starts over for a user not yet known, its first form
    /// showing the message on `field`.
    /// `success`: `forkWithSuccessMessage`, shown as an information message.
    Fork {
        field: String,
        message: String,
        success: bool,
        /// The `username` of the request's form: the new form shows it.
        username: Option<String>,
        /// The script's execution, the old tab's current one.
        execution: String,
    },
}

/// `AuthenticationProcessor.handleBrowserException` for `context.failure(error)` of an `AuthenticationFlowError`:
/// the event error and the page's message key.
fn failure(error: &str) -> Stop {
    let (event, message) = match error {
        "INVALID_USER" => ("user_not_found", "invalidUserMessage"),
        "USER_DISABLED" => ("user_disabled", "accountDisabledMessage"),
        // `Messages.ACCOUNT_TEMPORARILY_DISABLED` is `invalidUserMessage`.
        "USER_TEMPORARILY_DISABLED" => ("user_temporarily_disabled", "invalidUserMessage"),
        "INVALID_CLIENT_SESSION" => ("invalid_code", "invalidCodeMessage"),
        "EXPIRED_CODE" => ("expired_code", "expiredCodeMessage"),
        "DISPLAY_NOT_SUPPORTED" => ("display_unsupported", "displayUnsupported"),
        "CREDENTIAL_SETUP_REQUIRED" => ("invalid_user_credentials", "credentialSetupRequired"),
        // Every other error, `INTERNAL_ERROR` of a throwing script included.
        _ => ("invalid_user_credentials", "invalidUserMessage"),
    };
    Stop::Error { event, message }
}

/// How one script execution ended.
pub(super) enum Ran {
    Success,
    /// `context.attempted()`.
    Attempted,
    Stop(Stop),
}

/// What a REQUIRED execution that ended `ATTEMPTED` (or a level of alternatives that none of succeeded) leaves the
/// flow with: `AuthenticationFlowException`, `invalid_user_credentials` (recorded from 26.5.3).
fn unsuccessful() -> Stop {
    Stop::Error {
        event: "invalid_user_credentials",
        message: "invalidUserMessage",
    }
}

/// `ScriptBasedAuthenticator.tryInvoke(function)` of `execution` for `user`.
/// A script that ends without a result is a plain `Exception` in the flow (`unexpectedErrorHandlingRequestMessage`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn invoke(
    function: &str,
    execution: &Execution,
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: Option<&User>,
    posted: &Params,
) -> Ran {
    let Some(script) = script_of(execution) else {
        return Ran::Success;
    };
    let mut at = tab.clone();
    at.execution = Some(execution.id.clone());
    let code = auth_session::new_code();
    const PLACEHOLDER: &str = "CODEPLACEHOLDER";
    let model = |name: &str, id: &str| {
        crate::scripts::Model::new()
            .string("name", Some(name))
            .string("id", Some(id))
    };
    let session = crate::scripts::Model::new()
        .nested("realm", model(&realm.name, &realm.id))
        .nested(
            "client",
            crate::scripts::Model::new()
                .string("clientId", Some(&client.client_id))
                .string("id", Some(&client.id)),
        )
        .string(
            "protocol",
            Some(client.protocol.as_deref().unwrap_or("openid-connect")),
        );
    let mut bindings = vec![
        (
            "script",
            crate::scripts::Model::new()
                .string("name", Some(&script.name))
                .string("description", script.description.as_deref()),
        ),
        ("authenticationSession", session),
        ("realm", model(&realm.name, &realm.id)),
    ];
    // Before the login form the flow has no user: `user` stays `null` (`context.getUser()`).
    if let Some(user) = user {
        let attributes = user.attributes.iter().fold(
            std::collections::HashMap::<String, Vec<String>>::new(),
            |mut m, (k, v)| {
                m.entry(k.clone()).or_default().push(v.clone());
                m
            },
        );
        bindings.push((
            "user",
            crate::scripts::Model::new()
                .string("username", Some(&user.username))
                .string("id", Some(&user.id))
                .string("email", user.email.as_deref())
                .string("firstName", user.first_name.as_deref())
                .string("lastName", user.last_name.as_deref())
                .getter("enabled", crate::scripts::Value::Bool(user.enabled))
                .attributes(attributes),
        ));
    }
    let query = super::query(request);
    let browser_request = BrowserRequest {
        method: request.method.clone(),
        path: request.path().to_owned(),
        query: query.0.clone(),
        form: posted.0.clone(),
        headers: request.headers.clone(),
        realm_id: realm.id.clone(),
        realm_name: realm.name.clone(),
        client_id: client.client_id.clone(),
        code: code.clone(),
        // The flow's own endpoint: the reset-credentials flow's actions come back to `reset-credentials`.
        action_url: {
            let url = super::browser::action_url(
                request,
                realm,
                &at,
                Some(PLACEHOLDER),
                super::browser::AUTHENTICATE_PATH,
            );
            if request.path().ends_with("/login-actions/reset-credentials") {
                url.replacen(
                    "/login-actions/authenticate?",
                    "/login-actions/reset-credentials?",
                    1,
                )
            } else {
                url
            }
        },
        action_placeholder: PLACEHOLDER.to_owned(),
    };
    let outcome = crate::scripts::invoke_browser_authenticator(
        &script.code,
        function,
        &bindings,
        &browser_request,
    );
    Ran::Stop(match outcome {
        Ok(BrowserOutcome::Success) => return Ran::Success,
        Ok(BrowserOutcome::Attempted) => return Ran::Attempted,
        Ok(BrowserOutcome::Failure(error)) => failure(&error),
        Ok(BrowserOutcome::Fork {
            field,
            message,
            success,
        }) => Stop::Fork {
            field,
            message,
            success,
            username: posted.first("username").map(str::to_owned),
            execution: execution.id.clone(),
        },
        Ok(BrowserOutcome::Challenge(response)) => Stop::Challenge {
            execution: execution.id.clone(),
            code: response.code_generated.then_some(code),
            response,
        },
        // `AuthenticationFlowException`-less: `status == null` is an `Exception` of `processResult`.
        Ok(BrowserOutcome::Undecided) => Stop::Error {
            event: "invalid_user_credentials",
            message: "unexpectedErrorHandlingRequestMessage",
        },
        // `ScriptExecutionException`: `context.failure(INTERNAL_ERROR)`.
        Err(_) => failure("INTERNAL_ERROR"),
    })
}

/// What a walk of the flow knows of the request.
struct Walk<'a> {
    request: &'a Request,
    realm: &'a Realm,
    client: &'a Client,
    tab: &'a AuthSession,
    /// The flow's user: none before the login form.
    user: Option<&'a User>,
    posted: &'a Params,
    /// The executions that ended already (successful, or `ATTEMPTED`-prefixed).
    completed: &'a [String],
    /// What the CONDITIONAL sub-flows' conditions read: the realm's executions' configurations, the user's facts and
    /// the authentication's step-up state (none before the login form: a level condition then holds).
    configs: &'a std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    facts: Option<&'a crate::oidc::browser::UserFacts>,
    loa: Option<&'a crate::oidc::acr::AcrStore>,
}

/// What a walk has done so far: the executions it ended (the caller keeps them) and the scripts it met.
#[derive(Default)]
struct Done {
    ended: Vec<String>,
    scripts: usize,
}

/// How an execution or a level ended.
enum Flow {
    /// Successful.
    Done,
    /// Ended `ATTEMPTED`.
    Attempted,
    /// Nothing of this module's business (no script in it, or a sub-flow without one).
    Skip,
    /// A challenge of the user comes first (the login form, the OTP form): what follows runs when it is answered.
    Blocked,
    Stop(Stop),
}

/// What a [`gate`] did.
pub(super) struct Gated {
    /// The script executions that ended in this walk (an `ATTEMPTED` one prefixed with [`ATTEMPTED`]).
    pub done: Vec<String>,
    /// The stop that ends the flow, if any.
    pub stop: Option<Stop>,
}

type Pending<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Flow> + Send + 'a>>;

fn ended(walk: &Walk<'_>, done: &Done, id: &str) -> bool {
    walk.completed.iter().chain(&done.ended).any(|c| c == id)
}

fn attempted(walk: &Walk<'_>, done: &Done, id: &str) -> bool {
    walk.completed
        .iter()
        .chain(&done.ended)
        .any(|c| c.strip_prefix(ATTEMPTED) == Some(id))
}

/// One execution of a level.
fn step<'a>(walk: &'a Walk<'a>, e: &'a Execution, done: &'a mut Done) -> Pending<'a> {
    Box::pin(async move {
        match e.authenticator.as_deref() {
            // The login form challenges unless it ended: what follows it waits for the user.
            Some("auth-username-password-form") => {
                if ended(walk, done, &e.id) {
                    Flow::Done
                } else {
                    Flow::Blocked
                }
            }
            // The OTP form challenges a user who holds an OTP credential (the conditional one too: its votes are the
            // browser walk's).
            Some("auth-otp-form" | crate::oidc::conditional_otp::PROVIDER_ID) => {
                if ended(walk, done, &e.id) {
                    Flow::Done
                } else if walk.user.is_some_and(|u| u.otp().is_some()) {
                    Flow::Blocked
                } else {
                    Flow::Skip
                }
            }
            // The recovery-code and WebAuthn forms challenge a user who holds such a credential, the test providers'
            // click-through form challenges whatever the user (scripts after them run when they are
            // answered, not right after the password form).
            Some(a @ ("auth-recovery-authn-code-form" | "webauthn-authenticator")) => {
                let kind = if a == "webauthn-authenticator" {
                    "webauthn"
                } else {
                    "recovery-authn-codes"
                };
                if ended(walk, done, &e.id) {
                    Flow::Done
                } else if walk
                    .user
                    .is_some_and(|u| u.credentials.iter().any(|c| c.kind == kind))
                {
                    Flow::Blocked
                } else {
                    Flow::Skip
                }
            }
            _ if crate::oidc::browser::form_of(std::slice::from_ref(e), &e.id)
                == Some(crate::oidc::browser::Form::ClickThrough) =>
            {
                if ended(walk, done, &e.id) {
                    Flow::Done
                } else {
                    Flow::Blocked
                }
            }
            Some(a) if is_script(Some(a)) && script_of(e).is_some() => {
                done.scripts += 1;
                if ended(walk, done, &e.id) {
                    return Flow::Done;
                }
                if attempted(walk, done, &e.id) {
                    return Flow::Attempted;
                }
                match invoke(
                    "authenticate",
                    e,
                    walk.request,
                    walk.realm,
                    walk.client,
                    walk.tab,
                    walk.user,
                    walk.posted,
                )
                .await
                {
                    Ran::Success => {
                        done.ended.push(e.id.clone());
                        Flow::Done
                    }
                    Ran::Attempted => {
                        done.ended.push(format!("{ATTEMPTED}{}", e.id));
                        Flow::Attempted
                    }
                    Ran::Stop(stop) => Flow::Stop(stop),
                }
            }
            Some(_) => Flow::Skip,
            None => {
                // A CONDITIONAL sub-flow is entered when its conditions hold (`isConditionalSubflowDisabled`), or when
                // the flow resumes in it.
                if e.requirement == 1 {
                    let completed: Vec<&str> = walk
                        .completed
                        .iter()
                        .chain(&done.ended)
                        .map(String::as_str)
                        .collect();
                    let ctx = crate::oidc::browser::Ctx {
                        completed: &completed,
                        user: walk.facts,
                        configs: walk.configs,
                        organizations: Some(
                            walk.realm.attribute("organizationsEnabled") == Some("true"),
                        ),
                        redirector: None,
                        organization: None,
                        headers: Some(&walk.request.headers),
                        pass_through: None,
                    };
                    let cell = walk.loa.map(|store| std::cell::RefCell::new(store.clone()));
                    let runs =
                        crate::oidc::browser::conditional_subflow_runs(e, &ctx, cell.as_ref());
                    drop(cell);
                    if runs == Some(false) {
                        return Flow::Skip;
                    }
                }
                level(walk, &e.children, done).await
            }
        }
    })
}

/// `DefaultAuthenticationFlow.processFlow` of one level: the required executions in order (alternatives beside them
/// are ignored), else the alternatives until one succeeds, a failure or an `attempted()` of one passing on to the
/// next. A level of scripts none of which succeeded ends the flow with `invalid_user_credentials` whatever their
/// errors were (recorded from 26.5.3).
fn level<'a>(walk: &'a Walk<'a>, flow: &'a [Execution], done: &'a mut Done) -> Pending<'a> {
    Box::pin(async move {
        let before = done.scripts;
        let enabled: Vec<&Execution> = flow.iter().filter(|e| e.requirement != 3).collect();
        if enabled.iter().any(|e| matches!(e.requirement, 0 | 1)) {
            for e in enabled.iter().filter(|e| matches!(e.requirement, 0 | 1)) {
                match step(walk, e, done).await {
                    Flow::Done | Flow::Skip => {}
                    Flow::Attempted => return Flow::Stop(unsuccessful()),
                    other => return other,
                }
            }
            return if done.scripts > before {
                Flow::Done
            } else {
                Flow::Skip
            };
        }
        let mut failed = false;
        for e in enabled.iter().filter(|e| e.requirement == 2) {
            match step(walk, e, done).await {
                Flow::Done => return Flow::Done,
                Flow::Skip => {}
                Flow::Attempted => failed = true,
                Flow::Stop(Stop::Error { .. }) => {
                    // The failed alternative is passed on: it is not run again.
                    failed = true;
                    done.ended.push(format!("{ATTEMPTED}{}", e.id));
                }
                other => return other,
            }
        }
        if failed {
            Flow::Stop(unsuccessful())
        } else {
            Flow::Skip
        }
    })
}

/// The scripts of the flow that run now, in the flow's order, for the user (none before the login form) with
/// `completed` the executions that ended already: the walk stops at the first challenge of the user.
#[allow(clippy::too_many_arguments)]
pub(super) async fn gate(
    flow: &[Execution],
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: Option<&User>,
    posted: &Params,
    completed: &[String],
    root_id: Option<&str>,
) -> Gated {
    let configs = crate::oidc::browser::execution_configs(realm)
        .await
        .unwrap_or_default();
    let facts = user.map(|u| crate::oidc::browser::UserFacts::of(realm, u, &["password"]));
    let loa = root_id.map(|id| crate::oidc::browser::acr_store(id, tab));
    let walk = Walk {
        request,
        realm,
        client,
        tab,
        user,
        posted,
        completed,
        configs: &configs,
        facts: facts.as_ref(),
        loa: loa.as_ref(),
    };
    let mut done = Done::default();
    let stop = match level(&walk, flow, &mut done).await {
        Flow::Stop(stop) => Some(stop),
        _ => None,
    };
    Gated {
        done: done.ended,
        stop,
    }
}

/// The page a [`Stop`] ends the request with, the tab saved.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stop_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    flow: &[Execution],
    mut root: auth_session::RootSession,
    mut tab: AuthSession,
    mut headers: Headers,
    cookies: Cookies<'_>,
    event: &mut EventBuilder,
    user: Option<&User>,
    completed: &[String],
    stop: Stop,
    in_action: bool,
    authorize: bool,
) -> Response {
    match stop {
        Stop::Error {
            event: error,
            message,
        } => {
            event.error(error);
            headers.cookies(cookies);
            if authorize {
                // The authorization endpoint's error page keeps no history replacement and no execution.
                tab.execution = None;
                let response = super::browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    &tab,
                    headers,
                    false,
                    400,
                    message,
                    &[],
                )
                .await;
                save(&mut root, tab);
                return response;
            }
            if in_action {
                // An `action` failure keeps the script's execution on the page's history URL (recorded from 26.5.3);
                // after the `authenticate` of the form's post it names none.
                let response = super::browser::tab_error_page(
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
                .await;
                save(&mut root, tab);
                return response;
            }
            super::limits_page(
                request, realm, client, &mut root, tab, headers, 400, message,
            )
            .await
        }
        Stop::Fork {
            field,
            message,
            success,
            username,
            execution,
        } => {
            // `ForkFlowException`: the flow starts over in a new tab for a user not yet known, its first form with
            // the message (recorded from 26.5.3: no event, the message on the field the script named, the typed
            // username kept, the old tab's pages expired).
            let old_state = required_actions::state(&root.id, &tab.tab_id);
            let mut state = required_actions::state(&root.id, &tab.tab_id);
            state.set_note(super::COMPLETED_EXECUTIONS, "");
            state.set_note(SCRIPTS_DONE, "");
            required_actions::put_state(&root.id, &tab.tab_id, state);
            unmark_challenged(&root.id, &tab);
            tab.execution = Some(execution);
            save(&mut root, tab.clone());
            let mut clone = AuthSession {
                tab_id: auth_session::new_tab_id(),
                client_uuid: tab.client_uuid.clone(),
                client_id: tab.client_id.clone(),
                redirect_uri: tab.redirect_uri.clone(),
                action: "AUTHENTICATE".into(),
                client_notes: tab.client_notes.clone(),
                active_code: None,
                execution: None,
                attempted_username: None,
                client_data: tab.client_data.clone(),
            };
            let mut fresh = required_actions::TabState::default();
            fresh.set_note(super::reset_credentials::FORKED_FROM, &tab.tab_id);
            if let Some(end) = old_state.note(required_actions::END_AFTER_REQUIRED_ACTIONS) {
                fresh.set_note(required_actions::END_AFTER_REQUIRED_ACTIONS, end);
            }
            fresh.set_note(
                super::session_checks::CURRENT_FLOW_PATH,
                super::session_checks::AUTHENTICATE_PATH,
            );
            required_actions::put_state(&root.id, &clone.tab_id, fresh);
            event.rollback();
            headers.cookies(cookies);
            let Ok(crate::oidc::browser::Step::Challenge(e, form)) =
                crate::oidc::browser::start(flow)
            else {
                let response = crate::oidc::browser::unknown_user_page(
                    request, realm, client, &root.id, &clone, headers, true, event,
                )
                .await;
                save(&mut root, clone);
                return response;
            };
            clone.execution = Some(e.id.clone());
            let mut form_data = std::collections::BTreeMap::new();
            if let Some(name) = username {
                form_data.insert("username".to_owned(), name);
            }
            let state = super::FormState {
                error: (!success).then(|| (field, message.clone())),
                success: success.then_some(message),
                form_data,
                replace_history: true,
                ..super::FormState::default()
            };
            let response = crate::oidc::browser::form_page(
                request, realm, client, &root.id, &mut clone, form, state, headers,
            )
            .await;
            save(&mut root, clone);
            response
        }
        Stop::Challenge {
            execution,
            response,
            code,
        } => {
            let mut state = required_actions::state(&root.id, &tab.tab_id);
            if let Some(user) = user {
                state.user_id = Some(user.id.clone());
                state.set_note(super::COMPLETED_EXECUTIONS, &completed.join(","));
            } else {
                // Before the login form the executions that ended are the scripts' only.
                state.set_note(SCRIPTS_DONE, &completed.join(","));
            }
            required_actions::put_state(&root.id, &tab.tab_id, state);
            tab.execution = Some(execution);
            if let Some(code) = code {
                tab.active_code = Some(code);
            }
            event.rollback();
            headers.cookies(cookies);
            let body = response.body.into_bytes();
            // At the authorization endpoint the headers gathered so far hold the session cookies around the cache
            // control (recorded from 26.5.3).
            let mut cookie_headers = std::mem::take(&mut headers.0);
            let mut r = Response::new(response.status);
            if !cookie_headers.iter().any(|(k, _)| *k == "Cache-Control") {
                // After the login form's post: no cookies, the cache control alone.
                cookie_headers.insert(
                    0,
                    ("Cache-Control", super::browser::NO_BACK_BUTTON.to_owned()),
                );
            }
            for (k, v) in cookie_headers {
                r = r.header(k, v);
            }
            r = r.header("content-length", body.len().to_string()).header(
                "Content-Type",
                response
                    .content_type
                    .unwrap_or_else(|| "application/json;charset=UTF-8".to_owned()),
            );
            r = crate::realm::http::security_headers(r, Some(realm), true);
            r.body = body;
            save(&mut root, tab);
            r
        }
    }
}

/// The tab-state note of the executions a gate ended before the login form, where the flow has no user yet.
pub(super) const SCRIPTS_DONE: &str = "keyclaw-script-executions";

/// The script executions a gate ended before the login form, saved with the tab.
pub(super) fn scripts_done(root_id: &str, tab_id: &str) -> Vec<String> {
    required_actions::state(root_id, tab_id)
        .note(SCRIPTS_DONE)
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Keeps the executions a gate ended before the login form with the tab.
pub(crate) fn save_scripts_done(root_id: &str, tab_id: &str, done: &[String]) {
    let mut state = required_actions::state(root_id, tab_id);
    state.set_note(SCRIPTS_DONE, &done.join(","));
    required_actions::put_state(root_id, tab_id, state);
}

/// The scripts of the flow that run before its login form, with a null user, at the authorization endpoint. `Ok`:
/// the executions that ended (the walk of the flow counts them as successful), kept with the tab; `Err`: the stop that
/// ends the request.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn before_form(
    flow: &[Execution],
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: Option<&User>,
) -> Result<Vec<String>, (Vec<String>, Stop)> {
    if !flow_has_scripts(flow) {
        return Ok(Vec::new());
    }
    let gated = gate(
        flow,
        request,
        realm,
        client,
        tab,
        user,
        &Params(Vec::new()),
        &[],
        None,
    )
    .await;
    match gated.stop {
        Some(stop) => Err((gated.done, stop)),
        None => Ok(gated.done),
    }
}

/// Whether the flow holds a deployed script execution.
pub(crate) fn flow_has_scripts(flow: &[Execution]) -> bool {
    flow.iter()
        .any(|e| script_of(e).is_some() || flow_has_scripts(&e.children))
}

/// `ScriptBasedAuthenticator.action` of the tab's current execution, the answer to its challenge: a success goes on
/// with the flow (the scripts and challenges that follow, the flow's end), anything else ends the request like
/// [`gate`]'s stop.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_action(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: auth_session::RootSession,
    mut tab: AuthSession,
    flow: &[Execution],
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let current = tab.execution.clone().unwrap_or_default();
    let Some(execution) = find(flow, &current) else {
        return Err("the script authenticator's execution is not in the browser flow".into());
    };
    let state = required_actions::state(&root.id, &tab.tab_id);
    // Before the login form the flow has no user.
    let user = match state.user_id.as_deref() {
        Some(id) => crate::users::by_id_in(&realm.id, id).await?,
        None => None,
    };
    unmark_challenged(&root.id, &tab);
    let mut executions = completed_executions(&root.id, &tab.tab_id);
    executions.extend(scripts_done(&root.id, &tab.tab_id));
    match invoke(
        "action",
        execution,
        request,
        realm,
        client,
        &tab,
        user.as_ref(),
        posted,
    )
    .await
    {
        Ran::Success => {
            executions.push(current);
            let gated = gate(
                flow,
                request,
                realm,
                client,
                &tab,
                user.as_ref(),
                posted,
                &executions,
                Some(&root.id),
            )
            .await;
            executions.extend(gated.done);
            if let Some(stop) = gated.stop {
                return Ok(stop_page(
                    request,
                    realm,
                    client,
                    flow,
                    root,
                    tab,
                    headers,
                    cookies,
                    event,
                    user.as_ref(),
                    &executions,
                    stop,
                    false,
                    false,
                )
                .await);
            }
            match user {
                Some(user) => {
                    boxed(|| {
                        super::continue_flow(
                            request, realm, client, root, tab, flow, user, "password", posted,
                            executions, cookies, headers, event,
                        )
                    })
                    .await
                }
                // The login form is next.
                None => {
                    save_scripts_done(&root.id, &tab.tab_id, &executions);
                    let done: Vec<&str> = executions.iter().map(String::as_str).collect();
                    let configs = crate::oidc::browser::execution_configs(realm).await?;
                    let ctx = crate::oidc::browser::Ctx {
                        completed: &done,
                        user: None,
                        configs: &configs,
                        organizations: Some(
                            realm.attribute("organizationsEnabled") == Some("true"),
                        ),
                        redirector: None,
                        organization: None,
                        headers: Some(&request.headers),
                        pass_through: None,
                    };
                    let form = match crate::oidc::browser::walk_flow(flow, &ctx) {
                        Some(crate::oidc::browser::Walked::Challenge(e, form)) => Some((e, form)),
                        _ => None,
                    };
                    let mut root = root;
                    headers.cookies(cookies);
                    let Some((e, form)) = form else {
                        let response = crate::oidc::browser::unknown_user_page(
                            request, realm, client, &root.id, &tab, headers, true, event,
                        )
                        .await;
                        save(&mut root, tab);
                        return Ok(response);
                    };
                    tab.execution = Some(e.id.clone());
                    let state = super::FormState {
                        replace_history: true,
                        ..super::FormState::default()
                    };
                    event.rollback();
                    let response = crate::oidc::browser::form_page(
                        request, realm, client, &root.id, &mut tab, form, state, headers,
                    )
                    .await;
                    save(&mut root, tab);
                    Ok(response)
                }
            }
        }
        Ran::Attempted => Ok(stop_page(
            request,
            realm,
            client,
            flow,
            root,
            tab,
            headers,
            cookies,
            event,
            user.as_ref(),
            &executions,
            unsuccessful(),
            true,
            false,
        )
        .await),
        Ran::Stop(stop) => Ok(stop_page(
            request,
            realm,
            client,
            flow,
            root,
            tab,
            headers,
            cookies,
            event,
            user.as_ref(),
            &executions,
            stop,
            true,
            false,
        )
        .await),
    }
}
