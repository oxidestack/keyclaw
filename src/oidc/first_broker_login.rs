//! First broker login: what follows `IdentityBrokerService.authenticated` for an identity no user is
//! linked to.
//!
//! - `GET|POST /realms/{realm}/login-actions/first-broker-login` (`LoginActionsService.brokerLoginFlow`): the
//!   identity provider's first broker login flow (the realm's `first broker login` unless the provider names
//!   another) over the brokered identity [`super::broker`] saved in the tab's `BROKERED_CONTEXT` note:
//!   `idp-review-profile` (`IdpReviewProfileAuthenticator`, `update.profile.on.first.login` `missing` | `on` | `off`,
//!   `idp-review-user-profile.ftl`) and `idp-create-user-if-unique` (`IdpCreateUserIfUniqueAuthenticator`); at the
//!   flow's end a `302` to `broker/after-first-broker-login`.
//! - `GET /realms/{realm}/broker/after-first-broker-login` (`IdentityBrokerService.afterFirstBrokerLogin`): the
//!   federated identity link, the `REGISTER` event (`register_method` `broker`) of a new user, then
//!   `finishBrokerAuthentication`: the login ends with the client's code.
//!
//! A duplicate user and the handle-existing-account sub-flow (`idp-confirm-link`, `idp-email-verification`,
//! `idp-username-password-form`) are [`existing`]'s; the email link comes back through
//! [`continue_after_token`]. A link confirmed in another browser lets a later first broker login of that user
//! succeed with it (`runIfUserVerified`, [`verified`]).
//!
//! The provider's post broker login flow after either is [`post_broker`]'s.
//!
//! Not ported: transient users, a user storage provider that registers the user, organization membership, identity provider
//! mappers and the stored token. Those answer the server error page. The review profile validates in the
//! `IDP_REVIEW` user profile context ([`up::Context::IdpReview`]).

use serde_json::{Value, json};

use super::Params;
use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{self, Headers, NO_BACK_BUTTON};
use super::event::EventBuilder;
use super::login_actions::required_actions::{self, TabState};
use super::login_actions::session_checks::{self, Lookup};
use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::idps::IdentityProvider;
use crate::realm::model::{Client, Execution};
use crate::store::{self, Write};
use crate::theme::login_forms::{
    FormMessage, LoginForms, MessageType, Page, ProfileAttributeView, ProfileGroupView,
    ProfileView, RealmView,
};
use crate::user_profile::{self as up, Profile};

mod existing;
mod identity_first;
mod other_browser;
mod override_link;
mod password_form;
pub(crate) mod post_broker;
mod selection;
mod verified;

pub(crate) use existing::VERIFY_ACCOUNT_IDP_USERNAME;
pub(crate) use verified::put as put_user_verified;

/// `LoginActionsService.FIRST_BROKER_LOGIN_PATH`.
const PATH: &str = "first-broker-login";
/// The event type of `brokerLoginFlow`.
const EVENT: &str = "IDENTITY_PROVIDER_FIRST_LOGIN";
/// `AbstractIdpAuthenticator.FIRST_BROKER_LOGIN_SUCCESS`: the provider alias, once the flow has finished.
pub(crate) const FIRST_BROKER_LOGIN_SUCCESS: &str = "FIRST_BROKER_LOGIN_SUCCESS";
/// `AbstractIdpAuthenticator.BROKER_REGISTERED_NEW_USER`.
const BROKER_REGISTERED_NEW_USER: &str = "BROKER_REGISTERED_NEW_USER";
/// `AbstractIdpAuthenticator.ENFORCE_UPDATE_PROFILE`.
const ENFORCE_UPDATE_PROFILE: &str = "ENFORCE_UPDATE_PROFILE";
/// The executions of the flow that succeeded so far (keyclaw's own note, `AuthenticationSessionModel`'s execution
/// status upstream), space-separated.
const COMPLETED: &str = "FIRST_BROKER_LOGIN_COMPLETED";
/// The executions whose status is `CHALLENGED` (keyclaw's own note beside [`COMPLETED`] and
/// [`selection::ATTEMPTED`]), space-separated: the executions that challenged last and have not succeeded or been
/// attempted since (`DefaultAuthenticationFlow` sets the status when an authenticator or a sub-flow challenges).
/// `SessionCodeChecks.initialVerify` lets a request without a code refresh any of them.
const CHALLENGED: &str = "FIRST_BROKER_LOGIN_CHALLENGED";

/// The answer for `/realms/{realm}/login-actions/first-broker-login` with its authentication session, or `None`.
pub async fn handle(request: &Request) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "POST") {
        return None;
    }
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail == "login-actions/post-broker-login" {
        return boxed(|| post_broker::handle(request, name)).await;
    }
    if tail != "login-actions/first-broker-login" {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    if super::uri_failure(request, &realm).is_some() {
        // `session_checks::handle` answers it.
        return None;
    }
    let q = super::login_actions::query(request);
    let mut event = EventBuilder::new(&realm, request);
    event.event(EVENT);
    let answer = match crate::stack::debug_boxed(|| {
        session_checks::auth_session(request, &realm, &q, &mut event)
    })
    .await
    {
        Ok(Lookup::Answer(r)) => {
            // `brokerLoginFlow`'s own error after the checks'.
            event.error("Failed to verify login action");
            r
        }
        Ok(Lookup::Found(root, tab)) => {
            match boxed(|| process(request, &realm, &q, root, tab, &mut event, true)).await {
                Ok(r) => r,
                Err(e) => {
                    super::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            }
        }
        Err(e) => {
            super::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// `ActionTokenContext.brokerFlow(null, null, FIRST_BROKER_LOGIN_PATH)`: the first broker login flow of the action
/// token's session goes on (not an action request) at the link's `execution`, on the token's event.
pub(crate) async fn continue_after_token(
    request: &Request,
    realm: &Realm,
    root: RootSession,
    tab: AuthSession,
    execution: Option<&str>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    // `ActionTokenContext.brokerFlow(.., authSession.getAuthNote(CURRENT_FLOW_PATH))`: the tab's own flow path. Any
    // path but the first broker login's (the reset credentials flow holding a brokered identity) is
    // `LoginActionsService.brokerLoginFlow`'s post broker login branch, whose context note a tab here never holds:
    // `IDENTITY_PROVIDER_POST_LOGIN_ERROR` and the 400 page.
    let state = required_actions::state(&root.id, &tab.tab_id);
    if super::login_actions::session_checks::flow_path(&state, &tab) != PATH {
        event.event("IDENTITY_PROVIDER_POST_LOGIN");
        let message = "Not found serialized context in authenticationSession.";
        event.error(message);
        let client = realm.any_client_by_id(&tab.client_uuid).cloned();
        return Ok(crate::stack::debug_boxed(|| {
            tab_error_page(request, realm, client.as_ref(), &root, &tab, 400, message)
        })
        .await);
    }
    event.event(EVENT);
    let q = Params(
        execution
            .map(|e| vec![("execution".to_owned(), e.to_owned())])
            .unwrap_or_default(),
    );
    boxed(|| process(request, realm, &q, root, tab, event, false)).await
}

/// `ErrorPage.error(session, authSession, status, message)` after the no-back-button cache control: `error.ftl` with
/// the tab's id and client data (its restart link) and the message as it is.
async fn tab_error_page(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    root: &RootSession,
    tab: &AuthSession,
    status: u16,
    message: &str,
) -> Response {
    tab_error_page_replacing(request, realm, client, root, tab, status, &[message], None).await
}

/// [`tab_error_page`] whose page replaces the history entry with `history` (an action request's error).
#[allow(clippy::too_many_arguments)]
async fn tab_error_page_replacing(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    root: &RootSession,
    tab: &AuthSession,
    status: u16,
    messages: &[&str],
    history: Option<&str>,
) -> Response {
    let mut forms = LoginForms::new(RealmView::of(realm));
    match crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id)).await
    {
        Ok(texts) => forms.realm.localization_texts = texts,
        Err(e) => {
            super::log_uncaught(&e);
            return crate::theme::resources::server_error(realm, "unknown_error");
        }
    }
    forms.locale_inputs = browser::locale_inputs(request, Some(tab), None);
    forms.request_path = Some(request.path().to_owned());
    forms.client = client.map(|c| browser::client_view_for(request, realm, c));
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    forms.auth_session_id = Some(root.id.clone());
    forms.messages = messages
        .iter()
        .map(|m| FormMessage {
            field: None,
            message: (*m).to_owned(),
            parameters: Vec::new(),
        })
        .collect();
    forms.message_type = MessageType::Error;
    forms.status = Some(status);
    let locale = forms.locale();
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    // `createErrorPage` answers a JSON request (`MediaTypeMatcher.isJsonRequest`) with the first message.
    if crate::theme::resources::is_json_request(request)
        && let Some(body) = crate::theme::resources::json_error_of(&forms)
    {
        return headers.json(request, realm, status, body);
    }
    match forms.render(Page::Error) {
        Ok(html) => {
            let html = match history {
                Some(url) => browser::with_history_replace(&html, url),
                None => html,
            };
            headers.page(realm, status, &locale.to_language_tag(), html)
        }
        Err(e) => browser::template_failure(realm, Page::Error, &e),
    }
}

/// The brokered identity as `SerializedBrokeredIdentityContext` keeps it (JSON in the tab's state).
#[derive(Clone, Debug)]
struct Context {
    json: Value,
    /// The tab note the context is saved in: [`super::broker::BROKERED_CONTEXT_NOTE`], or the post broker login
    /// flow's own (`PBL_BROKERED_IDENTITY_CONTEXT`, [`post_broker::CONTEXT_NOTE`]).
    note: &'static str,
}

impl Context {
    fn text(&self, key: &str) -> Option<String> {
        self.json
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    fn set(&mut self, key: &str, value: Option<&str>) {
        self.json[key] = value.map_or(Value::Null, |v| Value::String(v.to_owned()));
    }

    fn alias(&self) -> String {
        self.text("identityProviderId").unwrap_or_default()
    }

    /// `BrokeredIdentityContext.getUsername`: the provider's username.
    fn broker_username(&self) -> Option<String> {
        self.text("brokerUsername")
    }

    /// `SerializedBrokeredIdentityContext.getUsername` (the model username).
    fn username(&self) -> Option<String> {
        self.text("modelUsername")
    }

    /// `getAttributes()`: the profile's attributes (username, email, first and last name, then the custom ones).
    fn attributes(&self) -> Vec<(String, Vec<Option<String>>)> {
        let mut all: Vec<(String, Vec<Option<String>>)> = [
            (up::USERNAME, "modelUsername"),
            (up::EMAIL, "email"),
            (up::FIRST_NAME, "firstName"),
            (up::LAST_NAME, "lastName"),
        ]
        .into_iter()
        .map(|(name, key)| (name.to_owned(), vec![self.text(key)]))
        .collect();
        all.extend(
            self.extras()
                .into_iter()
                .map(|(n, v)| (n, v.into_iter().map(Some).collect())),
        );
        all
    }

    /// The custom attributes (`SerializedBrokeredIdentityContext.attributes` beyond the four above), by name.
    fn extras(&self) -> Vec<(String, Vec<String>)> {
        let Some(map) = self.json.get("attributes").and_then(Value::as_object) else {
            return Vec::new();
        };
        map.iter()
            .map(|(name, values)| {
                let values = values.as_array().map_or_else(Vec::new, |a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                });
                (name.clone(), values)
            })
            .collect()
    }

    /// `setAttribute(name, values)` of a custom attribute; no values removes it.
    fn set_extra(&mut self, name: &str, values: &[String]) {
        if !self.json.get("attributes").is_some_and(Value::is_object) {
            self.json["attributes"] = json!({});
        }
        if values.is_empty() {
            if let Some(map) = self.json["attributes"].as_object_mut() {
                map.remove(name);
            }
        } else {
            self.json["attributes"][name] = json!(values);
        }
    }

    fn attribute(&self, name: &str) -> Vec<String> {
        let key = match name {
            up::USERNAME => "modelUsername",
            up::EMAIL => "email",
            up::FIRST_NAME => "firstName",
            up::LAST_NAME => "lastName",
            _ => {
                return self
                    .extras()
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v)
                    .unwrap_or_default();
            }
        };
        self.text(key).into_iter().collect()
    }

    fn save(&self, state: &mut TabState) {
        state.set_note(self.note, &self.json.to_string());
    }
}

fn read_context(state: &TabState) -> Option<Context> {
    read_context_at(state, super::broker::BROKERED_CONTEXT_NOTE)
}

fn read_context_at(state: &TabState, note: &'static str) -> Option<Context> {
    let json = serde_json::from_str(state.note(note)?).ok()?;
    Some(Context { json, note })
}

fn save_tab(root: &mut RootSession, tab: AuthSession) {
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab;
    }
    auth_session::store(root.clone());
}

fn save_untouched(root: &mut RootSession, tab: AuthSession) {
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab;
    }
    auth_session::store_untouched(root.clone());
}

fn completed(state: &TabState) -> Vec<String> {
    state
        .note(COMPLETED)
        .map(|c| {
            c.split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the tab's stored status of `execution` is `CHALLENGED`.
fn state_challenged(root_id: &str, tab_id: &str, execution: &str) -> bool {
    challenged(&required_actions::state(root_id, tab_id))
        .iter()
        .any(|c| c == execution)
}

fn challenged(state: &TabState) -> Vec<String> {
    state
        .note(CHALLENGED)
        .map(|c| {
            c.split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn set_challenged(state: &mut TabState, ids: Vec<String>) {
    if ids.is_empty() {
        state.remove_note(CHALLENGED);
    } else {
        state.set_note(CHALLENGED, &ids.join(" "));
    }
}

/// `setExecutionStatus(id, CHALLENGED)`.
fn mark_challenged(state: &mut TabState, id: &str) {
    let mut ids = challenged(state);
    if !ids.iter().any(|d| d == id) {
        ids.push(id.to_owned());
    }
    set_challenged(state, ids);
}

/// Any other status replaces `CHALLENGED`.
fn unmark_challenged(state: &mut TabState, id: &str) {
    let mut ids = challenged(state);
    let before = ids.len();
    ids.retain(|d| d != id);
    if ids.len() != before {
        set_challenged(state, ids);
    }
}

fn mark_completed(state: &mut TabState, id: &str) {
    unmark_challenged(state, id);
    let mut done = completed(state);
    if !done.iter().any(|d| d == id) {
        done.push(id.to_owned());
    }
    state.set_note(COMPLETED, &done.join(" "));
}

/// The identity provider the context names.
fn provider(realm: &Realm, alias: &str) -> Option<IdentityProvider> {
    realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
        .cloned()
}

/// The prefix of an `AuthenticationFlowException` an authenticator throws, as the `Err` text of the flow's functions
/// (the reset credentials flow that lends the brokered authenticators matches it too).
const FLOW_EXCEPTION: &str = "AuthenticationFlowException: ";

/// The `AuthenticationFlowError`s of the first broker login authenticators whose answer
/// `handleBrowserException` tells apart; any other kind is its last branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlowError {
    InternalError,
    InvalidUser,
    UserDisabled,
    UnknownUser,
    UserConflict,
    CredentialSetupRequired,
}

impl FlowError {
    fn name(self) -> &'static str {
        match self {
            FlowError::InternalError => "INTERNAL_ERROR",
            FlowError::InvalidUser => "INVALID_USER",
            FlowError::UserDisabled => "USER_DISABLED",
            FlowError::UnknownUser => "UNKNOWN_USER",
            FlowError::UserConflict => "USER_CONFLICT",
            FlowError::CredentialSetupRequired => "CREDENTIAL_SETUP_REQUIRED",
        }
    }
}

/// The value of a note that says a broker's flow is finished: the user it finished for, then the provider.
fn finished_value(user_id: &str, alias: &str) -> String {
    format!("{user_id} {alias}")
}

/// Marks a broker's flow finished (`note`) with the provider `alias` for the flow's user.
pub(crate) fn set_finished(state: &mut TabState, note: &str, alias: &str) {
    let value = finished_value(state.user_id.as_deref().unwrap_or_default(), alias);
    state.set_note(note, &value);
}

/// Whether the broker's flow `note` stands for is finished with the provider `alias` for the user the flow has now: a
/// flow finished for one user says nothing of another (the selected user of Keycloak 26.8.4 stays the same).
pub(crate) fn is_finished(state: &TabState, note: &str, alias: &str) -> bool {
    state
        .user_id
        .as_deref()
        .is_some_and(|id| state.note(note) == Some(finished_value(id, alias).as_str()))
}

/// `AuthenticationProcessor.setAuthenticatedUser`: the flow's user from here on; another than the one it selected
/// already is `USER_CONFLICT`.
pub(super) fn select_user(run: &mut Run<'_>, id: String) -> Result<(), String> {
    if run.state.has_other_user(&id) {
        return Err(flow_exception(FlowError::UserConflict, ""));
    }
    run.state.user_id = Some(id);
    Ok(())
}

/// `AuthenticationProcessor.resetFlow` of a broker's flow: no user, statuses, required actions or auth notes but the
/// brokered identity, the organization and the flow path; the flow starts over.
pub(super) fn reset_state(state: &mut TabState) {
    let kept = [
        super::broker::BROKERED_CONTEXT_NOTE,
        super::organization::ORGANIZATION_ATTRIBUTE,
        super::login_actions::session_checks::CURRENT_FLOW_PATH,
    ];
    state.user_id = None;
    state.required_actions.clear();
    state.notes.retain(|(k, _)| kept.contains(&k.as_str()));
}

/// What a flow exception's text ends with when a typed username's `ldap` import was refused for its email, the cause
/// [`answer_exception`] reads.
const LDAP_EMAIL_REFUSED: &str = ": a user was not imported from LDAP because email is in use";

/// A runtime exception of an authenticator (not an `AuthenticationFlowException`): `handleBrowserException` answers it
/// with the 400 `unexpectedErrorHandlingRequestMessage` page.
const PLAIN_EXCEPTION: &str = "RuntimeException: ";

/// A runtime exception as the flow's `Err` ([`PLAIN_EXCEPTION`]).
pub(super) fn plain_exception(message: &str) -> String {
    format!("{PLAIN_EXCEPTION}{message}")
}

/// `new AuthenticationFlowException(message, error)` as the flow's `Err`.
pub(super) fn flow_exception(error: FlowError, message: &str) -> String {
    if message.is_empty() {
        // `new AuthenticationFlowException(error)`: no message.
        return format!("{FLOW_EXCEPTION}{}", error.name());
    }
    format!("{FLOW_EXCEPTION}{}: {message}", error.name())
}

/// The kind of [`flow_exception`]s list (`new AuthenticationFlowException(afeList)`): its `Err` text is this kind,
/// then each exception of the list on a line of its own.
const LIST: &str = "LIST";

/// `new AuthenticationFlowException(authenticationFlow.getFlowExceptions())`: the flow was not successful with a
/// user set; `list` holds the exceptions the top flow's alternatives threw.
fn flow_exception_list(list: &[String]) -> String {
    let mut text = format!("{FLOW_EXCEPTION}{LIST}");
    for e in list {
        text.push('\n');
        text.push_str(e);
    }
    text
}

/// Whether `failure` is an `AuthenticationFlowException` (the one an `ALTERNATIVE` execution's catch takes).
fn is_flow_exception(failure: &str) -> bool {
    failure.starts_with(FLOW_EXCEPTION)
}

/// What `processFlow` hands to `handleBrowserException`: a flow exception, or any runtime exception of an
/// authenticator ([`plain_exception`]); an `ALTERNATIVE` catches only the first.
fn is_browser_exception(failure: &str) -> bool {
    is_flow_exception(failure) || failure.starts_with(PLAIN_EXCEPTION)
}

/// The kind of a flow exception's text: `rest` (after [`FLOW_EXCEPTION`]) names `kind`.
fn names(rest: &str, kind: &str) -> bool {
    rest.strip_prefix(kind)
        .is_some_and(|m| m.is_empty() || m.starts_with(": ") || m.starts_with('\n'))
}

/// What `AuthenticationProcessor.handleBrowserException` answers a flow exception without a response with.
enum BrowserException {
    /// `ErrorPage.error`: the event error and the page's message.
    Single(&'static str, &'static str),
    /// `handleBrowserExceptionList`: `createErrorPage(BAD_REQUEST)` with `unexpectedErrorHandlingRequestMessage`, then per
    /// exception of the list its event error (if any) and its message (if any).
    List(Vec<(&'static str, &'static str)>),
}

/// `AuthenticationProcessor.handleBrowserException` of a flow exception; `None` for any other failure (the server
/// error).
fn browser_exception(failure: &str) -> Option<BrowserException> {
    if failure.starts_with(PLAIN_EXCEPTION) {
        // `handleBrowserException`: any other exception, logged as a failed authentication.
        return Some(BrowserException::Single(
            "invalid_user_credentials",
            "unexpectedErrorHandlingRequestMessage",
        ));
    }
    let rest = failure.strip_prefix(FLOW_EXCEPTION)?;
    // `handleBrowserException`: an empty `afeList` (a flow that ended unsuccessful with a user and no exception of
    // its alternatives) is not `handleBrowserExceptionList`'s; its null error takes the last branch.
    if names(rest, LIST) && rest.lines().nth(1).is_some() {
        // `handleBrowserExceptionList`'s switch: the kinds without a case add nothing.
        let list = rest
            .lines()
            .skip(1)
            .filter_map(|e| {
                let kind = e.strip_prefix(FLOW_EXCEPTION)?;
                if names(kind, FlowError::InvalidUser.name()) {
                    Some(("user_not_found", "invalidUserMessage"))
                } else if names(kind, FlowError::UserDisabled.name()) {
                    Some(("user_disabled", "accountDisabledMessage"))
                } else if names(kind, FlowError::CredentialSetupRequired.name()) {
                    Some(("invalid_user_credentials", "credentialSetupRequired"))
                } else {
                    None
                }
            })
            .collect();
        return Some(BrowserException::List(list));
    }
    Some(if names(rest, FlowError::InvalidUser.name()) {
        BrowserException::Single("user_not_found", "invalidUserMessage")
    } else if names(rest, FlowError::UserDisabled.name()) {
        BrowserException::Single("user_disabled", "accountDisabledMessage")
    } else if names(rest, FlowError::CredentialSetupRequired.name()) {
        BrowserException::Single("invalid_user_credentials", "credentialSetupRequired")
    } else {
        // `INTERNAL_ERROR`, `UNKNOWN_USER` and the other kinds: the last branch.
        BrowserException::Single("invalid_user_credentials", "invalidUserMessage")
    })
}

/// Where a flow exception of an action request leaves `CURRENT_AUTHENTICATION_EXECUTION`, which the error page's
/// history entry names (`BrowserHistoryHelper.saveResponseAndRedirect`).
enum History {
    /// Not an action request, no history rewrite: the page replaces nothing.
    Keep,
    /// The action's own execution is still the current one; on a refresh with `SHOULD_UPDATE_BROWSER_HISTORY`, the
    /// tab's current execution.
    At(String),
    /// `continueAuthenticationAfterSuccessfulAction` removed the note: the flow's URL without an execution.
    Flow,
}

/// `LoginActionsService.processFlow`: an exception of the flow is `handleBrowserException`'s answer, the 400 error
/// page with the error event (the oracle sends it twice), on an action request replacing the history entry.
async fn process(
    request: &Request,
    realm: &Realm,
    q: &Params,
    root: RootSession,
    tab: AuthSession,
    event: &mut EventBuilder,
    code_checks: bool,
) -> Result<Response, String> {
    let (root_at_start, tab_at_start) = (root.clone(), tab.clone());
    let mut history = History::Keep;
    let mut set_cookies = Vec::new();
    let failure = match boxed(|| {
        process_flow(
            request,
            realm,
            q,
            root,
            tab,
            event,
            code_checks,
            &mut history,
            &mut set_cookies,
        )
    })
    .await
    {
        Err(failure) => failure,
        answer => return answer.map(|r| with_cookies(r, set_cookies)),
    };
    match crate::stack::debug_boxed(|| {
        answer_exception(
            request,
            realm,
            event,
            &failure,
            &history,
            &root_at_start,
            &tab_at_start,
            PATH,
        )
    })
    .await
    {
        Some(page) => Ok(with_cookies(page, set_cookies)),
        None => Err(failure),
    }
}

/// `AuthenticationProcessor.handleBrowserException` over the failure of a flow on `path`: the 400 error page with
/// the error events, replacing the history entry the way [`History`] says; `None` for a failure that is not a flow
/// exception (the server error). `root_at_start` and `tab_at_start` are the session as the request found it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn answer_exception(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    failure: &str,
    history: &History,
    root_at_start: &RootSession,
    tab_at_start: &AuthSession,
    path: &str,
) -> Option<Response> {
    let answer = browser_exception(failure)?;
    let messages: Vec<&str> = match &answer {
        BrowserException::Single(error, message) => {
            existing::warn(&format!(
                "KC-SERVICES0013: Failed authentication: {failure}"
            ));
            event.error(error);
            // The second error is not stored after an `ldap` import that an email conflict refused (recorded:
            // `ldap_duplicate_passthrough_first_broker`, `broker_first_login_reauth_passwordless_ldap`).
            if !failure.contains("from LDAP because email") {
                event.error(error);
            }
            vec![message]
        }
        BrowserException::List(list) => {
            // `handleBrowserExceptionList`: the exception, then each of the list, logged; one message per kind the
            // switch knows after `unexpectedErrorHandlingRequestMessage`.
            for line in failure.lines() {
                existing::warn(&format!("KC-SERVICES0013: Failed authentication: {line}"));
            }
            let mut messages = vec!["unexpectedErrorHandlingRequestMessage"];
            for (error, message) in list {
                event.error(error);
                messages.push(message);
            }
            // `brokerLoginFlow`'s `event.success()` after `processFlow`: the last error again, else the success the
            // oracle sends when no exception of the list had a case.
            match list.last() {
                Some((error, _)) => event.error(error),
                None => event.success(),
            }
            messages
        }
    };
    let url = match history {
        History::Keep => None,
        History::At(e) => Some(session_checks::flow_url(
            request,
            realm,
            tab_at_start,
            path,
            Some(e),
        )),
        History::Flow => Some(session_checks::flow_url(
            request,
            realm,
            tab_at_start,
            path,
            None,
        )),
    };
    let client = realm.any_client_by_id(&tab_at_start.client_uuid).cloned();
    Some(
        boxed(|| {
            tab_error_page_replacing(
                request,
                realm,
                client.as_ref(),
                root_at_start,
                tab_at_start,
                400,
                &messages,
                url.as_deref(),
            )
        })
        .await,
    )
}

/// `brokerLoginFlow` once the authentication session is found: `checksForCode` (the session code of an action
/// request used up, the action's lifespan, the action), the serialized context, the flow, then `processFlow`.
#[allow(clippy::too_many_arguments)]
async fn process_flow(
    request: &Request,
    realm: &Realm,
    q: &Params,
    mut root: RootSession,
    mut tab: AuthSession,
    event: &mut EventBuilder,
    code_checks: bool,
    history: &mut History,
    set_cookies: &mut Vec<String>,
) -> Result<Response, String> {
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let execution = q.first("execution").map(str::to_owned);
    let action_request = match q.first("session_code") {
        // `SessionCodeChecks.initialVerify` without a code: a refresh of the current execution's page or of a
        // `CHALLENGED` one, anything else has expired.
        None if code_checks
            && execution.as_deref().is_some_and(|e| {
                tab.execution.as_deref() != Some(e) && !state_challenged(&root.id, &tab.tab_id, e)
            }) =>
        {
            // The checks' `CODE_ID` of the authentication session found.
            event.detail("code_id", Some(&root.id));
            event.error("Failed to verify login action");
            return Ok(boxed(|| {
                session_checks::page_expired(
                    request, realm, &client, &root.id, &tab, headers, false,
                )
            })
            .await);
        }
        None => false,
        Some(code) => {
            // `verifyCode`: the active code is used up whether it matches or not.
            let valid = tab.active_code.as_deref() == Some(code);
            tab.active_code = None;
            save_untouched(&mut root, tab.clone());
            if !valid {
                if execution.as_deref() == tab.execution.as_deref() {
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
                    let location =
                        session_checks::flow_url(request, realm, &tab, PATH, execution.as_deref());
                    return Ok(headers.redirect(realm, &location, request.method == "POST"));
                }
                return Ok(boxed(|| {
                    session_checks::page_expired(
                        request, realm, &client, &root.id, &tab, headers, false,
                    )
                })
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
        return Ok(boxed(|| {
            session_checks::page_expired(request, realm, &client, &root.id, &tab, headers, false)
        })
        .await);
    }
    // "Allow refresh, but rewrite browser history": no `execution` in the request, the flow was not changed.
    let refresh_history =
        code_checks && !action_request && execution.is_none() && tab.execution.is_some();
    if refresh_history && let Some(current) = &tab.execution {
        // `BrowserHistoryHelper.saveResponseAndRedirect` wraps `handleBrowserException`'s page too: a flow
        // exception of this refresh replaces the history entry with the current execution's URL, which an
        // authenticate request without a challenge leaves as it was.
        *history = History::At(current.clone());
    }
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    if !action_request
        && state.note(super::login_actions::reset_credentials::USER_CHOSEN) == Some("true")
    {
        // `IdpUsernamePasswordForm.resetFlow`: the user chosen for a password reset is not this flow's, which starts
        // over without one (Keycloak 26.8.4).
        reset_state(&mut state);
        tab.execution = None;
        tab.attempted_username = None;
    }
    let Some(mut context) = read_context(&state) else {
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
    let idp = provider(realm, &alias).ok_or("the brokered identity's provider is gone")?;
    // `LoginActionsService.configureOrganization`: the provider's organization becomes the context's.
    if let Some(org_id) = idp.organization_id.as_deref()
        && let Some(org) = boxed(|| super::organization::by_id(realm, org_id)).await?
    {
        crate::logging::mdc_request_put("org", Some(&org.alias));
    }
    let flow_id = idp
        .first_broker_login_flow_id
        .clone()
        .or_else(|| realm.attribute("firstBrokerLoginFlowId").map(str::to_owned))
        .ok_or("Flow not configured for identity provider")?;
    // `SessionCodeChecks`: the flow's details; `brokerLoginFlow`'s `CODE_ID`. The duplicate user's error removes
    // `auth_method` again, so a copy without it is kept.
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
    // `SessionCodeChecks`: `AUTH_METHOD` is the authentication session's protocol (a SAML client's `saml`).
    event.detail("auth_method", Some(tab.protocol()));
    let flow = boxed(|| browser::flow_of(&flow_id)).await?;
    let configs = boxed(|| browser::execution_configs(realm)).await?;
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
    let result = boxed(|| {
        drive(
            &mut run,
            &mut root,
            &flow,
            execution.as_deref(),
            action_request,
            history,
            headers,
            &alias,
        )
    })
    .await;
    let result = result.map_err(|failure| match run.ldap_email_refused {
        true => format!("{failure}{LDAP_EMAIL_REFUSED}"),
        false => failure,
    });
    // The cookies the flow's authenticators set go on whatever answers, the exception page too.
    *set_cookies = std::mem::take(&mut run.set_cookies);
    if let Err(failure) = &result
        && is_browser_exception(failure)
    {
        // `LoginActionsService.processFlow` catches the exception: the authentication session keeps what the flow
        // set before it (the execution statuses, the notes); `continueAuthenticationAfterSuccessfulAction` removed
        // `CURRENT_AUTHENTICATION_EXECUTION`.
        if let History::Flow = history {
            run.tab.execution = None;
        }
        run.context.save(run.state);
        required_actions::put_state(&run.root_id, &run.tab.tab_id, run.state.clone());
        save_tab(&mut root, run.tab.clone());
    }
    result
}

/// `processor.authenticationAction(execution)` or `processor.authenticate()` over the first broker login flow.
#[allow(clippy::too_many_arguments)]
async fn drive(
    run: &mut Run<'_>,
    root: &mut RootSession,
    flow: &[Execution],
    execution: Option<&str>,
    action_request: bool,
    history: &mut History,
    headers: Headers,
    alias: &str,
) -> Result<Response, String> {
    let request = run.request;
    let realm = run.realm;
    // `authenticationAction(execution)`: the action of the execution the form posts to, then the flow on.
    let mut acted: Option<String> = None;
    if action_request
        && let Some(id) = execution
        && let Some(e) = find(flow, id)
        && !completed(run.state).iter().any(|c| c == id)
    {
        run.replace_history = true;
        *history = History::At(e.id.clone());
        let posted = Params(crate::oidc::form(request));
        let chosen = posted
            .first("authenticationExecution")
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        acted = Some(e.id.clone());
        if request.method == "POST" && posted.0.iter().any(|(k, _)| k == "tryAnotherWay") {
            // `processAction`: the user clicked on "try another way".
            run.state.set_note(selection::SELECTOR_SCREEN, &e.id);
            let page = boxed(|| selection::screen(run, &e.id)).await?;
            let page = finish_challenge(run, page);
            save_tab(root, run.tab.clone());
            return Ok(page);
        } else if request.method == "POST"
            && let Some(chosen) = chosen
        {
            // `processAction`: the switch to the option the user chose, which must be one of the execution's,
            // then `processSingleFlowExecutionModel(model, false)`.
            run.state.remove_note(selection::SELECTOR_SCREEN);
            let model = boxed(|| selection::chosen(run, flow, &e.id, &chosen)).await?;
            if let Walked::Challenge(page) = boxed(|| execute(run, model)).await? {
                let page = finish_challenge(run, page);
                save_tab(root, run.tab.clone());
                return Ok(page);
            }
            acted = Some(model.id.clone());
        } else {
            match e.authenticator.as_deref() {
                Some("idp-review-profile") => {
                    if let Some(page) = boxed(|| review_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("idp-confirm-link") => {
                    if let existing::ConfirmAction::Reset = existing::confirm_link_action(run, e)? {
                        // `processor.authenticate()` after the reset: the flow from its start.
                        run.state.remove_note(selection::SELECTOR_SCREEN);
                        acted = None;
                    }
                }
                Some("idp-email-verification") => {
                    // `actionImpl`: the resend link; a challenge answers, anything else lets the flow go on.
                    if let Walked::Challenge(page) =
                        boxed(|| existing::email_verification_action(run, e)).await?
                    {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("idp-username-password-form") => {
                    if existing::cancelled(run) {
                        // The tab is gone: nothing of it is saved.
                        return Ok(existing::cancel_login(run));
                    }
                    if let Some(page) = boxed(|| existing::password_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("auth-otp-form") => {
                    if let Some(page) = boxed(|| existing::otp_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("webauthn-authenticator") => {
                    if let Some(page) = boxed(|| existing::webauthn_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("webauthn-authenticator-passwordless") => {
                    if existing::cancelled(run) {
                        // The tab is gone: nothing of it is saved.
                        return Ok(existing::cancel_login(run));
                    }
                    if let Some(page) = boxed(|| existing::passwordless_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("auth-recovery-authn-code-form") => {
                    if let Some(page) = boxed(|| existing::recovery_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("auth-password-form" | "auth-username-password-form") => {
                    if existing::cancelled(run) {
                        // `UsernamePasswordForm.action`'s `cancelLogin`: the tab is gone.
                        return Ok(existing::cancel_login(run));
                    }
                    if let Some(page) = boxed(|| password_form::action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("auth-username-form") => {
                    if existing::cancelled(run) {
                        // `UsernamePasswordForm.action`'s `cancelLogin`: the tab is gone.
                        return Ok(existing::cancel_login(run));
                    }
                    if let Some(page) = boxed(|| identity_first::username_action(run, e)).await? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("reset-credentials-choose-user") => {
                    let chosen = boxed(|| identity_first::choose_action(run, e)).await;
                    if matches!(&chosen, Err(e) if *e == flow_exception(FlowError::UnknownUser, ""))
                    {
                        // The action succeeded, so the flow's own URL is the page's.
                        *history = History::Flow;
                    }
                    if let Some(page) = chosen? {
                        let page = finish_challenge(run, page);
                        save_tab(root, run.tab.clone());
                        return Ok(page);
                    }
                }
                Some("idp-confirm-override-link") => override_link::action(run, e)?,
                other => {
                    return Err(format!(
                        "the first broker login action of {other:?} is not supported"
                    ));
                }
            }
        }
    }
    if acted.is_some() || run.replace_history {
        // `continueAuthenticationAfterSuccessfulAction` (or `resetFlow`) removes `CURRENT_AUTHENTICATION_EXECUTION`.
        *history = History::Flow;
    }
    let outcome = match acted {
        // `continueAuthenticationAfterSuccessfulAction`.
        Some(id) => boxed(|| continue_after(run, flow, &id)).await?,
        None => {
            // `processFlow`: a refresh of the selection page shows it again, for the execution it was opened for.
            if let Some(last) = run.tab.execution.clone()
                && browser::selection::selector_shown(
                    run.state.note(selection::SELECTOR_SCREEN),
                    &last,
                )
                && find(flow, &last).is_some()
            {
                let page = boxed(|| selection::screen(run, &last)).await?;
                let page = finish_challenge(run, page);
                save_tab(root, run.tab.clone());
                return Ok(page);
            }
            run.state.remove_note(selection::SELECTOR_SCREEN);
            boxed(|| walk(run, flow)).await?
        }
    };
    match outcome {
        Walked::Challenge(page) => {
            let page = finish_challenge(run, page);
            save_tab(root, run.tab.clone());
            Ok(page)
        }
        // `AuthenticationProcessor.authenticateOnly`: a flow that ended without a user is `UNKNOWN_USER`.
        Walked::Successful if run.state.user_id.is_none() => {
            Err(flow_exception(FlowError::UnknownUser, ""))
        }
        Walked::Successful if run.path == post_broker::PATH => {
            run.context.save(run.state);
            Ok(post_broker::complete(run, root, headers, alias))
        }
        Walked::Successful => {
            // `authenticationComplete`: the flag, then `redirectToAfterBrokerLoginEndpoint` with a new code.
            set_finished(run.state, FIRST_BROKER_LOGIN_SUCCESS, alias);
            run.state.remove_note(COMPLETED);
            run.state.remove_note(selection::ATTEMPTED);
            run.state.remove_note(CHALLENGED);
            run.context.save(run.state);
            required_actions::put_state(&root.id, &run.tab.tab_id, run.state.clone());
            let code = auth_session::new_code();
            run.tab.active_code = Some(code.clone());
            let location = after_url(request, realm, run.tab, &code);
            run.event.success();
            save_tab(root, run.tab.clone());
            Ok(headers.redirect(realm, &location, request.method == "POST"))
        }
        // `authenticateOnly` / `authenticationAction` after a flow that did not succeed: no user is `UNKNOWN_USER`,
        // else the exceptions the top flow's alternatives threw.
        Walked::NotSuccessful if run.state.user_id.is_none() => {
            Err(flow_exception(FlowError::UnknownUser, ""))
        }
        Walked::NotSuccessful => Err(flow_exception_list(&run.flow_exceptions)),
    }
}

/// How a brokered authenticator ended inside another flow (the reset credentials flow).
pub(crate) enum Other {
    Successful,
    /// `context.attempted()`.
    Attempted,
    /// The execution's form (or error page), and the execution it belongs to.
    Page(String, Response),
    /// The request's answer, the tab gone (`cancelLogin`).
    Answer(Response),
    /// `resetFlow`: the execution statuses, the user and the brokered notes are cleared; the other flow starts over.
    Reset,
}

/// What the other flow lends one brokered authenticator: its request, tab and state.
pub(crate) struct Lent<'a> {
    pub request: &'a Request,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub root_id: String,
    pub tab: &'a mut AuthSession,
    pub state: &'a mut TabState,
    pub configs: &'a std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// The other flow's executions (the try another way options).
    pub flow: &'a [Execution],
    pub event: &'a mut EventBuilder,
    /// The event as it stood before its `auth_method` detail (`None`: as it is now).
    pub no_auth_method: Option<EventBuilder>,
    /// The `login-actions` path of the other flow's forms.
    pub path: &'static str,
    pub replace_history: bool,
    /// The other flow's executions that succeeded / were attempted (the statuses its try another way options read).
    pub completed: Vec<String>,
    pub attempted: Vec<String>,
}

/// Whether [`run_in`] ports the authenticator.
pub(crate) fn lends(authenticator: &str) -> bool {
    matches!(
        authenticator,
        "idp-review-profile"
            | "idp-create-user-if-unique"
            | "idp-detect-existing-broker-user"
            | "idp-auto-link"
            | "idp-confirm-link"
            | "idp-email-verification"
            | "idp-username-password-form"
    )
}

/// One brokered authenticator of another flow: `authenticate()` (`posted`: `None`) or, for a form post, `action()`.
/// The brokered identity is the tab's `BROKERED_CONTEXT`; the authenticator's changes to it are saved back.
pub(crate) async fn run_in(lent: Lent<'_>, e: &Execution, posted: bool) -> Result<Other, String> {
    let mut context =
        read_context(lent.state).ok_or("Not found serialized context in authenticationSession.")?;
    let no_auth_method = lent.no_auth_method.unwrap_or_else(|| lent.event.clone());
    // The statuses are the other flow's.
    for (note, ids) in [
        (COMPLETED, &lent.completed),
        (selection::ATTEMPTED, &lent.attempted),
    ] {
        if ids.is_empty() {
            lent.state.remove_note(note);
        } else {
            lent.state.set_note(note, &ids.join(" "));
        }
    }
    let mut run = Run {
        request: lent.request,
        realm: lent.realm,
        client: lent.client,
        root_id: lent.root_id,
        tab: lent.tab,
        state: lent.state,
        context: &mut context,
        configs: lent.configs,
        flow: lent.flow,
        event: lent.event,
        no_auth_method,
        replace_history: lent.replace_history,
        refresh_history: false,
        challenge_once: false,
        path: lent.path,
        flow_exceptions: Vec::new(),
        set_cookies: Vec::new(),
        forwarded_info: None,
        pending_error: None,
        ldap_email_refused: false,
    };
    let walked = if posted {
        match e.authenticator.as_deref() {
            Some("idp-review-profile") => match boxed(|| review_action(&mut run, e)).await? {
                Some(page) => Walked::Challenge(page),
                None => Walked::Successful,
            },
            Some("idp-confirm-link") => match existing::confirm_link_action(&mut run, e)? {
                existing::ConfirmAction::Linked => Walked::Successful,
                existing::ConfirmAction::Reset => {
                    run.context.save(run.state);
                    return Ok(Other::Reset);
                }
            },
            Some("idp-email-verification") => {
                boxed(|| existing::email_verification_action(&mut run, e)).await?
            }
            Some("idp-username-password-form") => {
                if existing::cancelled(&run) {
                    return Ok(Other::Answer(existing::cancel_login_in_other(&mut run)));
                }
                match boxed(|| existing::password_action(&mut run, e)).await? {
                    Some(page) => Walked::Challenge(page),
                    // The passkey form's `context.attempted()`.
                    None if selection::is_attempted(&run, &e.id) => Walked::NotSuccessful,
                    None => Walked::Successful,
                }
            }
            other => {
                return Err(format!(
                    "the action of the brokered authenticator {other:?} is not supported in another flow"
                ));
            }
        }
    } else {
        boxed(|| execute_unprocessed(&mut run, e)).await?
    };
    run.context.save(run.state);
    Ok(match walked {
        Walked::Successful => Other::Successful,
        Walked::NotSuccessful => Other::Attempted,
        Walked::Challenge(c) => Other::Page(c.execution, c.response),
    })
}

/// The state one request of the flow works on.
struct Run<'a> {
    request: &'a Request,
    realm: &'a Realm,
    client: &'a Client,
    root_id: String,
    tab: &'a mut AuthSession,
    state: &'a mut TabState,
    context: &'a mut Context,
    configs: &'a std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// The first broker login flow.
    flow: &'a [Execution],
    event: &'a mut EventBuilder,
    /// The event as it stood before the `auth_method` detail.
    no_auth_method: EventBuilder,
    /// The request is an action: a page it answers replaces the history entry.
    replace_history: bool,
    /// `SessionCodeChecks.initialVerify`'s `SHOULD_UPDATE_BROWSER_HISTORY`: a refresh without `execution` while the
    /// tab has a current execution; a page it answers replaces the history entry too.
    refresh_history: bool,
    /// The trailing event [`finish_challenge`] sends is not stored: an email's duplicate
    /// (`setDuplicateUserChallenge`) keeps its error once.
    challenge_once: bool,
    /// The `login-actions` path the flow's forms post to: [`PATH`], or the reset credentials flow's when it holds
    /// the brokered authenticators.
    path: &'static str,
    /// `DefaultAuthenticationFlow.afeList` of the top flow ([`Run::flow`]): the flow exceptions its `ALTERNATIVE`
    /// executions threw.
    flow_exceptions: Vec<String>,
    /// The `Set-Cookie` lines the flow's authenticators added to the response (`expireIdentityCookie` of the cookie
    /// authenticator); the caller of [`drive`] puts them on its answer ([`with_cookies`]).
    set_cookies: Vec<String>,
    /// `AuthenticationFlowContext.setForwardedInfoMessage`: the message key of the info the cookie authenticator
    /// forwarded to the flow's next form (`REAUTHENTICATE`, `AUTHENTICATE_STRONG`), shown unless the form has an error.
    forwarded_info: Option<&'static str>,
    /// The error message an attempted authenticator of this request left on `context.form()`, shown by the next form
    /// that has none of its own.
    pending_error: Option<&'static str>,
    /// A typed username's `ldap` import was refused for its email ([`LDAP_EMAIL_REFUSED`]).
    ldap_email_refused: bool,
}

/// Puts `lines` on `response` as `Set-Cookie` headers: after the cookies it carries, else after its leading
/// `Cache-Control`.
fn with_cookies(mut response: Response, lines: Vec<String>) -> Response {
    let mut at = response
        .headers
        .iter()
        .rposition(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        .map(|i| i + 1)
        .unwrap_or_else(|| {
            usize::from(
                response
                    .headers
                    .first()
                    .is_some_and(|(k, _)| k.eq_ignore_ascii_case("Cache-Control")),
            )
        });
    for line in lines {
        response.headers.insert(at, ("Set-Cookie", line));
        at += 1;
    }
    response
}

/// A challenge page and the execution it belongs to.
struct Challenge {
    execution: String,
    response: Response,
}

enum Walked {
    Challenge(Challenge),
    Successful,
    NotSuccessful,
}

/// The challenge leaves the state saved and the event sent (`brokerLoginFlow` ends with `event.success()`).
fn finish_challenge(run: &mut Run<'_>, page: Challenge) -> Response {
    run.tab.execution = Some(page.execution);
    run.context.save(run.state);
    required_actions::put_state(&run.root_id, &run.tab.tab_id, run.state.clone());
    if !std::mem::take(&mut run.challenge_once) {
        run.event.success();
    }
    page.response
}

/// `continueAuthenticationAfterSuccessfulAction(model)`: the sub-flows above `id` whose executions are now
/// successful become so (`checkAndValidateParentFlow`); the first unfinished one runs, then the flow goes on above
/// it; with none the flow runs from its top.
fn continue_after<'f>(
    run: &'f mut Run<'_>,
    flow: &'f [Execution],
    id: &'f str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Walked, String>> + Send + 'f>> {
    Box::pin(async move {
        let (above, mut model) =
            selection::path(flow, id).ok_or("the action's execution is not in the flow")?;
        let mut unfinished = None;
        for parent in above.iter().rev() {
            let done = completed(run.state);
            let ok = |x: &&Execution| done.iter().any(|d| *d == x.id);
            let listed: Vec<&Execution> = parent
                .children
                .iter()
                .filter(|x| !is_condition(x) && x.requirement != 3)
                .collect();
            let required: Vec<&Execution> = listed
                .iter()
                .copied()
                .filter(|x| matches!(x.requirement, 0 | 1))
                .collect();
            let finished = (matches!(model.requirement, 0 | 1) && required.iter().all(ok))
                || (model.requirement == 2
                    && required.is_empty()
                    && listed.iter().filter(|x| x.requirement == 2).any(ok));
            if !finished {
                unfinished = Some(*parent);
                break;
            }
            mark_completed(run.state, &parent.id);
            model = parent;
        }
        match unfinished {
            None => crate::stack::debug_boxed(|| walk(run, flow)).await,
            Some(parent) => match crate::stack::debug_boxed(|| execute(run, parent)).await? {
                Walked::Challenge(page) => Ok(Walked::Challenge(page)),
                _ => crate::stack::debug_boxed(|| continue_after(run, flow, &parent.id)).await,
            },
        }
    })
}

fn find<'f>(flow: &'f [Execution], id: &str) -> Option<&'f Execution> {
    flow.iter().find_map(|e| {
        if e.id == id {
            Some(e)
        } else {
            find(&e.children, id)
        }
    })
}

/// `processSingleFlowExecutionModel(model, true)` of an alternative authenticator: the first option of its selection
/// list that is an authenticator not yet processed runs in its place (the password form before the passwordless one
/// while the flow has no user, the user's credential order once it has one); `None` when the list has none left.
/// An option outside `siblings` is left to the flow's own order.
async fn preferred<'f>(
    run: &Run<'_>,
    siblings: &[&'f Execution],
    listed: &'f Execution,
) -> Result<Option<&'f Execution>, String> {
    if listed.requirement != 2 || listed.authenticator.is_none() {
        return Ok(Some(listed));
    }
    let options = selection::selections(run, run.flow, &listed.id).await?;
    if options.is_empty() {
        return Ok(Some(listed));
    }
    let Some(first) = options
        .into_iter()
        .find(|o| o.authenticator.is_some() && !selection::processed(run, o))
    else {
        return Ok(None);
    };
    Ok(Some(
        siblings
            .iter()
            .copied()
            .find(|s| s.id == first.id)
            .unwrap_or(listed),
    ))
}

fn is_condition(e: &Execution) -> bool {
    e.authenticator
        .as_deref()
        .is_some_and(|a| a.starts_with("conditional-"))
}

/// `DefaultAuthenticationFlow.processFlow` over the first broker login authenticators: on each level the `REQUIRED`
/// and `CONDITIONAL` executions in order, else the alternatives until one succeeds; a `CONDITIONAL` sub-flow runs
/// when its conditions match.
fn walk<'f>(
    run: &'f mut Run<'_>,
    executions: &'f [Execution],
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Walked, String>> + Send + 'f>> {
    Box::pin(async move {
        // Requirements: 0 REQUIRED, 1 CONDITIONAL, 2 ALTERNATIVE, 3 DISABLED.
        let enabled: Vec<&Execution> = executions
            .iter()
            .filter(|e| e.requirement != 3 && !is_condition(e))
            .collect();
        if enabled.iter().any(|e| matches!(e.requirement, 0 | 1)) {
            // `DefaultAuthenticationFlow.processFlow`: with every conditional sub-flow disabled nothing is left to
            // run, and a flow with no required and no alternative element is not successful.
            let mut ran = false;
            for e in enabled.iter().filter(|e| matches!(e.requirement, 0 | 1)) {
                if e.requirement == 1 && !boxed(|| conditions_match(run, e)).await? {
                    continue;
                }
                ran = true;
                match boxed(|| execute(run, e)).await? {
                    Walked::Successful => {}
                    // `requiredElementsSuccessful &= isSuccessful(required)`, then the break: a required element
                    // that did not succeed (an `ATTEMPTED` authenticator, a failed sub-flow) leaves the flow
                    // unsuccessful and nothing after it runs.
                    Walked::NotSuccessful => return Ok(Walked::NotSuccessful),
                    other => return Ok(other),
                }
            }
            return Ok(if ran {
                Walked::Successful
            } else {
                Walked::NotSuccessful
            });
        }
        // "check if an alternative is already successful, in case we are returning in the flow after an action".
        let done = completed(run.state);
        if enabled.iter().any(|e| done.iter().any(|d| *d == e.id)) {
            return Ok(Walked::Successful);
        }
        for &listed in &enabled {
            let Some(e) = boxed(|| preferred(run, &enabled, listed)).await? else {
                continue;
            };
            match boxed(|| execute(run, e)).await {
                Ok(Walked::NotSuccessful) => {}
                Ok(other) => return Ok(other),
                // "the user, since he has alternatives, should be able to go to another alternative and continue":
                // the alternative is `ATTEMPTED`; the top flow keeps the exception (`afeList`), a sub-flow's is lost
                // with its `DefaultAuthenticationFlow`.
                Err(failure) if is_flow_exception(&failure) => {
                    if std::ptr::eq(executions, run.flow) {
                        run.flow_exceptions.push(failure);
                    }
                    selection::mark_attempted(run, &e.id);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(Walked::NotSuccessful)
    })
}

/// `isConditionalSubflowDisabled` for the conditions a first broker login flow holds by default: the organization
/// sub-flow, else the conditions of the browser flow over the flow's user ([`existing::conditional_subflow_runs`]).
async fn conditions_match(run: &Run<'_>, flow: &Execution) -> Result<bool, String> {
    let conditions: Vec<&Execution> = flow
        .children
        .iter()
        .filter(|e| e.requirement != 3 && is_condition(e))
        .collect();
    if conditions.is_empty() {
        return Ok(false);
    }
    for c in conditions {
        match c.authenticator.as_deref() {
            // `ConditionalUserConfiguredAuthenticator` over `idp-add-organization-member`: configured for an enabled
            // organization with a broker (the provider's, `configureOrganization`), while the realm's organizations
            // are on and present.
            Some("conditional-user-configured")
                if flow
                    .children
                    .iter()
                    .filter(|e| !is_condition(e) && e.requirement != 3)
                    .all(|e| e.authenticator.as_deref() == Some("idp-add-organization-member")) =>
            {
                let org = crate::stack::debug_boxed(|| broker_organization(run)).await?;
                if !crate::stack::debug_boxed(|| {
                    super::organization::broker_flow_configured(run.realm, org.as_ref())
                })
                .await?
                {
                    return Ok(false);
                }
            }
            Some("conditional-client-scope") => {
                if !post_broker::client_scope_matches(run, c) {
                    return Ok(false);
                }
            }
            _ => {
                return crate::stack::debug_boxed(|| existing::conditional_subflow_runs(run, flow))
                    .await;
            }
        }
    }
    Ok(true)
}

/// The organization of the brokered identity's provider.
async fn broker_organization(run: &Run<'_>) -> Result<Option<super::organization::Org>, String> {
    let alias = run.context.alias();
    match provider(run.realm, &alias) {
        Some(idp) => {
            crate::stack::debug_boxed(|| super::organization::of_broker(run.realm, &idp)).await
        }
        None => Ok(None),
    }
}

/// `DenyAccessAuthenticator.authenticate`: `context.failure(ACCESS_DENIED, <401 error page>)` with the execution's
/// `denyErrorMessage` (default `access-denied`); the failure's page is the flow's challenge (`sendChallenge`).
async fn deny_access(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    run.event.error("access_denied");
    let message = run
        .configs
        .get(&e.id)
        .and_then(|c| c.get("denyErrorMessage"))
        .filter(|m| !m.is_empty())
        .map_or("access-denied", String::as_str)
        .to_owned();
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    // "Allow refresh, but rewrite browser history": the page names the execution's URL like the flow's forms do.
    let url = (run.replace_history || run.refresh_history)
        .then(|| session_checks::flow_url(run.request, run.realm, run.tab, run.path, Some(&e.id)));
    let response = crate::stack::debug_boxed(|| {
        browser::tab_error_page_with(
            run.request,
            run.realm,
            run.client,
            &run.root_id,
            run.tab,
            headers,
            url.is_some(),
            401,
            &message,
            &[],
            true,
            url.as_deref(),
        )
    })
    .await;
    Ok(Walked::Challenge(Challenge {
        execution: e.id.clone(),
        response,
    }))
}

/// `CookieAuthenticator.authenticate`: without a valid SSO cookie the execution is attempted. With one, the cookie's
/// user becomes the flow's user (`setUser`: another user than the flow's so far is `USER_CONFLICT`) unless the request
/// re-authenticates (`prompt=login`, `max_age` past the session's `AUTH_TIME`) or an organization's scope is requested
/// (attempted); else the `SSO_AUTH` note is set and the execution succeeds.
///
/// The step-up of `acr_values` (the requested level against the session's `LOA_MAP`) and a `kc_action`'s maximum
/// authentication age attempt the execution too.
async fn cookie(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let mut cookies = crate::oidc::cookies::Cookies::new(run.request, run.realm);
    let Some(sso) = crate::stack::debug_boxed(|| {
        crate::oidc::identity::authenticate(run.request, run.realm, &mut cookies)
    })
    .await?
    else {
        // `authenticateIdentityCookie` expired a cookie that does not authenticate.
        run.set_cookies.extend(cookies.into_headers());
        return Ok(Walked::NotSuccessful);
    };
    // `setUser` before `requireReauthentication`: a conflict throws first.
    select_user(run, sso.user.id.clone())?;
    let auth_time = sso
        .session
        .notes
        .get("AUTH_TIME")
        .and_then(serde_json::Value::as_str)
        .and_then(|t| t.parse::<i64>().ok())
        .unwrap_or(0);
    let forced = run
        .tab
        .note("prompt")
        .unwrap_or_default()
        .split(' ')
        .any(|p| p == "login");
    let expired = run
        .tab
        .note("max_age")
        .and_then(|m| m.parse::<i64>().ok())
        .is_some_and(|m| auth_time + m < crate::clock::current_time())
        || crate::stack::debug_boxed(|| {
            super::login_actions::required_actions::kc_action_reauthentication(
                run.realm, run.tab, auth_time,
            )
        })
        .await?;
    // The step-up state of the authentication: the levels of the SSO session against the level the request asks for
    // (the flow's conditions give the levels' max ages).
    let mut acr_store = browser::acr_store(&run.root_id, run.tab);
    acr_store.set_map_from_user_session(
        sso.session
            .notes
            .get(super::acr::LOA_MAP)
            .and_then(serde_json::Value::as_str),
    );
    let max_ages = super::acr::flow_max_ages(run.flow, run.configs);
    acr_store.kc_action = Some(super::acr::kc_action_level(
        run.tab,
        &sso.user,
        run.flow,
        run.configs,
    ));
    if forced || expired {
        // Full re-authentication: no level.
        run.forwarded_info = Some("reauthenticate");
        return Ok(Walked::NotSuccessful);
    }
    let previous = acr_store.highest_previous(&max_ages);
    acr_store.set_current(previous);
    if acr_store.requested_level() > previous {
        // Step-up: the cookie alone is not enough, other authentications must follow.
        if run
            .tab
            .note(super::login_actions::required_actions::KC_ACTION)
            .is_some()
        {
            run.forwarded_info = Some("authenticateStrong");
        }
        return Ok(Walked::NotSuccessful);
    }
    browser::save_acr_store(&run.root_id, &run.tab.tab_id, &acr_store);
    if crate::stack::debug_boxed(|| {
        super::organization::is_organization_context(run.realm, run.tab)
    })
    .await?
    {
        run.state.set_note(super::acr::SSO_AUTH, &sso.user.id);
        return Ok(Walked::NotSuccessful);
    }
    run.state.set_note(super::acr::SSO_AUTH, &sso.user.id);
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// The test providers' `PassThroughAuthenticator.authenticate`: the user its static username names becomes the
/// flow's user (`setUser`, `success`); no such user is `failure(UNKNOWN_USER)`, and one other than the flow's user so
/// far `failure(USER_CONFLICT)`.
async fn pass_through(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    // `findUserByNameOrEmail`'s `ModelDuplicateException` escapes the execution (`handleBrowserException`).
    let named =
        match super::password::find_user(run.realm, &super::password::passthrough_username()).await
        {
            Ok(found) => found.ok().flatten(),
            Err(crate::users::UserError::Duplicate(d)) => {
                crate::ldap::log_model_duplicate(&d);
                return Err(plain_exception(&d.to_string()));
            }
            Err(crate::users::UserError::Failed(e)) => return Err(e),
        };
    let Some(user) = named else {
        return Err(flow_exception(FlowError::UnknownUser, ""));
    };
    select_user(run, user.id)?;
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `IdpAddOrganizationMemberAuthenticator.authenticateImpl`: the user joins the provider's organization as a managed
/// member; no organization attempts the execution.
async fn add_organization_member(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let Some(org) = crate::stack::debug_boxed(|| broker_organization(run)).await? else {
        selection::mark_attempted(run, &e.id);
        return Ok(Walked::NotSuccessful);
    };
    let Some(id) = run.state.user_id.clone() else {
        return Err(
            "AuthenticationFlowException: the organization member authenticator without a user"
                .into(),
        );
    };
    let Some(user) =
        crate::stack::debug_boxed(|| crate::users::by_id_in(&run.realm.id, &id)).await?
    else {
        return Err("AuthenticationFlowException: the user is gone".into());
    };
    crate::stack::debug_boxed(|| super::organization::add_managed_member(&org, &user)).await?;
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

async fn execute(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    if completed(run.state).iter().any(|c| *c == e.id) {
        return Ok(Walked::Successful);
    }
    // `processSingleFlowExecutionModel`: an `ATTEMPTED` execution is processed (`isProcessed`) and does not run
    // again; it is not successful (`isSuccessful`), so the flow goes on as after the attempt.
    if selection::is_attempted(run, &e.id) {
        return Ok(Walked::NotSuccessful);
    }
    let walked = boxed(|| execute_unprocessed(run, e)).await?;
    if let Walked::Challenge(_) = walked {
        // `setExecutionStatus(CHALLENGED)`: the authenticator, and every sub-flow the challenge passes through.
        mark_challenged(run.state, &e.id);
    }
    if let Walked::NotSuccessful = walked
        && e.authenticator.is_some()
    {
        // `context.attempted()`: the authenticators of this flow that do not succeed are attempted.
        selection::mark_attempted(run, &e.id);
    }
    if let Walked::Successful = walked
        && e.authenticator.is_none()
    {
        // `processSingleFlowExecutionModel`: a sub-flow that finished is `SUCCESS`.
        mark_completed(run.state, &e.id);
    }
    Ok(walked)
}

async fn execute_unprocessed(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    match e.authenticator.as_deref() {
        None => crate::stack::debug_boxed(|| walk(run, &e.children)).await,
        Some("idp-review-profile") => {
            if crate::stack::debug_boxed(|| requires_update_profile_page(run, e)).await? {
                let response = boxed(|| review_page(run, &e.id, None, Vec::new())).await;
                return Ok(Walked::Challenge(Challenge {
                    execution: e.id.clone(),
                    response,
                }));
            }
            mark_completed(run.state, &e.id);
            Ok(Walked::Successful)
        }
        Some("idp-create-user-if-unique") => boxed(|| create_user_if_unique(run, e)).await,
        Some("idp-detect-existing-broker-user") => boxed(|| detect_existing(run, e)).await,
        Some("idp-auto-link") => {
            if run.state.note(existing::EXISTING_USER_INFO).is_none() {
                return Err(flow_exception(
                    FlowError::InternalError,
                    "Unexpected state. There is no existing duplicated user identified in ClientSession",
                ));
            }
            boxed(|| existing::auto_link(run, e)).await
        }
        Some("idp-confirm-link") => boxed(|| existing::confirm_link(run, e)).await,
        Some("idp-email-verification") => boxed(|| existing::email_verification(run, e)).await,
        Some("idp-username-password-form") => boxed(|| existing::password_form(run, e)).await,
        Some("auth-otp-form") => boxed(|| existing::otp_form(run, e)).await,
        Some("auth-recovery-authn-code-form") => boxed(|| existing::recovery_form(run, e)).await,
        // The post broker login flow's authenticators: `AllowAccessAuthenticator` succeeds,
        // `user-session-limits` runs once (a denial leaves through [`post_broker::DENIED`]).
        Some("allow-access-authenticator") if run.path == post_broker::PATH => {
            mark_completed(run.state, &e.id);
            Ok(Walked::Successful)
        }
        Some("user-session-limits") if run.path == post_broker::PATH => {
            boxed(|| post_broker::session_limits(run, e)).await
        }
        Some("auth-password-form") => boxed(|| password_form::authenticate(run, e)).await,
        Some("deny-access-authenticator") => boxed(|| deny_access(run, e)).await,
        Some("auth-cookie") => boxed(|| cookie(run, e)).await,
        Some("auth-username-form") => boxed(|| identity_first::username_authenticate(run, e)).await,
        Some("reset-credentials-choose-user") => {
            boxed(|| identity_first::choose_authenticate(run, e)).await
        }
        Some(other) if other_browser::handles(run, other) => {
            boxed(|| other_browser::authenticate(run, e, other)).await
        }
        Some("idp-confirm-override-link") => boxed(|| override_link::authenticate(run, e)).await,
        Some("idp-add-organization-member") => boxed(|| add_organization_member(run, e)).await,
        Some("testsuite-dummy-passthrough") if super::password::test_providers_deployed() => {
            boxed(|| pass_through(run, e)).await
        }
        Some(other) => Err(format!(
            "the first broker login authenticator {other} is not supported"
        )),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// idp-review-profile
// ---------------------------------------------------------------------------------------------------------------

/// The `IDP_REVIEW` profile of `attributes` (`createBrokeringProfile`).
///
/// `scopes`: the names of the tab's requested client scopes, for `required.scopes` (`AttributeMetadata`'s
/// `requestedScopePredicate`).
fn review_profile(
    realm: &Realm,
    attributes: Vec<(String, Vec<Option<String>>)>,
    scopes: Vec<String>,
) -> Profile<'_> {
    Profile::idp_review(realm, attributes).with_requested_scopes(scopes)
}

/// The tab's requested scope names.
fn requested_scopes(run: &Run<'_>) -> Vec<String> {
    up::form::requested_scope_names(run.realm, run.client, run.tab.note("scope"))
}

/// The `IDP_REVIEW` profile has no duplicate validators, so it needs no users.
fn no_users() -> up::Lookup {
    up::Lookup {
        by_username: Default::default(),
        by_email: Default::default(),
        user_storage_failure: None,
        thrown: Default::default(),
        organization: None,
    }
}

/// `no_users` with the `OrganizationMemberValidator` input of the brokered login's provider.
async fn review_lookup(run: &Run<'_>) -> Result<up::Lookup, String> {
    let mut lookup = no_users();
    if let Some(idp) = provider(run.realm, &run.context.alias()) {
        lookup.organization =
            crate::stack::debug_boxed(|| super::organization::review_email_check(run.realm, &idp))
                .await?;
    }
    Ok(lookup)
}

/// `IdpReviewProfileAuthenticator.requiresUpdateProfilePage`.
async fn requires_update_profile_page(run: &Run<'_>, e: &Execution) -> Result<bool, String> {
    if run.state.note(ENFORCE_UPDATE_PROFILE) == Some("true") {
        return Ok(true);
    }
    let mode = run
        .configs
        .get(&e.id)
        .and_then(|c| c.get("update.profile.on.first.login"))
        .map_or("missing", String::as_str);
    Ok(match mode {
        "missing" => !review_profile(run.realm, run.context.attributes(), requested_scopes(run))
            .validate(&crate::stack::debug_boxed(|| review_lookup(run)).await?)
            .is_empty(),
        m => m == "on",
    })
}

/// `IdpReviewProfileBean` (`init(session, true)`): the readable, writable, managed attributes of the `IDP_REVIEW`
/// profile by group and `guiOrder`; each attribute's values the form's, else the brokered identity's.
fn review_view(
    realm: &Realm,
    context: &Context,
    scopes: Vec<String>,
    form: Option<&Params>,
) -> ProfileView {
    let profile = review_profile(realm, Vec::new(), scopes);
    let groups = profile.config().groups.clone().unwrap_or_default();
    let mut shown: Vec<(i32, ProfileAttributeView)> = Vec::new();
    for (name, _) in profile.readable() {
        let Some(m) = profile.metadata.iter().find(|m| m.name == name) else {
            continue;
        };
        if profile.is_read_only(&name) || profile.unmanaged.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let group = m.group.as_ref().and_then(|g| {
            groups
                .iter()
                .find(|x| x.name.as_deref() == Some(g.as_str()))
                .map(|x| ProfileGroupView {
                    name: g.clone(),
                    display_header: x.display_header.clone(),
                    display_description: x.display_description.clone(),
                    annotations: x.annotations.clone().unwrap_or_default(),
                })
        });
        let mut validators: Vec<(String, Vec<(String, crate::json::Json)>)> = Vec::new();
        for v in &m.validators {
            if !validators.iter().any(|(id, _)| *id == v.id) {
                validators.push((v.id.clone(), v.config.clone()));
            }
        }
        let posted: Vec<Option<String>> = form
            .map(|f| {
                f.0.iter()
                    .filter(|(k, _)| *k == name)
                    .map(|(_, v)| Some(v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let values = if posted.is_empty() {
            context.attribute(&name).into_iter().map(Some).collect()
        } else {
            posted
        };
        shown.push((
            m.gui_order,
            ProfileAttributeView {
                name: name.clone(),
                display_name: m.display_name.clone(),
                required: profile.is_required(&name),
                read_only: false,
                multivalued: m.multivalued,
                default_value: m.default_value.clone(),
                values,
                annotations: m.annotations.clone().unwrap_or_default(),
                group,
                validators,
            },
        ));
    }
    // `ATTRIBUTE_COMPARATOR`.
    shown.sort_by(|(ga, a), (gb, b)| match (&a.group, &b.group) {
        (None, None) => ga.cmp(gb),
        (Some(x), Some(y)) if x.name == y.name => ga.cmp(gb),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => x
            .display_header
            .as_deref()
            .unwrap_or(&x.name)
            .cmp(y.display_header.as_deref().unwrap_or(&y.name)),
    });
    ProfileView {
        attributes: shown.into_iter().map(|(_, a)| a).collect(),
        form_data: Vec::new(),
    }
}

/// The action URL of a first broker login form: the session code, the execution, the tab.
fn action_url(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    path: &str,
    code: &str,
    execution: &str,
) -> String {
    let url = session_checks::flow_url(request, realm, tab, path, Some(execution));
    match url.split_once('?') {
        Some((base, query)) => format!(
            "{base}?session_code={}&{query}",
            crate::theme::login_forms::encode_query(code)
        ),
        None => url,
    }
}

/// `AuthenticationFlowContext.form()` of a first broker login execution: a new session code, the action URI, the
/// execution, the authentication session; `configure` adds the page's own attributes. An action's answer replaces
/// the history entry.
async fn form_page(
    run: &mut Run<'_>,
    execution: &str,
    page: Page,
    configure: impl FnOnce(&mut LoginForms),
) -> Response {
    crate::stack::debug_boxed(|| form_page_status(run, execution, page, 200, configure)).await
}

/// [`form_page`] answering with `status` (`createErrorPage(status)` of the flow's form).
async fn form_page_status(
    run: &mut Run<'_>,
    execution: &str,
    page: Page,
    status: u16,
    configure: impl FnOnce(&mut LoginForms),
) -> Response {
    let code = run
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    run.tab.active_code = Some(code.clone());
    let mut forms = LoginForms::new(RealmView::of(run.realm));
    match crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&run.realm.id))
        .await
    {
        Ok(texts) => forms.realm.localization_texts = texts,
        Err(e) => {
            super::log_uncaught(&e);
            return crate::theme::resources::server_error(run.realm, "unknown_error");
        }
    }
    forms.locale_inputs = browser::locale_inputs(run.request, Some(run.tab), None);
    forms.request_path = Some(run.request.path().to_owned());
    forms.client = Some(browser::client_view_for(run.request, run.realm, run.client));
    forms.tab_id = Some(run.tab.tab_id.clone());
    forms.client_data = Some(run.tab.client_data.clone());
    forms.access_code = Some(code.clone());
    forms.execution = Some(execution.to_owned());
    forms.action_uri = Some(action_url(
        run.request,
        run.realm,
        run.tab,
        run.path,
        &code,
        execution,
    ));
    forms.auth_session_id = Some(run.root_id.clone());
    // `context.setAuthenticationSelections(createAuthenticationSelectionList(model))` of every execution's form.
    forms.auth.show_try_another_way_link =
        match crate::stack::debug_boxed(|| selection::show_try_another_way(run, execution)).await {
            Ok(shown) => shown,
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(run.realm, "unknown_error");
            }
        };
    // `AuthenticationContextBean`: with a user in the flow `showUsername`, and `attemptedUsername` the attempted
    // username, else the user's.
    let mut page_user = None;
    if let Some(id) = run.state.user_id.clone() {
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&run.realm.id, &id)).await {
            Ok(Some(user)) => {
                forms.auth.show_username = true;
                forms.auth.attempted_username = Some(
                    run.tab
                        .attempted_username
                        .clone()
                        .unwrap_or_else(|| user.username.clone()),
                );
                page_user = Some(user);
            }
            Ok(None) => {}
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(run.realm, "unknown_error");
            }
        }
    }
    // `OrganizationBean` (`org`) of the page.
    let organization = super::organization::Tab {
        tab: run.tab.clone(),
        state: run.state.clone(),
    };
    // `LoginActionsService.configureOrganization`: the organization of the identity provider is the current one.
    let current = read_context(run.state)
        .map(|c| c.alias())
        .and_then(|alias| {
            run.realm
                .identity_providers
                .iter()
                .find(|idp| idp.alias.as_deref() == Some(alias.as_str()))
        })
        .and_then(|idp| idp.organization_id.as_deref());
    match crate::stack::debug_boxed(|| {
        super::organization::login_view(run.realm, &organization, current, page_user.as_ref())
    })
    .await
    {
        Ok(view) => forms.organization = view,
        Err(e) => {
            super::log_uncaught(&e);
            return crate::theme::resources::server_error(run.realm, "unknown_error");
        }
    }
    configure(&mut forms);
    // `processFlow`: the error a previous request forwarded (an action with a used session code), shown on the
    // form unless the form has an error of its own.
    if let Some(message) = run
        .state
        .note(session_checks::FORWARDED_ERROR_MESSAGE)
        .map(str::to_owned)
    {
        run.state
            .remove_note(session_checks::FORWARDED_ERROR_MESSAGE);
        if forms.messages.is_empty() {
            forms.messages = vec![FormMessage {
                field: None,
                message,
                parameters: Vec::new(),
            }];
            forms.message_type = MessageType::Error;
        }
    }
    if let Some(message) = run.pending_error.take()
        && forms.messages.is_empty()
    {
        forms.messages = vec![FormMessage::new(message)];
        forms.message_type = MessageType::Error;
    }
    // `AuthenticationProcessor.createLoginForm`'s `setInfo` of the forwarded info message.
    if let Some(info) = run.forwarded_info
        && forms.messages.is_empty()
    {
        forms.messages = vec![FormMessage::new(info)];
        forms.message_type = MessageType::Info;
    }
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    // `createErrorPage` answers a JSON request (`MediaTypeMatcher.isJsonRequest`) with the first message.
    if page == Page::Error
        && crate::theme::resources::is_json_request(run.request)
        && let Some(body) = crate::theme::resources::json_error_of(&forms)
    {
        return headers.json(run.request, run.realm, status, body);
    }
    let locale = forms.locale();
    match forms.render(page) {
        Ok(mut html) => {
            if run.replace_history || run.refresh_history {
                let url = session_checks::flow_url(
                    run.request,
                    run.realm,
                    run.tab,
                    run.path,
                    Some(execution),
                );
                html = browser::with_history_replace(&html, &url);
            }
            headers.page(run.realm, status, &locale.to_language_tag(), html)
        }
        Err(e) => browser::template_failure(run.realm, page, &e),
    }
}

/// `createUpdateProfilePage` for the `IDP_REVIEW` context: the warning unless there are errors,
/// `idp-review-user-profile.ftl`.
async fn review_page(
    run: &mut Run<'_>,
    execution: &str,
    form: Option<&Params>,
    messages: Vec<FormMessage>,
) -> Response {
    let profile = review_view(run.realm, run.context, requested_scopes(run), form);
    crate::stack::debug_boxed(|| {
        form_page(run, execution, Page::IdpReviewUserProfile, |forms| {
            if let Some(f) = form {
                for (k, v) in &f.0 {
                    forms
                        .form_data
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
            }
            // `createUpdateProfilePage` adds the `updateProfileMessage` warning when there are no errors; the review
            // page shows only global errors (`displayMessage=messagesPerField.exists('global')`), so the oracle never
            // shows it.
            if !messages.is_empty() {
                forms.messages = messages;
                forms.message_type = MessageType::Error;
            }
            forms.profile = Some(profile);
        })
    })
    .await
}

/// `Validation.getFormErrorsFromValidation`.
fn form_message(e: &up::ValidationError) -> FormMessage {
    use crate::json::Json;
    FormMessage {
        field: Some(e.attribute.clone()),
        message: e.message.clone(),
        parameters: e
            .params
            .iter()
            .map(|p| match p {
                Json::String(s) => s.clone(),
                Json::Number(n) => n.clone(),
                Json::Bool(b) => b.to_string(),
                Json::Null => "null".into(),
                other => other.value().to_string(),
            })
            .collect(),
    }
}

/// `IdpReviewProfileAuthenticator.actionImpl`: the event typed `UPDATE_PROFILE` (context `IDP_REVIEW`), the posted
/// form validated in the profile (`Some`: the page again with the errors), else the brokered identity updated
/// (`UPDATE_PROFILE` / `UPDATE_EMAIL` events for a changed username / email) and the execution successful.
async fn review_action(run: &mut Run<'_>, e: &Execution) -> Result<Option<Challenge>, String> {
    run.event
        .event("UPDATE_PROFILE")
        .detail("context", Some("IDP_REVIEW"));
    let posted = Params(super::form(run.request));
    let mut attributes: Vec<(String, Vec<Option<String>>)> = Vec::new();
    for (k, v) in &posted.0 {
        match attributes.iter_mut().find(|(n, _)| n == k) {
            Some((_, values)) => values.push(Some(v.clone())),
            None => attributes.push((k.clone(), vec![Some(v.clone())])),
        }
    }
    if !attributes.iter().any(|(n, _)| n == up::USERNAME) {
        attributes.push((up::USERNAME.to_owned(), vec![run.context.username()]));
    }
    let realm = run.realm;
    let profile = review_profile(realm, attributes.clone(), requested_scopes(run))
        .with_locale_inputs(browser::locale_inputs(run.request, Some(&*run.tab), None));
    let errors = profile.validate(&crate::stack::debug_boxed(|| review_lookup(run)).await?);
    if !errors.is_empty() {
        let messages = errors.iter().map(form_message).collect();
        let response =
            crate::stack::debug_boxed(|| review_page(run, &e.id, Some(&posted), messages)).await;
        return Ok(Some(Challenge {
            execution: e.id.clone(),
            response,
        }));
    }
    let posted_names: Vec<&str> = attributes.iter().map(|(n, _)| n.as_str()).collect();
    for (name, key) in [
        (up::USERNAME, "modelUsername"),
        (up::EMAIL, "email"),
        (up::FIRST_NAME, "firstName"),
        (up::LAST_NAME, "lastName"),
    ] {
        if !posted_names.contains(&name) {
            continue;
        }
        let new = profile.get(name).first().cloned().filter(|v| !v.is_empty());
        let old = run.context.text(key);
        if new == old {
            continue;
        }
        run.context.set(key, new.as_deref());
        if name == up::USERNAME {
            run.state
                .set_note("UPDATE_PROFILE_USERNAME_CHANGED", "true");
            run.event.send_copy(|c| {
                c.event("UPDATE_PROFILE")
                    .detail("context", Some("IDP_REVIEW"))
                    .detail("previous_username", old.as_deref())
                    .detail("updated_username", new.as_deref())
                    .success();
            });
        } else if name == up::EMAIL {
            run.state.set_note("UPDATE_PROFILE_EMAIL_CHANGED", "true");
            run.event.send_copy(|c| {
                c.event("UPDATE_EMAIL")
                    .detail("context", Some("IDP_REVIEW"))
                    .detail("previous_email", old.as_deref())
                    .detail("updated_email", new.as_deref())
                    .success();
            });
        }
    }
    // `UserProfile.update` writes every writable attribute through the delegate's `setAttribute`: the custom ones
    // land in the brokered context, whence `idp-create-user-if-unique` copies them onto the new user.
    for (name, values) in profile.writable() {
        if up::is_root(&name) || !posted_names.contains(&name.as_str()) {
            continue;
        }
        let values: Vec<String> = values.into_iter().filter(|v| !v.is_empty()).collect();
        run.context.set_extra(&name, &values);
    }
    run.event
        .detail("updated_email", run.context.text("email").as_deref());
    // "Ensure page is always shown when user later returns to it".
    run.state.set_note(ENFORCE_UPDATE_PROFILE, "true");
    mark_completed(run.state, &e.id);
    Ok(None)
}

// ---------------------------------------------------------------------------------------------------------------
// idp-create-user-if-unique
// ---------------------------------------------------------------------------------------------------------------

/// `IdpCreateUserIfUniqueAuthenticator.authenticateImpl`: no user with the email (unless duplicates are allowed) or
/// the username yet, so a new one (`addUser`: default required actions, role and groups; enabled; the context's
/// attributes but the username), the flow's user, `BROKER_REGISTERED_NEW_USER`.
async fn create_user_if_unique(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    let realm = run.realm;
    if existing::recorded(run) {
        return Ok(Walked::NotSuccessful);
    }
    let username = if realm.column_bool("reg_email_as_username") {
        run.context.text("email")
    } else {
        run.context.username()
    };
    let Some(username) = username else {
        return Err("a first broker login without a username is not supported".into());
    };
    let alias = run.context.alias();
    let transient = provider(realm, &alias).is_some_and(|i| i.transient_users());
    if transient {
        return create_transient_user(run, e, &username);
    }
    if let Some(walked) =
        crate::stack::debug_boxed(|| existing::duplicate(run, e, &username)).await?
    {
        return Ok(walked);
    }
    // `UserStorageManager.addUser`: a `dummy` component, or a `user-password-map-arq` one with import, takes the user
    // as a local user linked to it; a provider without import keeps it itself (not supported here).
    let registering = match crate::stack::debug_boxed(|| crate::ldap::registrar(realm, &username))
        .await?
    {
        None => None,
        Some(crate::ldap::Registrar::Custom(c))
            if c.provider_id == crate::providers::custom_storage::DUMMY || c.import_enabled() =>
        {
            Some(c)
        }
        Some(_) => {
            return Err("a first broker login registered by user storage is not supported".into());
        }
    };
    let id = crate::crypto::uuid_v4();
    let mut writes = user_writes(
        realm,
        &id,
        &up::java_lower(&username),
        run.context,
        registering.as_ref().map(|c| c.id.as_str()),
    )
    .await?;
    // `REQUIRE_PASSWORD_UPDATE_AFTER_REGISTRATION` (`require.password.update.after.registration`): the new user must
    // update the password (`addRequiredAction`: a set, so not twice).
    if run
        .configs
        .get(&e.id)
        .and_then(|c| c.get("require.password.update.after.registration"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        && !realm
            .required_actions
            .iter()
            .any(|a| a.enabled && a.default_action && a.alias == "UPDATE_PASSWORD")
    {
        writes.push(Write::Insert {
            table: "user_required_action",
            values: vec![
                ("user_id", json!(id)),
                ("required_action", json!("UPDATE_PASSWORD")),
            ],
        });
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    if let Some(c) = &registering {
        let name = up::java_lower(&username);
        if crate::providers::custom_storage::is_map(&c.provider_id) {
            crate::providers::custom_storage::map_add(&name);
        } else {
            crate::providers::custom_storage::dummy_put(&name, &realm.id, &id);
        }
    }
    select_user(run, id)?;
    run.state.set_note(BROKER_REGISTERED_NEW_USER, "true");
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `IdpCreateUserIfUniqueAuthenticator` for an identity provider with `doNotStoreUsers`: no duplicate check, and a
/// `LightweightUserAdapter` owned by the root session (its id is `lightweight-<root session id>`) with the context's
/// attributes, kept with the login until the user session takes it over.
fn create_transient_user(
    run: &mut Run<'_>,
    e: &Execution,
    username: &str,
) -> Result<Walked, String> {
    let mut light = crate::lightweight::Lightweight::new(&run.realm.id, &run.root_id, username);
    // The context's attributes by key but the username.
    let mut attributes: Vec<(String, Vec<String>)> = run
        .context
        .attributes()
        .into_iter()
        .map(|(n, v)| (n, v.into_iter().flatten().collect()))
        .collect();
    attributes.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, values) in attributes {
        if name.eq_ignore_ascii_case(up::USERNAME) {
            continue;
        }
        let first = values.first().map(|v| v.as_str()).filter(|v| !v.is_empty());
        match name.as_str() {
            "email" => light.user.email = first.map(up::java_lower),
            "firstName" => light.user.first_name = first.map(str::to_owned),
            "lastName" => light.user.last_name = first.map(str::to_owned),
            _ => light
                .user
                .attributes
                .extend(values.into_iter().map(|v| (name.clone(), v))),
        }
    }
    if run
        .configs
        .get(&e.id)
        .and_then(|c| c.get("require.password.update.after.registration"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        light
            .user
            .required_actions
            .push("UPDATE_PASSWORD".to_owned());
    }
    select_user(run, light.user.id.clone())?;
    crate::lightweight::put_pending(&light);
    run.state.set_note(BROKER_REGISTERED_NEW_USER, "true");
    mark_completed(run.state, &e.id);
    Ok(Walked::Successful)
}

/// `IdpDetectExistingBrokerUserAuthenticator.authenticateImpl`.
async fn detect_existing(run: &mut Run<'_>, e: &Execution) -> Result<Walked, String> {
    if existing::recorded(run) {
        return Ok(Walked::NotSuccessful);
    }
    let username = if run.realm.column_bool("reg_email_as_username") {
        run.context.text("email")
    } else {
        run.context.username()
    };
    let Some(username) = username else {
        return Err("a first broker login without a username is not supported".into());
    };
    crate::stack::debug_boxed(|| existing::detect(run, e, &username)).await
}

/// `JpaUserProvider.addUser(realm, username)` with the default roles, groups and required actions, then
/// `setEnabled(true)` and the context's email, first and last name.
async fn user_writes(
    realm: &Realm,
    id: &str,
    username: &str,
    context: &Context,
    federation_link: Option<&str>,
) -> Result<Vec<Write>, String> {
    let mut writes = crate::stack::debug_boxed(|| {
        new_user_writes(
            realm,
            id,
            username,
            context.text("email"),
            context.text("firstName"),
            context.text("lastName"),
            federation_link,
        )
    })
    .await?;
    // `IdpCreateUserIfUniqueAuthenticator`: the context's attributes by key but the username.
    let mut extras = context.extras();
    extras.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, values) in &extras {
        for v in values.iter().filter(|v| !v.is_empty()) {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(id, name, v),
            });
        }
    }
    Ok(writes)
}

/// `JpaUserProvider.addUser(realm, username)` with the default roles, groups and required actions, enabled, with the
/// email, first and last name (shared with the token exchange's import of a user).
pub(super) async fn new_user_writes(
    realm: &Realm,
    id: &str,
    username: &str,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    federation_link: Option<&str>,
) -> Result<Vec<Write>, String> {
    let email = email.filter(|e| !e.is_empty());
    let email = email.map(|e| up::java_lower(&e));
    let email_constraint = match &email {
        Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
        _ => crate::crypto::uuid_v4(),
    };
    let opt = |v: Option<String>| {
        v.filter(|s| !s.is_empty())
            .map_or(Value::Null, Value::String)
    };
    let mut writes = vec![Write::Insert {
        table: "user_entity",
        values: vec![
            ("id", json!(id)),
            ("email", email.clone().map_or(Value::Null, Value::String)),
            ("email_constraint", json!(email_constraint)),
            ("email_verified", json!(false)),
            ("enabled", json!(true)),
            ("federation_link", json!(federation_link)),
            ("first_name", opt(first_name)),
            ("last_name", opt(last_name)),
            ("realm_id", json!(realm.id)),
            ("username", json!(username)),
            (
                "created_timestamp",
                json!(crate::clock::current_time_millis()),
            ),
            ("service_account_client_link", Value::Null),
            ("not_before", json!(0)),
        ],
    }];
    for a in realm
        .required_actions
        .iter()
        .filter(|a| a.enabled && a.default_action)
    {
        writes.push(Write::Insert {
            table: "user_required_action",
            values: vec![("user_id", json!(id)), ("required_action", json!(a.alias))],
        });
    }
    if let Some(role) = realm.column_str("default_role") {
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role)), ("user_id", json!(id))],
        });
    }
    let groups = store::backend()
        .select("realm_default_groups", &[("realm_id", json!(realm.id))])
        .await?;
    for g in groups.iter() {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(g.str("group_id"))),
                ("user_id", json!(id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    }
    Ok(writes)
}

/// `redirectToAfterBrokerLoginEndpoint`: `broker/after-first-broker-login` with the new session code and the tab.
fn after_url(request: &Request, realm: &Realm, tab: &AuthSession, code: &str) -> String {
    let enc = crate::theme::login_forms::encode_query;
    format!(
        "{}?session_code={}&client_id={}&tab_id={}&client_data={}",
        super::verify::realm_base(request, realm).join("/broker/after-first-broker-login"),
        enc(code),
        super::browser::form_encode(&tab.client_id),
        enc(&tab.tab_id),
        enc(&tab.client_data),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// broker/after-first-broker-login
// ---------------------------------------------------------------------------------------------------------------

/// `IdentityBrokerService.afterFirstBrokerLogin`.
pub async fn after_first_broker_login(request: &Request, realm: &Realm) -> Response {
    let mut event = EventBuilder::new(realm, request);
    event.event("IDENTITY_PROVIDER_LOGIN");
    let answer = match boxed(|| after(request, realm, &mut event)).await {
        Ok(r) => r,
        Err(e) => {
            super::log_uncaught(&e);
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
    let q = super::login_actions::query(request);
    let (mut root, tab) = match crate::stack::debug_boxed(|| {
        super::broker::parse_session_code(request, realm, &q, event)
    })
    .await?
    {
        super::broker::Parsed::Found(root, tab) => (root, tab),
        super::broker::Parsed::Answer(r) => return Ok(r),
    };
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    let state = required_actions::state(&root.id, &tab.tab_id);
    crate::stack::debug_boxed(|| after_with(request, realm, event, root, tab, client, state, true))
        .await
}

/// `IdentityBrokerService.afterPostBrokerLoginFlowSuccess` of a login that re-authenticated with a broker while
/// another provider's first broker login was in progress (`firstBrokerLoginInProgress`): the flag that
/// the first broker login flow finished is set for the provider of `BROKERED_CONTEXT`, then `afterFirstBrokerLogin`
/// goes on (called by `authenticated` for a linked user without a post broker login flow, and by
/// `afterPostBrokerLoginFlow` after the provider's flow, the one with `@NoCache`: `cache_header`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resume_after_nested(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    root: RootSession,
    tab: AuthSession,
    client: Client,
    mut state: TabState,
    cache_header: bool,
) -> Result<Response, String> {
    let alias = read_context(&state).map(|c| c.alias()).ok_or(
        "java.lang.NullPointerException: the first broker login context of the tab is gone",
    )?;
    set_finished(&mut state, FIRST_BROKER_LOGIN_SUCCESS, &alias);
    boxed(|| {
        after_with(
            request,
            realm,
            event,
            root,
            tab,
            client,
            state,
            cache_header,
        )
    })
    .await
}

/// `afterFirstBrokerLogin(authSession)` over the tab's state; `cache_header` is the `@NoCache` of the resource method
/// (the call made inside `authenticated` or `afterPostBrokerLoginFlow` is the caller's resource's answer, which has none).
#[allow(clippy::too_many_arguments)]
async fn after_with(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    mut root: RootSession,
    tab: AuthSession,
    client: Client,
    mut state: TabState,
    cache_header: bool,
) -> Result<Response, String> {
    let no_cache = |r: Response| if cache_header { no_cache(r) } else { r };
    let failure = |event: &mut EventBuilder, e: &str| {
        super::log_uncaught(&format!(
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
    let Some(context) = read_context(&state) else {
        return Ok(failure(
            event,
            "Not found serialized context in clientSession",
        ));
    };
    let alias = context.alias();
    let broker_username = context.broker_username();
    event
        .detail("identity_provider", Some(&alias))
        .detail("identity_provider_identity", broker_username.as_deref());
    if !is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, &alias) {
        return Ok(failure(
            event,
            "Invalid request. Not found the flag that first-broker-login flow was finished",
        ));
    }
    state.remove_note(super::broker::BROKERED_CONTEXT_NOTE);
    // A transient user is kept with its login until its user session exists.
    let mut transient = match &state.user_id {
        Some(id) if crate::lightweight::is_id(id) => {
            crate::stack::debug_boxed(|| crate::lightweight::load(id)).await?
        }
        _ => None,
    };
    let user = match (&transient, &state.user_id) {
        (Some(light), _) => Some(light.user.clone()),
        (None, Some(id)) => crate::stack::debug_boxed(|| crate::users::by_id(id)).await?,
        (None, None) => None,
    };
    let Some(user) = user else {
        return Ok(failure(
            event,
            "Couldn't found authenticated federatedUser in authentication session",
        ));
    };
    event
        .user(Some(&user.id))
        .detail("username", Some(&user.username));
    // `checkOverrideLink`: the link the flow confirmed to override goes first.
    let previous = if transient.is_some() {
        None
    } else {
        boxed(|| override_link::previous_link(&state, &user.id, &alias)).await?
    };
    let mut writes = Vec::new();
    let mut granted_read_token = false;
    // `isAddReadTokenRoleOnCreate`: the `broker` client's `read-token` role (`grantRole` is a no-op for a role the
    // user already has directly).
    if provider(realm, &alias).is_some_and(|i| i.add_read_token_role_on_create == Some(true)) {
        let Some(broker) = realm.clients.iter().find(|c| c.client_id == "broker") else {
            return Ok(failure(
                event,
                "Client 'broker' not available. Maybe realm has not migrated to support the broker token exchange service",
            ));
        };
        let role = realm
            .roles
            .values()
            .find(|r| r.client.as_deref() == Some(broker.id.as_str()) && r.name == "read-token")
            .map(|r| r.id.clone())
            .ok_or("java.lang.NullPointerException: the broker client has no read-token role")?;
        // A user of a storage provider without import keeps its mappings in the federated storage
        // (`fed_user_role_mapping`, after the `federated_user` index row).
        let federated = crate::providers::custom_storage::storage_id(&user.id).is_some();
        let granted = if let Some(light) = &mut transient {
            // A transient user holds the grant in its own note.
            if !light.user.role_ids.contains(&role) {
                light.user.role_ids.push(role.clone());
            }
            true
        } else if federated {
            user.role_ids.contains(&role)
        } else {
            !crate::store::backend()
                .select(
                    "user_role_mapping",
                    &[("user_id", json!(user.id)), ("role_id", json!(role))],
                )
                .await?
                .is_empty()
        };
        if !granted {
            let grant = Write::Insert {
                table: "user_role_mapping",
                values: vec![("role_id", json!(role)), ("user_id", json!(user.id))],
            };
            if federated {
                writes.extend(
                    crate::stack::debug_boxed(|| {
                        crate::providers::custom_storage::index_write(&realm.id, &user.id)
                    })
                    .await?,
                );
                writes.extend(crate::providers::custom_storage::federate(
                    &realm.id,
                    &user.id,
                    vec![grant],
                ));
            } else {
                writes.push(grant);
            }
            granted_read_token = true;
        }
    }
    // `UserStorageManager.addFederatedIdentity`: a user of a storage provider without import keeps its links in
    // `broker_link` (after the `federated_user` index row).
    let link_federated = crate::providers::custom_storage::storage_id(&user.id).is_some();
    // A transient user has no federated identity (`!(federatedUser instanceof LightweightUserAdapter)`).
    let link_table = if link_federated {
        "broker_link"
    } else {
        "federated_identity"
    };
    if previous.is_some() {
        writes.push(Write::Delete {
            table: link_table,
            key: vec![
                ("identity_provider", json!(alias)),
                ("user_id", json!(user.id)),
            ],
        });
    }
    let token = context.text("token").map_or(Value::Null, Value::String);
    if transient.is_some() {
        // Nothing to link: the user lives in its session.
    } else if link_federated {
        writes.extend(
            crate::stack::debug_boxed(|| {
                crate::providers::custom_storage::index_write(&realm.id, &user.id)
            })
            .await?,
        );
        writes.push(Write::Insert {
            table: "broker_link",
            values: vec![
                ("identity_provider", json!(alias)),
                ("realm_id", json!(realm.id)),
                ("broker_user_id", json!(context.text("id"))),
                ("broker_username", json!(broker_username)),
                ("token", token),
                ("user_id", json!(user.id)),
                (
                    "storage_provider_id",
                    json!(crate::providers::custom_storage::storage_id(&user.id).map(|(p, _)| p)),
                ),
            ],
        });
    } else {
        writes.push(Write::Insert {
            table: "federated_identity",
            values: vec![
                ("identity_provider", json!(alias)),
                ("realm_id", json!(realm.id)),
                ("federated_user_id", json!(context.text("id"))),
                ("federated_username", json!(broker_username)),
                ("token", token),
                ("user_id", json!(user.id)),
            ],
        });
    }
    // `UserStorageManager.addFederatedIdentity` fires `FederatedIdentityCreatedEvent`, which the workflows' event
    // listener turns into a `USER_FEDERATED_IDENTITY_ADDED(alias)` resource event: prepared before and submitted after
    // the commit, as the admin API's link does.
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(realm, &writes, Vec::new())
    })
    .await
    {
        Ok(events) => events,
        Err(response) => return Ok(response),
    };
    // The link of a user the provider alias already links to another identity violates the table's key: the commit
    // throws and `afterFirstBrokerLogin` ends in the unexpected-error page.
    if let Err(e) = crate::stack::debug_boxed(|| store::backend().execute(&writes)).await {
        if link_conflict(&e) {
            return Ok(mapper_failure(request, realm, &client, &root, &tab, event, &e).await);
        }
        return Err(e);
    }
    // The grant changes the user the login goes on with (`grantRole` on the model).
    let user = if let Some(light) = &transient {
        light.user.clone()
    } else if granted_read_token {
        crate::stack::debug_boxed(|| crate::users::by_id(&user.id))
            .await?
            .unwrap_or(user)
    } else {
        user
    };
    if let Err(response) =
        crate::workflows::engine::submit_or_timeout(&realm.id, workflow_events).await
    {
        return Ok(response);
    }
    // `importNewUser` of the provider's mappers for a user the flow created, `updateFederatedIdentity` (the sync
    // mode's updates) for an existing one it linked.
    let user = {
        let mapper_writes = if state.note(BROKER_REGISTERED_NEW_USER) == Some("true") {
            match Box::pin(super::broker_mappers::import_new_user(
                realm,
                &alias,
                &context.json,
                &user,
            ))
            .await
            {
                // `idp.updateBrokeredUser` after the mappers' `importNewUser`: the email and its verification.
                Ok(mut writes) => {
                    if let Some(idp) = provider(realm, &alias) {
                        writes.extend(super::broker_mappers::new_user_email_writes(
                            realm,
                            &idp,
                            &context.json,
                            &user,
                            state.note("UPDATE_PROFILE_EMAIL_CHANGED") == Some("true"),
                        ));
                    }
                    writes
                }
                Err(super::broker_mappers::Failure::Store(e)) => return Err(e),
                // A mapper threw: the user and the link stay (committed before), the login ends in the error page.
                Err(super::broker_mappers::Failure::Mapper(e)) => {
                    return Ok(crate::stack::debug_boxed(|| {
                        mapper_failure(request, realm, &client, &root, &tab, event, &e)
                    })
                    .await);
                }
            }
        } else if let Some(idp) = provider(realm, &alias) {
            match Box::pin(super::broker_mappers::update_brokered_user(
                realm,
                &idp,
                &context.json,
                &user,
                broker_username.as_deref(),
            ))
            .await
            {
                Ok(writes) => writes,
                Err(super::broker_mappers::Failure::Store(e)) => return Err(e),
                Err(super::broker_mappers::Failure::Mapper(e)) => {
                    return Ok(crate::stack::debug_boxed(|| {
                        mapper_failure(request, realm, &client, &root, &tab, event, &e)
                    })
                    .await);
                }
            }
        } else {
            Vec::new()
        };
        // The user session notes the mappers set go to the tab (`context.setSessionNote`).
        if state.note(BROKER_REGISTERED_NEW_USER) == Some("true") {
            let notes = super::broker_mappers::session_notes(
                realm,
                &alias,
                &context.json,
                super::broker_mappers::NoteStep::Import,
            );
            super::broker::apply_session_notes(&mut state, &notes);
        } else if let Some(idp) = provider(realm, &alias) {
            let notes = super::broker_mappers::session_notes(
                realm,
                &alias,
                &context.json,
                super::broker_mappers::NoteStep::Update(&idp),
            );
            super::broker::apply_session_notes(&mut state, &notes);
        }
        if let Some(light) = &mut transient {
            // The mappers' grants and attributes land on the transient user's own model.
            let mut applied = user;
            crate::stack::debug_boxed(|| crate::lightweight::apply(&mut applied, &mapper_writes))
                .await?;
            light.user = applied.clone();
            applied
        } else if mapper_writes.is_empty() {
            user
        } else {
            // The mappers' role grants and group joins reach the workflows' event listener as the admin API's do.
            let mapper_events = match crate::stack::debug_boxed(|| {
                crate::workflows::engine::prepare(realm, &mapper_writes, Vec::new())
            })
            .await
            {
                Ok(events) => events,
                Err(response) => return Ok(response),
            };
            crate::stack::debug_boxed(|| store::backend().execute(&mapper_writes)).await?;
            if let Err(response) =
                crate::workflows::engine::submit_or_timeout(&realm.id, mapper_events).await
            {
                return Ok(response);
            }
            crate::stack::debug_boxed(|| crate::users::by_id(&user.id))
                .await?
                .unwrap_or(user)
        }
    };
    if let Some(light) = &transient {
        crate::lightweight::put_pending(light);
    }
    if let Some(previous) = previous {
        event.send_copy(|c| {
            c.event("FEDERATED_IDENTITY_OVERRIDE_LINK")
                .detail("previous_identity_provider_identity", previous.as_deref())
                .success();
        });
    }
    if state.note(BROKER_REGISTERED_NEW_USER) == Some("true") {
        let email = user.email.clone();
        event.send_copy(|c| {
            c.event("REGISTER")
                .detail("register_method", Some("broker"))
                .detail("email", email.as_deref())
                .success();
        });
    } else {
        event.event("FEDERATED_IDENTITY_LINK").success();
    }
    // `finishOrRedirectToPostBrokerLogin(authSession, context, true)`.
    if provider(realm, &alias).is_some_and(|i| i.post_broker_login_flow_id.is_some()) {
        let r = post_broker::redirect(
            request,
            realm,
            &mut root,
            tab,
            state,
            &context.json,
            true,
            None,
        );
        return Ok(no_cache(r));
    }
    crate::stack::debug_boxed(|| {
        finish(
            request, realm, &client, root, tab, state, &context, user, event,
        )
    })
    .await
    .map(no_cache)
}

/// A commit the store refused for a key already held.
fn link_conflict(error: &str) -> bool {
    error.contains("duplicate key")
        || crate::storage::h2::is_unique_violation(error)
        || crate::storage::mysql::is_unique_violation(error)
        || crate::storage::mssql::is_unique_violation(error)
        || crate::storage::oracle::is_unique_violation(error)
}

/// A mapper threw, or the link's commit failed, in `afterFirstBrokerLogin`: `redirectToErrorPage(INTERNAL_SERVER_ERROR, identityProviderUnexpectedErrorMessage)`
/// with the tab's restart link, the error event and the uncaught-exception log.
async fn mapper_failure(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &RootSession,
    tab: &AuthSession,
    event: &mut EventBuilder,
    exception: &str,
) -> Response {
    super::log_uncaught(exception);
    event.error("identityProviderUnexpectedErrorMessage");
    crate::stack::debug_boxed(|| {
        browser::tab_error_page(
            request,
            realm,
            client,
            &root.id,
            tab,
            Headers::default(),
            false,
            500,
            "identityProviderUnexpectedErrorMessage",
            &[],
        )
    })
    .await
}

/// `IdentityBrokerService.finishBrokerAuthentication` of the brokered identity `context` and its `user`: the broker
/// session and user ids, the federated tokens and the provider in the user session's notes, the `LOGIN` event, and
/// the login's end with the client's code.
#[allow(clippy::too_many_arguments)]
async fn finish(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    tab: AuthSession,
    mut state: TabState,
    context: &Context,
    user: crate::users::User,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let alias = context.alias();
    let broker_username = context.broker_username();
    if let Some(sid) = context.text("brokerSessionId") {
        state.set_note("BROKER_SESSION_ID", &sid);
    }
    if let Some(uid) = context.text("brokerUserId") {
        state.set_note("BROKER_USER_ID", &uid);
    }
    let token_response = context
        .json
        .pointer(&format!(
            "/contextData/{}",
            super::broker::FEDERATED_ACCESS_TOKEN_RESPONSE
        ))
        .cloned()
        .unwrap_or(Value::Null);
    // A SAML provider's `authenticationFinished`.
    let saml = context
        .json
        .pointer(&format!("/contextData/{}", super::broker::SAML_CONTEXT))
        .cloned();
    // An `oauth2` provider's context data holds the access token alone.
    let oauth2_token = context
        .json
        .pointer(&format!(
            "/contextData/{}",
            super::broker::FEDERATED_ACCESS_TOKEN
        ))
        .and_then(Value::as_str)
        .map(str::to_owned);
    match saml {
        Some(saml) => super::broker::finish_saml_broker_authentication(
            &mut state,
            &alias,
            broker_username.as_deref().unwrap_or_default(),
            &saml,
        ),
        None if oauth2_token.is_some() => super::broker::finish_oauth2_broker_authentication(
            &mut state,
            &alias,
            broker_username.as_deref().unwrap_or_default(),
            oauth2_token.as_deref().unwrap_or_default(),
        ),
        None => super::broker::finish_broker_authentication(
            &mut state,
            &alias,
            broker_username.as_deref().unwrap_or_default(),
            &token_response,
        ),
    }
    required_actions::put_state(&root.id, &tab.tab_id, state);
    event
        .event("LOGIN")
        .detail("identity_provider", Some(&alias))
        .detail("identity_provider_identity", broker_username.as_deref())
        .detail(
            "identity_provider_broker_session_id",
            context.text("brokerSessionId").as_deref(),
        )
        .detail("code_id", Some(&root.id));
    save_tab(&mut root, tab.clone());
    let cookies = super::cookies::Cookies::new(request, realm);
    let headers = Headers::default();
    let r = crate::stack::debug_boxed(|| {
        super::login_actions::authenticated_with(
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
            super::login_actions::Ending::BROKER,
        )
    })
    .await?;
    Ok(r)
}

/// `@NoCache`: the resource's cache control, after the cookies the answer carries.
fn no_cache(mut r: Response) -> Response {
    if !r
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Cache-Control"))
    {
        let mut at = r
            .headers
            .iter()
            .rposition(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .map_or(0, |i| i + 1);
        // A page (a SAML client's POST binding form): after its length, as the oracle writes it.
        if r.headers
            .get(at)
            .is_some_and(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            at += 1;
        }
        r.headers
            .insert(at, ("Cache-Control", "no-cache".to_owned()));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The selected user of a flow does not change (Keycloak 26.8.4), so what the flow finished is that user's.
    #[test]
    fn a_finished_broker_flow_is_its_users() {
        let mut state = TabState::default();
        state.user_id = Some("alice".into());
        assert!(!is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, "acme"));
        set_finished(&mut state, FIRST_BROKER_LOGIN_SUCCESS, "acme");
        assert!(is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, "acme"));
        assert!(!is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, "other"));
        state.user_id = Some("bruno".into());
        assert!(!is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, "acme"));
        state.user_id = None;
        assert!(!is_finished(&state, FIRST_BROKER_LOGIN_SUCCESS, "acme"));
    }

    #[test]
    fn a_reset_flow_keeps_the_brokered_identity_alone() {
        let mut state = TabState::default();
        state.user_id = Some("alice".into());
        state.set_note(super::super::broker::BROKERED_CONTEXT_NOTE, "{}");
        state.set_note(FIRST_BROKER_LOGIN_SUCCESS, "alice acme");
        state.set_note(COMPLETED, "step");
        reset_state(&mut state);
        assert_eq!(state.user_id, None);
        assert_eq!(
            state.note(super::super::broker::BROKERED_CONTEXT_NOTE),
            Some("{}")
        );
        assert_eq!(state.note(FIRST_BROKER_LOGIN_SUCCESS), None);
        assert_eq!(state.note(COMPLETED), None);
    }
}
