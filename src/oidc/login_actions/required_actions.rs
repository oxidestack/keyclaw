//! Required actions (`AuthenticationManager.nextRequiredAction`, `redirectToRequiredActions`, `actionRequired`,
//! `finishedRequiredActions`) and their endpoint, `GET|POST /realms/{realm}/login-actions/required-action`
//! (`LoginActionsService.processRequireAction`).
//!
//! An authentication session reaches them after a successful browser login whose user has required actions
//! ([`after_authentication`]), and from the `execute-actions` and `verify-email` action tokens
//! (`crate::oidc::action_token`). The session then answers `302` to `login-actions/required-action` with the first
//! applicable action as `execution`; a `GET` there renders that action's challenge, a `POST` with the form's
//! `session_code` runs its `processAction`. When none is left, `finishedRequiredActions` either ends the login
//! (`browser::finish`: user session, code, redirect) or, for a session an action token started
//! (`END_AFTER_REQUIRED_ACTIONS`), answers the "Your account has been updated." info page and drops the session.
//!
//! Ported providers: `UPDATE_PASSWORD` (`UpdatePassword`: `login-update-password.ftl`), `TERMS_AND_CONDITIONS`
//! (`terms.ftl`), `VERIFY_EMAIL` (`login-verify-email.ftl`), `UPDATE_PROFILE` (`UpdateProfile`:
//! `login-update-profile.ftl` over the `UPDATE_PROFILE` user profile). Any other applicable action
//! fails the request (docs/divergences.md). The required-action triggers (`evaluateRequiredActionTriggers`) run in
//! [`next_action_after_authentication`] (the locale one too, `browser::update_user_locale`) and at the callers of
//! [`evaluate_triggers`], which run the locale one themselves where Keycloak does (the browser login).
//!
//! The tab's auth notes, required actions and authenticated user, which `AuthenticationSessionModel` keeps beside
//! what [`AuthSession`] holds, live in a process-local map keyed by root session and tab ([`TabState`]), as the
//! sessions themselves do.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};

use super::session_checks::{self, CURRENT_FLOW_PATH, FORWARDED_ERROR_MESSAGE};
use crate::credential::PasswordPolicy;
use crate::http1::{Request, Response};
use crate::json::Json;
use crate::main_plane::boxed;
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, Authenticated, HeaderSet, Headers, NO_BACK_BUTTON};
use crate::oidc::cookies::{self, Cookies};
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::{Params, form};
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::theme::login_forms::{
    AttributeValue, FormMessage, LoginForms, MessageType, Page, ProfileAttributeView,
    ProfileGroupView, ProfileView, RealmView,
};
use crate::theme::messages::locale;
use crate::user_profile as up;
use crate::users::User;

/// `AuthenticationManager.END_AFTER_REQUIRED_ACTIONS`.
pub const END_AFTER_REQUIRED_ACTIONS: &str = "END_AFTER_REQUIRED_ACTIONS";
/// `AuthenticationManager.SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS`.
pub const SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS: &str = "SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS";
/// `AuthenticationManager.INVALIDATE_ACTION_TOKEN`.
pub const INVALIDATE_ACTION_TOKEN: &str = "INVALIDATE_ACTION_TOKEN";
/// The executions the browser flow completed, comma-separated, for the user session's `authenticators-completed`
/// note once the login finishes.
const COMPLETED_EXECUTIONS: &str = "completed.executions";

mod webauthn_register;

/// `LoginActionsService.REQUIRED_ACTION`.
const REQUIRED_ACTION_PATH: &str = "required-action";

/// `AuthenticationSessionModel.Action.REQUIRED_ACTIONS`.
pub const REQUIRED_ACTIONS: &str = "REQUIRED_ACTIONS";

/// The provider ids of the registered required-action factories (`RequiredActionsValidator.validRequiredActions`).
const FACTORY_IDS: [&str; 14] = [
    "CONFIGURE_RECOVERY_AUTHN_CODES",
    "CONFIGURE_TOTP",
    "TERMS_AND_CONDITIONS",
    "UPDATE_EMAIL",
    "UPDATE_PASSWORD",
    "UPDATE_PROFILE",
    "VERIFY_EMAIL",
    "VERIFY_PROFILE",
    "delete_account",
    "delete_credential",
    "idp_link",
    "update_user_locale",
    "webauthn-register",
    "webauthn-register-passwordless",
];

/// `RequiredActionFactory.isOneTimeAction` of the factories that answer true.
const ONE_TIME: [&str; 3] = [
    "UPDATE_PASSWORD",
    "CONFIGURE_RECOVERY_AUTHN_CODES",
    "delete_account",
];

/// The feature that registers a factory (`EnvironmentDependentProviderFactory.isSupported` of `UpdateEmail`,
/// `RecoveryAuthnCodesAction`, `WebAuthnRegisterFactory` and its passwordless subclass); a factory of a disabled
/// feature is not registered, so its id resolves to no provider.
fn factory_feature(id: &str) -> Option<&'static str> {
    match id {
        "UPDATE_EMAIL" => Some("update-email"),
        "CONFIGURE_RECOVERY_AUTHN_CODES" => Some("recovery-codes"),
        "webauthn-register" | "webauthn-register-passwordless" => Some("web-authn"),
        _ => None,
    }
}

/// `RequiredActionsValidator.validRequiredActions`: every name is a registered factory id.
pub fn valid_required_actions(actions: &[String]) -> bool {
    actions.iter().all(|a| {
        FACTORY_IDS.contains(&a.as_str())
            && factory_feature(a).is_none_or(crate::realm::features::enabled)
    })
}

/// `ExecuteActionsActionTokenHandler.canUseTokenRepeatedly`: none of the token's actions that the realm has enabled
/// is a one-time action.
pub fn can_use_repeatedly(realm: &Realm, actions: &[String]) -> bool {
    !actions.iter().any(|alias| {
        realm
            .required_actions
            .iter()
            .find(|p| &p.alias == alias)
            .filter(|p| p.enabled)
            .is_some_and(|p| ONE_TIME.contains(&p.provider_id.as_str()))
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Tab state and the used action tokens
// ---------------------------------------------------------------------------------------------------------------

/// What an `AuthenticationSessionModel` keeps beside [`AuthSession`]: the authenticated user, the session's required
/// actions (`addRequiredAction`) and the auth notes the required-action phase reads.
#[derive(Clone, Debug, Default)]
pub struct TabState {
    pub user_id: Option<String>,
    pub required_actions: Vec<String>,
    pub notes: Vec<(String, String)>,
    stamp: i64,
}

impl TabState {
    pub fn note(&self, name: &str) -> Option<&str> {
        self.notes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn set_note(&mut self, name: &str, value: &str) {
        match self.notes.iter_mut().find(|(k, _)| k == name) {
            Some((_, v)) => *v = value.to_owned(),
            None => self.notes.push((name.to_owned(), value.to_owned())),
        }
    }

    pub fn remove_note(&mut self, name: &str) {
        self.notes.retain(|(k, _)| k != name);
    }

    /// Whether the flow selected another user than `id`: the selected user stays until the flow is reset
    /// (`AuthenticationSessionModel.setAuthenticatedUser` of Keycloak 26.8.4).
    pub fn has_other_user(&self, id: &str) -> bool {
        self.user_id.as_deref().is_some_and(|u| u != id)
    }

    /// `addRequiredAction`: a set.
    pub fn add_required_action(&mut self, action: &str) {
        if !self.required_actions.iter().any(|a| a == action) {
            self.required_actions.push(action.to_owned());
        }
    }

    pub fn remove_required_action(&mut self, action: &str) {
        self.required_actions.retain(|a| a != action);
    }
}

/// How long a tab's state outlives its last change at most (the sessions themselves expire sooner).
const STATE_LIFESPAN: i64 = 24 * 60 * 60;

fn states() -> &'static Mutex<HashMap<String, TabState>> {
    static STATES: OnceLock<Mutex<HashMap<String, TabState>>> = OnceLock::new();
    STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key(root_id: &str, tab_id: &str) -> String {
    format!("{root_id}.{tab_id}")
}

/// The state of a tab (empty for a tab that has none yet).
pub fn state(root_id: &str, tab_id: &str) -> TabState {
    states()
        .lock()
        .expect("required-action state")
        .get(&key(root_id, tab_id))
        .cloned()
        .unwrap_or_default()
}

/// Saves a tab's state, dropping states nobody touched for a day.
pub fn put_state(root_id: &str, tab_id: &str, mut state: TabState) {
    let now = crate::clock::current_time();
    state.stamp = now;
    let mut all = states().lock().expect("required-action state");
    all.retain(|_, s| s.stamp + STATE_LIFESPAN >= now);
    all.insert(key(root_id, tab_id), state);
}

/// Drops a tab's state (`removeAuthenticationSession`).
pub fn remove_state(root_id: &str, tab_id: &str) {
    states()
        .lock()
        .expect("required-action state")
        .remove(&key(root_id, tab_id));
}

fn used_tokens() -> &'static Mutex<HashMap<String, i64>> {
    static USED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    USED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `SingleUseObjectProvider.get(token.serializeKey()) != null`.
pub fn token_used(key: &str) -> bool {
    let now = crate::clock::current_time();
    let mut used = used_tokens().lock().expect("used action tokens");
    used.retain(|_, until| *until >= now);
    used.contains_key(key)
}

/// `finishedRequiredActions`: the token's key is put into the single-use store until the token expires.
fn invalidate_token(key: &str) {
    // `DefaultActionTokenKey.from`: `userId.exp.nonce.actionId`, the expiration second.
    let Some(exp) = key.split('.').nth(1).and_then(|e| e.parse::<i64>().ok()) else {
        return;
    };
    used_tokens()
        .lock()
        .expect("used action tokens")
        .insert(key.to_owned(), exp);
}

// ---------------------------------------------------------------------------------------------------------------
// The flow
// ---------------------------------------------------------------------------------------------------------------

/// Everything a step of the required-action phase works on.
pub struct Phase<'a> {
    pub request: &'a Request,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub root: RootSession,
    pub tab: AuthSession,
    pub state: TabState,
    pub user: User,
}

impl Phase<'_> {
    /// Saves the tab and its state.
    pub fn save(&mut self) {
        let tab = self.tab.clone();
        match self.root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
            Some(t) => *t = tab,
            None => self.root.tabs.push(tab),
        }
        auth_session::store(self.root.clone());
        put_state(&self.root.id, &self.tab.tab_id, self.state.clone());
    }

    /// [`Phase::save`] keeping the root session's timestamp: an answer that generates no code (`createErrorPage`).
    pub fn save_untouched(&mut self) {
        let tab = self.tab.clone();
        match self.root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
            Some(t) => *t = tab,
            None => self.root.tabs.push(tab),
        }
        auth_session::store_untouched(self.root.clone());
        put_state(&self.root.id, &self.tab.tab_id, self.state.clone());
    }

    /// `removeAuthenticationSession`.
    fn remove(&self) {
        auth_session::remove_tab(&self.root.id, &self.tab.tab_id);
        remove_state(&self.root.id, &self.tab.tab_id);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Application-initiated actions (`kc_action`)
// ---------------------------------------------------------------------------------------------------------------

/// `Constants.KC_ACTION`: the client note of the authorization request's `kc_action` (the part before a `:`).
pub const KC_ACTION: &str = "kc_action";
/// `Constants.KC_ACTION_PARAMETER`: the part of `kc_action` after its first `:`.
pub const KC_ACTION_PARAMETER: &str = "kc_action_parameter";
/// `Constants.KC_ACTION_STATUS`: `success`, `cancelled` or `error`, answered on the redirect.
pub const KC_ACTION_STATUS: &str = "kc_action_status";
/// `Constants.KC_ACTION_EXECUTING`: the provider id of the `kc_action` whose challenge runs.
const KC_ACTION_EXECUTING: &str = "kc_action_executing";
/// `Constants.KC_ACTION_ENFORCED`: the `kc_action` is one of the user's or the session's own required actions.
const KC_ACTION_ENFORCED: &str = "kc_action_enforced";
/// `AuthenticationProcessor.LAST_PROCESSED_EXECUTION`: the `execution` of the last action request (an auth note),
/// answered as `kc_action` beside `kc_action_status`.
pub const LAST_PROCESSED_EXECUTION: &str = "last.processed.execution";
/// `AuthenticationManager.SSO_AUTH`: the auth note of a login by the identity cookie alone.
const SSO_AUTH: &str = "SSO_AUTH";
/// `Constants.KC_ACTION_MAX_AGE`.
const KC_ACTION_MAX_AGE: i64 = 300;
/// `IdentityBrokerService.LINKING_IDENTITY_PROVIDER`: the auth note that names the linking a brokered login is for.
pub(crate) const LINKING_IDENTITY_PROVIDER: &str = "LINKING_IDENTITY_PROVIDER";
/// `IdpLinkAction.KC_ACTION_LINKING_IDENTITY_PROVIDER`: the auth note of a linking the `idp_link` action started.
pub(crate) const KC_ACTION_LINKING_IDENTITY_PROVIDER: &str = "kc_action_linking_identity_provider";
/// `IdpLinkAction.IDP_LINK_STATUS` / `IDP_LINK_ERROR`: the broker's outcome for the action (`SUCCESS`, `CANCELLED`,
/// `ERROR` with the serialized `FormMessage`).
pub(crate) const IDP_LINK_STATUS: &str = "idp_link_status";
pub(crate) const IDP_LINK_ERROR: &str = "idp_link_error";

fn remove_client_note(tab: &mut AuthSession, name: &str) {
    tab.client_notes.retain(|(k, _)| k != name);
}

/// `AuthenticationManager.setKcActionStatus`: for the `kc_action` itself, its status, and the action no longer
/// requested nor executing.
fn set_kc_action_status(tab: &mut AuthSession, provider_id: &str, status: &str) {
    if tab.note(KC_ACTION) == Some(provider_id) {
        tab.set_note(KC_ACTION_STATUS, status);
        remove_client_note(tab, KC_ACTION);
        remove_client_note(tab, KC_ACTION_EXECUTING);
    }
}

/// `isAppInitiatedAction` (`FreeMarkerLoginFormsProvider`, `isCancelAppInitiatedAction`): a `kc_action` executes
/// and is not enforced.
fn app_initiated(tab: &AuthSession) -> bool {
    tab.note(KC_ACTION_EXECUTING).is_some() && tab.note(KC_ACTION_ENFORCED) != Some("true")
}

/// `RequiredActionProvider.initiatedActionSupport`: `NOT_SUPPORTED` (the default) for these factories.
fn initiated_action_supported(provider_id: &str) -> bool {
    !matches!(
        provider_id,
        "TERMS_AND_CONDITIONS" | "VERIFY_PROFILE" | "update_user_locale"
    )
}

/// `OIDCLoginProtocol.isReAuthRequiredForKcAction`: a `kc_action` of a registered factory whose
/// `getMaxAuthAge` has passed since the SSO session's `AUTH_TIME`.
pub async fn kc_action_reauthentication(
    realm: &Realm,
    tab: &AuthSession,
    auth_time: i64,
) -> Result<bool, String> {
    let Some(provider_id) = tab.note(KC_ACTION) else {
        return Ok(false);
    };
    if !FACTORY_IDS.contains(&provider_id) {
        return Ok(false);
    }
    let max_age = match provider_id {
        // `DeleteAccount.getMaxAuthAge`.
        "delete_account" => 0,
        // `UpdatePassword.getMaxAuthAge`: the password policy's `maxAuthAge`, else the configured one.
        "UPDATE_PASSWORD" => match password_policy_max_auth_age(realm)? {
            Some(age) => age,
            None => {
                crate::stack::debug_boxed(|| configured_max_auth_age(realm, provider_id)).await?
            }
        },
        _ => crate::stack::debug_boxed(|| configured_max_auth_age(realm, provider_id)).await?,
    };
    Ok(auth_time + max_age < crate::clock::current_time())
}

/// `PasswordPolicy.getMaxAuthAge`: the policy's `maxAuthAge(n)`, when set and not negative.
fn password_policy_max_auth_age(realm: &Realm) -> Result<Option<i64>, String> {
    let Some(policy) = realm.column_str("password_policy") else {
        return Ok(None);
    };
    for part in policy.split(" and ") {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("maxAuthAge") {
            let value = rest
                .trim()
                .strip_prefix('(')
                .and_then(|r| r.strip_suffix(')'))
                .unwrap_or("")
                .trim();
            let age: i64 = value.parse().map_err(|_| {
                format!("java.lang.NumberFormatException: For input string: \"{value}\"")
            })?;
            return Ok((age >= 0).then_some(age));
        }
    }
    Ok(None)
}

/// `RequiredActionProvider.getMaxAuthAge(session)`: the `max_auth_age` of the realm's action with this provider id
/// (`parseMaxAuthAge`), when not negative, else `KC_ACTION_MAX_AGE`.
async fn configured_max_auth_age(realm: &Realm, provider_id: &str) -> Result<i64, String> {
    let Some(model) = realm
        .required_actions
        .iter()
        .find(|p| p.provider_id == provider_id)
    else {
        return Ok(KC_ACTION_MAX_AGE);
    };
    match crate::stack::debug_boxed(|| required_action_config(realm, &model.alias, "max_auth_age"))
        .await?
    {
        Some(v) => {
            let age: i64 = v.parse().map_err(|_| {
                format!("java.lang.NumberFormatException: For input string: \"{v}\"")
            })?;
            Ok(if age >= 0 { age } else { KC_ACTION_MAX_AGE })
        }
        None => Ok(KC_ACTION_MAX_AGE),
    }
}

/// `authenticationComplete` of a login by the identity cookie (`nextRequiredAction`): the triggers, then the first
/// applicable action (the `kc_action` last). With one, the tab remembers the user and that the login is SSO; the
/// caller redirects to it. A trigger the user's storage refused is returned as [`SsoRequired::Refused`], for the caller
/// to answer ([`answer_refused_sso`]).
pub async fn sso_required_action(
    realm: &Realm,
    client: &crate::realm::model::Client,
    root_id: &str,
    tab: &mut AuthSession,
    user: &mut User,
) -> Result<SsoRequired, String> {
    let mut state = state(root_id, &tab.tab_id);
    let scopes = up::form::requested_scope_names(realm, client, tab.note("scope"));
    crate::stack::debug_boxed(|| evaluate_triggers(realm, user, &mut state, &[], scopes)).await?;
    if let Some(refused) = state.note(READ_ONLY_REFUSED) {
        return Ok(SsoRequired::Refused(refused.to_owned()));
    }
    let next = first_applicable_kc(realm, user, &state, tab, &[]);
    if next.is_some() {
        state.user_id = Some(user.id.clone());
        state.set_note(SSO_AUTH, &user.id);
    }
    put_state(root_id, &tab.tab_id, state);
    Ok(match next {
        Some((alias, _)) => SsoRequired::Action(alias),
        None => SsoRequired::None,
    })
}

/// What [`sso_required_action`] decided.
pub enum SsoRequired {
    /// No action applies.
    None,
    /// The alias of the first applicable action.
    Action(String),
    /// A trigger threw the storage's `ReadOnlyException` (the exception text).
    Refused(String),
}

/// `AuthenticationProcessor.handleBrowserException` of the refusal [`sso_required_action`] returned, on the SSO login
/// (`CookieAuthenticator`'s success, then `nextRequiredAction`): as [`answer_refused_trigger`], the same 400 error page
/// and `LOGIN_ERROR invalid_user_credentials` (recorded: `ldap_no_import_sso`).
#[allow(clippy::too_many_arguments)]
pub async fn answer_refused_sso(
    request: &Request,
    realm: &Realm,
    client: &crate::realm::model::Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    event: &mut EventBuilder,
    refused: &str,
) -> Response {
    refused_failure(refused, event);
    let mut tab = tab.clone();
    tab.execution = None;
    // Recorded: the page carries no `history.replaceState` script (the login POST's does).
    crate::stack::debug_boxed(|| {
        browser::tab_error_page(
            request,
            realm,
            client,
            root_id,
            &tab,
            headers,
            false,
            400,
            "unexpectedErrorHandlingRequestMessage",
            &[],
        )
    })
    .await
}

/// The log line and the error event of a refused trigger.
fn refused_failure(refused: &str, event: &mut EventBuilder) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("KC-SERVICES0013: Failed authentication: {refused}"),
    });
    event.error("invalid_user_credentials");
}

/// `nextRequiredAction`'s first applicable action of a tab that asks for a `kc_action` (which it may answer as an
/// `error`).
pub fn next_with_kc_action(
    realm: &Realm,
    user: &User,
    state: &TabState,
    tab: &mut AuthSession,
) -> Option<String> {
    first_applicable_kc(realm, user, state, tab, &[]).map(|(alias, _)| alias)
}

/// `getFirstApplicableRequiredAction(kcAction)`: [`first_applicable_except`] with the tab's `kc_action` appended
/// unless it is one of them (then it is enforced); a `kc_action` the realm has not enabled is an `error`.
fn first_applicable_kc(
    realm: &Realm,
    user: &User,
    state: &TabState,
    tab: &mut AuthSession,
    except: &[String],
) -> Option<(String, String)> {
    let mut aliases: Vec<&String> = user
        .required_actions
        .iter()
        .filter(|a| !except.contains(a))
        .collect();
    for a in &state.required_actions {
        if !aliases.contains(&a) && !except.contains(a) {
            aliases.push(a);
        }
    }
    let mut models: Vec<&crate::realm::model::RequiredActionProvider> = aliases
        .into_iter()
        .filter_map(|a| applicable(realm, a))
        .collect();
    models.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
    });
    if let Some(kc) = tab.note(KC_ACTION).map(str::to_owned) {
        match applicable(realm, &kc) {
            None => set_kc_action_status(tab, &kc, "error"),
            Some(model) => {
                if models.iter().any(|m| m.alias == kc) {
                    tab.set_note(KC_ACTION_ENFORCED, "true");
                } else {
                    models.push(model);
                }
            }
        }
    }
    models
        .first()
        .map(|m| (m.alias.clone(), m.provider_id.clone()))
}

/// The realm's provider of an alias, if enabled (`getApplicableRequiredAction`).
fn applicable<'r>(
    realm: &'r Realm,
    alias: &str,
) -> Option<&'r crate::realm::model::RequiredActionProvider> {
    realm
        .required_actions
        .iter()
        .find(|p| p.alias == alias)
        .filter(|p| p.enabled)
}

/// `getFirstApplicableRequiredAction`: the user's and the session's actions that the realm has enabled, by priority
/// (then name), the first one's alias and provider id.
fn first_applicable(realm: &Realm, user: &User, state: &TabState) -> Option<(String, String)> {
    let mut aliases: Vec<&String> = user.required_actions.iter().collect();
    for a in &state.required_actions {
        if !aliases.contains(&a) {
            aliases.push(a);
        }
    }
    let mut models: Vec<&crate::realm::model::RequiredActionProvider> = aliases
        .into_iter()
        .filter_map(|a| applicable(realm, a))
        .collect();
    models.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
    });
    models
        .first()
        .map(|m| (m.alias.clone(), m.provider_id.clone()))
}

/// `AuthenticationManager.nextRequiredAction` (`AuthenticationManager.java:1106-1139`): the first applicable action's
/// alias; with none left, `OAUTH_GRANT` when the session's client requires consent and no effective consent covers its
/// scopes ([`super::consent::required`]), else `None` (the event's `consent` detail then says why not).
pub async fn next_required_action(
    phase: &Phase<'_>,
    event: &mut EventBuilder,
) -> Result<Option<String>, String> {
    if let Some((alias, _)) = first_applicable(phase.realm, &phase.user, &phase.state) {
        return Ok(Some(alias));
    }
    if crate::stack::debug_boxed(|| {
        super::consent::required(phase.realm, phase.client, &phase.tab, &phase.user, event)
    })
    .await?
    {
        return Ok(Some(super::consent::OAUTH_GRANT.to_owned()));
    }
    Ok(None)
}

/// `AuthenticationManager.redirectToRequiredActions`: the tab's action becomes `REQUIRED_ACTIONS` with `action` as
/// its current execution, and the answer a `302` to `login-actions/required-action` (the HTML security headers when
/// it answers a form `POST`). A request with an `auth_session_id` parameter keeps it on the redirect as the root
/// session's plain id, unsigned (`AuthenticationManager.java:1053`), unlike the signed id of the flow's action URLs.
pub fn redirect_to_required_actions<'h>(
    phase: &mut Phase<'_>,
    action: Option<&str>,
    headers: Headers,
    html: impl Into<HeaderSet<'h>> + Copy,
) -> Response {
    phase.tab.action = REQUIRED_ACTIONS.to_owned();
    phase.tab.execution = action.map(str::to_owned);
    phase
        .state
        .set_note(CURRENT_FLOW_PATH, REQUIRED_ACTION_PATH);
    phase.save();
    let mut location = session_checks::flow_url(
        phase.request,
        phase.realm,
        &phase.tab,
        REQUIRED_ACTION_PATH,
        action,
    );
    if super::query(phase.request)
        .first(session_checks::AUTH_SESSION_ID_PARAM)
        .is_some()
    {
        location.push_str(&format!(
            "&{}={}",
            session_checks::AUTH_SESSION_ID_PARAM,
            crate::theme::login_forms::encode_query(&phase.root.id)
        ));
    }
    headers.redirect(phase.realm, &location, html)
}

/// `SessionCodeChecks.redirectToRequiredActions` ("required action doesn't match current required action"): a `302`
/// to the current required action, never with `auth_session_id`.
fn redirect_to_current_required_action(
    phase: &Phase<'_>,
    action: Option<&str>,
    headers: Headers,
) -> Response {
    let location = session_checks::flow_url(
        phase.request,
        phase.realm,
        &phase.tab,
        REQUIRED_ACTION_PATH,
        action,
    );
    headers.redirect(phase.realm, &location, phase.request)
}

/// Saves the tab with its root session, keeping the root session's timestamp (a used-up code: `verifyCode` does not
/// set it).
fn save_tab_untouched(root: &mut RootSession, tab: &AuthSession) {
    match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        Some(t) => *t = tab.clone(),
        None => root.tabs.push(tab.clone()),
    }
    auth_session::store_untouched(root.clone());
}

/// `login-actions/required-action` with the session code (when given), the execution, client, tab and client data.
fn required_action_url(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    code: Option<&str>,
    execution: Option<&str>,
) -> String {
    let enc = crate::theme::login_forms::encode_query;
    let mut params = Vec::new();
    if let Some(code) = code {
        params.push(format!("session_code={}", enc(code)));
    }
    if let Some(e) = execution {
        params.push(format!("execution={}", enc(e)));
    }
    // `client_id` is form-encoded in full (a URL client_id: `http%3A%2F%2F...`), as `login_forms::encode_param` does.
    params.push(format!(
        "client_id={}",
        crate::oidc::browser::form_encode(&tab.client_id)
    ));
    params.push(format!("tab_id={}", enc(&tab.tab_id)));
    params.push(format!("client_data={}", enc(&tab.client_data)));
    format!(
        "{}?{}",
        crate::oidc::verify::realm_base(request, realm)
            .join(&format!("/login-actions/{REQUIRED_ACTION_PATH}")),
        params.join("&")
    )
}

/// The end of a successful browser flow whose user may have required actions (`AuthenticationProcessor.
/// authenticationComplete`): with one applicable, the tab remembers the user and the completed executions and the
/// answer redirects to it; without, the login finishes.
#[allow(clippy::too_many_arguments)]
pub async fn after_authentication(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    user: User,
    executions: Vec<String>,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    crate::stack::debug_boxed(|| {
        after_authentication_in(
            request, realm, client, root, tab, user, executions, cookies, headers, event, true,
        )
    })
    .await
}

/// [`after_authentication`]; `html`: the redirect carries the HTML security headers (the answer to a form `POST`).
#[allow(clippy::too_many_arguments)]
pub async fn after_authentication_in<'h>(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    user: User,
    executions: Vec<String>,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    html: impl Into<HeaderSet<'h>> + Copy,
) -> Result<Response, String> {
    let mut state = state(&root.id, &tab.tab_id);
    state.user_id = Some(user.id.clone());
    state.set_note(COMPLETED_EXECUTIONS, &executions.join(","));
    let mut phase = Phase {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
    };
    if let Some(answer) =
        crate::stack::debug_boxed(|| answer_refused_trigger(&phase, &headers, event)).await
    {
        return Ok(answer);
    }
    // `nextRequiredAction` (the `kc_action` last).
    let next = first_applicable_kc(realm, &phase.user, &phase.state, &mut phase.tab, &[]);
    match next.map(|(alias, _)| alias) {
        Some(action) => {
            headers.cookies(cookies);
            Ok(redirect_to_required_actions(
                &mut phase,
                Some(&action),
                headers,
                html,
            ))
        }
        None => {
            crate::stack::debug_boxed(|| finished(phase, cookies, headers, event, false, html))
                .await
        }
    }
}

/// `AuthenticationManager.nextActionAfterAuthentication`: the first applicable action's challenge, or the end of the
/// required actions.
///
/// Its future is [`boxed`]: a dozen call sites await it, each of which would otherwise keep copies of it in the caller's
/// stack frame in debug builds.
pub fn next_action_after_authentication(
    phase: Phase<'_>,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
    replace_history: bool,
) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<Response, String>>>> {
    boxed(|| next_action_unboxed(phase, cookies, headers, event, replace_history))
}

async fn next_action_unboxed(
    mut phase: Phase<'_>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    replace_history: bool,
) -> Result<Response, String> {
    event.detail("code_id", Some(&phase.root.id));
    // The actions whose challenge called `context.ignore()` in this pass.
    let mut ignored: Vec<String> = Vec::new();
    loop {
        // `actionRequired`: the triggers again, without the ignored providers.
        let ignored_providers: Vec<String> = ignored
            .iter()
            .filter_map(|a| applicable(phase.realm, a).map(|p| p.provider_id.clone()))
            .collect();
        let scopes =
            up::form::requested_scope_names(phase.realm, phase.client, phase.tab.note("scope"));
        boxed(|| {
            evaluate_triggers(
                phase.realm,
                &mut phase.user,
                &mut phase.state,
                &ignored_providers,
                scopes,
            )
        })
        .await?;
        if let Some(refused) = phase.state.note(READ_ONLY_REFUSED) {
            return Err(refused.to_owned());
        }
        // `UpdateUserLocaleAction.evaluateTriggers` among them: the tab's requested locale (a `kc_locale` on this or an
        // earlier page) becomes the user's `locale` attribute and the `KEYCLOAK_LOCALE` cookie.
        if !ignored_providers.iter().any(|p| p == "update_user_locale") {
            boxed(|| {
                browser::update_user_locale(
                    phase.request,
                    phase.realm,
                    phase.client,
                    &phase.tab,
                    &mut phase.user,
                    &mut cookies,
                )
            })
            .await?;
        }
        let Some((alias, provider_id)) = first_applicable_kc(
            phase.realm,
            &phase.user,
            &phase.state,
            &mut phase.tab,
            &ignored,
        ) else {
            // `actionRequired`'s consent part: the consent screen is this answer (`createOAuthGrant`), else the
            // event's `consent` detail says why not.
            if boxed(|| {
                super::consent::required(phase.realm, phase.client, &phase.tab, &phase.user, event)
            })
            .await?
            {
                headers.cookies(cookies);
                let history = replace_history.then(|| {
                    required_action_url(
                        phase.request,
                        phase.realm,
                        &phase.tab,
                        None,
                        Some(super::consent::OAUTH_GRANT),
                    )
                });
                let response = boxed(|| {
                    super::consent::screen_after_required_actions(&mut phase, headers, history)
                })
                .await?;
                phase.save();
                return Ok(response);
            }
            // The redirect to the client carries the HTML security headers when it answers a form `POST`.
            let html = phase.request.method == "POST";
            return boxed(|| finished(phase, cookies, headers, event, replace_history, html)).await;
        };
        // `executeAction` of the `kc_action`: a provider without `initiatedActionSupport` is an `error` (and ignored),
        // else the action executes.
        if phase.tab.note(KC_ACTION) == Some(provider_id.as_str()) {
            if !initiated_action_supported(&provider_id) {
                set_kc_action_status(&mut phase.tab, &provider_id, "error");
                ignored.push(alias);
                continue;
            }
            phase.tab.set_note(KC_ACTION_EXECUTING, &provider_id);
        }
        match provider_id.as_str() {
            "UPDATE_PASSWORD" => {
                phase.tab.execution = Some(provider_id.clone());
                headers.cookies(cookies);
                let response = boxed(|| {
                    update_password_page(&mut phase, Vec::new(), headers, replace_history)
                })
                .await;
                phase.save();
                return Ok(response);
            }
            "TERMS_AND_CONDITIONS" => {
                headers.cookies(cookies);
                let response = boxed(|| {
                    action_page(
                        &mut phase,
                        "TERMS_AND_CONDITIONS",
                        Page::Terms,
                        headers,
                        replace_history,
                    )
                })
                .await;
                phase.save();
                return Ok(response);
            }
            "UPDATE_PROFILE" => {
                headers.cookies(cookies);
                let response = boxed(|| {
                    update_profile_page(
                        &mut phase,
                        "UPDATE_PROFILE",
                        None,
                        Vec::new(),
                        headers,
                        replace_history,
                    )
                })
                .await;
                phase.save();
                return Ok(response);
            }
            "delete_account" => {
                headers.cookies(cookies);
                let response =
                    boxed(|| delete_account_challenge(&mut phase, headers, replace_history))
                        .await?;
                phase.save();
                return Ok(response);
            }
            "UPDATE_EMAIL" => {
                // `UpdateEmail.requiredActionChallenge`: a read-only email drops the action.
                if update_email_read_only(phase.realm, &phase.user) {
                    boxed(|| remove_user_required_action(&mut phase.user, "UPDATE_EMAIL")).await?;
                    set_kc_action_status(&mut phase.tab, &provider_id, "error");
                    ignored.push(alias);
                    continue;
                }
                headers.cookies(cookies);
                let response =
                    boxed(|| update_email_challenge(&mut phase, event, headers, replace_history))
                        .await?;
                phase.save();
                return Ok(response);
            }
            "VERIFY_PROFILE" => {
                let scopes = up::form::requested_scope_names(
                    phase.realm,
                    phase.client,
                    phase.tab.note("scope"),
                );
                let errors =
                    boxed(|| up::form::verify_profile_errors(phase.realm, &phase.user, scopes))
                        .await?;
                if errors.is_empty() {
                    // `context.success()`: as for a verified address below.
                    event.send_copy(|done| {
                        done.event("CUSTOM_REQUIRED_ACTION")
                            .detail("custom_required_action", Some(&provider_id));
                        done.success();
                    });
                    boxed(|| remove_user_required_action(&mut phase.user, &provider_id)).await?;
                    phase.state.remove_required_action(&provider_id);
                    phase.state.remove_required_action(&alias);
                    set_kc_action_status(&mut phase.tab, &provider_id, "success");
                    continue;
                }
                // The page with the profile's errors (and, answering a `POST`, its form), then a `VERIFY_PROFILE`
                // event naming the fields.
                let messages: Vec<FormMessage> =
                    errors.iter().map(up::form::form_message).collect();
                let mut fields: Vec<&str> = Vec::new();
                for m in &messages {
                    if let Some(f) = m.field.as_deref()
                        && !fields.contains(&f)
                    {
                        fields.push(f);
                    }
                }
                let fields = fields.join(",");
                let posted = (!phase.request.method.eq_ignore_ascii_case("GET"))
                    .then(|| Params(form(phase.request)));
                headers.cookies(cookies);
                let response = boxed(|| {
                    update_profile_page(
                        &mut phase,
                        "VERIFY_PROFILE",
                        posted.as_ref(),
                        messages,
                        headers,
                        replace_history,
                    )
                })
                .await;
                event.send_copy(|e| {
                    e.event("VERIFY_PROFILE")
                        .detail("fields_to_update", Some(&fields));
                    e.success();
                });
                phase.save();
                return Ok(response);
            }
            // `VerifyEmail.requiredActionChallenge` of a verified address: `context.success()`, so the action is
            // done (`executeAction`'s `SUCCESS`: a `CUSTOM_REQUIRED_ACTION` event, the action removed from the user
            // and the session) and the next one follows.
            "VERIFY_EMAIL" if phase.user.email_verified => {
                event.send_copy(|done| {
                    done.event("CUSTOM_REQUIRED_ACTION")
                        .detail("custom_required_action", Some(&provider_id));
                    done.success();
                });
                boxed(|| remove_user_required_action(&mut phase.user, &provider_id)).await?;
                phase.state.remove_required_action(&provider_id);
                phase.state.remove_required_action(&alias);
                phase.state.remove_note(VERIFY_EMAIL_KEY);
                set_kc_action_status(&mut phase.tab, &provider_id, "success");
            }
            // `VerifyEmail.process`: a blank address is `context.ignore()`.
            "VERIFY_EMAIL" if blank(phase.user.email.as_deref()) => {
                set_kc_action_status(&mut phase.tab, &provider_id, "error");
                ignored.push(alias);
            }
            "VERIFY_EMAIL" => {
                headers.cookies(cookies);
                let response = boxed(|| {
                    verify_email_process(&mut phase, event, headers, replace_history, true)
                })
                .await?;
                phase.save();
                return Ok(response);
            }
            "CONFIGURE_TOTP" => {
                // `UpdateTotp.requiredActionChallenge`: the page with the request's `mode`.
                let mode = query(phase.request).first("mode").map(str::to_owned);
                headers.cookies(cookies);
                let response = boxed(|| {
                    config_totp_page(&mut phase, mode, Vec::new(), headers, replace_history)
                })
                .await;
                phase.save();
                return Ok(response);
            }
            "CONFIGURE_RECOVERY_AUTHN_CODES" => {
                headers.cookies(cookies);
                let response =
                    boxed(|| recovery_codes_page(&mut phase, headers, replace_history)).await;
                phase.save();
                return Ok(response);
            }
            "delete_credential" => {
                let Some(label) = delete_credential_label(&phase.tab, &phase.user, event) else {
                    set_kc_action_status(&mut phase.tab, &provider_id, "error");
                    ignored.push(alias);
                    continue;
                };
                headers.cookies(cookies);
                let response = boxed(|| {
                    action_form(
                        &mut phase,
                        "delete_credential",
                        Page::DeleteCredential,
                        Vec::new(),
                        vec![("credentialLabel".into(), AttributeValue::Str(label))],
                        headers,
                        replace_history,
                    )
                })
                .await;
                phase.save();
                return Ok(response);
            }
            "idp_link" => {
                let Some(name) = boxed(|| idp_link_display_name(&phase, event)).await? else {
                    set_kc_action_status(&mut phase.tab, &provider_id, "error");
                    ignored.push(alias);
                    continue;
                };
                headers.cookies(cookies);
                let response = boxed(|| {
                    action_form(
                        &mut phase,
                        "idp_link",
                        Page::LinkIdpAction,
                        Vec::new(),
                        vec![("idpDisplayName".into(), AttributeValue::Str(name))],
                        headers,
                        replace_history,
                    )
                })
                .await;
                phase.save();
                return Ok(response);
            }
            // `WebAuthnRegister.requiredActionChallenge` with `kc_action_parameter` `skip_if_exists` and a stored
            // credential: `context.success()`.
            p if webauthn_register::handles(p) && webauthn_register::skips(&phase, p) => {
                event.send_copy(|done| {
                    done.event("CUSTOM_REQUIRED_ACTION")
                        .detail("custom_required_action", Some(&provider_id));
                    done.success();
                });
                boxed(|| remove_user_required_action(&mut phase.user, &provider_id)).await?;
                phase.state.remove_required_action(&provider_id);
                phase.state.remove_required_action(&alias);
                set_kc_action_status(&mut phase.tab, &provider_id, "success");
            }
            p if webauthn_register::handles(p) => {
                headers.cookies(cookies);
                let response = boxed(|| {
                    webauthn_register::first_challenge(&mut phase, p, headers, replace_history)
                })
                .await;
                phase.save();
                return Ok(response);
            }
            _ => {
                return Err(format!(
                    "java.lang.UnsupportedOperationException: the required action {alias} ({provider_id}) is not supported"
                ));
            }
        }
    }
}

/// `AuthenticationManager.finishedRequiredActions`; `html`: the redirect that ends a browser login carries the HTML
/// security headers.
async fn finished<'h>(
    phase: Phase<'_>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    replace_history: bool,
    html: impl Into<HeaderSet<'h>> + Copy,
) -> Result<Response, String> {
    if let Some(k) = phase.state.note(INVALIDATE_ACTION_TOKEN) {
        invalidate_token(k);
    }
    if phase.state.note(END_AFTER_REQUIRED_ACTIONS).is_some() {
        let mut forms = crate::stack::debug_boxed(|| forms_for(&phase, true)).await?;
        forms.messages = vec![FormMessage::new("accountUpdatedMessage")];
        forms.message_type = MessageType::Success;
        if phase
            .state
            .note(SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS)
            .is_some()
        {
            forms.attributes.push((
                "pageRedirectUri".into(),
                AttributeValue::Str(phase.tab.redirect_uri.clone()),
            ));
        } else if is_system_client(phase.realm, phase.client) {
            // `SystemClientUtil.checkSkipLink`.
            forms
                .attributes
                .push(("skipLink".into(), AttributeValue::Bool(true)));
        }
        // `setDetachedAuthSession()`: in a realm with internationalization the page keeps its message in the
        // `KC_STATE_CHECKER` cookie and its language links go to `login-actions/detached-info`.
        if forms.realm.internationalization_enabled {
            forms.detached_state = Some(super::detached_info::generate_and_set_cookie(
                phase.request,
                phase.realm,
                &mut cookies,
                "accountUpdatedMessage",
                MessageType::Success,
                None,
                Some(&phase.client.id),
                &[],
            )?);
        }
        // `BrowserHistoryHelper` after a form `POST`: the page's URL becomes the session's required-action URL.
        let history = replace_history
            .then(|| required_action_url(phase.request, phase.realm, &phase.tab, None, None));
        phase.remove();
        cookies.expire(cookies::AUTH_RESTART);
        for c in cookies.into_headers() {
            headers.push("Set-Cookie", c);
        }
        return Ok(render(
            phase.realm,
            headers,
            forms,
            Page::Info,
            200,
            history,
        ));
    }
    // The browser login ends: the user session, the code and the redirect.
    cookies.expire(cookies::AUTH_RESTART);
    let executions: Vec<String> = phase
        .state
        .note(COMPLETED_EXECUTIONS)
        .map(|e| {
            e.split(',')
                .filter(|e| !e.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    // A login by the identity cookie (`SSO_AUTH`) ends as one: the SSO session, read from the cookie again.
    let sso = match crate::oidc::acr::sso_authentication(phase.state.note(SSO_AUTH), &phase.user.id)
    {
        Ok(true) => crate::stack::debug_boxed(|| {
            crate::oidc::identity::authenticate(phase.request, phase.realm, &mut cookies)
        })
        .await?
        .filter(|s| s.user.id == phase.user.id),
        // Another user's is refused where the session is attached.
        _ => None,
    };
    let authenticated = match sso {
        Some(sso) => Authenticated::Cookie {
            user: phase.user,
            session: Box::new(sso.session),
            state_checker: sso.state_checker,
        },
        None => Authenticated::Form {
            user: phase.user,
            executions,
        },
    };
    // The state goes after the redirect, which reads the last processed execution of it.
    put_state(&phase.root.id, &phase.tab.tab_id, phase.state.clone());
    let response = crate::stack::debug_boxed(|| {
        browser::finish(
            phase.request,
            phase.realm,
            phase.client,
            &phase.root.id,
            &phase.tab,
            authenticated,
            cookies,
            headers,
            event,
            html,
        )
    })
    .await;
    remove_state(&phase.root.id, &phase.tab.tab_id);
    response
}

/// `SystemClientUtil.getSystemClient(realm)` is this client: `account` while enabled, else `_system`.
fn is_system_client(realm: &Realm, client: &Client) -> bool {
    let account_enabled = realm
        .client_by_client_id("account")
        .is_some_and(|c| c.enabled);
    if account_enabled {
        client.client_id == "account"
    } else {
        client.client_id == "_system"
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------------------------------------------

/// A `LoginFormsProvider` set up with the tab (`setAuthenticationSession`, `setUser`); `detached`
/// (`setDetachedAuthSession`) leaves out the `authenticationSession` bean.
async fn forms_for(phase: &Phase<'_>, detached: bool) -> Result<LoginForms, String> {
    let mut forms = LoginForms::new(RealmView::of(phase.realm));
    forms.realm.localization_texts =
        crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&phase.realm.id))
            .await?;
    forms.locale_inputs =
        browser::locale_inputs(phase.request, Some(&phase.tab), Some(&phase.user));
    forms.request_path = Some(phase.request.path().to_owned());
    forms.client = Some(
        browser::client_view(phase.client)
            .with_auth_base(&crate::hostname::frontend(phase.request, Some(phase.realm))),
    );
    forms.tab_id = Some(phase.tab.tab_id.clone());
    forms.client_data = Some(phase.tab.client_data.clone());
    forms.action_key = phase.state.note("key").map(str::to_owned);
    if !detached {
        forms.auth_session_id = Some(phase.root.id.clone());
    }
    if app_initiated(&phase.tab) {
        forms
            .attributes
            .push(("isAppInitiatedAction".into(), AttributeValue::Bool(true)));
    }
    // `OrganizationBean` (`org`) of the page.
    let organization = crate::oidc::organization::Tab {
        tab: phase.tab.clone(),
        state: phase.state.clone(),
    };
    forms.organization = crate::stack::debug_boxed(|| {
        crate::oidc::organization::login_view(phase.realm, &organization, None, Some(&phase.user))
    })
    .await?;
    Ok(forms)
}

/// `UpdatePassword.requiredActionChallenge` and its re-rendering with errors (`RequiredActionContextResult.form()`:
/// a new session code, the action URI, the execution; `createResponse(UPDATE_PASSWORD)`: the warning unless there
/// are messages already).
async fn update_password_page(
    phase: &mut Phase<'_>,
    messages: Vec<FormMessage>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    // `ClientSessionCode.getOrGenerateCode`: the active code until a request uses it up.
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some("UPDATE_PASSWORD".into());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.access_code = Some(code.clone());
    forms.execution = Some("UPDATE_PASSWORD".into());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some("UPDATE_PASSWORD"),
    ));
    forms.attributes.push((
        "username".into(),
        AttributeValue::Str(phase.user.username.clone()),
    ));
    if messages.is_empty() {
        let requested_by_admin = phase
            .user
            .required_actions
            .iter()
            .any(|a| "UPDATE_PASSWORD".contains(a.as_str()));
        forms.messages = vec![FormMessage::new(if requested_by_admin {
            "updatePasswordMessage"
        } else {
            "resetPasswordMessage"
        })];
        forms.message_type = MessageType::Warning;
    } else {
        forms.messages = messages;
        forms.message_type = MessageType::Error;
    }
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(
        phase.realm,
        headers,
        forms,
        Page::UpdatePassword,
        200,
        history,
    )
}

/// A required action's own form (`context.form()...createForm(...)`: a new session code, the action URI, the
/// execution) without messages.
async fn action_page(
    phase: &mut Phase<'_>,
    provider_id: &str,
    page: Page,
    headers: Headers,
    replace_history: bool,
) -> Response {
    crate::stack::debug_boxed(|| {
        action_form(
            phase,
            provider_id,
            page,
            Vec::new(),
            Vec::new(),
            headers,
            replace_history,
        )
    })
    .await
}

/// [`action_page`] with error messages and the form's attributes (`setError`, `setAttribute`).
async fn action_form(
    phase: &mut Phase<'_>,
    provider_id: &str,
    page: Page,
    errors: Vec<FormMessage>,
    attributes: Vec<(String, AttributeValue)>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some(provider_id.to_owned());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    // `createForm` leaves out the `authenticationSession` bean that `createResponse` adds
    // (`createWebAuthnErrorPage` is a `createResponse`).
    if page != Page::LoginWebauthnError {
        forms.auth_session_id = None;
    }
    forms.access_code = Some(code.clone());
    forms.execution = Some(provider_id.to_owned());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some(provider_id),
    ));
    if !errors.is_empty() {
        forms.messages = errors;
        forms.message_type = MessageType::Error;
    }
    forms.attributes.extend(attributes);
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(phase.realm, headers, forms, page, 200, history)
}

/// The page rendered and answered (`Err` from the template: the server error page, logged as Keycloak does);
/// `history`: `BrowserHistoryHelper`'s `history.replaceState` to that URL.
/// `createErrorPage(status)` of forms holding their messages: for a JSON request (`MediaTypeMatcher.isJsonRequest`)
/// the first message as `{"error": ...}` with the headers gathered so far, else `error.ftl` ([`render`]).
fn error_page(
    request: &Request,
    realm: &Realm,
    headers: Headers,
    forms: LoginForms,
    status: u16,
    history: Option<String>,
) -> Response {
    if crate::theme::resources::is_json_request(request)
        && let Some(body) = crate::theme::resources::json_error_of(&forms)
    {
        return headers.json(request, realm, status, body);
    }
    render(realm, headers, forms, Page::Error, status, history)
}

fn render(
    realm: &Realm,
    headers: Headers,
    forms: LoginForms,
    page: Page,
    status: u16,
    history: Option<String>,
) -> Response {
    let locale = forms.locale();
    match forms.render(page) {
        Ok(mut html) => {
            if let Some(url) = history {
                html = with_history_replace(&html, &url);
            }
            headers.page(realm, status, &locale.to_language_tag(), html)
        }
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProvider",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!(
                    "Failed to process template: org.keycloak.theme.FreeMarkerException: Failed to process template {}\n{}: {}",
                    page.template(),
                    e.class,
                    e.message
                ),
            });
            crate::theme::resources::server_error(realm, "Failed to process template")
        }
    }
}

/// `BrowserHistoryHelper.JavascriptHistoryReplace`: the `history.replaceState` script before the first `</head>`.
fn with_history_replace(html: &str, url: &str) -> String {
    let script = format!(
        "<SCRIPT> if (typeof history.replaceState === 'function') {{  history.replaceState({{}}, \"some title\", \"{url}\"); }}</SCRIPT>"
    );
    match html.to_ascii_lowercase().find("</head>") {
        Some(i) => format!("{}{script}{}", &html[..i], &html[i..]),
        None => html.to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------------------------------------------

/// The answer for `/realms/{realm}/login-actions/required-action`, or `None` for any other path or method.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/required-action" || !matches!(request.method.as_str(), "POST" | "GET")
    {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    if let Some(e) = crate::oidc::uri_failure(request, &realm) {
        crate::oidc::log_uncaught(&e);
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
            crate::oidc::log_uncaught(&e);
            event.uncaught();
            // The `LoginActionsService` constructor's no-back-button cache control stays on the uncaught error.
            let mut r = crate::theme::resources::server_error(&realm, "unknown_error");
            r.headers
                .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
            r
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

fn query(request: &Request) -> Params {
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

/// `LoginActionsService.initLoginEvent`.
pub fn init_login_event(
    event: &mut EventBuilder,
    root_id: &str,
    tab: &AuthSession,
    user: Option<&User>,
) {
    let response_type = tab.note("response_type").unwrap_or("code");
    let response_mode = match tab.note("response_mode") {
        Some(m) => m.to_owned(),
        None if response_type
            .split(' ')
            .any(|t| t == "token" || t == "id_token") =>
        {
            "fragment".to_owned()
        }
        None => "query".to_owned(),
    };
    event
        .event("LOGIN")
        .client(Some(&tab.client_id))
        .detail("code_id", Some(root_id))
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail(details::AUTH_METHOD, Some("openid-connect"))
        .detail("response_type", Some(response_type))
        .detail("response_mode", Some(&response_mode));
    if let Some(u) = user {
        event
            .user(Some(&u.id))
            .detail(details::USERNAME, Some(&u.username));
    }
    if let Some(u) = &tab.attempted_username {
        event.detail(details::USERNAME, Some(u));
    }
    event.detail("remember_me", Some("false"));
    // The authentication session's user session notes: a broker login names its identity provider.
    let notes = crate::oidc::broker::user_session_notes(root_id, &tab.tab_id);
    let note = |name: &str| {
        notes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    use crate::oidc::broker::{IDENTITY_PROVIDER_NOTE, IDENTITY_PROVIDER_USERNAME_NOTE};
    if let Some(alias) = note(IDENTITY_PROVIDER_NOTE) {
        event.detail("identity_provider", Some(alias)).detail(
            "identity_provider_identity",
            note(IDENTITY_PROVIDER_USERNAME_NOTE),
        );
    }
}

/// `LoginActionsService.processRequireAction`.
async fn process(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = query(request);
    event.event("CUSTOM_REQUIRED_ACTION");
    if let Some(c) = q.first("client_id") {
        event.client(Some(c));
    }
    // `SessionCodeChecks.initialVerifyAuthSession`: `session_checks::handle` answers a request without its
    // authentication session before this endpoint sees it.
    let Some((root, tab)) =
        crate::stack::debug_boxed(|| session_checks::found_tab(request, realm, &q)).await?
    else {
        return Err("required-action request without its authentication session".into());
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
    let mut tab = tab;
    let mut root = root;
    let mut state = state(&root.id, &tab.tab_id);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut cookies = Cookies::new(request, realm);
    let action = q.first("execution");
    // `SessionCodeChecks.initialVerify`: a `session_code` is checked against the tab's active code, which it uses up
    // whether it matches or not.
    let action_request = match q.first("session_code") {
        None => {
            if action.is_some() && action != tab.execution.as_deref() {
                headers.cookies(cookies);
                return Ok(crate::stack::debug_boxed(|| {
                    session_checks::page_expired(
                        request, realm, client, &root.id, &tab, headers, false,
                    )
                })
                .await);
            }
            false
        }
        Some(code) => {
            let valid = tab.active_code.as_deref() == Some(code);
            tab.active_code = None;
            save_tab_untouched(&mut root, &tab);
            if !valid {
                headers.cookies(cookies);
                if action == tab.execution.as_deref() {
                    // "Invalid action code, but execution matches": back to the current execution, whose next
                    // flow request (`processFlow`) shows the forwarded message. (An unset flow path is
                    // `authenticate` here: the login form does not record it, see `session_checks::flow_path`.)
                    state.set_note(FORWARDED_ERROR_MESSAGE, "expiredActionMessage");
                    put_state(&root.id, &tab.tab_id, state.clone());
                    let path = session_checks::flow_path(&state, &tab);
                    let location = session_checks::flow_url(request, realm, &tab, &path, action);
                    return Ok(headers.redirect(realm, &location, request.method == "POST"));
                }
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
    let user = match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let (true, Some(user)) = (tab.action == REQUIRED_ACTIONS, user) else {
        // `verifyRequiredAction`: the session is not in its required actions.
        event.error("invalid_code");
        headers.cookies(cookies);
        return Ok(crate::stack::debug_boxed(|| {
            session_checks::page_expired(request, realm, client, &root.id, &tab, headers, false)
        })
        .await);
    };
    // `verifyRequiredAction`: `isActionActive(USER)`.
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
    let phase = Phase {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
    };
    boxed(|| process_phase(phase, &q, action, action_request, cookies, headers, event)).await
}

/// `LoginActionsService.processRequireAction` after its session checks: the locale parameter, the required action's
/// `processAction` (or the next action after authentication when no action was posted). The broker's account linking
/// ([`resume_idp_link`]) runs it for the action the confirmation started.
async fn process_phase(
    mut phase: Phase<'_>,
    q: &Params,
    action: Option<&str>,
    action_request: bool,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let (request, realm) = (phase.request, phase.realm);
    if action_request && (action.is_none() || action != phase.tab.execution.as_deref()) {
        // "required action doesn't match current required action".
        let current = phase.tab.execution.clone();
        headers.cookies(cookies);
        return Ok(redirect_to_current_required_action(
            &phase,
            current.as_deref(),
            headers,
        ));
    }
    browser::process_locale_param(
        realm,
        q.first(locale::KC_LOCALE_PARAM),
        &phase.tab,
        &mut cookies,
    );
    init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
    event.event("CUSTOM_REQUIRED_ACTION");
    if !action_request {
        return crate::stack::debug_boxed(|| {
            next_action_after_authentication(phase, cookies, headers, event, false)
        })
        .await;
    }
    let action = action.unwrap_or_default().to_owned();
    event.detail("custom_required_action", Some(&action));
    let posted = Params(form(request));
    // `isCancelAppInitiatedAction`: `cancel-aia` posted to the executing `kc_action` that is not enforced cancels
    // it (`initiatedActionCanceled` does nothing for the ported providers).
    let factory = FACTORY_IDS
        .iter()
        .find(|f| f.eq_ignore_ascii_case(&action))
        .copied();
    if let Some(provider_id) = factory
        && phase.tab.note(KC_ACTION_EXECUTING) == Some(provider_id)
        && app_initiated(&phase.tab)
        && posted.first("cancel-aia").is_some()
    {
        set_kc_action_status(&mut phase.tab, provider_id, "cancelled");
        phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
        // `Status.CANCELLED`.
        event.send_copy(|e| e.error("rejected_by_user"));
        init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
        event.event("LOGIN");
        phase.tab.execution = None;
        return crate::stack::debug_boxed(|| {
            next_action_after_authentication(phase, cookies, headers, event, true)
        })
        .await;
    }
    match action.as_str() {
        "UPDATE_PASSWORD" => {
            let outcome = boxed(|| update_password_action(&mut phase, &posted, event)).await?;
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            match outcome {
                Some(messages) => {
                    headers.cookies(cookies);
                    let response =
                        boxed(|| update_password_page(&mut phase, messages, headers, true)).await;
                    phase.save();
                    Ok(response)
                }
                None => {
                    // `Status.SUCCESS`.
                    event.success();
                    init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                    event.event("LOGIN");
                    phase.state.remove_required_action(&action);
                    crate::stack::debug_boxed(|| {
                        remove_user_required_action(&mut phase.user, &action)
                    })
                    .await?;
                    set_kc_action_status(&mut phase.tab, &action, "success");
                    phase.tab.execution = None;
                    crate::stack::debug_boxed(|| {
                        next_action_after_authentication(phase, cookies, headers, event, true)
                    })
                    .await
                }
            }
        }
        "TERMS_AND_CONDITIONS" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            if crate::stack::debug_boxed(|| terms_and_conditions_action(&mut phase, &posted))
                .await?
            {
                // `Status.SUCCESS`.
                event.success();
                init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                event.event("LOGIN");
                phase.state.remove_required_action(&action);
                crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, &action))
                    .await?;
                set_kc_action_status(&mut phase.tab, &action, "success");
                phase.tab.execution = None;
                crate::stack::debug_boxed(|| {
                    next_action_after_authentication(phase, cookies, headers, event, true)
                })
                .await
            } else {
                // `Status.FAILURE`: `interruptionResponse(CONSENT_DENIED)`.
                event.detail("custom_required_action", Some(&action));
                event.error("rejected_by_user");
                Ok(send_error(
                    phase,
                    cookies,
                    headers,
                    "termsAndConditionsDeclined",
                ))
            }
        }
        // `VerifyUserProfile` inherits `UpdateProfile.processAction` (its page is `createResponse(VERIFY_PROFILE)`).
        "UPDATE_PROFILE" | "VERIFY_PROFILE" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            match boxed(|| update_profile_action(&mut phase, &posted, event)).await? {
                Err(messages) => {
                    // `context.challenge(createResponse(context, formData, errors))`.
                    headers.cookies(cookies);
                    let response = crate::stack::debug_boxed(|| {
                        update_profile_page(
                            &mut phase,
                            &action,
                            Some(&posted),
                            messages,
                            headers,
                            true,
                        )
                    })
                    .await;
                    phase.save();
                    Ok(response)
                }
                Ok(()) => {
                    // `Status.SUCCESS`.
                    event.success();
                    init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                    event.event("LOGIN");
                    phase.state.remove_required_action(&action);
                    crate::stack::debug_boxed(|| {
                        remove_user_required_action(&mut phase.user, &action)
                    })
                    .await?;
                    set_kc_action_status(&mut phase.tab, &action, "success");
                    phase.tab.execution = None;
                    crate::stack::debug_boxed(|| {
                        next_action_after_authentication(phase, cookies, headers, event, true)
                    })
                    .await
                }
            }
        }
        "delete_account" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            boxed(|| delete_account_action(phase, cookies, headers, event)).await
        }
        "UPDATE_EMAIL" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            boxed(|| update_email_action(phase, &posted, cookies, headers, event)).await
        }
        "VERIFY_EMAIL" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            // `VerifyEmail.processAction`: within the cooldown the page again with the wait; else a new mail.
            if let Some(remaining) = cooldown_remaining(&phase.user.id) {
                headers.cookies(cookies);
                let message = FormMessage {
                    field: None,
                    message: "emailVerifySendCooldown".into(),
                    parameters: vec![remaining.to_string()],
                };
                let response =
                    boxed(|| verify_email_page(&mut phase, vec![message], headers, true)).await;
                phase.save();
                return Ok(response);
            }
            phase.state.remove_note(VERIFY_EMAIL_KEY);
            if phase.user.email_verified {
                // `process`: `context.success()`.
                event.success();
                init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                event.event("LOGIN");
                phase.state.remove_required_action(&action);
                crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, &action))
                    .await?;
                set_kc_action_status(&mut phase.tab, &action, "success");
                phase.tab.execution = None;
                return crate::stack::debug_boxed(|| {
                    next_action_after_authentication(phase, cookies, headers, event, true)
                })
                .await;
            }
            if blank(phase.user.email.as_deref()) {
                return Err(
                    "java.lang.RuntimeException: Cannot call ignore within processAction()".into(),
                );
            }
            headers.cookies(cookies);
            let response =
                boxed(|| verify_email_process(&mut phase, event, headers, true, false)).await?;
            phase.save();
            Ok(response)
        }
        "CONFIGURE_TOTP" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            match boxed(|| update_totp_action(&mut phase, &posted, event)).await? {
                Err((mode, messages)) => {
                    headers.cookies(cookies);
                    let response =
                        boxed(|| config_totp_page(&mut phase, mode, messages, headers, true)).await;
                    phase.save();
                    Ok(response)
                }
                Ok(()) => {
                    // `Status.SUCCESS`.
                    event.success();
                    init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                    event.event("LOGIN");
                    phase.state.remove_required_action(&action);
                    crate::stack::debug_boxed(|| {
                        remove_user_required_action(&mut phase.user, &action)
                    })
                    .await?;
                    set_kc_action_status(&mut phase.tab, &action, "success");
                    phase.tab.execution = None;
                    crate::stack::debug_boxed(|| {
                        next_action_after_authentication(phase, cookies, headers, event, true)
                    })
                    .await
                }
            }
        }
        "CONFIGURE_RECOVERY_AUTHN_CODES" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            if !boxed(|| recovery_codes_action(&mut phase, &posted, event)).await? {
                // Tampered codes: the page again, with new codes.
                headers.cookies(cookies);
                let response = boxed(|| recovery_codes_page(&mut phase, headers, true)).await;
                phase.save();
                return Ok(response);
            }
            event.success();
            init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
            event.event("LOGIN");
            phase.state.remove_required_action(&action);
            crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, &action))
                .await?;
            set_kc_action_status(&mut phase.tab, &action, "success");
            phase.tab.execution = None;
            crate::stack::debug_boxed(|| {
                next_action_after_authentication(phase, cookies, headers, event, true)
            })
            .await
        }
        "delete_credential" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            boxed(|| delete_credential_action(phase, cookies, headers, event)).await
        }
        p if webauthn_register::handles(p) => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            let outcome =
                boxed(|| webauthn_register::process(&mut phase, &action, &posted, event)).await?;
            match outcome {
                webauthn_register::Outcome::Retry(retry) => {
                    headers.cookies(cookies);
                    let response = boxed(|| {
                        webauthn_register::challenge(
                            &mut phase,
                            &action,
                            Some(retry),
                            headers,
                            true,
                        )
                    })
                    .await;
                    phase.save();
                    Ok(response)
                }
                webauthn_register::Outcome::Failed(case, message) => {
                    headers.cookies(cookies);
                    let response = boxed(|| {
                        webauthn_register::error_page(&mut phase, &action, case, &message, headers)
                    })
                    .await;
                    phase.save();
                    Ok(response)
                }
                webauthn_register::Outcome::Success => {
                    event.success();
                    init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
                    event.event("LOGIN");
                    phase.state.remove_required_action(&action);
                    crate::stack::debug_boxed(|| {
                        remove_user_required_action(&mut phase.user, &action)
                    })
                    .await?;
                    set_kc_action_status(&mut phase.tab, &action, "success");
                    phase.tab.execution = None;
                    crate::stack::debug_boxed(|| {
                        next_action_after_authentication(phase, cookies, headers, event, true)
                    })
                    .await
                }
            }
        }
        "idp_link" => {
            phase.state.set_note(LAST_PROCESSED_EXECUTION, &action);
            boxed(|| idp_link_action(phase, cookies, headers, event)).await
        }
        // `RequiredActionFactory` not found: `actionProviderNull`, the error page.
        _ if !FACTORY_IDS.iter().any(|f| f.eq_ignore_ascii_case(&action)) => {
            event.error("invalid_code");
            headers.cookies(cookies);
            let mut forms = boxed(|| forms_for(&phase, false)).await?;
            forms.messages = vec![FormMessage::new("invalidCodeMessage")];
            forms.message_type = MessageType::Error;
            forms.status = Some(400);
            Ok(error_page(phase.request, realm, headers, forms, 400, None))
        }
        _ => Err(format!(
            "java.lang.UnsupportedOperationException: the required action {action} is not supported"
        )),
    }
}

/// `OIDCLoginProtocol.sendError(authSession, CONSENT_DENIED, message)`: the tab removed (with the restart cookie) and
/// `access_denied` with the message as its description sent to the client's redirect URI.
fn send_error(
    phase: Phase<'_>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    message: &str,
) -> Response {
    cookies.expire(cookies::AUTH_RESTART);
    headers.cookies(cookies);
    phase.remove();
    let issuer = crate::oidc::verify::realm_url(phase.request, phase.realm);
    let fragment = matches!(phase.tab.note("response_mode"), Some("fragment"));
    let mut params: Vec<(&str, &str)> =
        vec![("error", "access_denied"), ("error_description", message)];
    if let Some(s) = phase.tab.note("state") {
        params.push(("state", s));
    }
    params.push(("iss", &issuer));
    let location = browser::redirect_with(&phase.tab.redirect_uri, fragment, &params);
    headers.redirect(phase.realm, &location, phase.request)
}

// ---------------------------------------------------------------------------------------------------------------
// VERIFY_EMAIL
// ---------------------------------------------------------------------------------------------------------------

/// `Constants.VERIFY_EMAIL_KEY`: the auth note with the address the last verification mail went to.
const VERIFY_EMAIL_KEY: &str = "VERIFY_EMAIL_KEY";

/// `EmailCooldownManager.EMAIL_RESEND_COOLDOWN_SECONDS` and its default.
const COOLDOWN_CONFIG: &str = "emailResendCooldownSeconds";
const COOLDOWN_DEFAULT: i64 = 30;

/// `Validation.isBlank`.
fn blank(value: Option<&str>) -> bool {
    value.is_none_or(|v| v.trim().is_empty())
}

/// `AuthenticationManager.evaluateRequiredActionTriggers` of the browser login (at `nextRequiredAction` and at every
/// `actionRequired`): the triggers of the realm's enabled providers, in its order, except the providers in `ignored`.
/// User changes are stored; session changes go to `state`. The locale trigger, which needs the request, the tab and
/// the cookies, runs at the call sites ([`browser::update_user_locale`]): the browser login's first evaluation and
/// every pass of [`next_action_after_authentication`].
pub async fn evaluate_triggers(
    realm: &Realm,
    user: &mut User,
    state: &mut TabState,
    ignored: &[String],
    scopes: Vec<String>,
) -> Result<(), String> {
    for provider in realm.required_actions.iter().filter(|p| p.enabled) {
        if ignored.contains(&provider.provider_id) {
            continue;
        }
        match provider.provider_id.as_str() {
            "VERIFY_EMAIL" => {
                crate::stack::debug_boxed(|| verify_email_trigger(realm, user, state)).await?
            }
            "UPDATE_EMAIL" => crate::stack::debug_boxed(|| update_email_trigger(user)).await?,
            "VERIFY_PROFILE" => {
                crate::stack::debug_boxed(|| {
                    verify_profile_trigger(realm, user, state, scopes.clone())
                })
                .await?
            }
            "UPDATE_PASSWORD" => {
                crate::stack::debug_boxed(|| update_password_trigger(realm, user, state)).await?
            }
            _ => {}
        }
    }
    Ok(())
}

/// `AuthenticationManager.PASSWORD_VALIDATED`: the auth note the password forms set once the password is valid.
pub(crate) const PASSWORD_VALIDATED: &str = "PASSWORD_VALIDATED";

/// `AbstractUsernameFormAuthenticator.validatePassword`: `setAuthNote(PASSWORD_VALIDATED, "true")` on the tab.
pub fn set_password_validated(root_id: &str, tab_id: &str) {
    let mut s = state(root_id, tab_id);
    s.set_note(PASSWORD_VALIDATED, "true");
    put_state(root_id, tab_id, s);
}

/// `UpdatePassword.evaluateTriggers`: after a validated password, `forceExpiredPasswordChange(days)` adds
/// `UPDATE_PASSWORD` to a user whose password has no created date or is older than the days.
async fn update_password_trigger(
    realm: &Realm,
    user: &mut User,
    state: &TabState,
) -> Result<(), String> {
    if state.note(PASSWORD_VALIDATED) != Some("true") {
        return Ok(());
    }
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    let Some(days) = policy
        .terms
        .iter()
        .find(|(n, _)| n == "forceExpiredPasswordChange")
        .and_then(|(_, v)| v.as_deref()?.parse::<i64>().ok())
    else {
        return Ok(());
    };
    let Some(password) = user.password() else {
        return Ok(());
    };
    // `Time.toMillis(Time.currentTime())`: whole seconds.
    let now = crate::clock::current_time() * 1000;
    let expired = password
        .created_date
        .is_none_or(|c| now - c > days * 86_400_000);
    if expired && !user.required_actions.iter().any(|a| a == "UPDATE_PASSWORD") {
        user.required_actions.push("UPDATE_PASSWORD".into());
        store::backend()
            .execute(&[Write::Insert {
                table: "user_required_action",
                values: vec![
                    ("user_id", json!(user.id)),
                    ("required_action", json!("UPDATE_PASSWORD")),
                ],
            }])
            .await?;
    }
    Ok(())
}

/// The auth note a trigger sets when the user's storage refused its write (`ReadOnlyException`): the exception text.
/// The login answers it as `AuthenticationProcessor.handleBrowserException` does a failure that is no
/// `AuthenticationFlowException` ([`answer_refused_trigger`]).
const READ_ONLY_REFUSED: &str = "READ_ONLY_REFUSED";

/// `AuthenticationProcessor.handleBrowserException` of the `ReadOnlyException` a trigger's write threw
/// ([`READ_ONLY_REFUSED`]): `failedAuthentication` (`KC-SERVICES0013`), the `LOGIN_ERROR` event
/// `invalid_user_credentials` and the 400 error page `unexpectedErrorHandlingRequestMessage`, without the identity
/// cookies. `None` when no trigger was refused.
async fn answer_refused_trigger(
    phase: &Phase<'_>,
    headers: &Headers,
    event: &mut EventBuilder,
) -> Option<Response> {
    let refused = phase.state.note(READ_ONLY_REFUSED)?;
    refused_failure(refused, event);
    // The history entry it replaces is the flow's action URL without an execution (recorded).
    let mut tab = phase.tab.clone();
    tab.execution = None;
    Some(
        crate::stack::debug_boxed(|| {
            browser::tab_error_page(
                phase.request,
                phase.realm,
                phase.client,
                &phase.root.id,
                &tab,
                headers.clone(),
                true,
                400,
                "unexpectedErrorHandlingRequestMessage",
                &[],
            )
        })
        .await,
    )
}

/// `VerifyEmail.evaluateTriggers`: in a realm that verifies email, a user with an unverified address and no
/// `UPDATE_EMAIL` gets `VERIFY_EMAIL`.
async fn verify_email_trigger(
    realm: &Realm,
    user: &mut User,
    state: &mut TabState,
) -> Result<(), String> {
    if realm.column_bool("verify_email")
        && !user.email_verified
        && !user.required_actions.iter().any(|a| a == "UPDATE_EMAIL")
        && !user.required_actions.iter().any(|a| a == "VERIFY_EMAIL")
    {
        // A no-import `ldap` user (`ReadOnlyUserModelDelegate`): `addRequiredAction` throws `ReadOnlyException` and
        // stores nothing (recorded: `ldap_no_import_actions`).
        if crate::ldap::in_memory(realm, user) {
            state.set_note(
                READ_ONLY_REFUSED,
                "org.keycloak.storage.ReadOnlyException: Cannot set required action VERIFY_EMAIL",
            );
            // Keeps the login on the required-actions path, where the refusal is answered.
            state.add_required_action("VERIFY_EMAIL");
            return Ok(());
        }
        user.required_actions.push("VERIFY_EMAIL".into());
        // A federated user's required actions are `fed_user_required_action` rows (a registration in a
        // realm whose first registration provider is a user storage one).
        let writes = through_storage(
            user,
            vec![Write::Insert {
                table: "user_required_action",
                values: vec![
                    ("user_id", json!(user.id)),
                    ("required_action", json!("VERIFY_EMAIL")),
                ],
            }],
        );
        crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    }
    Ok(())
}

/// The `SingleUseObjectProvider` entries of `EmailCooldownManager` (`verify-email-cooldown-<user id>`): when each
/// cooldown ends, in seconds.
fn cooldowns() -> &'static Mutex<HashMap<String, i64>> {
    static C: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `SingleUseObjectProvider.remove(key)` of a cooldown entry (the old suite's
/// `RequiredActionEmailVerificationTest.clearCooldownForUser`): `verify-email-cooldown-<user id>` is held under the user
/// id, `update-email-cooldown-<user id>` under the whole key.
pub(crate) fn remove_cooldown(key: &str) {
    let held = key.strip_prefix("verify-email-cooldown-").unwrap_or(key);
    cooldowns().lock().expect("email cooldowns").remove(held);
}

/// `EmailCooldownManager.retrieveCooldownEntry`: the seconds left, `None` when none (or zero) are.
fn cooldown_remaining(user_id: &str) -> Option<i64> {
    let now = crate::clock::current_time();
    let mut all = cooldowns().lock().expect("email cooldowns");
    all.retain(|_, until| *until > now);
    all.get(user_id).map(|until| until - now).filter(|r| *r > 0)
}

/// `EmailCooldownManager.addCooldownEntry` with the action's `emailResendCooldownSeconds` (default 30; a value that
/// is no number falls back to it, as the `RuntimeException` handler does).
async fn add_cooldown(realm: &Realm, alias: &str, user_id: &str) -> Result<(), String> {
    let backend = store::backend();
    let providers = backend
        .select(
            "required_action_provider",
            &[("realm_id", json!(realm.id)), ("alias", json!(alias))],
        )
        .await?;
    let mut seconds = COOLDOWN_DEFAULT;
    if let Some(p) = providers.iter().last() {
        let config = backend
            .select(
                "required_action_config",
                &[
                    ("required_action_id", json!(p.str("id"))),
                    ("name", json!(COOLDOWN_CONFIG)),
                ],
            )
            .await?;
        if let Some(v) = config
            .iter()
            .next()
            .and_then(|c| c.opt("value").map(str::to_owned))
        {
            seconds = v.parse::<i64>().unwrap_or(COOLDOWN_DEFAULT);
        }
    }
    cooldowns()
        .lock()
        .expect("email cooldowns")
        .insert(user_id.to_owned(), crate::clock::current_time() + seconds);
    Ok(())
}

/// `VerifyEmail.process` of an address to verify: a mail unless one already went to this address in the session
/// (a refresh sends none), then `login-verify-email.ftl`.
async fn verify_email_process(
    phase: &mut Phase<'_>,
    event: &mut EventBuilder,
    headers: Headers,
    replace_history: bool,
    is_challenge: bool,
) -> Result<Response, String> {
    let email = phase.user.email.clone().unwrap_or_default();
    // `VerifyEmail.requiredActionChallenge`: the page ends the app-initiated flow (a registration), so an expired
    // link restarts the login, not the registration.
    phase
        .tab
        .remove_note(super::session_checks::APP_INITIATED_FLOW);
    // No mail for the challenge of a `kc_action=VERIFY_EMAIL` (`isCurrentActionTriggeredFromAIA`).
    let aia_challenge = is_challenge && phase.tab.note(KC_ACTION) == Some("VERIFY_EMAIL");
    if phase.state.note(VERIFY_EMAIL_KEY) == Some(email.as_str()) || aia_challenge {
        return Ok(crate::stack::debug_boxed(|| {
            verify_email_page(phase, Vec::new(), headers, replace_history)
        })
        .await);
    }
    crate::stack::debug_boxed(|| add_cooldown(phase.realm, "VERIFY_EMAIL", &phase.user.id)).await?;
    phase.state.set_note(VERIFY_EMAIL_KEY, &email);
    // `sendVerifyEmail`: the token carries the session (`oasid`), the link its tab.
    let lifespan = user_action_lifespan(phase.realm, crate::action_token::VERIFY_EMAIL);
    let compound = format!(
        "{}.{}.{}",
        phase.root.id, phase.tab.tab_id, phase.tab.client_uuid
    );
    let issuer = crate::oidc::verify::realm_url(phase.request, phase.realm);
    let token = crate::action_token::VerifyEmailInSession {
        user_id: &phase.user.id,
        email: &email,
        expiration: crate::clock::current_time() + lifespan,
        compound_session_id: &compound,
        client_id: &phase.tab.client_id,
    }
    .serialize(phase.realm, &issuer)?;
    let enc = crate::theme::login_forms::encode_query;
    let link = format!(
        "{}?key={}&client_id={}&tab_id={}&client_data={}",
        crate::oidc::verify::realm_base(phase.request, phase.realm)
            .join("/login-actions/action-token"),
        enc(&token),
        enc(&phase.tab.client_id),
        enc(&phase.tab.tab_id),
        enc(&phase.tab.client_data)
    );
    match crate::stack::debug_boxed(|| send_verify_mail(phase, &email, &link, lifespan / 60))
        .await?
    {
        Ok(()) => {
            event.send_copy(|c| {
                c.event("SEND_VERIFY_EMAIL").detail("email", Some(&email));
                c.success();
            });
            Ok(crate::stack::debug_boxed(|| {
                verify_email_page(phase, Vec::new(), headers, replace_history)
            })
            .await)
        }
        Err((message, cause)) => {
            let user_id = phase.user.id.clone();
            event.send_copy(|c| {
                c.event("SEND_VERIFY_EMAIL")
                    .detail(details::REASON, Some(&message))
                    .detail("email", Some(&email))
                    .user(Some(&user_id));
                c.error("email_send_failed");
            });
            // The error event is sent at once, so its line comes before the failure log record.
            crate::stack::debug_boxed(|| event.log_errors_now()).await;
            crate::admin::log_error_in(
                "org.keycloak.authentication.requiredactions.VerifyEmail",
                &format!("Failed to send verification email: {cause}"),
            );
            // `context.failure(EMAIL_SENT_ERROR)` with the error page.
            let mut forms = crate::stack::debug_boxed(|| forms_for(phase, false)).await?;
            forms.messages = vec![FormMessage::new("emailSendErrorMessage")];
            forms.message_type = MessageType::Error;
            forms.status = Some(500);
            Ok(error_page(
                phase.request,
                phase.realm,
                headers,
                forms,
                500,
                None,
            ))
        }
    }
}

/// `realm.getActionTokenGeneratedByUserLifespan(type)`: the token type's own attribute, else the realm's, else
/// `accessCodeLifespanUserAction`.
fn user_action_lifespan(realm: &Realm, token_type: &str) -> i64 {
    let attr = |name: &str| {
        realm
            .attribute(name)
            .and_then(|v| v.trim().parse::<i64>().ok())
    };
    attr(&format!("actionTokenGeneratedByUserLifespan.{token_type}"))
        .or_else(|| attr("actionTokenGeneratedByUserLifespan"))
        .unwrap_or_else(|| match realm.column_i64("user_action_lifespan") {
            n if n > 0 => n,
            _ => 300,
        })
}

/// `EmailTemplateProvider.setAuthenticationSession(authSession).setRealm(realm).setUser(user)
/// .sendVerifyEmail(link, minutes)`: `Ok(Err((message, cause)))` for an `EmailException`.
async fn send_verify_mail(
    phase: &Phase<'_>,
    email: &str,
    link: &str,
    minutes: i64,
) -> Result<Result<(), (String, String)>, String> {
    let view =
        crate::stack::debug_boxed(|| crate::email::templates::realm_view(phase.realm)).await?;
    let mut forms = LoginForms::new(RealmView::of(phase.realm));
    forms.locale_inputs =
        browser::locale_inputs(phase.request, Some(&phase.tab), Some(&phase.user));
    let locale = forms.locale();
    let templates = crate::email::templates::EmailTemplates::new(
        view,
        crate::email::templates::EmailUser::of(&phase.user),
        locale,
    );
    let rendered = match templates.verify_email(link, minutes) {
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
        crate::email::SmtpConfig::from_pairs(phase.realm.rows.smtp.iter().map(|(k, v)| (k, v)));
    let realm = crate::email::RealmContext {
        id: &phase.realm.id,
        name: &phase.realm.name,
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

/// `createResponse(VERIFY_EMAIL)`: `login-verify-email.ftl` with the address of the last mail (`verifyEmail`), the
/// `verifyEmailMessage` warning unless there are messages already.
async fn verify_email_page(
    phase: &mut Phase<'_>,
    messages: Vec<FormMessage>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some("VERIFY_EMAIL".into());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.user_email = Some(phase.user.email.clone());
    forms.access_code = Some(code.clone());
    forms.execution = Some("VERIFY_EMAIL".into());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some("VERIFY_EMAIL"),
    ));
    if let Some(sent_to) = phase.state.note(VERIFY_EMAIL_KEY) {
        forms.attributes.push((
            "verifyEmail".into(),
            AttributeValue::Str(sent_to.to_owned()),
        ));
    }
    if messages.is_empty() {
        forms.messages = vec![FormMessage::new("verifyEmailMessage")];
        forms.message_type = MessageType::Warning;
    } else {
        forms.messages = messages;
        forms.message_type = MessageType::Error;
    }
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(
        phase.realm,
        headers,
        forms,
        Page::LoginVerifyEmail,
        200,
        history,
    )
}

// ---------------------------------------------------------------------------------------------------------------
// UPDATE_PROFILE
// ---------------------------------------------------------------------------------------------------------------

/// A posted form as `MultivaluedMap`: values by name, names in their first order.
fn form_attributes(posted: &Params) -> Vec<(String, Vec<Option<String>>)> {
    let mut out: Vec<(String, Vec<Option<String>>)> = Vec::new();
    for (k, v) in &posted.0 {
        match out.iter_mut().find(|(n, _)| n == k) {
            Some((_, values)) => values.push(Some(v.clone())),
            None => out.push((k.clone(), vec![Some(v.clone())])),
        }
    }
    out
}

/// `UserModel.getAttributes()` as the profile takes them (`create(UPDATE_PROFILE, user)`).
fn stored_attributes(user: &User) -> Vec<(String, Vec<Option<String>>)> {
    up::user_attributes(user)
        .into_iter()
        .map(|(n, v)| (n, v.into_iter().map(Some).collect()))
        .collect()
}

/// `VerifyProfileBean` (`AbstractUserProfileBean.init(session, false)`): the readable managed attributes of the
/// user's `UPDATE_PROFILE` profile, read-only ones included, sorted by group and `guiOrder`; each attribute's values
/// are the form's (when it has some for it), else the user's (`getAttributeDefaultValues`).
fn update_profile_view(
    realm: &Realm,
    user: &User,
    scopes: Vec<String>,
    form: Option<&Params>,
) -> ProfileView {
    let profile = up::Profile::update_profile(realm, user, stored_attributes(user))
        .with_requested_scopes(scopes);
    profile_view(&profile, user, form)
}

/// `AbstractUserProfileBean.init(session, false)` over `profile` (the bean's own context): see
/// [`update_profile_view`].
fn profile_view(profile: &up::Profile<'_>, user: &User, form: Option<&Params>) -> ProfileView {
    let form = form.map(form_attributes);
    let stored = up::user_attributes(user);
    ProfileView {
        attributes: up::form::attribute_views(profile, true, |name| {
            let posted = form
                .as_ref()
                .and_then(|f| f.iter().find(|(n, _)| n == name))
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty());
            posted.unwrap_or_else(|| {
                stored
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.iter().cloned().map(Some).collect())
                    .unwrap_or_default()
            })
        }),
        form_data: Vec::new(),
    }
}

/// `UpdateProfile.createResponse`: `setErrors`, `setFormData`, `setUser`, then `createResponse(UPDATE_PROFILE)`
/// (`RequiredActionContextResult.form()`: a new session code, the action URI, the execution): the warning unless
/// there are messages, `login-update-profile.ftl` with the `VerifyProfileBean`.
async fn update_profile_page(
    phase: &mut Phase<'_>,
    action: &str,
    form: Option<&Params>,
    messages: Vec<FormMessage>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some(action.to_owned());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.access_code = Some(code.clone());
    forms.execution = Some(action.to_owned());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some(action),
    ));
    if let Some(f) = form {
        for (k, v) in &f.0 {
            forms
                .form_data
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
    }
    if messages.is_empty() {
        forms.messages = vec![FormMessage::new("updateProfileMessage")];
        forms.message_type = MessageType::Warning;
    } else {
        forms.messages = messages;
        forms.message_type = MessageType::Error;
    }
    let scopes =
        up::form::requested_scope_names(phase.realm, phase.client, phase.tab.note("scope"));
    forms.profile = Some(update_profile_view(phase.realm, &phase.user, scopes, form));
    forms.update_profile_user = Some(crate::theme::login_forms::UpdateProfileUser {
        username: phase.user.username.clone(),
        first_name: phase.user.first_name.clone(),
        last_name: phase.user.last_name.clone(),
        email: phase.user.email.clone(),
        attributes: phase.user.attributes.clone(),
        edit_username_allowed: phase.realm.column_bool("edit_username_allowed"),
        edit_email_allowed: !up::update_email_enabled(phase.realm),
        form: form.map(|f| {
            let mut first = std::collections::BTreeMap::new();
            for (k, v) in &f.0 {
                first.entry(k.clone()).or_insert_with(|| v.clone());
            }
            first
        }),
    });
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(
        phase.realm,
        headers,
        forms,
        Page::LoginUpdateProfile,
        200,
        history,
    )
}

/// `VerifyUserProfile.evaluateTriggers`: a profile that validates drops `VERIFY_PROFILE` from the session and the
/// user; one that does not adds it to the session.
async fn verify_profile_trigger(
    realm: &Realm,
    user: &mut User,
    state: &mut TabState,
    scopes: Vec<String>,
) -> Result<(), String> {
    if crate::stack::debug_boxed(|| up::form::verify_profile_errors(realm, user, scopes))
        .await?
        .is_empty()
    {
        state.remove_required_action("VERIFY_PROFILE");
        crate::stack::debug_boxed(|| remove_user_required_action(user, "VERIFY_PROFILE")).await
    } else {
        state.add_required_action("VERIFY_PROFILE");
        Ok(())
    }
}

/// `UpdateProfile.processAction`: the event typed `UPDATE_PROFILE` with the context, the posted form's
/// `UPDATE_PROFILE` profile validated (`Err`: the form's messages), then `profile.update(false,
/// EventAuditingAttributeChangeListener)` written.
async fn update_profile_action(
    phase: &mut Phase<'_>,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Result<(), Vec<FormMessage>>, String> {
    event
        .event("UPDATE_PROFILE")
        .detail("context", Some("UPDATE_PROFILE"));
    let users = store::backend()
        .select("user_entity", &[("realm_id", json!(phase.realm.id))])
        .await?;
    let lookup = up::Lookup::of_users(&users);
    let user = phase.user.clone();
    let scopes =
        up::form::requested_scope_names(phase.realm, phase.client, phase.tab.note("scope"));
    let profile = up::Profile::update_profile(phase.realm, &user, form_attributes(posted))
        .with_requested_scopes(scopes)
        .with_locale_inputs(browser::locale_inputs(
            phase.request,
            Some(&phase.tab),
            Some(&user),
        ));
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        return Err(format!("org.keycloak.models.ModelException: {e}"));
    }
    if !errors.is_empty() {
        return Ok(Err(errors.iter().map(up::form::form_message).collect()));
    }
    // `isForceEmailVerification`: a changed email while `UPDATE_EMAIL` verifies it adds `UPDATE_EMAIL` before the
    // profile update, which then leaves the email to that action.
    let new_email = posted.first("email");
    let email_updated = new_email.is_some_and(|e| phase.user.email.as_deref().unwrap_or("") != e);
    if email_updated
        && crate::stack::debug_boxed(|| update_email_verify_enabled(phase.realm)).await?
        && !phase
            .user
            .required_actions
            .iter()
            .any(|a| a == "UPDATE_EMAIL")
    {
        phase.user.required_actions.push("UPDATE_EMAIL".into());
        let adds = through_storage(
            &phase.user,
            vec![Write::Insert {
                table: "user_required_action",
                values: vec![
                    ("user_id", json!(phase.user.id)),
                    ("required_action", json!("UPDATE_EMAIL")),
                ],
            }],
        );
        crate::stack::debug_boxed(|| store::backend().execute(&adds)).await?;
    }
    let writes = update_profile_writes(phase, &profile, event);
    if !writes.is_empty() {
        let writes = through_storage(&phase.user, writes);
        crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    }
    Ok(Ok(()))
}

/// The writes of a user operation as the user's storage makes them: a federated user's (`f:<provider>:<name>`,
/// `AbstractUserAdapterFederatedStorage`) go to the provider's `fed_user_*` tables
/// (`crate::providers::custom_storage::federate`), a local user's stay.
pub(crate) fn through_storage(user: &User, writes: Vec<Write>) -> Vec<Write> {
    if crate::providers::custom_storage::storage_id(&user.id).is_some() {
        crate::providers::custom_storage::federate(&user.realm_id, &user.id, writes)
    } else {
        writes
    }
}

/// `DefaultUserProfile.updateInternal(user, false, listener)` over `phase.user`: the writable attributes by name;
/// an unchanged one, or an empty custom one, is skipped (and the email while the user has `UPDATE_EMAIL`); a blank
/// one removed, else set to its non-blank values; a changed email no longer verified (`isResetEmailVerified`); each
/// change audited on `event` (`previous_*` / `updated_*`). Answers the writes.
fn update_profile_writes(
    phase: &mut Phase<'_>,
    profile: &up::Profile<'_>,
    event: &mut EventBuilder,
) -> Vec<Write> {
    let realm = phase.realm;
    let user = &mut phase.user;
    let user_id = user.id.clone();
    let mut writable = profile.writable();
    writable.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    let mut writes = Vec::new();
    let put = |set: &mut Vec<(&'static str, Value)>, column: &'static str, value: Value| {
        set.retain(|(c, _)| *c != column);
        set.push((column, value));
    };
    for (name, updated) in writable {
        let current: Vec<String> = up::user_attributes(user)
            .into_iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .unwrap_or_default();
        if up::collection_equals(&current, &updated) {
            continue;
        }
        // `isIgnoreAttributeUpdate`.
        if !up::is_root(&name) && updated.is_empty() {
            continue;
        }
        if name == up::EMAIL && user.required_actions.iter().any(|a| a == "UPDATE_EMAIL") {
            continue;
        }
        let kept: Vec<String> = updated
            .iter()
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .collect();
        let first = kept.first().cloned();
        match name.as_str() {
            up::FIRST_NAME => {
                user.first_name = first;
                put(&mut set, "first_name", json!(user.first_name));
            }
            up::LAST_NAME => {
                user.last_name = first;
                put(&mut set, "last_name", json!(user.last_name));
            }
            up::EMAIL => {
                // `UserAdapter.setEmail`: blank is null, lower-cased; the constraint is the email unless
                // duplicates are allowed.
                user.email = first.map(|e| up::java_lower(&e));
                let constraint = match &user.email {
                    Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
                    _ => crate::crypto::uuid_v4(),
                };
                put(&mut set, "email", json!(user.email));
                put(&mut set, "email_constraint", json!(constraint));
            }
            up::USERNAME => {
                if let Some(u) = first {
                    user.username = up::java_lower(&u);
                    put(&mut set, "username", json!(user.username));
                }
            }
            _ => {
                user.attributes.retain(|(n, _)| *n != name);
                writes.push(Write::Delete {
                    table: "user_attribute",
                    key: vec![("user_id", json!(user_id)), ("name", json!(name))],
                });
                for v in &kept {
                    user.attributes.push((name.clone(), v.clone()));
                    writes.push(Write::Insert {
                        table: "user_attribute",
                        values: crate::admin::users::attribute_row(&user_id, &name, v),
                    });
                }
            }
        }
        if name == up::EMAIL {
            user.email_verified = false;
            put(&mut set, "email_verified", json!(false));
        }
        // `EventAuditingAttributeChangeListener.onChange`: `detail(key, List)` joins with `::`.
        let previous = current.join("::");
        let (before, after, value) = match name.as_str() {
            up::FIRST_NAME => (
                "previous_first_name".to_owned(),
                "updated_first_name".to_owned(),
                user.first_name.clone().unwrap_or_default(),
            ),
            up::LAST_NAME => (
                "previous_last_name".to_owned(),
                "updated_last_name".to_owned(),
                user.last_name.clone().unwrap_or_default(),
            ),
            up::EMAIL => (
                "previous_email".to_owned(),
                "updated_email".to_owned(),
                user.email.clone().unwrap_or_default(),
            ),
            _ => (
                format!("previous_{name}"),
                format!("updated_{name}"),
                up::user_attributes(user)
                    .into_iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.join("::"))
                    .unwrap_or_default(),
            ),
        };
        event
            .detail(&before, Some(&previous))
            .detail(&after, Some(&value));
    }
    if !set.is_empty() {
        writes.insert(
            0,
            Write::Update {
                table: "user_entity",
                key: vec![("id", json!(user_id))],
                set,
            },
        );
    }
    writes
}

/// `TermsAndConditions.USER_ATTRIBUTE`.
const TERMS_ATTRIBUTE: &str = "terms_and_conditions";

/// `TermsAndConditions.processAction`: the upper-case attribute of Keycloak 21.0.0 removed; `cancel` removes the
/// attribute and declines (`false`), else the attribute is the current time in seconds.
async fn terms_and_conditions_action(
    phase: &mut Phase<'_>,
    posted: &Params,
) -> Result<bool, String> {
    let user_id = phase.user.id.clone();
    let delete = |name: &str| Write::Delete {
        table: "user_attribute",
        key: vec![("user_id", json!(user_id)), ("name", json!(name))],
    };
    let mut writes = vec![delete(&TERMS_ATTRIBUTE.to_uppercase())];
    let accepted = !posted.0.iter().any(|(k, _)| k == "cancel");
    writes.push(delete(TERMS_ATTRIBUTE));
    if accepted {
        writes.push(Write::Insert {
            table: "user_attribute",
            values: vec![
                ("name", json!(TERMS_ATTRIBUTE)),
                ("value", json!(crate::clock::current_time().to_string())),
                ("user_id", json!(user_id)),
                ("id", json!(crate::crypto::uuid_v4())),
                ("long_value_hash", Value::Null),
                ("long_value_hash_lower_case", Value::Null),
                ("long_value", Value::Null),
            ],
        });
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    Ok(accepted)
}

/// `UserModel.removeRequiredAction`.
pub async fn remove_user_required_action(user: &mut User, action: &str) -> Result<(), String> {
    if !user.required_actions.iter().any(|a| a == action) {
        return Ok(());
    }
    user.required_actions.retain(|a| a != action);
    let writes = through_storage(
        user,
        vec![Write::Delete {
            table: "user_required_action",
            key: vec![
                ("user_id", json!(user.id)),
                ("required_action", json!(action)),
            ],
        }],
    );
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await
}

/// `UpdatePassword.processAction`: `None` on success (the password stored), else the form's messages (the events
/// already sent).
async fn update_password_action(
    phase: &mut Phase<'_>,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Option<Vec<FormMessage>>, String> {
    event
        .event("UPDATE_CREDENTIAL")
        .detail("credential_type", Some("password"));
    let new = posted.first("password-new").unwrap_or_default();
    let confirm = posted.first("password-confirm");
    let fail = |event: &mut EventBuilder, error: &str, reason: Option<&str>| {
        // `errorEvent` and its deprecated twin, both clones of the event as it stands.
        event
            .event("UPDATE_CREDENTIAL_ERROR")
            .detail(details::REASON, reason);
        event.error(error);
        event.event("UPDATE_PASSWORD_ERROR");
        event.error(error);
    };
    if new.trim().is_empty() {
        fail(event, "password_missing", None);
        return Ok(Some(vec![field_message(
            "password",
            "missingPasswordMessage",
            &[],
        )]));
    }
    if Some(new) != confirm {
        fail(event, "password_confirm_error", None);
        return Ok(Some(vec![field_message(
            "password-confirm",
            "notMatchPasswordMessage",
            &[],
        )]));
    }
    // `AuthenticatorUtil.logoutOtherSessions(context)` before the credential update (`UpdatePassword.java:143`).
    if posted.first("logout-sessions") == Some("on") {
        let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
        crate::stack::debug_boxed(|| {
            logout_other_sessions(
                phase.request,
                phase.realm,
                &user_id,
                &root_id,
                event,
                ("logout_triggered_by_required_action", "UPDATE_PASSWORD"),
            )
        })
        .await?;
    }
    let user = &phase.user;
    // `catch (ModelException me)`: the error events with the message as the reason, the form with the message.
    let reject = |event: &mut EventBuilder, key: &str, params: &[String]| {
        fail(event, "password_rejected", Some(key));
        let mut m = FormMessage::new(key);
        m.parameters = params.to_vec();
        Some(vec![m])
    };
    let policy_error = || {
        crate::admin::users::password_policy_error(
            phase.realm,
            &user.username,
            user.email.as_deref(),
            &user.credentials,
            new,
        )
    };
    // `UserCredentialManager.updateCredential` asks the linked `ldap` component first (
    // `LDAPStorageProvider.updateCredential`): `READ_ONLY` throws `ReadOnlyException`; `WRITABLE` sends the password
    // to the directory (the realm policy only with `validatePasswordPolicy`), `false` when the entry is gone leaves
    // it to the local password provider; `UNSYNCED` stores it locally.
    let mut in_directory = false;
    match crate::ldap::password_update(phase.realm, user.federation_link.as_deref()) {
        crate::ldap::PasswordUpdate::ReadOnly => {
            return Ok(reject(event, crate::ldap::READ_ONLY_MESSAGE, &[]));
        }
        crate::ldap::PasswordUpdate::Directory { validate_policy } => {
            if validate_policy && let Some((key, params)) = policy_error() {
                return Ok(reject(event, &key, &params));
            }
            match Box::pin(crate::ldap::update_password(phase.realm, user, new)).await {
                Ok(done) => in_directory = done,
                Err(e) => return Ok(reject(event, &e.message, &[])),
            }
        }
        crate::ldap::PasswordUpdate::Local | crate::ldap::PasswordUpdate::NotLdap => {}
    }
    if !in_directory {
        if let Some((key, params)) = policy_error() {
            return Ok(reject(event, &key, &params));
        }
        // `UserMapStorage.updateCredential`: a map user's password goes to the map; nothing is stored. Another
        // federated user's (no `CredentialInputUpdater`) goes to the federated storage, not `credential` (a foreign
        // key on `user_entity`).
        let to_map = match user.federation_link.as_deref() {
            Some(link) => {
                crate::stack::debug_boxed(|| crate::providers::custom_storage::is_user_map(link))
                    .await?
            }
            None => false,
        };
        if to_map {
            crate::providers::custom_storage::map_set_password(&user.username, new);
        } else {
            let writes = through_storage(user, password_writes(phase.realm, user, new));
            crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
        }
    }
    // The credentials as stored now: the next `actionRequired`'s triggers read the new password's created date.
    if let Some(stored) = crate::stack::debug_boxed(|| crate::users::by_id(&phase.user.id)).await? {
        phase.user.credentials = stored.credentials;
    }
    // `deprecatedEvent.success()`: the clone typed `UPDATE_PASSWORD`, sent before the engine's
    // `event.clone().success()` sends `UPDATE_CREDENTIAL` (the caller, `LoginActionsService.processRequireAction`).
    event.send_copy(|deprecated| {
        deprecated.event("UPDATE_PASSWORD");
        deprecated.success();
    });
    Ok(None)
}

fn field_message(field: &str, message: &str, parameters: &[&str]) -> FormMessage {
    FormMessage {
        field: Some(field.to_owned()),
        message: message.to_owned(),
        parameters: parameters.iter().map(|p| (*p).to_owned()).collect(),
    }
}

/// `PasswordCredentialProvider.createCredential` of a new password (`updateCredential`): the stored password row
/// updated (the old one kept as history under the policy), or a first one appended.
fn password_writes(realm: &Realm, user: &User, password: &str) -> Vec<Write> {
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    let now = crate::clock::current_time_millis();
    let mut existing = user.credentials.clone();
    match existing.iter().find(|c| c.kind == "password").cloned() {
        Some(old) => {
            let mut writes = vec![Write::Update {
                table: "credential",
                key: vec![("id", json!(old.id))],
                set: vec![
                    ("created_date", json!(now)),
                    ("user_label", Value::Null),
                    ("type", json!("password")),
                    ("secret_data", json!(secret)),
                    ("credential_data", json!(data)),
                    ("version", json!(old.version + 1)),
                ],
            }];
            if let Some(c) = existing.iter_mut().find(|c| c.id == old.id) {
                c.created_date = Some(now);
                c.secret_data = secret.clone();
                c.credential_data = data.clone();
                c.user_label = None;
                c.version = old.version + 1;
            }
            writes.extend(crate::admin::users::password_history_writes(
                &policy,
                &user.id,
                &old,
                &mut existing,
            ));
            writes
        }
        None => {
            let priority = existing
                .iter()
                .map(|c| c.priority)
                .max()
                .map_or(10, |p| p + 10);
            vec![Write::Insert {
                table: "credential",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("type", json!("password")),
                    ("user_id", json!(user.id)),
                    ("created_date", json!(now)),
                    ("user_label", Value::Null),
                    ("secret_data", json!(secret)),
                    ("credential_data", json!(data)),
                    ("priority", json!(priority)),
                    ("version", json!(0)),
                ],
            }]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_keys_are_used_until_their_expiration() {
        let k = format!("u.{}.n.execute-actions", crate::clock::current_time() + 60);
        assert!(!token_used(&k));
        invalidate_token(&k);
        assert!(token_used(&k));
        let old = format!("u.{}.n.execute-actions", crate::clock::current_time() - 60);
        invalidate_token(&old);
        assert!(!token_used(&old));
    }

    #[test]
    fn only_registered_factories_are_valid_actions() {
        assert!(valid_required_actions(&[
            "UPDATE_PASSWORD".into(),
            "VERIFY_EMAIL".into()
        ]));
        assert!(!valid_required_actions(&["update_password".into()]));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// delete_account
// ---------------------------------------------------------------------------------------------------------------

/// `DeleteAccount.clientHasDeleteAccountRole`: the user holds the `account` client's `delete-account` role, directly,
/// through a composite or through a group.
async fn has_delete_account_role(realm: &Realm, user: &User) -> Result<bool, String> {
    let Some(role) = realm
        .clients
        .iter()
        .find(|c| c.client_id == "account")
        .and_then(|c| {
            realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(c.id.as_str()) && r.name == "delete-account")
        })
    else {
        return Ok(false);
    };
    let mapped = crate::stack::debug_boxed(|| crate::oidc::verify::user_role_ids(user)).await?;
    let effective = crate::realm::client_policies::expand_role_ids(realm, mapped);
    Ok(effective.contains(&role.id))
}

/// `DeleteAccount.requiredActionChallenge`: without the role `error.ftl` (`createForm`) with
/// `deletingAccountForbidden`, else `delete-account-confirm.ftl` (`triggered_from_aia`: the `kc_action` is
/// `delete_account`, which shows the cancel button).
async fn delete_account_challenge(
    phase: &mut Phase<'_>,
    headers: Headers,
    replace_history: bool,
) -> Result<Response, String> {
    let attributes = vec![(
        "triggered_from_aia".into(),
        AttributeValue::Bool(phase.tab.note(KC_ACTION) == Some("delete_account")),
    )];
    Ok(
        if crate::stack::debug_boxed(|| has_delete_account_role(phase.realm, &phase.user)).await? {
            crate::stack::debug_boxed(|| {
                action_form(
                    phase,
                    "delete_account",
                    Page::DeleteAccountConfirm,
                    Vec::new(),
                    attributes,
                    headers,
                    replace_history,
                )
            })
            .await
        } else {
            crate::stack::debug_boxed(|| {
                action_form(
                    phase,
                    "delete_account",
                    Page::Error,
                    vec![FormMessage::new("deletingAccountForbidden")],
                    Vec::new(),
                    headers,
                    replace_history,
                )
            })
            .await
        },
    )
}

/// `DeleteAccount.processAction`: without the role a `DELETE_ACCOUNT_ERROR` event and the confirmation page with
/// the error; else the user removed (`UserManager.removeUser`), a `DELETE_ACCOUNT` event, the authentication session
/// removed (with the restart cookie) and `info.ftl` saying so.
async fn delete_account_action(
    mut phase: Phase<'_>,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let client_id = phase.client.client_id.clone();
    let user_id = phase.user.id.clone();
    if !crate::stack::debug_boxed(|| has_delete_account_role(phase.realm, &phase.user)).await? {
        event
            .event("DELETE_ACCOUNT_ERROR")
            .client(Some(&client_id))
            .user(Some(&user_id))
            .detail(
                "reason",
                Some("does not have the required roles for user deletion"),
            )
            .error("user_delete_error");
        headers.cookies(cookies);
        let attributes = vec![(
            "triggered_from_aia".into(),
            AttributeValue::Bool(phase.tab.note(KC_ACTION) == Some("delete_account")),
        )];
        let response = crate::stack::debug_boxed(|| {
            action_form(
                &mut phase,
                "delete_account",
                Page::DeleteAccountConfirm,
                vec![FormMessage::new("deletingAccountForbidden")],
                attributes,
                headers,
                true,
            )
        })
        .await;
        phase.save();
        return Ok(response);
    }
    let mut writes =
        crate::stack::debug_boxed(|| crate::admin::users::removal_writes(&user_id)).await?;
    writes.extend(
        crate::authz::stored::object_removal_writes(
            phase.realm,
            &[crate::authz::stored::Removed::User(&user_id)],
        )
        .await?,
    );
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    crate::admin::attack_detection::user_removed(phase.realm, &user_id);
    event
        .event("DELETE_ACCOUNT")
        .client(Some(&client_id))
        .user(Some(&user_id))
        .detail(details::USERNAME, Some(&phase.user.username));
    event.success();
    // `context.form()` before the session goes: the page keeps its code and action.
    let mut forms = crate::stack::debug_boxed(|| forms_for(&phase, false)).await?;
    forms.auth_session_id = None;
    forms
        .attributes
        .push(("messageHeader".into(), AttributeValue::Str(String::new())));
    forms.messages = vec![FormMessage::new("userDeletedSuccessfully")];
    forms.message_type = MessageType::Info;
    let history = required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        None,
        phase.tab.execution.as_deref(),
    );
    phase.remove();
    cookies.expire(cookies::AUTH_RESTART);
    headers.cookies(cookies);
    Ok(render(
        phase.realm,
        headers,
        forms,
        Page::Info,
        200,
        Some(history),
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// delete_credential
// ---------------------------------------------------------------------------------------------------------------

/// The `delete_credential` page's label (`DeleteCredentialAction.requiredActionChallenge`): the stored credential's
/// user label (else its type), or for an unknown id ending in `-id` (account console 1's placeholder of a federated
/// credential) the type before it. `None`: the event's `missing_credential_id` or `credential_not_found` error is
/// sent and the action is ignored (`context.ignore()`).
fn delete_credential_label(
    tab: &AuthSession,
    user: &User,
    event: &mut EventBuilder,
) -> Option<String> {
    let Some(id) = tab.note(KC_ACTION_PARAMETER) else {
        event.error("missing_credential_id");
        return None;
    };
    match user.credentials.iter().find(|c| c.id == id) {
        Some(c) => Some(
            c.user_label
                .clone()
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| c.kind.clone()),
        ),
        None => match id.strip_suffix("-id") {
            Some(kind) => Some(kind.to_owned()),
            None => {
                event
                    .detail("credential_id", Some(id))
                    .error("credential_not_found");
                None
            }
        },
    }
}

/// `CredentialTypeMetadata.isRemoveable` of the provider supporting a credential type
/// (`AuthenticatorUtil.getCredentialProviders`): `None` without one.
fn credential_type_removeable(kind: &str) -> Option<bool> {
    match kind {
        "password" => Some(false),
        "otp" | "totp" | "hotp" | "webauthn" | "webauthn-passwordless" | "recovery-authn-codes" => {
            Some(true)
        }
        _ => None,
    }
}

/// `CredentialDeleteHelper.checkIfCanBeRemoved`: `Ok(Err(message))` is the `WebApplicationException` the action
/// answers with its error page. `current_loa` is the level the authentication reached (`AcrStore.
/// getLevelOfAuthenticationFromCurrentAuthentication`); the credential type's level in the browser flow
/// (`LoAUtil.getCredentialTypesToLoAMap`, `NO_LOA` for a type the flow does not use) must not exceed it
/// (`checkAuthenticatedLoASufficientForCredentialRemove`: `ForbiddenException`).
async fn check_credential_removable(
    realm: &Realm,
    kind: &str,
    current_loa: i64,
) -> Result<Result<(), String>, String> {
    match credential_type_removeable(kind) {
        None => return Ok(Err("Credential provider not found".into())),
        Some(false) => return Ok(Err("Credential type cannot be removed".into())),
        Some(true) => {}
    }
    let flow = boxed(|| browser::browser_flow(realm)).await?;
    let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
    let requested = crate::oidc::acr::credential_types_to_loa(&flow, &configs)
        .get(kind)
        .copied()
        .unwrap_or(crate::oidc::acr::NO_LOA);
    if current_loa < requested {
        return Ok(Err(format!(
            "Insufficient level of authentication for removing credential of type '{kind}'."
        )));
    }
    Ok(Ok(()))
}

/// `CredentialDeleteHelper.removeCredential` for a local user: the stored credential removed
/// (`JpaUserCredentialStore.removeCredentialEntity`: the credentials after it move up one place), or for an unknown
/// `<type>-id` only the check (no built-in provider of a removable type disables anything). `Ok(Err(message))`: the
/// `WebApplicationException`.
async fn remove_credential(
    realm: &Realm,
    user: &User,
    id: &str,
    current_loa: i64,
) -> Result<Result<(), String>, String> {
    let Some(credential) = user.credentials.iter().find(|c| c.id == id) else {
        // A federated user's credentials (`getFederatedCredentialsStream`) carry no id of their own for the
        // built-in providers (LDAP, Kerberos: the admin listing has none), so an unknown id takes the same
        // `<type>-id` placeholder path as for a local user: `disableCredentialType` of the user storage provider
        // is a no-op for the removeable types (oracle, scenario `required_action_delete_credential_federated`).
        return match id.strip_suffix("-id") {
            Some(kind) => {
                crate::stack::debug_boxed(|| check_credential_removable(realm, kind, current_loa))
                    .await
            }
            None => Ok(Err("Credential not found".into())),
        };
    };
    if let Err(message) = crate::stack::debug_boxed(|| {
        check_credential_removable(realm, &credential.kind, current_loa)
    })
    .await?
    {
        return Ok(Err(message));
    }
    let mut writes: Vec<Write> = user
        .credentials
        .iter()
        .filter(|c| c.priority > credential.priority)
        .map(|c| Write::Update {
            table: "credential",
            key: vec![("id", json!(c.id))],
            set: vec![
                ("priority", json!(c.priority - 10)),
                ("version", json!(c.version + 1)),
            ],
        })
        .collect();
    writes.push(Write::Delete {
        table: "credential",
        key: vec![("id", json!(id))],
    });
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    Ok(Ok(()))
}

/// `DeleteCredentialAction.processAction`: a `REMOVE_CREDENTIAL` event (with the credential's type, id and label;
/// an OTP credential also the deprecated `REMOVE_TOTP`), the credential removed and the action done; a refusal is
/// the event's `delete_credential_failed` error and `error.ftl` (400) with the refusal's message.
async fn delete_credential_action(
    mut phase: Phase<'_>,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.event("REMOVE_CREDENTIAL");
    let Some(id) = phase.tab.note(KC_ACTION_PARAMETER).map(str::to_owned) else {
        return Err(
            "java.lang.IllegalArgumentException: id to load is required for loading".into(),
        );
    };
    let mut deprecated = false;
    if let Some(c) = phase.user.credentials.iter().find(|c| c.id == id) {
        event
            .detail("credential_type", Some(&c.kind))
            .detail("credential_id", Some(&c.id))
            .detail("credential_user_label", c.user_label.as_deref());
        deprecated = c.kind == "otp";
    }
    let current_loa =
        crate::oidc::acr::AcrStore::load(&phase.state, &phase.tab, crate::clock::current_time())
            .current();
    match crate::stack::debug_boxed(|| {
        remove_credential(phase.realm, &phase.user, &id, current_loa)
    })
    .await?
    {
        Ok(()) => {
            if deprecated {
                event.send_copy(|e| {
                    e.event("REMOVE_TOTP");
                    e.success();
                });
            }
            // `Status.SUCCESS`.
            event.success();
            init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
            event.event("LOGIN");
            phase.state.remove_required_action("delete_credential");
            crate::stack::debug_boxed(|| {
                remove_user_required_action(&mut phase.user, "delete_credential")
            })
            .await?;
            set_kc_action_status(&mut phase.tab, "delete_credential", "success");
            phase.tab.execution = None;
            crate::stack::debug_boxed(|| {
                next_action_after_authentication(phase, cookies, headers, event, true)
            })
            .await
        }
        Err(message) => {
            event.detail("reason", Some(&message));
            event.error("delete_credential_failed");
            if deprecated {
                event.send_copy(|e| {
                    e.event("REMOVE_TOTP");
                    e.error("delete_credential_failed");
                });
            }
            headers.cookies(cookies);
            let mut forms = crate::stack::debug_boxed(|| forms_for(&phase, false)).await?;
            forms.messages = vec![FormMessage::new(&message)];
            forms.message_type = MessageType::Error;
            forms.status = Some(400);
            // `BrowserHistoryHelper` after the form `POST`, whatever the status.
            let history = required_action_url(
                phase.request,
                phase.realm,
                &phase.tab,
                None,
                phase.tab.execution.as_deref(),
            );
            let response = error_page(
                phase.request,
                phase.realm,
                headers,
                forms,
                400,
                Some(history),
            );
            phase.save_untouched();
            Ok(response)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// idp_link
// ---------------------------------------------------------------------------------------------------------------

/// `IdpLinkAction.requiredActionChallenge`: the identity provider's display name for `link-idp-action.ftl`, or `None`
/// after a `FEDERATED_IDENTITY_LINK_ERROR` event (from a copy of the event: no alias or an unknown one,
/// `unknown_identity_provider`; neither `manage-account` nor `manage-account-links` both held by the user and in the
/// client's scope, `not_allowed`), the action ignored.
async fn idp_link_display_name(
    phase: &Phase<'_>,
    event: &mut EventBuilder,
) -> Result<Option<String>, String> {
    let alias = phase.tab.note(KC_ACTION_PARAMETER);
    let fail = |event: &mut EventBuilder, error: &str| {
        event.send_copy(|e| {
            e.event("FEDERATED_IDENTITY_LINK")
                .detail("identity_provider", alias);
            e.error(error);
        });
    };
    let Some(idp) = alias.and_then(|a| phase.realm.identity_provider(a)) else {
        fail(event, "unknown_identity_provider");
        return Ok(None);
    };
    let realm = phase.realm;
    let Some(account) = realm.clients.iter().find(|c| c.client_id == "account") else {
        return Err("java.lang.NullPointerException: the account client is missing".into());
    };
    let role = |name: &str| {
        realm
            .roles
            .values()
            .find(|r| r.client.as_deref() == Some(account.id.as_str()) && r.name == name)
            .map(|r| r.id.clone())
    };
    let user_roles = crate::realm::client_policies::expand_role_ids(
        realm,
        crate::stack::debug_boxed(|| crate::oidc::verify::user_role_ids(&phase.user)).await?,
    );
    let client = phase.client;
    let client_scope = if client.full_scope_allowed {
        Vec::new()
    } else {
        let own = realm
            .roles
            .values()
            .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
            .map(|r| r.id.clone());
        crate::realm::client_policies::expand_role_ids(
            realm,
            client.scope_mappings.iter().cloned().chain(own),
        )
    };
    let allowed = |id: Option<String>| {
        id.is_some_and(|id| {
            user_roles.contains(&id) && (client.full_scope_allowed || client_scope.contains(&id))
        })
    };
    if !allowed(role("manage-account")) && !allowed(role("manage-account-links")) {
        fail(event, "not_allowed");
        return Ok(None);
    }
    Ok(Some(
        crate::theme::login_forms::IdentityProviderView::of(idp).shown_name(),
    ))
}

/// `IdpLinkAction.processAction`. The first request (the user confirmed) redirects to the identity provider
/// (`IdentityBrokerService.performClientInitiatedAccountLogin`) with the linking notes set; the request the broker
/// makes on its own behalf after the provider answered ([`resume_idp_link`]) finds the outcome in
/// [`IDP_LINK_STATUS`].
async fn idp_link_action(
    mut phase: Phase<'_>,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let (request, realm) = (phase.request, phase.realm);
    if phase.state.note(KC_ACTION_LINKING_IDENTITY_PROVIDER) != Some("true") {
        let alias = phase
            .tab
            .note(KC_ACTION_PARAMETER)
            .unwrap_or_default()
            .to_owned();
        let note = format!("{}{}{}", phase.root.id, phase.client.client_id, alias);
        phase.state.set_note(LINKING_IDENTITY_PROVIDER, &note);
        phase
            .state
            .set_note(KC_ACTION_LINKING_IDENTITY_PROVIDER, "true");
        // `clientSessionCode.setAction(AUTHENTICATE)`.
        phase.tab.action = "AUTHENTICATE".to_owned();
        let location =
            crate::oidc::broker::client_initiated_login(request, realm, &alias, &mut phase.tab)?;
        headers.cookies(cookies);
        let response = headers.redirect_with(realm, 303, &location, request);
        phase.save();
        return Ok(response);
    }
    event.event("FEDERATED_IDENTITY_LINK");
    let status = phase.state.note(IDP_LINK_STATUS).map(str::to_owned);
    let error = phase.state.note(IDP_LINK_ERROR).map(str::to_owned);
    phase.state.remove_note(KC_ACTION_LINKING_IDENTITY_PROVIDER);
    phase.state.remove_note(IDP_LINK_STATUS);
    phase.state.remove_note(IDP_LINK_ERROR);
    let action = "idp_link".to_owned();
    match status.as_deref() {
        Some("SUCCESS") => {
            event.success();
            init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
            event.event("LOGIN");
            phase.state.remove_required_action(&action);
            crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, &action))
                .await?;
            set_kc_action_status(&mut phase.tab, &action, "success");
            phase.tab.execution = None;
            crate::stack::debug_boxed(|| {
                next_action_after_authentication(phase, cookies, headers, event, true)
            })
            .await
        }
        Some("CANCELLED") => {
            set_kc_action_status(&mut phase.tab, &action, "cancelled");
            event.send_copy(|e| e.error("rejected_by_user"));
            init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
            event.event("LOGIN");
            phase.tab.execution = None;
            crate::stack::debug_boxed(|| {
                next_action_after_authentication(phase, cookies, headers, event, true)
            })
            .await
        }
        Some("ERROR") => {
            // `errorPage`: the serialized `FormMessage` as a `400` error page, the message the event's error.
            let message: Value =
                serde_json::from_str(error.as_deref().unwrap_or("null")).map_err(|_| {
                    format!("Unexpected error when deserialization of error: {error:?}")
                })?;
            let key = message["message"].as_str().unwrap_or_default().to_owned();
            let parameters: Vec<String> = message["parameters"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|p| p.as_str().unwrap_or_default().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            event.error(&key);
            headers.cookies(cookies);
            let mut forms = boxed(|| forms_for(&phase, false)).await?;
            forms.messages = vec![FormMessage {
                field: None,
                message: key,
                parameters,
            }];
            forms.message_type = MessageType::Error;
            forms.status = Some(400);
            // `BrowserHistoryHelper` after the broker's own request, as after a form `POST`.
            let history = required_action_url(
                request,
                realm,
                &phase.tab,
                None,
                phase.tab.execution.as_deref(),
            );
            let response = error_page(request, realm, headers, forms, 400, Some(history));
            phase.save_untouched();
            Ok(response)
        }
        _ => {
            // `context.failure(INVALID_REQUEST)`.
            event.error("invalid_request");
            Err("java.lang.IllegalStateException: Not found IDP_LINK_STATUS even if redirect to IDP was already triggered".into())
        }
    }
}

/// `IdentityBrokerService.redirectAfterIDPLinking` of a linking the `idp_link` action started: the broker answers
/// what `LoginActionsService.requiredActionPOST` answers for the action, on the broker's own event.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resume_idp_link(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    mut tab: AuthSession,
    state: TabState,
    user: User,
    cookies: Cookies<'_>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    tab.action = REQUIRED_ACTIONS.to_owned();
    tab.execution = Some("idp_link".to_owned());
    tab.active_code = Some(auth_session::new_code());
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let phase = Phase {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
    };
    let q = query(request);
    crate::stack::debug_boxed(|| {
        process_phase(phase, &q, Some("idp_link"), true, cookies, headers, event)
    })
    .await
}

// ---------------------------------------------------------------------------------------------------------------
// UPDATE_EMAIL
// ---------------------------------------------------------------------------------------------------------------

/// `UserModel.EMAIL_PENDING`.
const EMAIL_PENDING: &str = "kc.email.pending";

/// `UpdateEmail.EMAIL_RESEND_COOLDOWN_KEY_PREFIX`.
const UPDATE_EMAIL_COOLDOWN_PREFIX: &str = "update-email-cooldown-";

/// `UpdateEmail.evaluateTriggers`: a pending address adds `UPDATE_EMAIL`; a user with `UPDATE_EMAIL` loses
/// `VERIFY_EMAIL`.
async fn update_email_trigger(user: &mut User) -> Result<(), String> {
    if user.first_attribute(EMAIL_PENDING).is_some() {
        if !user.required_actions.iter().any(|a| a == "UPDATE_EMAIL") {
            user.required_actions.push("UPDATE_EMAIL".into());
            store::backend()
                .execute(&[Write::Insert {
                    table: "user_required_action",
                    values: vec![
                        ("user_id", json!(user.id)),
                        ("required_action", json!("UPDATE_EMAIL")),
                    ],
                }])
                .await?;
        }
        return Ok(());
    }
    if user.required_actions.iter().any(|a| a == "UPDATE_EMAIL") {
        crate::stack::debug_boxed(|| remove_user_required_action(user, "VERIFY_EMAIL")).await?;
    }
    Ok(())
}

/// `profile.getAttributes().isReadOnly(EMAIL)` of the user's `UPDATE_EMAIL` profile.
fn update_email_read_only(realm: &Realm, user: &User) -> bool {
    up::Profile::update_email(realm, user, stored_attributes(user)).is_read_only(up::EMAIL)
}

/// `createResponse(UPDATE_EMAIL)` (`RequiredActionContextResult.form()`: a new session code, the action URI, the
/// execution): `update-email.ftl` with the `EmailBean` over `form` (the form data, `None` when unset), the
/// `updateEmailMessage` warning unless there are messages.
async fn update_email_page(
    phase: &mut Phase<'_>,
    messages: Vec<FormMessage>,
    message_type: MessageType,
    form: Option<&Params>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some("UPDATE_EMAIL".into());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.access_code = Some(code.clone());
    forms.execution = Some("UPDATE_EMAIL".into());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some("UPDATE_EMAIL"),
    ));
    if let Some(f) = form {
        for (k, v) in &f.0 {
            forms
                .form_data
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
    }
    if messages.is_empty() {
        forms.messages = vec![FormMessage::new("updateEmailMessage")];
        forms.message_type = MessageType::Warning;
    } else {
        forms.messages = messages;
        forms.message_type = message_type;
    }
    let profile =
        up::Profile::update_email(phase.realm, &phase.user, stored_attributes(&phase.user));
    forms.profile = Some(profile_view(&profile, &phase.user, form));
    // `EmailBean.getValue`: the form's email when there is a form, else the user's.
    forms.email_value = match form {
        Some(f) => f.first("email").map(str::to_owned),
        None => phase.user.email.clone(),
    };
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(phase.realm, headers, forms, Page::UpdateEmail, 200, history)
}

/// `UpdateEmail.requiredActionChallenge` (the email not read-only): a posted `email` sends the confirmation; else the
/// page, with the pending address pre-filled and `emailVerificationPending` while one is pending.
async fn update_email_challenge(
    phase: &mut Phase<'_>,
    event: &mut EventBuilder,
    headers: Headers,
    replace_history: bool,
) -> Result<Response, String> {
    // `executeAction` makes the action the session's current execution, which the page's history URL names.
    phase.tab.execution = Some("UPDATE_EMAIL".into());
    let posted =
        (!phase.request.method.eq_ignore_ascii_case("GET")).then(|| Params(form(phase.request)));
    if let Some(new_email) = posted.as_ref().and_then(|p| p.first("email")) {
        let new_email = new_email.to_owned();
        crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, "VERIFY_EMAIL"))
            .await?;
        return crate::stack::debug_boxed(|| {
            send_email_update_confirmation(
                phase,
                event,
                headers,
                false,
                &new_email,
                replace_history,
            )
        })
        .await;
    }
    if let Some(pending) = phase.user.first_attribute(EMAIL_PENDING) {
        let form = Params(vec![("email".into(), pending.clone())]);
        let message = FormMessage {
            field: None,
            message: "emailVerificationPending".into(),
            parameters: vec![pending],
        };
        return Ok(crate::stack::debug_boxed(|| {
            update_email_page(
                phase,
                vec![message],
                MessageType::Info,
                Some(&form),
                headers,
                replace_history,
            )
        })
        .await);
    }
    Ok(crate::stack::debug_boxed(|| {
        update_email_page(
            phase,
            Vec::new(),
            MessageType::Warning,
            None,
            headers,
            replace_history,
        )
    })
    .await)
}

/// `UpdateEmail.validateEmailUpdate`: the `UPDATE_EMAIL` profile of the username and the new address validated; the
/// form messages of its errors.
pub async fn validate_email_update(
    realm: &Realm,
    user: &User,
    new_email: Option<&str>,
) -> Result<Vec<FormMessage>, String> {
    let users = store::backend()
        .select("user_entity", &[("realm_id", json!(realm.id))])
        .await?;
    let lookup = up::Lookup::of_users(&users);
    let attributes = vec![
        (up::USERNAME.to_owned(), vec![Some(user.username.clone())]),
        (up::EMAIL.to_owned(), vec![new_email.map(str::to_owned)]),
    ];
    let profile = up::Profile::update_email(realm, user, attributes);
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        return Err(format!("org.keycloak.models.ModelException: {e}"));
    }
    Ok(errors.iter().map(up::form::form_message).collect())
}

/// `UpdateEmail.updateEmailNow`: `UPDATE_EMAIL` removed from the user, the event typed `UPDATE_EMAIL` with the
/// previous and updated address, the `UPDATE_EMAIL` profile updated (`EventAuditingAttributeChangeListener`) and the
/// pending address removed.
pub async fn update_email_now(
    phase: &mut Phase<'_>,
    new_email: Option<&str>,
    event: &mut EventBuilder,
) -> Result<(), String> {
    crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, "UPDATE_EMAIL"))
        .await?;
    let user = phase.user.clone();
    let attributes = vec![
        (up::USERNAME.to_owned(), vec![Some(user.username.clone())]),
        (up::EMAIL.to_owned(), vec![new_email.map(str::to_owned)]),
    ];
    let profile = up::Profile::update_email(phase.realm, &user, attributes);
    let updated = profile.get(up::EMAIL).first().cloned();
    event
        .event("UPDATE_EMAIL")
        .detail("previous_email", user.email.as_deref())
        .detail("updated_email", updated.as_deref());
    let mut writes = update_profile_writes(phase, &profile, event);
    phase.user.attributes.retain(|(n, _)| n != EMAIL_PENDING);
    writes.push(Write::Delete {
        table: "user_attribute",
        key: vec![
            ("user_id", json!(phase.user.id)),
            ("name", json!(EMAIL_PENDING)),
        ],
    });
    let writes = through_storage(&phase.user, writes);
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await
}

/// A configuration value of the realm's required action `alias` (`RequiredActionConfigModel`).
async fn required_action_config(
    realm: &Realm,
    alias: &str,
    name: &str,
) -> Result<Option<String>, String> {
    let backend = store::backend();
    let providers = backend
        .select(
            "required_action_provider",
            &[("realm_id", json!(realm.id)), ("alias", json!(alias))],
        )
        .await?;
    let Some(p) = providers.iter().last() else {
        return Ok(None);
    };
    let config = backend
        .select(
            "required_action_config",
            &[
                ("required_action_id", json!(p.str("id"))),
                ("name", json!(name)),
            ],
        )
        .await?;
    Ok(config
        .iter()
        .next()
        .and_then(|c| c.opt("value").map(str::to_owned)))
}

/// `UpdateEmail.isVerifyEmailEnabled(realm)`: `UPDATE_EMAIL` enabled and configured (`getRequiredActionConfigByAlias`
/// is null without a configuration), then [`update_email_verifies`].
async fn update_email_verify_enabled(realm: &Realm) -> Result<bool, String> {
    if !up::update_email_enabled(realm) {
        return Ok(false);
    }
    let backend = store::backend();
    let providers = backend
        .select(
            "required_action_provider",
            &[
                ("realm_id", json!(realm.id)),
                ("alias", json!("UPDATE_EMAIL")),
            ],
        )
        .await?;
    let Some(p) = providers.iter().last() else {
        return Ok(false);
    };
    let config = backend
        .select(
            "required_action_config",
            &[("required_action_id", json!(p.str("id")))],
        )
        .await?;
    if config.iter().next().is_none() {
        return Ok(false);
    }
    crate::stack::debug_boxed(|| update_email_verifies(realm)).await
}

/// `UpdateEmail.isVerifyEmailEnabled(realm, config)`: the action's `verifyEmail` (`Boolean.parseBoolean`) or the
/// realm's `verifyEmail`.
async fn update_email_verifies(realm: &Realm) -> Result<bool, String> {
    let forced =
        crate::stack::debug_boxed(|| required_action_config(realm, "UPDATE_EMAIL", "verifyEmail"))
            .await?
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Ok(forced || realm.column_bool("verify_email"))
}

/// `AuthenticatorUtil.logoutOtherSessions`: the user's regular and offline sessions other than `root_id` logged out
/// (`AuthenticationManager.backchannelLogout(.., logoutBroker = true)`: their clients' backchannel logout requests and
/// the broker logout, then the session removed), each with a `LOGOUT` event that carries `detail`
/// (`logout_triggered_by_required_action` or `_action_token`).
pub async fn logout_other_sessions(
    request: &Request,
    realm: &Realm,
    user_id: &str,
    root_id: &str,
    event: &mut EventBuilder,
    detail: (&str, &str),
) -> Result<(), String> {
    let now_ms = crate::clock::current_time_millis();
    for offline in [false, true] {
        let sessions = crate::stack::debug_boxed(|| {
            crate::oidc::session::user_sessions(&realm.id, user_id, offline)
        })
        .await?;
        for s in sessions
            .iter()
            .filter(|s| s.session.id != root_id)
            .filter(|s| crate::oidc::verify::session_alive(realm, &s.session, now_ms))
        {
            crate::stack::debug_boxed(|| {
                crate::oidc::logout::backchannel_logout_all(
                    request,
                    realm,
                    &s.session,
                    now_ms / 1000,
                )
            })
            .await?;
            store::backend()
                .execute(&crate::oidc::session::remove_user_session_writes(
                    &s.session.id,
                    offline,
                ))
                .await?;
            let id = s.session.id.clone();
            event.send_copy(|c| {
                c.detail(detail.0, Some(detail.1))
                    .event("LOGOUT")
                    .session(Some(&id))
                    .user(Some(user_id));
                c.success();
            });
        }
    }
    Ok(())
}

/// `UpdateEmail.processAction`.
async fn update_email_action(
    mut phase: Phase<'_>,
    posted: &Params,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let new_email = posted.first("email").map(str::to_owned);
    let errors = crate::stack::debug_boxed(|| {
        validate_email_update(phase.realm, &phase.user, new_email.as_deref())
    })
    .await?;
    if !errors.is_empty() {
        headers.cookies(cookies);
        let response = crate::stack::debug_boxed(|| {
            update_email_page(
                &mut phase,
                errors,
                MessageType::Error,
                Some(posted),
                headers,
                true,
            )
        })
        .await;
        phase.save();
        return Ok(response);
    }
    let logout = posted.first("logout-sessions") == Some("on");
    let unchanged_verified =
        phase.user.email.as_deref() == new_email.as_deref() && phase.user.email_verified;
    if !crate::stack::debug_boxed(|| update_email_verifies(phase.realm)).await?
        || blank(new_email.as_deref())
        || unchanged_verified
    {
        if logout {
            let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
            crate::stack::debug_boxed(|| {
                logout_other_sessions(
                    phase.request,
                    phase.realm,
                    &user_id,
                    &root_id,
                    event,
                    ("logout_triggered_by_required_action", "UPDATE_EMAIL"),
                )
            })
            .await?;
        }
        crate::stack::debug_boxed(|| update_email_now(&mut phase, new_email.as_deref(), event))
            .await?;
        // `Status.SUCCESS`.
        event.success();
        init_login_event(event, &phase.root.id, &phase.tab, Some(&phase.user));
        event.event("LOGIN");
        phase.state.remove_required_action("UPDATE_EMAIL");
        crate::stack::debug_boxed(|| remove_user_required_action(&mut phase.user, "UPDATE_EMAIL"))
            .await?;
        set_kc_action_status(&mut phase.tab, "UPDATE_EMAIL", "success");
        phase.tab.execution = None;
        return crate::stack::debug_boxed(|| {
            next_action_after_authentication(phase, cookies, headers, event, true)
        })
        .await;
    }
    headers.cookies(cookies);
    let response = crate::stack::debug_boxed(|| {
        send_email_update_confirmation(
            &mut phase,
            event,
            headers,
            logout,
            new_email.as_deref().unwrap_or_default(),
            true,
        )
    })
    .await?;
    phase.save();
    Ok(response)
}

/// `UpdateEmail.sendEmailUpdateConfirmation`: within the cooldown the page with the wait (the pending address
/// pre-filled); else the `UpdateEmailActionToken` mailed to the new address, a `SEND_VERIFY_EMAIL` event, the
/// cooldown, the pending address stored, and the info page.
async fn send_email_update_confirmation(
    phase: &mut Phase<'_>,
    event: &mut EventBuilder,
    headers: Headers,
    logout_sessions: bool,
    new_email: &str,
    replace_history: bool,
) -> Result<Response, String> {
    let cooldown_key = format!("{UPDATE_EMAIL_COOLDOWN_PREFIX}{}", phase.user.id);
    if let Some(remaining) = cooldown_remaining(&cooldown_key) {
        let form = Params(
            phase
                .user
                .first_attribute(EMAIL_PENDING)
                .map(|p| ("email".to_owned(), p))
                .into_iter()
                .collect(),
        );
        let message = FormMessage {
            field: None,
            message: "emailVerifySendCooldown".into(),
            parameters: vec![remaining.to_string()],
        };
        return Ok(crate::stack::debug_boxed(|| {
            update_email_page(
                phase,
                vec![message],
                MessageType::Error,
                Some(&form),
                headers,
                replace_history,
            )
        })
        .await);
    }
    let lifespan = user_action_lifespan(phase.realm, crate::action_token::UPDATE_EMAIL);
    let issuer = crate::oidc::verify::realm_url(phase.request, phase.realm);
    let token = crate::action_token::UpdateEmail {
        user_id: &phase.user.id,
        expiration: crate::clock::current_time() + lifespan,
        old_email: phase.user.email.as_deref(),
        new_email,
        client_id: &phase.tab.client_id,
        logout_sessions,
        redirect_uri: Some(&phase.tab.redirect_uri),
    }
    .serialize(phase.realm, &issuer)?;
    let enc = crate::theme::login_forms::encode_query;
    let link = format!(
        "{}?key={}&client_id={}&tab_id={}&client_data={}",
        crate::oidc::verify::realm_base(phase.request, phase.realm)
            .join("/login-actions/action-token"),
        enc(&token),
        enc(&phase.tab.client_id),
        enc(&phase.tab.tab_id),
        enc(&phase.tab.client_data)
    );
    event
        .event("SEND_VERIFY_EMAIL")
        .detail("email", Some(new_email));
    match crate::stack::debug_boxed(|| {
        send_update_email_mail(phase, new_email, &link, lifespan / 60)
    })
    .await?
    {
        Ok(()) => {}
        Err((message, cause)) => {
            let _ = message;
            event.error("email_send_failed");
            crate::admin::log_error_in(
                "org.keycloak.authentication.requiredactions.UpdateEmail",
                &format!("Failed to send email for email update: {cause}"),
            );
            let mut forms = crate::stack::debug_boxed(|| forms_for(phase, false)).await?;
            forms.messages = vec![FormMessage::new("emailSendErrorMessage")];
            forms.message_type = MessageType::Error;
            forms.status = Some(500);
            // The challenge goes through `BrowserHistoryHelper` like the form pages above.
            let history = replace_history.then(|| {
                required_action_url(
                    phase.request,
                    phase.realm,
                    &phase.tab,
                    None,
                    phase.tab.execution.as_deref(),
                )
            });
            return Ok(error_page(
                phase.request,
                phase.realm,
                headers,
                forms,
                500,
                history,
            ));
        }
    }
    event.success();
    crate::stack::debug_boxed(|| add_cooldown(phase.realm, "UPDATE_EMAIL", &cooldown_key)).await?;
    // `setPendingEmailVerification`: `setSingleAttribute(EMAIL_PENDING, newEmail)`.
    let user_id = phase.user.id.clone();
    phase.user.attributes.retain(|(n, _)| n != EMAIL_PENDING);
    phase
        .user
        .attributes
        .push((EMAIL_PENDING.to_owned(), new_email.to_owned()));
    store::backend()
        .execute(&[
            Write::Delete {
                table: "user_attribute",
                key: vec![("user_id", json!(user_id)), ("name", json!(EMAIL_PENDING))],
            },
            Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(&user_id, EMAIL_PENDING, new_email),
            },
        ])
        .await?;
    // `createForm(INFO)`: no `authenticationSession` bean.
    let mut forms = crate::stack::debug_boxed(|| forms_for(phase, false)).await?;
    forms.auth_session_id = None;
    forms.attributes.push((
        "messageHeader".into(),
        AttributeValue::Str("emailUpdateConfirmationSentTitle".into()),
    ));
    forms.messages = vec![FormMessage {
        field: None,
        message: "emailUpdateConfirmationSent".into(),
        parameters: vec![new_email.to_owned()],
    }];
    forms.message_type = MessageType::Info;
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    Ok(render(
        phase.realm,
        headers,
        forms,
        Page::Info,
        200,
        history,
    ))
}

/// `EmailTemplateProvider...sendEmailUpdateConfirmation(link, minutes, newEmail)`: the mail to the new address;
/// `Ok(Err((message, cause)))` for an `EmailException`.
async fn send_update_email_mail(
    phase: &Phase<'_>,
    new_email: &str,
    link: &str,
    minutes: i64,
) -> Result<Result<(), (String, String)>, String> {
    let view =
        crate::stack::debug_boxed(|| crate::email::templates::realm_view(phase.realm)).await?;
    let mut forms = LoginForms::new(RealmView::of(phase.realm));
    forms.locale_inputs =
        browser::locale_inputs(phase.request, Some(&phase.tab), Some(&phase.user));
    let locale = forms.locale();
    let templates = crate::email::templates::EmailTemplates::new(
        view,
        crate::email::templates::EmailUser::of(&phase.user),
        locale,
    );
    let rendered = match templates.email_update_confirmation(link, minutes, new_email) {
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
        crate::email::SmtpConfig::from_pairs(phase.realm.rows.smtp.iter().map(|(k, v)| (k, v)));
    let realm = crate::email::RealmContext {
        id: &phase.realm.id,
        name: &phase.realm.name,
    };
    let sent = crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &config,
            &realm,
            new_email,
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

// ---------------------------------------------------------------------------------------------------------------
// CONFIGURE_TOTP
// ---------------------------------------------------------------------------------------------------------------

/// `Constants.TOTP_SECRET_KEY`: the auth note keeping the secret the page generated, so that it shows the same one
/// again until the action succeeds.
const TOTP_SECRET_KEY: &str = "TOTP_SECRET_KEY";

/// `FreeMarkerLoginFormsProvider.getTotpUriBuilder()` (the frontend base, the request's path and its raw query) with
/// `session_code` removed and each of `replace` moved to the end with its new value (`replaceQueryParam`).
fn totp_url(request: &Request, realm: &Realm, replace: &[(&str, &str)]) -> String {
    let raw = request.target.split_once('?').map_or("", |(_, q)| q);
    let name_of = |p: &str| percent_decode(p.split_once('=').map_or(p, |(k, _)| k));
    let mut params: Vec<String> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let n = name_of(p);
            n != "session_code" && !replace.iter().any(|(r, _)| *r == n)
        })
        .map(str::to_owned)
        .collect();
    let enc = crate::theme::login_forms::encode_query;
    for (name, value) in replace {
        params.push(format!("{name}={}", enc(value)));
    }
    let base = format!(
        "{}{}",
        crate::hostname::frontend(request, Some(realm)),
        request.path()
    );
    if params.is_empty() {
        base
    } else {
        format!("{base}?{}", params.join("&"))
    }
}

/// `createResponse(CONFIGURE_TOTP)` with the `mode` attribute: `login-config-totp.ftl` with the `TotpBean` of the
/// session's secret (a new one the first time), the warning unless there are errors.
async fn config_totp_page(
    phase: &mut Phase<'_>,
    mode: Option<String>,
    errors: Vec<FormMessage>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    use super::otp_form;
    const ACTION: &str = "CONFIGURE_TOTP";
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some(ACTION.into());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.access_code = Some(code.clone());
    forms.execution = Some(ACTION.into());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some(ACTION),
    ));
    if errors.is_empty() {
        forms.messages = vec![FormMessage::new("configureTotpMessage")];
        forms.message_type = MessageType::Warning;
    } else {
        forms.messages = errors;
        forms.message_type = MessageType::Error;
    }
    if let Some(mode) = mode {
        forms
            .attributes
            .push(("mode".into(), AttributeValue::Str(mode)));
    }
    // `new TotpBean(..., authSession.getAuthNote(TOTP_SECRET_KEY))`, the secret kept in the note.
    let secret = phase
        .state
        .note(TOTP_SECRET_KEY)
        .map(str::to_owned)
        .unwrap_or_else(|| otp_form::generate_secret(20));
    phase.state.set_note(TOTP_SECRET_KEY, &secret);
    let policy = otp_form::OtpPolicy::of(phase.realm);
    let issuer = phase
        .realm
        .display_name()
        .filter(|n| !n.is_empty())
        .unwrap_or(&phase.realm.name)
        .to_owned();
    let qr = match otp_form::qr_code(&policy.key_uri(&issuer, &phase.user.username, &secret)) {
        Ok(q) => q,
        Err(e) => {
            crate::oidc::log_uncaught(&format!("java.lang.RuntimeException: {e}"));
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    let otp_credentials: Vec<String> = phase
        .user
        .credentials
        .iter()
        .filter(|c| c.kind == "otp")
        .map(|c| c.id.clone())
        .collect();
    forms.totp = Some(crate::theme::login_forms::TotpView {
        enabled: !otp_credentials.is_empty(),
        secret_encoded: otp_form::encode_secret(&secret),
        secret_qr_code: qr,
        manual_url: totp_url(
            phase.request,
            phase.realm,
            &[("mode", "manual"), ("execution", ACTION)],
        ),
        qr_url: totp_url(phase.request, phase.realm, &[("mode", "qr")]),
        secret,
        policy_type: policy.kind.clone(),
        policy_algorithm: policy.algorithm.clone(),
        policy_algorithm_key: policy.algorithm_key().to_owned(),
        policy_digits: policy.digits,
        policy_period: policy.period,
        policy_initial_counter: policy.initial_counter,
        policy_look_ahead_window: policy.look_ahead_window,
        supported_applications: policy
            .supported_applications()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        otp_credentials,
        username: phase.user.username.clone(),
    });
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(
        phase.realm,
        headers,
        forms,
        Page::LoginConfigTotp,
        200,
        history,
    )
}

/// `UpdateTotp.processAction`: `Ok` once the OTP credential is stored (the deprecated `UPDATE_TOTP` event sent; the
/// caller sends `UPDATE_CREDENTIAL`), else the posted `mode` and the page's errors.
#[allow(clippy::type_complexity)]
async fn update_totp_action(
    phase: &mut Phase<'_>,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Result<(), (Option<String>, Vec<FormMessage>)>, String> {
    use super::otp_form;
    event
        .event("UPDATE_CREDENTIAL")
        .detail("credential_type", Some("otp"));
    let code = posted.first("totp");
    let secret = posted.first("totpSecret");
    let mode = posted.first("mode").map(str::to_owned);
    let label = posted.first("userLabel");
    let policy = otp_form::OtpPolicy::of(phase.realm);
    let fail = |field: &str, message: &str| {
        Ok(Err((
            mode.clone(),
            vec![field_message(field, message, &[])],
        )))
    };
    let Some(code) = code.filter(|c| !blank(Some(c))) else {
        return fail("totp", "missingTotpMessage");
    };
    // `OTPCredentialModel.createFromPolicy` of a missing secret fails on its use.
    let Some(secret) = secret else {
        return Err("java.lang.NullPointerException: totpSecret".into());
    };
    if !otp_form::valid_otp(&policy, secret, code)? {
        return fail("totp", "invalidTotpMessage");
    }
    let has_otp = phase.user.credentials.iter().any(|c| c.kind == "otp");
    if has_otp && blank(label) {
        return fail("userLabel", "missingTotpDeviceNameMessage");
    }
    if posted.first("logout-sessions") == Some("on") {
        let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
        crate::stack::debug_boxed(|| {
            logout_other_sessions(
                phase.request,
                phase.realm,
                &user_id,
                &root_id,
                event,
                ("logout_triggered_by_required_action", "CONFIGURE_TOTP"),
            )
        })
        .await?;
    }
    // `CredentialHelper.createOTPCredential`: the stored credential (`ModelDuplicateException` on a label another
    // OTP credential has), then `isValid` of the code against it, which uses the code up.
    if otp_form::duplicate_label(&phase.user, label) {
        return fail("userLabel", "Device already exists with the same name");
    }
    let (id, write) = otp_form::credential_insert(&policy, &phase.user, secret, label);
    store::backend()
        .execute(&through_storage(&phase.user, vec![write]))
        .await?;
    if let Some(stored) = crate::stack::debug_boxed(|| crate::users::by_id(&phase.user.id)).await? {
        phase.user.credentials = stored.credentials;
    }
    if !crate::stack::debug_boxed(|| otp_form::is_valid(phase.realm, &phase.user, &id, code))
        .await?
    {
        return fail("totp", "invalidTotpMessage");
    }
    // `add-recovery-codes`: `CONFIGURE_RECOVERY_AUTHN_CODES` added to the user when the recovery-codes form is in a
    // flow, the action is enabled and the user has neither the action nor recovery codes.
    let add = crate::stack::debug_boxed(|| {
        required_action_config(phase.realm, "CONFIGURE_TOTP", "add-recovery-codes")
    })
    .await?;
    if add.is_some_and(|v| v.eq_ignore_ascii_case("true"))
        && crate::stack::debug_boxed(|| {
            super::recovery_codes::enabled_in_authentication_flow(phase.realm)
        })
        .await?
    {
        const RECOVERY: &str = "CONFIGURE_RECOVERY_AUTHN_CODES";
        let Some(provider) = phase
            .realm
            .required_actions
            .iter()
            .find(|p| p.alias == RECOVERY)
        else {
            return Err("java.lang.NullPointerException: getRequiredActionProviderByAlias".into());
        };
        if provider.enabled
            && !phase.user.required_actions.iter().any(|a| a == RECOVERY)
            && !phase
                .user
                .credentials
                .iter()
                .any(|c| c.kind == super::recovery_codes::TYPE)
        {
            phase.user.required_actions.push(RECOVERY.into());
            store::backend()
                .execute(&[Write::Insert {
                    table: "user_required_action",
                    values: vec![
                        ("user_id", json!(phase.user.id)),
                        ("required_action", json!(RECOVERY)),
                    ],
                }])
                .await?;
        }
    }
    phase.state.remove_note(TOTP_SECRET_KEY);
    // `deprecatedEvent.success()`: the `UPDATE_TOTP` clone, before the engine's `UPDATE_CREDENTIAL`.
    event.send_copy(|deprecated| {
        deprecated.event("UPDATE_TOTP");
        deprecated.success();
    });
    Ok(Ok(()))
}

/// `RecoveryAuthnCodesAction.requiredActionChallenge`: `login-recovery-authn-code-config.ftl` with new codes
/// (`RecoveryAuthnCodesBean`), which the session's notes keep for the check of the post.
async fn recovery_codes_page(
    phase: &mut Phase<'_>,
    headers: Headers,
    replace_history: bool,
) -> Response {
    use super::recovery_codes;
    const ACTION: &str = "CONFIGURE_RECOVERY_AUTHN_CODES";
    let code = phase
        .tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    phase.tab.active_code = Some(code.clone());
    phase.tab.execution = Some(ACTION.into());
    let mut forms = match crate::stack::debug_boxed(|| forms_for(phase, false)).await {
        Ok(f) => f,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(phase.realm, "unknown_error");
        }
    };
    forms.access_code = Some(code.clone());
    forms.execution = Some(ACTION.into());
    forms.action_uri = Some(required_action_url(
        phase.request,
        phase.realm,
        &phase.tab,
        Some(&code),
        Some(ACTION),
    ));
    forms.messages = vec![FormMessage::new("configureBackupCodesMessage")];
    forms.message_type = MessageType::Warning;
    let codes = recovery_codes::generate_raw_codes();
    let at = crate::clock::current_time_millis();
    phase
        .state
        .set_note(recovery_codes::GENERATED_CODES_NOTE, &codes.join(","));
    phase
        .state
        .set_note(recovery_codes::GENERATED_AT_NOTE, &at.to_string());
    forms.recovery_codes = Some((codes, at));
    let history = replace_history.then(|| {
        required_action_url(
            phase.request,
            phase.realm,
            &phase.tab,
            None,
            phase.tab.execution.as_deref(),
        )
    });
    render(
        phase.realm,
        headers,
        forms,
        Page::LoginRecoveryAuthnCodesConfig,
        200,
        history,
    )
}

/// `RecoveryAuthnCodesAction.processAction`: `false` when the posted codes or time are not the ones the page showed
/// (the caller shows new ones); else the credential stored (the caller sends `UPDATE_CREDENTIAL`).
async fn recovery_codes_action(
    phase: &mut Phase<'_>,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<bool, String> {
    use super::recovery_codes;
    event
        .event("UPDATE_CREDENTIAL")
        .detail("credential_type", Some(recovery_codes::TYPE));
    // `generatedAtTimeString.equals(...)` / `generatedCodesString.equals(...)` of a missing field.
    let (Some(codes), Some(at)) = (
        posted.first("generatedRecoveryAuthnCodes"),
        posted.first("generatedAt"),
    ) else {
        return Err("java.lang.NullPointerException: generatedAt".into());
    };
    if phase.state.note(recovery_codes::GENERATED_AT_NOTE) != Some(at)
        || phase.state.note(recovery_codes::GENERATED_CODES_NOTE) != Some(codes)
    {
        return Ok(false);
    }
    phase.state.remove_note(recovery_codes::GENERATED_AT_NOTE);
    phase
        .state
        .remove_note(recovery_codes::GENERATED_CODES_NOTE);
    let codes: Vec<String> = codes.split(',').map(str::to_owned).collect();
    // `Long.valueOf(generatedAtTimeString)`.
    let at: i64 = at
        .parse()
        .map_err(|_| format!("java.lang.NumberFormatException: For input string: \"{at}\""))?;
    let label = posted.first("userLabel");
    if posted.first("logout-sessions") == Some("on") {
        let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
        crate::stack::debug_boxed(|| {
            logout_other_sessions(
                phase.request,
                phase.realm,
                &user_id,
                &root_id,
                event,
                (
                    "logout_triggered_by_required_action",
                    "CONFIGURE_RECOVERY_AUTHN_CODES",
                ),
            )
        })
        .await?;
    }
    let writes = through_storage(
        &phase.user,
        recovery_codes::credential_writes(&phase.user, &codes, at, label),
    );
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    if let Some(stored) = crate::stack::debug_boxed(|| crate::users::by_id(&phase.user.id)).await? {
        phase.user.credentials = stored.credentials;
    }
    Ok(true)
}
