//! Self-registration: the realm's registration flow as `AuthorizationEndpoint.buildRegister` starts it
//! ([`start`], from `registrations`) and `LoginActionsService.registerPage` / `processRegister` continue it
//! (`GET|POST /realms/{realm}/login-actions/registration`, [`handle`]).
//!
//! The flow is the `registration-page-form` form execution (`FormAuthenticationFlow`) with its form actions: the
//! form (`RegistrationPage.render`, `register.ftl` with the `REGISTRATION` user profile), and on a `POST` every enabled
//! action's `validate` (`registration-user-creation`: the profile and an organization invitation;
//! `registration-password-action`: the password, its confirmation and the realm's policy;
//! `registration-recaptcha-action`; `registration-recaptcha-enterprise`; `registration-terms-and-conditions`), one
//! message per field, then every action's
//! `success` (the user with the realm's default required actions, its password, the organization membership) and
//! `authenticationComplete` (`login_actions::authenticated`: required actions, the locale, consent, the end of the
//! login). An enabled execution of a form action no factory serves (a custom provider) fails the request
//! as upstream's `factory.create` does on the missing factory.
//!
//! Keycloak keeps a few auth notes on the authentication session (`CURRENT_FLOW_PATH`, `forwardedErrorMessage`,
//! the invitation's organization); this port keeps them beside the tab, here.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};

use super::action_token::{self, Invitation};
use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{self, Headers, NO_BACK_BUTTON};
use super::cookies::Cookies;
use super::event::{EventBuilder, details};
use super::identity;
use crate::http1::{Request, Response};
use crate::json::Json;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::theme::login_forms::{
    AttributeValue, FormMessage, LoginForms, MessageType, Page, ProfileAttributeView,
    ProfileGroupView, ProfileView, RealmView,
};
use crate::theme::messages::locale::LocaleInputs;
use crate::user_profile::{self as up, Lookup, Profile, ValidationError};

/// `LoginActionsService.REGISTRATION_PATH`.
const PATH: &str = "registration";
/// `RegistrationPage.FIELD_PASSWORD`, `FIELD_PASSWORD_CONFIRM`, `FIELD_RECAPTCHA_RESPONSE`.
const PASSWORD: &str = "password";
const PASSWORD_CONFIRM: &str = "password-confirm";
const RECAPTCHA_RESPONSE: &str = "g-recaptcha-response";
/// `Details.REGISTER_METHOD`, `FIRST_NAME`, `LAST_NAME`, `EMAIL`, `ORG_ID`.
const REGISTER_METHOD: &str = "register_method";
const FIRST_NAME: &str = "first_name";
const LAST_NAME: &str = "last_name";
const EMAIL: &str = "email";
const ORG_ID: &str = "org_id";
/// `Details.EXISTING_USER`, `AUTHENTICATION_ERROR_DETAIL`.
const EXISTING_USER: &str = "previous_user";
const AUTHENTICATION_ERROR_DETAIL: &str = "authentication_error_detail";

// ---------------------------------------------------------------------------------------------------------------
// Auth notes
// ---------------------------------------------------------------------------------------------------------------

/// The auth notes of a tab this flow reads.
#[derive(Clone, Debug, Default)]
struct Notes {
    /// `CURRENT_FLOW_PATH`: the flow the tab's current form belongs to (`authenticate` when unset).
    flow_path: Option<&'static str>,
    /// `LoginActionsService.FORWARDED_ERROR_MESSAGE_NOTE`.
    forwarded_error: Option<String>,
    /// `OrganizationModel.ORGANIZATION_ATTRIBUTE`.
    organization: Option<String>,
    /// The form execution once it challenged (`setExecutionStatus(form, CHALLENGED)`): a refresh of its URL is
    /// allowed after another flow took the tab (`SessionCodeChecks.initialVerify`).
    challenged: Option<String>,
}

fn all_notes() -> &'static Mutex<HashMap<String, Notes>> {
    static NOTES: OnceLock<Mutex<HashMap<String, Notes>>> = OnceLock::new();
    NOTES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn notes_key(root_id: &str, tab_id: &str) -> String {
    format!("{root_id}.{tab_id}")
}

fn notes(root_id: &str, tab_id: &str) -> Notes {
    all_notes()
        .lock()
        .expect("registration notes")
        .get(&notes_key(root_id, tab_id))
        .cloned()
        .unwrap_or_default()
}

fn save_notes(root_id: &str, tab_id: &str, notes: Notes) {
    all_notes()
        .lock()
        .expect("registration notes")
        .insert(notes_key(root_id, tab_id), notes);
}

fn drop_notes(root_id: &str, tab_id: &str) {
    all_notes()
        .lock()
        .expect("registration notes")
        .remove(&notes_key(root_id, tab_id));
}

// ---------------------------------------------------------------------------------------------------------------
// The registration flow
// ---------------------------------------------------------------------------------------------------------------

/// `RegistrationRecaptcha.PROVIDER_ID`, `RegistrationRecaptchaEnterprise.PROVIDER_ID`,
/// `RegistrationTermsAndConditions.PROVIDER_ID`.
const RECAPTCHA: &str = "registration-recaptcha-action";
const RECAPTCHA_ENTERPRISE: &str = "registration-recaptcha-enterprise";
const TERMS: &str = "registration-terms-and-conditions";
/// `UserModel.RequiredAction.TERMS_AND_CONDITIONS`, `TermsAndConditions.USER_ATTRIBUTE`.
const TERMS_REQUIRED_ACTION: &str = "TERMS_AND_CONDITIONS";
const TERMS_ATTRIBUTE: &str = "terms_and_conditions";
/// `RegistrationTermsAndConditions.FIELD`.
const TERMS_ACCEPTED: &str = "termsAccepted";

/// The realm's registration flow (`RealmModel.getRegistrationFlow`): the form execution and its enabled actions in
/// priority order.
struct Flow {
    form: String,
    actions: Vec<String>,
    /// The reCAPTCHA actions' configurations (`getAuthenticatorConfig().getConfig()`) by provider id; an action
    /// without one is absent.
    configs: HashMap<String, HashMap<String, String>>,
    /// The enabled executions after the form in the top-level flow that run once the user exists:
    /// the testsuite JAR's push-button authenticator, which challenges with its own page.
    after: Vec<String>,
}

impl Flow {
    fn has(&self, authenticator: &str) -> bool {
        self.actions.iter().any(|a| a == authenticator)
    }

    /// `FormAuthenticationFlow` (`renderForm`, `processAction`) takes each enabled action's factory and calls
    /// `factory.create(session)`: an action no factory serves (a custom provider whose JAR the server lacks) throws
    /// there, a 500 after the authentication session exists.
    fn missing_factory(&self) -> Result<(), String> {
        match self.actions.iter().find(|a| !FORM_ACTIONS.contains(&a.as_str())) {
            Some(_) => Err("java.lang.NullPointerException: Cannot invoke \"org.keycloak.authentication.FormActionFactory.create(org.keycloak.models.KeycloakSession)\" because \"factory\" is null".into()),
            None => Ok(()),
        }
    }
}

/// The form-action factories keyclaw serves (`FormActionFactory` providers of 26.5.3).
const FORM_ACTIONS: [&str; 5] = [
    "registration-user-creation",
    "registration-password-action",
    RECAPTCHA,
    RECAPTCHA_ENTERPRISE,
    TERMS,
];

fn row_int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

fn row_bool(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "t" | "1")))
}

/// `AuthenticationExecutionModel.Requirement.DISABLED`.
const DISABLED: i64 = 3;

/// One stored execution as the flow reads it.
struct Exec {
    id: String,
    authenticator: Option<String>,
    requirement: i64,
    sub_flow: Option<String>,
    config: Option<String>,
}

async fn executions(flow_id: &str) -> Result<Vec<Exec>, String> {
    let rows = store::backend()
        .select("authentication_execution", &[("flow_id", json!(flow_id))])
        .await?;
    let mut out: Vec<(i64, Exec)> = rows
        .iter()
        .map(|e| {
            (
                row_int(e.value("priority")),
                Exec {
                    id: e.str("id").to_owned(),
                    authenticator: e.opt("authenticator").map(str::to_owned),
                    requirement: row_int(e.value("requirement")),
                    sub_flow: e
                        .opt("auth_flow_id")
                        .filter(|_| row_bool(e.value("authenticator_flow")))
                        .map(str::to_owned),
                    config: e
                        .opt("auth_config")
                        .filter(|c| !c.is_empty())
                        .map(str::to_owned),
                },
            )
        })
        .collect();
    out.sort_by(|(pa, a), (pb, b)| pa.cmp(pb).then_with(|| a.id.cmp(&b.id)));
    Ok(out.into_iter().map(|(_, e)| e).collect())
}

/// `AuthenticationExecutionModel.Requirement.REQUIRED` / `CONDITIONAL`.
const REQUIRED: i64 = 0;
const CONDITIONAL: i64 = 1;

/// The indexes of the executions `DefaultAuthenticationFlow.processFlow` runs in a flow, in order: the REQUIRED and
/// CONDITIONAL ones when there are any (the ALTERNATIVE ones are then ignored), else the ALTERNATIVE ones; DISABLED
/// never.
fn processed(execs: &[Exec]) -> Vec<usize> {
    let required = execs
        .iter()
        .any(|e| matches!(e.requirement, REQUIRED | CONDITIONAL));
    (0..execs.len())
        .filter(|&i| match execs[i].requirement {
            REQUIRED | CONDITIONAL => true,
            DISABLED => false,
            _ => !required,
        })
        .collect()
}

/// The `registration-page-form` execution the registration flow reaches, with the executions of the flow it sits in.
///
/// The form may sit in sub-flows (RegisterTest's KEYCLOAK-14161 flow: `auth-cookie` ALTERNATIVE | `Sub Flow`
/// ALTERNATIVE > `Sub sub Form Flow` form-flow REQUIRED): the walk goes depth first through the executions
/// `DefaultAuthenticationFlow` processes. The other authenticators on the way are not run here: without a user
/// (no SSO cookie) the cookie alternative is only attempted, and the walk goes on to the next one.
fn find_form(
    flow_id: String,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<(usize, Vec<Exec>)>, String>> + Send>,
> {
    Box::pin(async move {
        let execs = crate::stack::debug_boxed(|| executions(&flow_id)).await?;
        for i in processed(&execs) {
            if execs[i].authenticator.as_deref() == Some("registration-page-form") {
                return Ok(Some((i, execs)));
            }
            if let Some(sub) = execs[i].sub_flow.clone()
                && let Some(hit) = crate::stack::debug_boxed(|| find_form(sub)).await?
            {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    })
}

async fn registration_flow(realm: &Realm) -> Result<Flow, String> {
    let flow_id = realm
        .column_str("registration_flow")
        .ok_or("the realm has no registration flow")?
        .to_owned();
    let (index, top) = crate::stack::debug_boxed(|| find_form(flow_id))
        .await?
        .ok_or("the realm's registration flow has no enabled registration-page-form")?;
    let form = &top[index];
    let mut actions = Vec::new();
    let mut configs = HashMap::new();
    if let Some(sub) = &form.sub_flow {
        for e in crate::stack::debug_boxed(|| executions(sub)).await? {
            if e.requirement == DISABLED {
                continue;
            }
            let authenticator = e.authenticator.unwrap_or_default();
            if matches!(authenticator.as_str(), RECAPTCHA | RECAPTCHA_ENTERPRISE)
                && let Some(id) = &e.config
            {
                let mut config = HashMap::new();
                for entry in store::backend()
                    .select(
                        "authenticator_config_entry",
                        &[("authenticator_id", json!(id))],
                    )
                    .await?
                    .iter()
                {
                    config.insert(
                        entry.str("name").to_owned(),
                        entry.opt("value").unwrap_or_default().to_owned(),
                    );
                }
                configs.insert(authenticator.clone(), config);
            }
            actions.push(authenticator);
        }
    }
    let after = top
        .iter()
        .skip_while(|e| e.id != form.id)
        .skip(1)
        .filter(|e| e.requirement != DISABLED && e.sub_flow.is_none())
        .filter(|e| crate::providers::testsuite::is_push_button(e.authenticator.as_deref()))
        .map(|e| e.id.clone())
        .collect();
    Ok(Flow {
        form: form.id.clone(),
        actions,
        configs,
        after,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------------------------------------------

/// The request's query parameters.
fn query(request: &Request) -> super::Params {
    let q = request.target.split_once('?').map_or("", |(_, q)| q);
    super::Params(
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

/// `FormAuthenticationFlow.getActionUrl`: the form's post target, with the request's `token`.
fn action_url(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    code: Option<&str>,
    execution: &str,
    token: Option<&str>,
) -> String {
    let enc = crate::theme::login_forms::encode_query;
    let mut params = Vec::new();
    if let Some(code) = code {
        params.push(format!("session_code={}", enc(code)));
    }
    params.push(format!("execution={}", enc(execution)));
    params.push(format!("client_id={}", enc(&tab.client_id)));
    params.push(format!("tab_id={}", enc(&tab.tab_id)));
    params.push(format!("client_data={}", enc(&tab.client_data)));
    if let Some(t) = token {
        params.push(format!("token={}", enc(t)));
    }
    if let Some(id) = super::browser::signed_auth_session_param(request, realm, &tab.tab_id) {
        params.push(format!("auth_session_id={}", enc(&id)));
    }
    format!(
        "{}?{}",
        super::verify::realm_base(request, realm).join("/login-actions/registration"),
        params.join("&")
    )
}

/// The decoded form data (`MultivaluedMap`): names in first-seen order with all their values.
#[derive(Clone, Debug, Default)]
struct FormData(Vec<(String, Vec<Option<String>>)>);

impl FormData {
    fn of(pairs: &[(String, String)]) -> FormData {
        let mut out: Vec<(String, Vec<Option<String>>)> = Vec::new();
        for (k, v) in pairs {
            match out.iter_mut().find(|(n, _)| n == k) {
                Some((_, values)) => values.push(Some(v.clone())),
                None => out.push((k.clone(), vec![Some(v.clone())])),
            }
        }
        FormData(out)
    }

    fn first(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.first())
            .and_then(|v| v.as_deref())
    }

    fn get(&self, name: &str) -> Vec<Option<String>> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn remove(&mut self, name: &str) {
        self.0.retain(|(n, _)| n != name);
    }

    /// `putSingle`.
    fn put(&mut self, name: &str, value: Option<String>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, v)) => *v = vec![value],
            None => self.0.push((name.to_owned(), vec![value])),
        }
    }
}

/// What the form shows beside the session.
#[derive(Default)]
struct FormState {
    form_data: Option<FormData>,
    errors: Vec<FormMessage>,
    /// `BrowserHistoryHelper`: the page answers an action, so the history entry is replaced.
    replace_history: bool,
}

/// `AbstractUserProfileBean`'s attributes of the `REGISTRATION` profile: readable, writable, managed, sorted by
/// group and `guiOrder`; their values from the form data.
fn profile_view(realm: &Realm, scopes: Vec<String>, form: Option<&FormData>) -> ProfileView {
    let profile = Profile::registration(realm, Vec::new()).with_requested_scopes(scopes);
    ProfileView {
        attributes: up::form::attribute_views(&profile, false, |name| {
            form.map(|f| f.get(name)).unwrap_or_default()
        }),
        form_data: form
            .map(|f| {
                f.0.iter()
                    .map(|(k, v)| (k.clone(), v.first().cloned().flatten()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// `FormAuthenticationFlow.renderForm` with `RegistrationPage.render`: the tab's code (`getOrGenerateCode`), the
/// actions' `buildPage` (`passwordRequired`), the invitation's title and email, and `register.ftl`.
#[allow(clippy::too_many_arguments)]
fn form_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &mut AuthSession,
    flow: &Flow,
    invitation: Option<&Invitation>,
    state: FormState,
    headers: Headers,
) -> Result<Response, String> {
    tab.execution = Some(flow.form.clone());
    let code = tab
        .active_code
        .get_or_insert_with(auth_session::new_code)
        .clone();
    let token = query(request).first("token").map(str::to_owned);
    let mut forms = LoginForms::new(RealmView::of(realm));
    forms.locale_inputs = browser::locale_inputs(request, Some(tab), None);
    forms.request_path = Some(request.path().to_owned());
    forms.action_token = token.clone();
    forms.client = Some(browser::client_view_for(request, realm, client));
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    forms.access_code = Some(code.clone());
    forms.execution = Some(flow.form.clone());
    forms.action_uri = Some(action_url(
        request,
        realm,
        tab,
        Some(&code),
        &flow.form,
        token.as_deref(),
    ));
    forms.auth_session_id = Some(root_id.to_owned());
    forms.identity_providers = browser::login_providers(realm);
    // `setErrors(errors)`, then every enabled action's `buildPage` (`form.addError` appends).
    let mut messages = state.errors;
    flow.missing_factory()?;
    for action in &flow.actions {
        match action.as_str() {
            "registration-password-action" => forms
                .attributes
                .push(("passwordRequired".into(), AttributeValue::Bool(true))),
            // `AbstractRegistrationRecaptcha.buildPage`.
            RECAPTCHA | RECAPTCHA_ENTERPRISE => {
                let Some(config) = flow.configs.get(action) else {
                    return Err("java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.AuthenticatorConfigModel.getConfig()\" because the return value of \"org.keycloak.authentication.FormContext.getAuthenticatorConfig()\" is null".into());
                };
                let enterprise = action == RECAPTCHA_ENTERPRISE;
                let valid = if enterprise {
                    enterprise_config_valid(config)
                } else {
                    let set = |k: &str| config.get(k).filter(|v| !v.is_empty());
                    set("site.key").is_some()
                        && (set("secret.key").is_some() || set("secret").is_some())
                };
                if !valid {
                    messages.push(FormMessage::new("recaptchaNotConfigured"));
                    continue;
                }
                let tag = forms.locale().to_language_tag();
                let action_name = config
                    .get("action")
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "register".into());
                forms
                    .attributes
                    .push(("recaptchaRequired".into(), AttributeValue::Bool(true)));
                forms.attributes.push((
                    "recaptchaSiteKey".into(),
                    AttributeValue::Str(config["site.key"].clone()),
                ));
                forms
                    .attributes
                    .push(("recaptchaAction".into(), AttributeValue::Str(action_name)));
                forms.attributes.push((
                    "recaptchaVisible".into(),
                    AttributeValue::Bool(!java_boolean(config, "recaptcha.v3")),
                ));
                let domain = recaptcha_domain(config);
                let script = if enterprise {
                    format!("https://www.{domain}/recaptcha/enterprise.js?hl={tag}")
                } else {
                    format!("https://www.{domain}/recaptcha/api.js?hl={tag}")
                };
                forms
                    .attributes
                    .push(("scripts".into(), AttributeValue::List(vec![script])));
            }
            // `RegistrationTermsAndConditions.buildPage`.
            TERMS => forms
                .attributes
                .push(("termsAcceptanceRequired".into(), AttributeValue::Bool(true))),
            _ => {}
        }
    }
    let mut form_data = state.form_data;
    if let Some(inv) = invitation {
        forms.attributes.push((
            "messageHeader".into(),
            AttributeValue::Str("organization.member.register.title".into()),
        ));
        forms.attributes.push((
            "kc.org.name".into(),
            AttributeValue::Str(inv.org_name.clone()),
        ));
        if let Some(e) = &inv.email {
            forms
                .attributes
                .push((EMAIL.into(), AttributeValue::Str(e.clone())));
        }
    }
    // `createRegistration`: the login hint as the username (or email), and the invitation's email.
    if let Some(hint) = tab.note("login_hint").filter(|h| !h.is_empty()) {
        let data = form_data.get_or_insert_with(FormData::default);
        let field = if realm.column_bool("reg_email_as_username") {
            EMAIL
        } else {
            "username"
        };
        if data.first(field).is_none_or(|v| v.trim().is_empty()) {
            data.put(field, Some(hint.to_owned()));
        }
    }
    if let Some(inv) = invitation {
        let data = form_data.get_or_insert_with(FormData::default);
        if data.first(EMAIL).is_none_or(|v| v.trim().is_empty()) {
            data.put(EMAIL, inv.email.clone());
        }
    }
    if let Some(data) = &form_data {
        let mut legacy = BTreeMap::new();
        for (k, v) in &data.0 {
            if let Some(Some(first)) = v.first() {
                legacy.entry(k.clone()).or_insert_with(|| first.clone());
            }
        }
        forms.form_data = legacy;
    }
    let scopes = up::form::requested_scope_names(realm, client, tab.note("scope"));
    forms.profile = Some(profile_view(realm, scopes, form_data.as_ref()));
    if !messages.is_empty() {
        forms.messages = messages;
        forms.message_type = MessageType::Error;
    }
    let locale = forms.locale();
    Ok(match forms.render(Page::Register) {
        Ok(mut html) => {
            if state.replace_history {
                let url = action_url(request, realm, tab, None, &flow.form, None);
                html = with_history_replace(&html, &url);
            }
            headers.page(realm, 200, &locale.to_language_tag(), html)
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
                    Page::Register.template(),
                    e.class,
                    e.message
                ),
            });
            crate::theme::resources::server_error(realm, "Failed to process template")
        }
    })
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

fn save_tab(root: &mut RootSession, tab: AuthSession) {
    put_tab(root, tab);
    auth_session::store(root.clone());
}

/// [`save_tab`] where upstream leaves the root session's timestamp alone (a used-up code, the page-expired page, an
/// error page before the flow runs).
fn save_tab_untouched(root: &mut RootSession, tab: AuthSession) {
    put_tab(root, tab);
    auth_session::store_untouched(root.clone());
}

fn put_tab(root: &mut RootSession, tab: AuthSession) {
    match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        Some(t) => *t = tab,
        None => root.tabs.push(tab),
    }
}

/// `RegistrationPage.render` with an invitation `token` in the request: the organization must still exist and be
/// enabled, else the error page.
async fn invitation_for_page(
    request: &Request,
    realm: &Realm,
) -> Result<Result<Option<Invitation>, ()>, String> {
    let q = query(request);
    let Ok(parsed) = action_token::parse_invitation(q.first("token")) else {
        return Ok(Err(()));
    };
    let Some(parsed) = parsed else {
        return Ok(Ok(None));
    };
    let (invitation, _) =
        crate::stack::debug_boxed(|| action_token::invitation_of(realm, &parsed)).await?;
    Ok(match invitation {
        Some(i) if i.org_enabled => Ok(Some(i)),
        _ => Err(()),
    })
}

/// `processRegistration(false, ...)`: the flow's form, or `RegistrationPage.render`'s error page.
#[allow(clippy::too_many_arguments)]
async fn show_form(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &mut RootSession,
    mut tab: AuthSession,
    flow: &Flow,
    mut state: FormState,
    headers: Headers,
) -> Result<Response, String> {
    let mut n = notes(&root.id, &tab.tab_id);
    n.flow_path = Some(PATH);
    n.challenged = Some(flow.form.clone());
    // `processFlow`: the forwarded error message of the previous request, once.
    if let Some(e) = n.forwarded_error.take() {
        state.errors = vec![FormMessage::new(&e)];
    }
    save_notes(&root.id, &tab.tab_id, n);
    sync_flow_path(&root.id, &tab.tab_id);
    let invitation = match crate::stack::debug_boxed(|| invitation_for_page(request, realm)).await?
    {
        Ok(i) => i,
        Err(()) => {
            save_tab(root, tab);
            return Ok(expired_action_page(request, realm, client, headers));
        }
    };
    let response = form_page(
        request,
        realm,
        client,
        &root.id,
        &mut tab,
        flow,
        invitation.as_ref(),
        state,
        headers,
    );
    save_tab(root, tab);
    response
}

/// `AuthenticationFlowURLHelper.showPageExpired`: `login-page-expired.ftl` whose links go to the registration flow
/// (the `CURRENT_FLOW_PATH` note mirrored into the tab's state).
async fn page_expired(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &mut RootSession,
    tab: AuthSession,
    headers: Headers,
) -> Response {
    sync_flow_path(&root.id, &tab.tab_id);
    let r = crate::stack::debug_boxed(|| {
        super::login_actions::session_checks::page_expired(
            request, realm, client, &root.id, &tab, headers, false,
        )
    })
    .await;
    save_tab_untouched(root, tab);
    r
}

/// This flow's `CURRENT_FLOW_PATH` note, kept beside the tab here, mirrored into the tab's state where the shared
/// login-actions pages (`showPageExpired`, `restart`) read it.
fn sync_flow_path(root_id: &str, tab_id: &str) {
    use super::login_actions::{required_actions, session_checks::CURRENT_FLOW_PATH};
    if notes(root_id, tab_id).flow_path == Some(PATH) {
        let mut state = required_actions::state(root_id, tab_id);
        if state.note(CURRENT_FLOW_PATH) != Some(PATH) {
            state.set_note(CURRENT_FLOW_PATH, PATH);
            required_actions::put_state(root_id, tab_id, state);
        }
    }
}

/// `RegistrationUserCreation.checkNotOtherUserAuthenticating`: the username of the tab's authenticated user
/// (`context.getUser()`; the reset credentials flow sets it), after a back navigation into this flow.
async fn other_user_authenticating(
    realm: &Realm,
    root_id: &str,
    tab_id: &str,
) -> Result<Option<String>, String> {
    let state = super::login_actions::required_actions::state(root_id, tab_id);
    Ok(match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id))
            .await?
            .map(|u| u.username),
        None => None,
    })
}

/// `form.setError(Messages.EXPIRED_ACTION).createErrorPage(BAD_REQUEST)`.
fn expired_action_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    headers: Headers,
) -> Response {
    let mut r = crate::theme::resources::error_page_with(
        realm,
        request,
        Some(client),
        400,
        "expiredActionMessage",
        &[],
    );
    for (i, (k, v)) in headers.0.into_iter().enumerate() {
        r.headers.insert(i, (k, v));
    }
    r
}

/// `PassThroughRegistration.PROVIDER_ID`, `username` and `email` (the test providers' registration authenticator).
const PASS_THROUGH: &str = "testsuite-dummy-registration";
const PASS_THROUGH_USERNAME: &str = "new-user@localhost";
const PASS_THROUGH_EMAIL: &str = "new-user@localhost";

/// The enabled `testsuite-dummy-registration` execution of the registration flow's top level, when there is one and
/// the test providers' JAR that declares it is deployed: `AuthenticationProcessor` runs it with no page.
async fn pass_through_execution(realm: &Realm) -> Result<Option<String>, String> {
    // No check that the test providers' JAR is deployed: `providers` is a crate above this module's.
    let Some(flow_id) = realm.column_str("registration_flow") else {
        return Ok(None);
    };
    let execs = crate::stack::debug_boxed(|| executions(flow_id)).await?;
    Ok(processed(&execs)
        .into_iter()
        .map(|i| &execs[i])
        .find(|e| e.authenticator.as_deref() == Some(PASS_THROUGH))
        .map(|e| e.id.clone()))
}

/// `PassThroughRegistration.authenticate`: the user `new-user@localhost` is added, the REGISTER event succeeds, a LOGIN
/// event follows and the flow ends in `authenticationComplete`.
#[allow(clippy::too_many_arguments)]
async fn pass_through(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    mut tab: AuthSession,
    headers: Headers,
    execution: String,
    register: &mut EventBuilder,
) -> Result<Response, String> {
    let user_id = crate::crypto::uuid_v4();
    let user = NewUser {
        username: PASS_THROUGH_USERNAME.to_owned(),
        email: Some(PASS_THROUGH_EMAIL.to_owned()),
        first_name: None,
        last_name: None,
        attributes: Vec::new(),
        terms_accepted: false,
    };
    let writes = crate::stack::debug_boxed(|| user_writes(realm, &user, &user_id, None)).await?;
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    tab.set_note("login_hint", PASS_THROUGH_USERNAME);
    // The endpoint's event (its `auth_method`, `redirect_uri`, `response_type` and `response_mode` details) as REGISTER.
    register
        .event("REGISTER")
        .client(Some(&client.client_id))
        .detail(details::AUTH_METHOD, Some("openid-connect"))
        .detail(details::USERNAME, Some(PASS_THROUGH_USERNAME))
        .detail(REGISTER_METHOD, Some("form"))
        .detail(EMAIL, Some(PASS_THROUGH_EMAIL))
        .user(Some(&user_id));
    register.success();
    crate::stack::debug_boxed(|| register.flush()).await;
    register.rollback();
    let user = crate::stack::debug_boxed(|| crate::users::by_id(&user_id))
        .await?
        .ok_or("the registered user is gone")?;
    let mut login = EventBuilder::new(realm, request);
    login
        .event("LOGIN")
        .client(Some(&client.client_id))
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail(details::AUTH_METHOD, Some("openid-connect"));
    let cookies = Cookies::new(request, realm);
    tab.execution = None;
    // The redirect carries the generic security headers, not the login forms' (recorded for both entry points).
    let response = crate::stack::debug_boxed(|| {
        super::login_actions::authenticated_with(
            request,
            realm,
            client,
            root,
            tab,
            user,
            vec![execution],
            cookies,
            headers,
            &mut login,
            super::login_actions::Ending {
                generic_headers: true,
                broker_event: false,
            },
        )
    })
    .await;
    crate::stack::debug_boxed(|| login.flush()).await;
    response
}

/// `AuthorizationEndpoint.buildRegister`: the identity cookie expired, the `APP_INITIATED_FLOW` client note, and the
/// registration flow's form for the new authentication session.
#[allow(clippy::too_many_arguments)]
pub async fn start(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    cookies.expire(identity::IDENTITY);
    cookies.expire(identity::SESSION);
    tab.set_note("APP_INITIATED_FLOW", PATH);
    browser::process_locale_param(
        realm,
        query(request).first(crate::theme::messages::locale::KC_LOCALE_PARAM),
        &tab,
        &mut cookies,
    );
    headers.cookies(cookies);
    if let Some(execution) = crate::stack::debug_boxed(|| pass_through_execution(realm)).await? {
        return crate::stack::debug_boxed(|| {
            pass_through(request, realm, client, root, tab, headers, execution, event)
        })
        .await;
    }
    let flow = crate::stack::debug_boxed(|| registration_flow(realm)).await?;
    // A form action's `buildPage` that throws (reCAPTCHA without configuration) fails the request after the
    // authentication session's cookies were set: the error handler's 500 carries them.
    let kept: Vec<(&'static str, String)> = headers.0.clone();
    let response = match crate::stack::debug_boxed(|| {
        show_form(
            request,
            realm,
            client,
            &mut root,
            tab,
            &flow,
            FormState::default(),
            headers,
        )
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            super::log_uncaught(&e);
            let mut r = crate::theme::resources::server_error(realm, "unknown_error");
            for (i, h) in kept.into_iter().enumerate() {
                r.headers.insert(i, h);
            }
            r
        }
    };
    event.rollback();
    Ok(response)
}

// ---------------------------------------------------------------------------------------------------------------
// login-actions/registration
// ---------------------------------------------------------------------------------------------------------------

/// The answer for `GET|POST /realms/{realm}/login-actions/registration`, or `None` for any other request.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/registration" || !matches!(request.method.as_str(), "GET" | "POST") {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    if let Some(e) = super::uri_failure(request, &realm) {
        super::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    let mut event = EventBuilder::new(&realm, request);
    let mut login_event = None;
    let answer =
        match crate::stack::debug_boxed(|| process(request, &realm, &mut event, &mut login_event))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                super::log_uncaught(&e);
                crate::theme::resources::server_error(&realm, "unknown_error")
            }
        };
    crate::stack::debug_boxed(|| event.flush()).await;
    if let Some(mut e) = login_event {
        crate::stack::debug_boxed(|| e.flush()).await;
    }
    Some(answer)
}

/// `registerRequest`: `SessionCodeChecks`, the identity cookie expired, the invitation `token`, registration
/// allowed, then the flow (`processRegistration`).
async fn process(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    login_event: &mut Option<EventBuilder>,
) -> Result<Response, String> {
    let q = query(request);
    event.event("REGISTER");
    if let Some(c) = q.first("client_id") {
        event.client(Some(c));
    }
    // `SessionCodeChecks.initialVerifyAuthSession`.
    let root = crate::stack::debug_boxed(|| {
        super::login_actions::session_checks::request_root(request, realm)
    })
    .await?;
    let tab_id = q.first("tab_id").unwrap_or_default();
    let client_id = q.first("client_id").unwrap_or_default();
    let found = root.as_ref().and_then(|r| {
        r.tabs
            .iter()
            .find(|t| t.tab_id == tab_id && t.client_id == client_id)
            .cloned()
    });
    let (Some(mut root), Some(mut tab)) = (root, found) else {
        event.error("cookie_not_found");
        let client = realm.any_client_by_client_id(&client_id);
        let mut r = crate::theme::resources::error_page_with(
            realm,
            request,
            client,
            400,
            "cookieNotFoundMessage",
            &[],
        );
        r.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        return Ok(r);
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
    event.detail("code_id", Some(&root.id));
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);

    // `initialVerifyAuthSession`'s code checks: no code is a refresh of the current form (another execution:
    // `showPageExpired`); a stale code at the current execution redirects to it with `expiredActionMessage`, at
    // another `showPageExpired`.
    let mut n = notes(&root.id, &tab.tab_id);
    let execution = q.first("execution");
    let action_request = match q.first("session_code") {
        None => {
            if execution.is_none() && n.flow_path != Some(PATH) {
                // A transition between flows (the login form's link).
                n.flow_path = Some(PATH);
                tab.execution = None;
            }
            // A refresh of the current form, or of one that challenged (`ExecutionStatus.CHALLENGED`).
            if execution.is_some()
                && execution != tab.execution.as_deref()
                && execution != n.challenged.as_deref()
            {
                save_notes(&root.id, &tab.tab_id, n);
                return Ok(crate::stack::debug_boxed(|| {
                    page_expired(request, realm, client, &mut root, tab, headers)
                })
                .await);
            }
            false
        }
        Some(code) if tab.active_code.as_deref() == Some(code) => {
            // `ClientSessionCode.parseResult`: the code is used up.
            tab.active_code = None;
            true
        }
        Some(_) => {
            if execution == tab.execution.as_deref() {
                let flow_path = n.flow_path.unwrap_or("authenticate");
                let enc = crate::theme::login_forms::encode_query;
                let mut params = Vec::new();
                if let Some(e) = execution {
                    params.push(format!("execution={}", enc(e)));
                }
                params.push(format!("client_id={}", enc(&tab.client_id)));
                params.push(format!("tab_id={}", enc(&tab.tab_id)));
                params.push(format!("client_data={}", enc(&tab.client_data)));
                let location = format!(
                    "{}?{}",
                    super::verify::realm_base(request, realm)
                        .join(&format!("/login-actions/{flow_path}")),
                    params.join("&")
                );
                n.forwarded_error = Some("expiredActionMessage".into());
                save_notes(&root.id, &tab.tab_id, n);
                save_tab_untouched(&mut root, tab);
                event.rollback();
                return Ok(headers.redirect(realm, &location, request));
            }
            return Ok(crate::stack::debug_boxed(|| {
                page_expired(request, realm, client, &mut root, tab, headers)
            })
            .await);
        }
    };
    // `verifyActiveAndValidAction(AUTHENTICATE, LOGIN)`: the action's lifespan (`isActionActive`) first.
    if let Some(response) = super::login_actions::session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::Login,
        event,
    ) {
        return Ok(response);
    }
    let replace_history = action_request
        || (q.first("session_code").is_none() && execution.is_none() && tab.execution.is_some());
    save_notes(&root.id, &tab.tab_id, n.clone());

    // `expireIdentityCookie`.
    let mut cookies = Cookies::new(request, realm);
    browser::process_locale_param(
        realm,
        q.first(crate::theme::messages::locale::KC_LOCALE_PARAM),
        &tab,
        &mut cookies,
    );
    cookies.expire(identity::IDENTITY);
    cookies.expire(identity::SESSION);

    // The invitation `token`: `preHandleActionToken` in this session.
    let mut invitation = None;
    if let Some(token) = q.first("token") {
        let session = action_token::Session {
            root: &root,
            tab: &tab,
            organization: n.organization.as_deref(),
        };
        match crate::stack::debug_boxed(|| {
            action_token::pre_handle(request, realm, event, token, Some(session))
        })
        .await?
        {
            Ok(i) => {
                n.organization = Some(i.org_id.clone());
                save_notes(&root.id, &tab.tab_id, n.clone());
                invitation = Some(i);
            }
            Err(mut refused) => {
                headers.cookies(cookies);
                for (i, (k, v)) in headers.0.into_iter().skip(1).enumerate() {
                    refused.headers.insert(i + 1, (k, v));
                }
                save_tab_untouched(&mut root, tab);
                return Ok(refused);
            }
        }
    }
    if invitation.is_none() && !realm.registration_allowed {
        event.error("registration_disabled");
        save_tab_untouched(&mut root, tab);
        // `ErrorPage.error(session, null, ...)`: the context's client (`SessionCodeChecks` set it).
        let mut r = crate::theme::resources::error_page_with(
            realm,
            request,
            Some(client),
            400,
            "registrationNotAllowedMessage",
            &[],
        );
        r.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        return Ok(r);
    }
    headers.cookies(cookies);

    // `AuthenticationProcessor`: the event of the flow.
    event
        .client(Some(&client.client_id))
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail(details::AUTH_METHOD, Some("openid-connect"));
    if let Some(execution) = crate::stack::debug_boxed(|| pass_through_execution(realm)).await? {
        event.detail("auth_type", Some("code"));
        return crate::stack::debug_boxed(|| {
            pass_through(request, realm, client, root, tab, headers, execution, event)
        })
        .await;
    }
    let flow = crate::stack::debug_boxed(|| registration_flow(realm)).await?;
    // An execution after the form holds the tab: its page again, or its action.
    if let Some(current) = tab
        .execution
        .clone()
        .filter(|e| flow.after.contains(e) && tab.note(REGISTERED_USER).is_some())
    {
        if !action_request {
            if execution.is_some_and(|e| e != current) {
                event.rollback();
                return Ok(crate::stack::debug_boxed(|| {
                    page_expired(request, realm, client, &mut root, tab, headers)
                })
                .await);
            }
            // A refresh: the authenticator challenges again, with a new code.
            let previous = flow.after.iter().position(|a| *a == current);
            let before = previous
                .and_then(|i| i.checked_sub(1))
                .map(|i| flow.after[i].as_str());
            event.rollback();
            return crate::stack::debug_boxed(|| {
                next_step(
                    request,
                    realm,
                    client,
                    root,
                    tab,
                    &flow,
                    before,
                    headers,
                    None,
                    login_event,
                )
            })
            .await;
        }
        if execution != Some(current.as_str()) {
            event.rollback();
            return Ok(crate::stack::debug_boxed(|| {
                page_expired(request, realm, client, &mut root, tab, headers)
            })
            .await);
        }
        // `PushButtonAuthenticator.action`: `context.success()`; the token's details ride on the flow's events.
        let parsed = action_token::parse_invitation(q.first("token"))
            .ok()
            .flatten();
        let token_details = parsed
            .as_ref()
            .map(|p| (p.id().map(str::to_owned), p.action().map(str::to_owned)));
        event.rollback();
        return crate::stack::debug_boxed(|| {
            next_step(
                request,
                realm,
                client,
                root,
                tab,
                &flow,
                Some(&current),
                headers,
                token_details,
                login_event,
            )
        })
        .await;
    }
    if !action_request {
        // `RegistrationUserCreation.buildPage`: `checkNotOtherUserAuthenticating`.
        if let Some(user) =
            crate::stack::debug_boxed(|| other_user_authenticating(realm, &root.id, &tab.tab_id))
                .await?
        {
            event.detail(EXISTING_USER, Some(&user)).detail(
                AUTHENTICATION_ERROR_DETAIL,
                Some("different_user_authenticating"),
            );
            event.error("generic_authentication_error");
            // `handleBrowserException`: `ErrorPage.error(session, authSession, BAD_REQUEST, EXPIRED_ACTION)`.
            let response = crate::stack::debug_boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    &tab,
                    headers,
                    false,
                    400,
                    "expiredActionMessage",
                    &[],
                )
            })
            .await;
            save_tab_untouched(&mut root, tab);
            return Ok(response);
        }
        let state = FormState {
            replace_history,
            ..FormState::default()
        };
        let response = crate::stack::debug_boxed(|| {
            show_form(
                request, realm, client, &mut root, tab, &flow, state, headers,
            )
        })
        .await?;
        event.rollback();
        return Ok(response);
    }
    if execution.is_none() || execution != tab.execution.as_deref() {
        // `authenticationAction` of another execution: `showPageExpired`.
        event.rollback();
        return Ok(crate::stack::debug_boxed(|| {
            page_expired(request, realm, client, &mut root, tab, headers)
        })
        .await);
    }
    let posted = FormData::of(&super::form(request));
    crate::stack::debug_boxed(|| {
        action(
            request,
            realm,
            client,
            root,
            tab,
            &flow,
            posted,
            headers,
            event,
            login_event,
        )
    })
    .await
}

/// The outcome of one form action's `validate`.
struct Validated {
    error: &'static str,
    messages: Vec<FormMessage>,
    /// `ValidationContext.excludeOtherErrors()`: the messages before this action's are dropped.
    exclude_others: bool,
}

/// The new user as `UserProfile.create()` stores it: the profile's normalised values.
struct NewUser {
    username: String,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    /// The other writable attributes, `locale` included (a root attribute stored as an attribute row).
    attributes: Vec<(String, Vec<String>)>,
    /// `termsAccepted` posted as `on` (`RegistrationUserCreation.success`).
    terms_accepted: bool,
}

/// What the actions' `validate` found: the failures in action order, the invitation the form carries, the user to
/// create, and an exception a user lookup threw.
struct Validation {
    failures: Vec<Validated>,
    invitation: Option<Invitation>,
    user: NewUser,
    thrown: Option<String>,
}

/// `FormAuthenticationFlow.processAction`: every enabled action validates; with errors the form again (one message
/// per field, the first failing action's event error), else every action's `success` and the login finished.
#[allow(clippy::too_many_arguments)]
async fn action(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    flow: &Flow,
    mut form: FormData,
    headers: Headers,
    event: &mut EventBuilder,
    login_event: &mut Option<EventBuilder>,
) -> Result<Response, String> {
    flow.missing_factory()?;
    let q = query(request);
    let invitation = if flow.has("registration-user-creation") {
        crate::stack::debug_boxed(|| invitation_check(realm, q.first("token"))).await?
    } else {
        Ok(None)
    };
    let directory_users = if flow.has("registration-user-creation") {
        Box::pin(resolve_directory_users(realm, &form)).await?
    } else {
        DirectoryUsers::default()
    };
    let users = store::backend()
        .select("user_entity", &[("realm_id", json!(realm.id))])
        .await?;
    let mut recaptcha = HashMap::new();
    for kind in [RECAPTCHA, RECAPTCHA_ENTERPRISE] {
        if flow.has(kind) {
            let verdict = recaptcha_verified(request, flow, kind, form.first(RECAPTCHA_RESPONSE))?;
            recaptcha.insert(kind, verdict);
        }
    }
    let locale = browser::locale_inputs(request, Some(&tab), None);
    let scopes = up::form::requested_scope_names(realm, client, tab.note("scope"));
    let v = validate(
        realm,
        flow,
        &mut form,
        invitation,
        &users,
        &directory_users,
        recaptcha,
        locale,
        scopes,
        event,
    );
    if let Some(e) = v.thrown {
        // The `ModelException` escapes `FormAuthenticationFlow.processAction` to `handleBrowserException`.
        let url = action_url(request, realm, &tab, None, &flow.form, None);
        return Ok(super::browser::thrown_page_at(
            request,
            realm,
            client,
            &root.id,
            &tab,
            headers,
            Some(Some(&url)),
            event,
            &format!("org.keycloak.models.ModelException: {e}"),
        )
        .await);
    }
    if !v.failures.is_empty() {
        let mut messages: Vec<FormMessage> = Vec::new();
        for f in &v.failures {
            for m in &f.messages {
                if !messages.iter().any(|x| x.field == m.field) {
                    if f.exclude_others {
                        messages.clear();
                    }
                    messages.push(m.clone());
                    if f.exclude_others {
                        break;
                    }
                }
            }
        }
        event.error(v.failures[0].error);
        let state = FormState {
            form_data: Some(form),
            errors: messages,
            replace_history: true,
        };
        return crate::stack::debug_boxed(|| {
            show_form(request, realm, client, &mut root, tab, flow, state, headers)
        })
        .await;
    }

    // `success`: the user (`RegistrationUserCreation`), then its password (`RegistrationPassword`).
    let username = if realm.column_bool("reg_email_as_username") {
        form.first(EMAIL)
    } else {
        form.first("username")
    }
    .map(str::to_owned);
    event
        .detail(details::USERNAME, username.as_deref())
        .detail(REGISTER_METHOD, Some("form"))
        .detail(EMAIL, form.first(EMAIL));
    // `UserStorageManager.addUser`: a `dummy` component takes the user: the local user linked to it, its
    // name in the factory's map once committed. A `user-password-map-arq` component with import does the
    // same (`UserMapStorage.createUser`); one without import answers a federated user
    // `f:<component>:<name>` whose profile lives in `fed_user_*`. Either way `RegistrationPassword`'s
    // `updateCredential` puts the password in the map instead of storing it.
    // the registration providers by priority (`custom` and `ldap` alike).
    use crate::providers::custom_storage::{DUMMY, is_map};
    let (registering, ldap_registrar) = match crate::stack::debug_boxed(|| {
        crate::ldap::registrar(realm, &v.user.username)
    })
    .await?
    {
        Some(crate::ldap::Registrar::Custom(c)) => (Some(c), None),
        Some(crate::ldap::Registrar::Ldap(p)) => (None, Some(p)),
        None => (None, None),
    };
    let user_map = registering.as_ref().is_some_and(|c| is_map(&c.provider_id));
    let federated = registering
        .as_ref()
        .filter(|c| is_map(&c.provider_id) && !c.import_enabled());
    // `LDAPStorageProvider.addUser` without import: the `InMemoryUserAdapter` under
    // `f:<component>:<username>`; only the directory keeps it.
    let ldap_in_memory = ldap_registrar.as_ref().is_some_and(|p| !p.import_enabled());
    let user_id = match (federated, &ldap_registrar) {
        (Some(c), _) => {
            crate::providers::custom_storage::keycloak_id(&c.id, &up::java_lower(&v.user.username))
        }
        (None, Some(p)) if ldap_in_memory => crate::providers::custom_storage::keycloak_id(
            &p.component.id,
            &up::java_lower(&v.user.username),
        ),
        (None, _) => crate::crypto::uuid_v4(),
    };
    // `LDAPStorageProvider.addUser`: an `ldap` component with `syncRegistrations` under `WRITABLE`
    // registers the user in the directory and links the local user to itself (`LDAP_ID`, `LDAP_ENTRY_DN`).
    let mut new_user = v.user;
    let ldap_link = match ldap_registrar {
        Some(p) => {
            let (uuid, dn) = Box::pin(ldap_register(&p, &new_user)).await?;
            new_user
                .attributes
                .retain(|(n, _)| n != crate::ldap::LDAP_ID && n != crate::ldap::LDAP_ENTRY_DN);
            new_user
                .attributes
                .push((crate::ldap::LDAP_ID.to_owned(), vec![uuid]));
            new_user
                .attributes
                .push((crate::ldap::LDAP_ENTRY_DN.to_owned(), vec![dn]));
            Some(p.component.id.clone())
        }
        None => None,
    };
    let mut writes = match federated {
        Some(_) => {
            crate::stack::debug_boxed(|| federated_user_writes(realm, &new_user, &user_id)).await?
        }
        None if ldap_in_memory => Vec::new(),
        None => {
            crate::stack::debug_boxed(|| {
                user_writes(
                    realm,
                    &new_user,
                    &user_id,
                    registering
                        .as_ref()
                        .filter(|c| c.provider_id == DUMMY || c.import_enabled())
                        .map(|c| c.id.as_str())
                        .or(ldap_link.as_deref()),
                )
            })
            .await?
        }
    };
    if let Some(inv) = &v.invitation {
        let member = action_token::registered_member_writes(inv, &user_id);
        if federated.is_some() {
            writes.extend(crate::providers::custom_storage::federate(
                &realm.id, &user_id, member,
            ));
        } else {
            writes.extend(member);
        }
        event.detail(ORG_ID, Some(&inv.org_id));
        if let Some(r) = &inv.redirect_uri {
            tab.redirect_uri = r.clone();
        }
    }
    let password = form
        .first(PASSWORD)
        .filter(|_| flow.has("registration-password-action"));
    if !user_map
        && ldap_link.is_none()
        && let Some(password) = password
    {
        writes.push(new_password_row(realm, &user_id, password));
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    // `RegistrationPassword.success` for an `ldap` user: `updateCredential` sends the password to the directory
    // (`LDAPStorageProvider.updateCredential`); `false` there (the entry is gone) leaves it to the local password
    // provider, and any exception adds the `UPDATE_PASSWORD` required action instead.
    if ldap_link.is_some()
        && let Some(password) = password
    {
        Box::pin(ldap_password(realm, &user_id, password, ldap_in_memory)).await?;
    }
    let name = up::java_lower(&new_user.username);
    if user_map {
        crate::providers::custom_storage::map_add(&name);
        if let Some(password) = password {
            crate::providers::custom_storage::map_set_password(&name, password);
        }
    } else if registering.is_some() {
        crate::providers::custom_storage::dummy_put(&name, &realm.id, &user_id);
    }
    if let Some(u) = &username {
        tab.set_note("login_hint", u);
    }
    event.user(Some(&user_id));
    event.success();
    // `AuthenticationProcessor.authenticate`: the executions after the form run with the new user.
    tab.set_note(REGISTERED_USER, &user_id);
    crate::stack::debug_boxed(|| {
        next_step(
            request,
            realm,
            client,
            root,
            tab,
            flow,
            None,
            headers,
            None,
            login_event,
        )
    })
    .await
}

/// The tab's note with the id of the user the form created, while the executions after the form run.
const REGISTERED_USER: &str = "keyclaw.registration.user";

/// The executions after the form (`AuthenticationProcessor.authenticate` walks the flow on): the one after `done`
/// (the form when `None`) challenges, and when none is left the flow ends in `authenticationComplete`.
#[allow(clippy::too_many_arguments)]
async fn next_step(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    flow: &Flow,
    done: Option<&str>,
    headers: Headers,
    token_details: Option<(Option<String>, Option<String>)>,
    login_event: &mut Option<EventBuilder>,
) -> Result<Response, String> {
    let user_id = tab
        .note(REGISTERED_USER)
        .ok_or("the registration flow has no user")?
        .to_owned();
    let user = crate::stack::debug_boxed(|| crate::users::by_id(&user_id))
        .await?
        .ok_or("the registered user is gone")?;
    let position = done.and_then(|d| flow.after.iter().position(|a| a == d));
    let upcoming = match position {
        Some(i) => flow.after.get(i + 1),
        None if done.is_none() => flow.after.first(),
        None => None,
    };
    if let Some(execution) = upcoming {
        // `PushButtonAuthenticator.authenticate`: a fresh access code, the page as the challenge.
        tab.execution = Some(execution.clone());
        let code = auth_session::new_code();
        tab.active_code = Some(code.clone());
        let token = query(request).first("token").map(str::to_owned);
        let action = action_url(
            request,
            realm,
            &tab,
            Some(&code),
            execution,
            token.as_deref(),
        );
        let html = crate::providers::testsuite::push_button_page(Some(&user.username), &action);
        let url = action_url(request, realm, &tab, None, execution, None);
        let html = with_history_replace(&html, &url);
        let mut response = headers.page(realm, 200, "en", html);
        response.headers.retain(|(k, _)| *k != "Content-Language");
        for h in &mut response.headers {
            if h.0 == "Content-Type" {
                h.1 = "text/html".to_owned();
            }
        }
        save_tab(&mut root, tab);
        return Ok(response);
    }

    // `context.newEvent().event(LOGIN)`, then the flow's end.
    let mut login = EventBuilder::new(realm, request);
    login
        .event("LOGIN")
        .client(Some(&client.client_id))
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail(details::AUTH_METHOD, Some("openid-connect"));
    if let Some((token_id, action)) = &token_details {
        login
            .detail(details::TOKEN_ID, token_id.as_deref())
            .detail("action", action.as_deref());
    }
    let cookies = Cookies::new(request, realm);
    drop_notes(&root.id, &tab.tab_id);
    // `AuthenticationProcessor.authenticationComplete`: the required actions (the new user's default ones,
    // `VERIFY_EMAIL`'s trigger, the requested locale), the consent screen, or the end of the login.
    tab.execution = None;
    let mut executions = vec![flow.form.clone()];
    executions.extend(flow.after.iter().cloned());
    let response = crate::stack::debug_boxed(|| {
        super::login_actions::authenticated(
            request, realm, client, root, tab, user, executions, cookies, headers, &mut login,
        )
    })
    .await;
    *login_event = Some(login);
    response
}

/// `PasswordCredentialProvider.createCredential` of the registered user's first password.
fn new_password_row(realm: &Realm, user_id: &str, password: &str) -> Write {
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    Write::Insert {
        table: "credential",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(user_id)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(10)),
            ("version", json!(0)),
        ],
    }
}

/// `LDAPStorageProvider.addUser` for the registered `user` (`setEnabled(true)` in `RegistrationUserCreation`):
/// the entry's UUID and DN; `Err` is the `ModelException` the flow fails with.
async fn ldap_register(
    p: &crate::ldap::Provider<'_>,
    user: &NewUser,
) -> Result<(String, String), String> {
    let username = up::java_lower(&user.username);
    let attributes: Vec<(String, String)> = user
        .attributes
        .iter()
        .flat_map(|(n, vs)| vs.iter().map(move |v| (n.clone(), v.clone())))
        .collect();
    let view = crate::ldap::Registration {
        username: &username,
        email: user.email.as_deref().filter(|e| !e.is_empty()),
        first_name: user.first_name.as_deref().filter(|e| !e.is_empty()),
        last_name: user.last_name.as_deref().filter(|e| !e.is_empty()),
        enabled: true,
        email_verified: false,
        attributes: &attributes,
    };
    crate::stack::debug_boxed(|| p.register(&view))
        .await
        .map_err(|e| {
            if e.cause.is_empty() {
                format!("org.keycloak.models.ModelException: {}", e.message)
            } else {
                format!(
                    "org.keycloak.models.ModelException: {}: {}",
                    e.message, e.cause
                )
            }
        })
}

/// `RegistrationPassword.success` for a user linked to a `WRITABLE` `ldap` component: the directory takes the
/// password (`crate::ldap::update_password`); the entry gone stores it locally; a failure adds `UPDATE_PASSWORD`.
/// A user without import (`in_memory`) keeps neither: its `InMemoryUserAdapter` dies with the request.
async fn ldap_password(
    realm: &Realm,
    user_id: &str,
    password: &str,
    in_memory: bool,
) -> Result<(), String> {
    let user = crate::stack::debug_boxed(|| crate::users::by_id(user_id))
        .await?
        .ok_or("the registered user is gone")?;
    let write =
        match crate::stack::debug_boxed(|| crate::ldap::update_password(realm, &user, password))
            .await
        {
            Ok(true) => return Ok(()),
            _ if in_memory => return Ok(()),
            Ok(false) => new_password_row(realm, user_id, password),
            Err(_) => Write::Insert {
                table: "user_required_action",
                values: vec![
                    ("user_id", json!(user_id)),
                    ("required_action", json!("UPDATE_PASSWORD")),
                ],
            },
        };
    store::backend().execute(&[write]).await
}

/// `RegistrationUserCreation.validateOrganizationInvitation`'s reading of the request's `token`: `Ok(None)` without
/// one, `Ok(Some)` for a valid invitation, `Err` with the form message that refuses it.
async fn invitation_check(
    realm: &Realm,
    token: Option<&str>,
) -> Result<Result<Option<Invitation>, FormMessage>, String> {
    let parsed = match action_token::parse_invitation(token) {
        Err(_) => {
            return Ok(Err(FormMessage::new(
                "Unexpected error parsing the invitation token",
            )));
        }
        Ok(None) => return Ok(Ok(None)),
        Ok(Some(p)) => p,
    };
    let (found, valid) =
        crate::stack::debug_boxed(|| action_token::invitation_of(realm, &parsed)).await?;
    let Some(inv) = found else {
        return Ok(Err(FormMessage::new(
            "The provided token contains an invalid organization id",
        )));
    };
    // `isExpired()`: past a non-zero `exp`.
    let now = crate::clock::current_time();
    let expired = parsed
        .claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|e| e != 0 && now > e);
    if expired || parsed.action() != Some(crate::action_token::INVITE_ORG) {
        return Ok(Err(FormMessage::new(
            "The provided token is not valid or has expired.",
        )));
    }
    if !valid {
        return Ok(Err(FormMessage::new(
            "The invitation has expired or is no longer valid.",
        )));
    }
    Ok(Ok(Some(inv)))
}

/// The actions' `validate` over the posted form (`registration-user-creation`, `registration-password-action`).
#[allow(clippy::too_many_arguments)]
fn validate(
    realm: &Realm,
    flow: &Flow,
    form: &mut FormData,
    invitation: Result<Option<Invitation>, FormMessage>,
    users: &store::Rows,
    directory_users: &DirectoryUsers,
    recaptcha: HashMap<&'static str, bool>,
    locale: LocaleInputs,
    scopes: Vec<String>,
    event: &mut EventBuilder,
) -> Validation {
    // `RegistrationUserCreation.normalizeFormParameters`.
    let mut profile_form = form.clone();
    for f in [RECAPTCHA_RESPONSE, PASSWORD, PASSWORD_CONFIRM] {
        profile_form.remove(f);
    }
    let mut lookup = Lookup::of_users(users);
    lookup.user_storage_failure = directory_users
        .kerberos_unreachable
        .then(|| "Kerberos unreachable".to_owned());
    // Users of `ldap` components without import live in the directory only.
    if let Some((username, id)) = &directory_users.by_username {
        lookup
            .by_username
            .entry(username.to_lowercase())
            .or_insert_with(|| id.clone());
    }
    if let Some((email, id)) = &directory_users.by_email {
        let ids = lookup.by_email.entry(email.to_lowercase()).or_default();
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    let profile = Profile::registration(realm, profile_form.0.clone())
        .with_requested_scopes(scopes)
        .with_locale_inputs(locale);
    let first = |name: &str| profile.get(name).first().cloned();
    let user = NewUser {
        username: first(up::USERNAME).unwrap_or_default(),
        email: first(up::EMAIL),
        first_name: first(up::FIRST_NAME),
        last_name: first(up::LAST_NAME),
        attributes: profile
            .writable()
            .into_iter()
            .filter(|(n, _)| !up::is_root(n) || n == up::LOCALE)
            .collect(),
        terms_accepted: form.first(TERMS_ACCEPTED) == Some("on"),
    };
    let mut failures = Vec::new();
    let mut accepted = None;
    let mut invitation = Some(invitation);
    for authenticator in &flow.actions {
        let result = match authenticator.as_str() {
            "registration-user-creation" => {
                match validate_user(realm, &profile, &lookup, invitation.take(), event) {
                    Ok(i) => {
                        accepted = i;
                        None
                    }
                    Err(v) => Some(v),
                }
            }
            "registration-password-action" => validate_password(realm, form, event),
            // `AbstractRegistrationRecaptcha.validate`: a blank or refused response fails alone.
            kind @ (RECAPTCHA | RECAPTCHA_ENTERPRISE) if recaptcha.get(kind) != Some(&true) => {
                Some(Validated {
                    error: "invalid_registration",
                    messages: vec![FormMessage::new("recaptchaFailed")],
                    exclude_others: true,
                })
            }
            // `RegistrationTermsAndConditions.validate`.
            TERMS if form.0.iter().all(|(n, _)| n != TERMS_ACCEPTED) => Some(Validated {
                error: "invalid_registration",
                messages: vec![FormMessage {
                    field: Some(TERMS_ACCEPTED.into()),
                    message: "termsAcceptanceRequired".into(),
                    parameters: Vec::new(),
                }],
                exclude_others: false,
            }),
            _ => None,
        };
        if let Some(v) = result {
            failures.push(v);
        }
    }
    Validation {
        failures,
        invitation: accepted,
        user,
        thrown: lookup.thrown(),
    }
}

/// `RegistrationUserCreation.validate`: the invitation (its email must be the form's), the event's details, and
/// the profile's validation. `Ok(invitation)` when it passes.
fn validate_user(
    realm: &Realm,
    profile: &Profile<'_>,
    lookup: &Lookup,
    invitation: Option<Result<Option<Invitation>, FormMessage>>,
    event: &mut EventBuilder,
) -> Result<Option<Invitation>, Validated> {
    event.detail(REGISTER_METHOD, Some("form"));
    let email = profile.get(up::EMAIL).first().cloned();
    let invalid = |message: FormMessage| Validated {
        error: "invalid_token",
        messages: vec![message],
        exclude_others: false,
    };
    let invitation = match invitation.unwrap_or(Ok(None)) {
        Err(m) => return Err(invalid(m)),
        Ok(Some(inv)) if inv.email.as_deref() != email.as_deref() => {
            let mut m = FormMessage::new("Email does not match the invitation");
            m.field = Some(up::EMAIL.into());
            return Err(invalid(m));
        }
        Ok(i) => i,
    };
    let username = profile.get(up::USERNAME).first().cloned();
    let first = profile.get(up::FIRST_NAME).first().cloned();
    let last = profile.get(up::LAST_NAME).first().cloned();
    event
        .detail(EMAIL, email.as_deref())
        .detail(details::USERNAME, username.as_deref())
        .detail(FIRST_NAME, first.as_deref())
        .detail(LAST_NAME, last.as_deref());
    if realm.column_bool("reg_email_as_username") {
        event.detail(details::USERNAME, email.as_deref());
    }
    let errors = profile.validate(lookup);
    if errors.is_empty() {
        return Ok(invitation);
    }
    let has = |key: &str| errors.iter().any(|e| e.message == key);
    let error = if has("emailExistsMessage") {
        "email_in_use"
    } else if has("usernameExistsMessage") {
        "username_in_use"
    } else {
        "invalid_registration"
    };
    Err(Validated {
        error,
        messages: errors.iter().map(up::form::form_message).collect(),
        exclude_others: false,
    })
}

/// `RegistrationPassword.validate`: the password present and confirmed, then the realm's policy for the username
/// (the email when it is the username). On errors the password fields leave the form data.
fn validate_password(
    realm: &Realm,
    form: &mut FormData,
    event: &mut EventBuilder,
) -> Option<Validated> {
    event.detail(REGISTER_METHOD, Some("form"));
    let mut messages = Vec::new();
    let password = form.first(PASSWORD).map(str::to_owned);
    let field = |f: &str, key: &str, params: Vec<String>| FormMessage {
        field: Some(f.to_owned()),
        message: key.to_owned(),
        parameters: params,
    };
    if password.as_deref().is_none_or(|p| p.trim().is_empty()) {
        messages.push(field(PASSWORD, "missingPasswordMessage", Vec::new()));
    } else if password.as_deref() != form.first(PASSWORD_CONFIRM) {
        messages.push(field(
            PASSWORD_CONFIRM,
            "invalidPasswordConfirmMessage",
            Vec::new(),
        ));
    }
    if let Some(p) = &password {
        let name = if realm.column_bool("reg_email_as_username") {
            form.first(EMAIL)
        } else {
            form.first("username")
        };
        // `PasswordPolicyManagerProvider.validate(String user, password)`: no user, so no history; every policy gets
        // the same string, `notEmail` included (`NotEmailPasswordPolicyProvider.validate(String email, ...)` compares
        // it, the email or the username, ignoring case).
        if let Some((key, params)) = crate::admin::users::password_policy_error(
            realm,
            name.unwrap_or_default(),
            name,
            &[],
            p,
        ) {
            messages.push(field(PASSWORD, &key, params));
        }
    }
    if messages.is_empty() {
        return None;
    }
    form.remove(PASSWORD);
    form.remove(PASSWORD_CONFIRM);
    Some(Validated {
        error: "invalid_registration",
        messages,
        exclude_others: false,
    })
}

/// `AbstractRegistrationRecaptcha.getRecaptchaDomain`.
fn recaptcha_domain(config: &HashMap<String, String>) -> &'static str {
    if java_boolean(config, "useRecaptchaNet") {
        "recaptcha.net"
    } else {
        "google.com"
    }
}

/// `Boolean.parseBoolean(config.get(key))`.
fn java_boolean(config: &HashMap<String, String>, key: &str) -> bool {
    config
        .get(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `Double.parseDouble(value)` (`FloatingDecimal.readJavaFormatString`): surrounding whitespace trimmed, an optional
/// sign, `NaN` / `Infinity`, a decimal or `0x` hexadecimal literal with an optional `f`/`F`/`d`/`D` suffix. `None`
/// where Java throws `NumberFormatException`.
fn java_double(value: &str) -> Option<f64> {
    let t = value.trim_matches(|c: char| c <= ' ');
    let (sign, body) = match t.as_bytes().first() {
        Some(b'-') => (-1.0, &t[1..]),
        Some(b'+') => (1.0, &t[1..]),
        _ => (1.0, t),
    };
    match body {
        "NaN" => return Some(f64::NAN),
        "Infinity" => return Some(sign * f64::INFINITY),
        _ => {}
    }
    let body = body.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(body);
    if body.starts_with("0x") || body.starts_with("0X") {
        // Hexadecimal floating literal: `0x<hex>[.<hex>]p<exp>`, the binary exponent required.
        let rest = &body[2..];
        let (mantissa, exp) = rest.split_once(['p', 'P'])?;
        let exp: i32 = exp.parse().ok()?;
        let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if int.is_empty() && frac.is_empty() {
            return None;
        }
        let mut v = 0f64;
        for c in int.chars() {
            v = v * 16.0 + f64::from(c.to_digit(16)?);
        }
        let mut scale = 1.0 / 16.0;
        for c in frac.chars() {
            v += f64::from(c.to_digit(16)?) * scale;
            scale /= 16.0;
        }
        return Some(sign * v * 2f64.powi(exp));
    }
    // Decimal: digits with at most one dot (at least one digit), then an optional `e[+-]digits`.
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let digits = mantissa.chars().filter(char::is_ascii_digit).count();
    let dots = mantissa.chars().filter(|&c| c == '.').count();
    if digits == 0 || dots > 1 || digits + dots != mantissa.len() {
        return None;
    }
    if let Some(e) = exp {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    body.parse::<f64>().ok().map(|v| sign * v)
}

/// `RegistrationRecaptchaEnterprise.validateConfig`: `project.id`, `site.key`, `api.key` and `action` set, and
/// `score.threshold` a Java double (an unparsable one is logged, as `parseDoubleFromConfig` does).
fn enterprise_config_valid(config: &HashMap<String, String>) -> bool {
    let missing = ["project.id", "site.key", "api.key", "action"]
        .iter()
        .any(|k| config.get(*k).is_none_or(|v| v.is_empty()));
    !missing && score_threshold(config).is_some()
}

/// `RegistrationRecaptchaEnterprise.parseDoubleFromConfig(config, SCORE_THRESHOLD)`.
fn score_threshold(config: &HashMap<String, String>) -> Option<f64> {
    let value = config.get("score.threshold").map_or("", String::as_str);
    let parsed = java_double(value);
    if parsed.is_none() {
        crate::logging::request_record(
            crate::logging::Level::Warn,
            "org.keycloak.authentication.forms.RegistrationRecaptchaEnterprise",
            &format!("Could not parse config score.threshold as double: '{value}'"),
        );
    }
    parsed
}

/// `ServicesLogger.recaptchaFailed(e)`.
fn log_recaptcha_failed(e: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("KC-SERVICES0028: Recaptcha failed: {e}"),
    });
}

/// `AbstractRegistrationRecaptcha.validate(context)` up to the provider's `validate(context, captcha, config)`:
/// `false` for a blank response, else the provider's verdict. Without a configuration `getConfig()` throws.
///
/// `RegistrationRecaptcha`: the response checked at the `siteverify` endpoint (`secret`, `response`, `remoteip`),
/// `true` when it answers `"success": true`. `RegistrationRecaptchaEnterprise`: an assessment created at
/// `recaptchaenterprise.googleapis.com/v1/projects/{project.id}/assessments?key={api.key}`, `true` when the token's
/// action is the expected one, the token valid and its score at least `score.threshold`. Any failure is logged as
/// `recaptchaFailed` and refuses the response.
fn recaptcha_verified(
    request: &Request,
    flow: &Flow,
    kind: &str,
    captcha: Option<&str>,
) -> Result<bool, String> {
    let Some(config) = flow.configs.get(kind) else {
        return Err("java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.AuthenticatorConfigModel.getConfig()\" because the return value of \"org.keycloak.authentication.forms.ValidationContext.getAuthenticatorConfig()\" is null".into());
    };
    // `Validation.isBlank`: null or empty after `trim()`.
    let Some(captcha) = captcha.filter(|c| !c.trim_matches(|c: char| c <= ' ').is_empty()) else {
        return Ok(false);
    };
    let verdict = if kind == RECAPTCHA_ENTERPRISE {
        enterprise_assessment(captcha, config)
    } else {
        siteverify(request, captcha, config)
    };
    Ok(verdict.unwrap_or_else(|e| {
        log_recaptcha_failed(&e);
        false
    }))
}

/// `RegistrationRecaptcha.validate(context, captcha, config)`'s request.
fn siteverify(
    request: &Request,
    captcha: &str,
    config: &HashMap<String, String>,
) -> Result<bool, String> {
    let secret = config
        .get("secret.key")
        .filter(|v| !v.is_empty())
        .or_else(|| config.get("secret"))
        .cloned()
        .unwrap_or_default();
    let remote = request.remote_host();
    let mut form = vec![("secret", secret.as_str()), ("response", captcha)];
    if let Some(ip) = remote.as_deref() {
        form.push(("remoteip", ip));
    }
    let url = format!(
        "https://www.{}/recaptcha/api/siteverify",
        recaptcha_domain(config)
    );
    let answer = crate::outgoing::blocking(|| crate::outgoing::post_form(&url, &form))?;
    serde_json::from_slice::<Value>(&answer.body)
        .map(|json| json.get("success") == Some(&Value::Bool(true)))
        .map_err(|e| e.to_string())
}

/// `RegistrationRecaptchaEnterprise.validate(context, captcha, config)`: the assessment request
/// (`buildAssessmentRequest`) to the hard-coded Google endpoint, and its verdict ([`assess`]).
fn enterprise_assessment(captcha: &str, config: &HashMap<String, String>) -> Result<bool, String> {
    let get = |k: &str| config.get(k).map_or("null", String::as_str);
    let url = format!(
        "https://recaptchaenterprise.googleapis.com/v1/projects/{}/assessments?key={}",
        get("project.id"),
        get("api.key")
    );
    assess(&url, captcha, config)
}

/// The assessment request at `url` and its verdict: `{"event":{"token","siteKey","expectedAction"}}`
/// (`RecaptchaAssessmentRequest` through `JsonSerialization`, a null member left out) posted as JSON; an answer other
/// than 200 is logged (`Could not create reCAPTCHA assessment: <status line>`) and fails with
/// `java.lang.Exception: <reason phrase>`; otherwise the body read as `RecaptchaAssessmentResponse` decides
/// ([`assessment_verdict`]).
fn assess(url: &str, captcha: &str, config: &HashMap<String, String>) -> Result<bool, String> {
    let mut event = vec![format!("\"token\":{}", jackson_string(captcha))];
    for (key, member) in [("site.key", "siteKey"), ("action", "expectedAction")] {
        if let Some(v) = config.get(key) {
            event.push(format!("\"{member}\":{}", jackson_string(v)));
        }
    }
    let body = format!("{{\"event\":{{{}}}}}", event.join(","));
    let answer = crate::outgoing::blocking(|| crate::outgoing::post_json(url, &body))?;
    if answer.status != 200 {
        crate::logging::request_record(
            crate::logging::Level::Error,
            "org.keycloak.authentication.forms.RegistrationRecaptchaEnterprise",
            &format!(
                "Could not create reCAPTCHA assessment: HTTP/1.1 {} {}",
                answer.status, answer.reason
            ),
        );
        return Err(format!("java.lang.Exception: {}", answer.reason));
    }
    let assessment: Value = serde_json::from_slice(&answer.body)
        .map_err(|e| format!("com.fasterxml.jackson.core.JsonParseException: {e}"))?;
    // Java's order of evaluation, each null member a `NullPointerException`.
    const RESPONSE: &str = "org.keycloak.authentication.forms.RecaptchaAssessmentResponse";
    let npe = |call: &str, because: &str| {
        format!(
            "java.lang.NullPointerException: Cannot invoke \"{call}\" because {because} is null"
        )
    };
    let member = |p: &str| assessment.pointer(p).filter(|v| !v.is_null());
    if member("/tokenProperties").is_none() {
        return Err(npe(
            &format!("{RESPONSE}$TokenProperties.getAction()"),
            &format!("the return value of \"{RESPONSE}.getTokenProperties()\""),
        ));
    }
    if member("/event").is_none() {
        return Err(npe(
            &format!("{RESPONSE}$Event.getExpectedAction()"),
            &format!("the return value of \"{RESPONSE}.getEvent()\""),
        ));
    }
    if member("/tokenProperties/action").is_none() {
        return Err(npe("String.equals(Object)", "\"tokenAction\""));
    }
    let matching = member("/tokenProperties/action") == member("/event/expectedAction");
    if matching && member("/riskAnalysis").is_none() {
        return Err(npe(
            &format!("{RESPONSE}$RiskAnalysis.getScore()"),
            &format!("the return value of \"{RESPONSE}.getRiskAnalysis()\""),
        ));
    }
    let valid = member("/tokenProperties/valid").and_then(Value::as_bool) == Some(true);
    if !(matching && valid) {
        return Ok(assessment_verdict(&assessment, f64::INFINITY));
    }
    // `valid && score >= parseDoubleFromConfig(...)`: read (and unboxed) only for a valid, matching token.
    let threshold = score_threshold(config).ok_or_else(|| {
        npe(
            "java.lang.Double.doubleValue()",
            "the return value of \"org.keycloak.authentication.forms.RegistrationRecaptchaEnterprise.parseDoubleFromConfig(java.util.Map, String)\"",
        )
    })?;
    Ok(assessment_verdict(&assessment, threshold))
}

/// `JsonSerialization.writeValueAsString` of a string: Jackson escapes `"`, `\\` and control characters (`\\n`,
/// `\\t`, ... or `\\u00XX` in upper-case hex) and leaves everything else, `/` and non-ASCII included, as it is.
fn jackson_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The verdict on an assessment (`RecaptchaAssessmentResponse`): the token's action must be the expected one (else
/// logged and refused), the token valid and its score at least the threshold.
fn assessment_verdict(assessment: &Value, threshold: f64) -> bool {
    let text = |p: &str| assessment.pointer(p).and_then(Value::as_str);
    let token_action = text("/tokenProperties/action");
    let expected = text("/event/expectedAction");
    if token_action != expected {
        crate::logging::request_record(
            crate::logging::Level::Warn,
            "org.keycloak.authentication.forms.RegistrationRecaptchaEnterprise",
            &format!(
                "The action name of the reCAPTCHA token '{}' does not match the expected action '{}'!",
                token_action.unwrap_or("null"),
                expected.unwrap_or("null")
            ),
        );
        return false;
    }
    let valid = assessment
        .pointer("/tokenProperties/valid")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let score = assessment
        .pointer("/riskAnalysis/score")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    valid && score >= threshold
}

/// `DuplicateUsernameValidator` / `DuplicateEmailValidator` ask `UserStorageManager.getUserByUsername` /
/// `getUserByEmail`, which on a local miss ask the `ldap` components and import the entry found. The
/// validators themselves read local rows, so the form's username and email are resolved (and imported) first; an
/// imported entry stays imported whatever the form's outcome, as upstream's transaction commits it. An entry of a
/// provider without import is no local row: its federated user's id is answered for the validators.
async fn resolve_directory_users(realm: &Realm, form: &FormData) -> Result<DirectoryUsers, String> {
    let mut found = DirectoryUsers {
        // `KerberosFederationProvider.getUserByUsername` asks the KDC (`isUserAvailable`); keyclaw has no
        // Kerberos client, so a local miss answers as Keycloak does without a reachable KDC. `getUserByEmail`
        // answers null without asking.
        kerberos_unreachable: crate::admin::components::enabled_user_storage(realm)
            .await?
            .iter()
            .any(|(_, factory)| factory == "kerberos"),
        ..DirectoryUsers::default()
    };
    if crate::ldap::providers(realm).is_empty() {
        return Ok(found);
    }
    let mut profile_form = form.clone();
    for f in [RECAPTCHA_RESPONSE, PASSWORD, PASSWORD_CONFIRM] {
        profile_form.remove(f);
    }
    let profile = Profile::registration(realm, profile_form.0);
    let local = |column: &'static str, value: String| async move {
        store::backend()
            .select(
                "user_entity",
                &[("realm_id", json!(realm.id)), (column, json!(value))],
            )
            .await
            .map(|rows| !rows.is_empty())
    };
    if let Some(u) = profile.get(up::USERNAME).first().filter(|u| !u.is_empty())
        && !crate::stack::debug_boxed(|| local("username", u.to_lowercase())).await?
    {
        found.by_username =
            crate::stack::debug_boxed(|| crate::ldap::user_by_username(&realm.id, u))
                .await?
                .filter(|id| id.starts_with("f:"))
                .map(|id| (u.clone(), id));
    }
    if let Some(e) = profile.get(up::EMAIL).first().filter(|e| !e.is_empty())
        && !crate::stack::debug_boxed(|| local("email", e.to_lowercase())).await?
    {
        found.by_email = crate::stack::debug_boxed(|| crate::ldap::user_by_email(&realm.id, e))
            .await?
            .filter(|id| id.starts_with("f:"))
            .map(|id| (e.clone(), id));
    }
    Ok(found)
}

/// The form's username and email as federated users of `ldap` components without import: (value, `f:` id).
#[derive(Default)]
struct DirectoryUsers {
    /// An enabled `kerberos` provider is consulted on a local username miss and throws "Kerberos unreachable".
    kerberos_unreachable: bool,
    by_username: Option<(String, String)>,
    by_email: Option<(String, String)>,
}

/// `UserProfile.create()` with `setEnabled(true)`: the user row (`JpaUserProvider.addUser`), its other attributes,
/// the realm's default required actions (`addDefaultRequiredActions`), default role and default groups.
async fn user_writes(
    realm: &Realm,
    user: &NewUser,
    id: &str,
    federation_link: Option<&str>,
) -> Result<Vec<Write>, String> {
    let email = user.email.clone().filter(|e| !e.is_empty());
    let email_constraint = match &email {
        Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
        _ => crate::crypto::uuid_v4(),
    };
    let opt = |v: &Option<String>| {
        v.clone()
            .filter(|s| !s.is_empty())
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
            ("first_name", opt(&user.first_name)),
            ("last_name", opt(&user.last_name)),
            ("realm_id", json!(realm.id)),
            ("username", json!(up::java_lower(&user.username))),
            (
                "created_timestamp",
                json!(crate::clock::current_time_millis()),
            ),
            ("service_account_client_link", Value::Null),
            ("not_before", json!(0)),
        ],
    }];
    for (name, values) in &user.attributes {
        for v in values.iter().filter(|v| !v.is_empty()) {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(id, name, v),
            });
        }
    }
    // `RegistrationUserCreation.success`: the terms accepted on the form, with the `TERMS_AND_CONDITIONS` required
    // action enabled, set the attribute and remove the action.
    let terms_done = user.terms_accepted
        && realm
            .required_actions
            .iter()
            .any(|a| a.alias == TERMS_REQUIRED_ACTION && a.enabled);
    if terms_done {
        writes.push(Write::Insert {
            table: "user_attribute",
            values: crate::admin::users::attribute_row(
                id,
                TERMS_ATTRIBUTE,
                &crate::clock::current_time().to_string(),
            ),
        });
    }
    for a in realm
        .required_actions
        .iter()
        .filter(|a| a.enabled && a.default_action)
        .filter(|a| !(terms_done && a.alias == TERMS_REQUIRED_ACTION))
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

/// `UserMapStorage.addUser` without import, then `DefaultUserProfile.create` and `setEnabled(true)` on the
/// `AbstractUserAdapterFederatedStorage` it answers: the federated index row, and the profile as `fed_user_attribute`
/// rows (`EMAIL`, `FIRST_NAME`, `LAST_NAME`, `ENABLED`, the other attributes). No created timestamp, default role or
/// default group is stored (`getRoleMappingsStream` appends the default role's composites when read).
async fn federated_user_writes(
    realm: &Realm,
    user: &NewUser,
    id: &str,
) -> Result<Vec<Write>, String> {
    use crate::providers::custom_storage as cs;
    let mut writes: Vec<Write> = crate::stack::debug_boxed(|| cs::index_write(&realm.id, id))
        .await?
        .into_iter()
        .collect();
    for (name, value) in [
        (cs::EMAIL, &user.email),
        (cs::FIRST_NAME, &user.first_name),
        (cs::LAST_NAME, &user.last_name),
    ] {
        if let Some(v) = value.as_deref().filter(|v| !v.is_empty()) {
            writes.push(cs::attribute_row(&realm.id, id, name, v));
        }
    }
    for (name, values) in &user.attributes {
        for v in values.iter().filter(|v| !v.is_empty()) {
            writes.push(cs::attribute_row(&realm.id, id, name, v));
        }
    }
    writes.push(cs::attribute_row(&realm.id, id, cs::ENABLED, "true"));
    Ok(writes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_double_parses_as_double_parse_double() {
        assert_eq!(java_double("0.7"), Some(0.7));
        assert_eq!(java_double(" 0.5 "), Some(0.5));
        assert_eq!(java_double("0.5d"), Some(0.5));
        assert_eq!(java_double("1e-1"), Some(0.1));
        assert_eq!(java_double(".5"), Some(0.5));
        assert_eq!(java_double("5."), Some(5.0));
        assert_eq!(java_double("-Infinity"), Some(f64::NEG_INFINITY));
        assert_eq!(java_double("0x1p-1"), Some(0.5));
        assert!(java_double("NaN").is_some_and(f64::is_nan));
        for bad in ["", "high", "inf", "nan", ".", "1e", "1,5", "0x1"] {
            assert_eq!(java_double(bad), None, "{bad}");
        }
    }

    #[test]
    fn assessment_verdict_checks_action_validity_and_score() {
        let a = |action: &str, valid: bool, score: f64| {
            json!({
                "tokenProperties": {"action": action, "valid": valid},
                "event": {"expectedAction": "register"},
                "riskAnalysis": {"score": score},
            })
        };
        assert!(assessment_verdict(&a("register", true, 0.7), 0.7));
        assert!(!assessment_verdict(&a("register", true, 0.6), 0.7));
        assert!(!assessment_verdict(&a("register", false, 0.9), 0.7));
        assert!(!assessment_verdict(&a("login", true, 0.9), 0.7));
    }

    /// A listener on 127.0.0.1 answering one request with `answer`; yields the request bytes as received.
    fn assessment_endpoint(answer: &'static str) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://127.0.0.1:{}/v1/projects/the-project/assessments?key=the-api-key",
            listener.local_addr().unwrap().port()
        );
        let handle = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                tcp.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |n| n.trim().parse().unwrap());
            let mut body = vec![0u8; length];
            tcp.read_exact(&mut body).unwrap();
            request.extend_from_slice(&body);
            tcp.write_all(answer.as_bytes()).unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, handle)
    }

    fn enterprise_config() -> HashMap<String, String> {
        [
            ("project.id", "the-project"),
            ("site.key", "the-site-key"),
            ("api.key", "the-api-key"),
            ("action", "signup"),
            ("score.threshold", "0.7"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
    }

    fn assessment_answer(status: &str, body: &str) -> &'static str {
        Box::leak(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        )
    }

    /// `buildAssessmentRequest` on the wire, then the verdict for an accepted, a low-score and a non-200 assessment
    /// (`RegistrationRecaptchaEnterprise.validate`).
    #[test]
    fn enterprise_assessment_request_and_verdicts() {
        let assessment = |score: f64| {
            format!(
                r#"{{"name":"projects/1/assessments/2","event":{{"expectedAction":"signup","siteKey":"the-site-key","token":"tok"}},"riskAnalysis":{{"score":{score},"reasons":[]}},"tokenProperties":{{"valid":true,"hostname":"localhost","action":"signup"}}}}"#
            )
        };
        let request = |port_url: &str, body: &str| {
            let authority = port_url
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap()
                .to_owned();
            format!(
                "POST /v1/projects/the-project/assessments?key=the-api-key HTTP/1.1\r\nContent-type: application/json; charset=utf-8\r\nContent-Length: {}\r\nHost: {authority}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n{body}",
                body.len()
            )
        };
        let config = enterprise_config();
        let sent = r#"{"event":{"token":"tok\"/\u0001","siteKey":"the-site-key","expectedAction":"signup"}}"#;

        // Accepted: valid, the expected action, a score at the threshold.
        let (url, server) = assessment_endpoint(assessment_answer("200 OK", &assessment(0.7)));
        assert_eq!(assess(&url, "tok\"/\u{1}", &config), Ok(true));
        assert_eq!(server.join().unwrap(), request(&url, sent));

        // A score below the threshold.
        let (url, server) = assessment_endpoint(assessment_answer("200 OK", &assessment(0.3)));
        assert_eq!(assess(&url, "tok\"/\u{1}", &config), Ok(false));
        assert_eq!(server.join().unwrap(), request(&url, sent));

        // Not 200: `Could not create reCAPTCHA assessment`, then `Exception(reasonPhrase)` for `recaptchaFailed`.
        let (url, server) = assessment_endpoint(assessment_answer(
            "403 Forbidden",
            r#"{"error":{"code":403,"status":"PERMISSION_DENIED"}}"#,
        ));
        assert_eq!(
            assess(&url, "tok\"/\u{1}", &config),
            Err("java.lang.Exception: Forbidden".to_owned())
        );
        assert_eq!(server.join().unwrap(), request(&url, sent));

        // A configuration without an action leaves `expectedAction` out (`NON_NULL`); a 200 without
        // `tokenProperties` throws.
        let mut partial = config.clone();
        partial.remove("action");
        let (url, server) = assessment_endpoint(assessment_answer("200 OK", "{}"));
        assert!(
            assess(&url, "t", &partial)
                .unwrap_err()
                .starts_with("java.lang.NullPointerException: Cannot invoke \"org.keycloak.authentication.forms.RecaptchaAssessmentResponse$TokenProperties.getAction()\"")
        );
        assert_eq!(
            server.join().unwrap(),
            request(&url, r#"{"event":{"token":"t","siteKey":"the-site-key"}}"#)
        );
    }
}
