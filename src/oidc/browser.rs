//! The browser authentication flow shared by the authorization endpoint (`AuthorizationEndpoint`) and the login
//! actions (`LoginActionsService`): the realm's browser flow as far as keyclaw runs it (the cookie authenticator,
//! the username/password form), the login form (`createLoginUsernamePassword`), the end of a successful flow
//! (`AuthenticationManager.finishedRequiredActions` and `OIDCLoginProtocol.authenticated`: user and client
//! sessions, the SSO cookies, the code and the redirect) and the answers' header layout.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};

use super::acr::{self, AcrStore};
use super::auth_session::{self, AuthSession};
use super::authorize;
use super::conditional_otp;
use super::cookies::Cookies;
use super::event::{EventBuilder, details};
use super::redirect_params::{self, Parts};
use super::session::{self, NewSession, StoredSession};
use crate::http1::{Request, Response};
use crate::json::{JMap, JValue};
use crate::realm::Realm;
use crate::realm::http::{html_security_headers, security_headers};
use crate::realm::model::{Client, Execution};
use crate::store::{self, Write};
use crate::theme::login_forms::{
    AttributeValue, AuthView, ClientView, FormMessage, IdentityProviderView, LoginForms,
    MessageType, Page, RealmView, SelectionView,
};
use crate::theme::messages::locale::{self, LocaleInputs};
use crate::users::User;

/// `CacheControlUtil.noBackButtonCacheControlHeader`.
pub const NO_BACK_BUTTON: &str = "no-store, must-revalidate, max-age=0";

/// The security header set of a redirect, an answer without entity (`DefaultSecurityHeadersProvider.addHeaders`):
/// chosen from the request's media type ([`HeaderSet::Request`], [`crate::admin::security_headers_by_media_type`]), or
/// fixed by a caller that knows it (`true`: the HTML set of a form request; `false`: the generic set).
#[derive(Clone, Copy)]
pub enum HeaderSet<'a> {
    Html,
    Generic,
    Request(&'a Request),
}

impl HeaderSet<'_> {
    /// Whether the HTML set applies, for the callers that still take a bool: a form request, as
    /// `DefaultSecurityHeadersProvider.isHtml` reads it.
    pub fn is_html(self) -> bool {
        match self {
            HeaderSet::Html => true,
            HeaderSet::Generic => false,
            HeaderSet::Request(request) => request.header("Content-Type").is_some_and(|c| {
                c.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            }),
        }
    }
}

impl From<bool> for HeaderSet<'_> {
    fn from(html: bool) -> Self {
        if html {
            HeaderSet::Html
        } else {
            HeaderSet::Generic
        }
    }
}

impl<'a> From<&'a Request> for HeaderSet<'a> {
    fn from(request: &'a Request) -> Self {
        HeaderSet::Request(request)
    }
}

/// Headers an answer gathers while it is built (cookies, cache control), in the order they were added; the rest is
/// added when the answer is made ([`Headers::page`], [`Headers::redirect`]).
#[derive(Default, Clone)]
pub struct Headers(pub Vec<(&'static str, String)>);

impl Headers {
    pub fn push(&mut self, name: &'static str, value: impl Into<String>) {
        self.0.push((name, value.into()));
    }

    pub fn cookies(&mut self, cookies: Cookies<'_>) {
        for c in cookies.into_headers() {
            self.push("Set-Cookie", c);
        }
    }

    /// A rendered page: the gathered headers, the length, then the page's own and the HTML security headers by name.
    pub fn page(self, realm: &Realm, status: u16, language: &str, html: String) -> Response {
        let mut sorted: Vec<(&'static str, String)> =
            html_security_headers(Response::new(status), Some(realm)).headers;
        sorted.push(("Content-Language", language.to_owned()));
        sorted.push(("Content-Type", "text/html;charset=utf-8".to_owned()));
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let mut r = Response::new(status);
        for (k, v) in self.0 {
            r = r.header(k, v);
        }
        r = r.header("content-length", html.len().to_string());
        for (k, v) in sorted {
            r = r.header(k, v);
        }
        // A template page goes through RESTEasy's output stream: Vert.x computes the length.
        r.body(html).length_by_vertx()
    }

    /// A `302` to `location`: the gathered headers, then `Location` and the security headers of `set` by name, then
    /// the empty length.
    pub fn redirect<'a>(
        self,
        realm: &Realm,
        location: &str,
        set: impl Into<HeaderSet<'a>>,
    ) -> Response {
        self.redirect_with(realm, 302, location, set)
    }

    /// A JSON answer (an `ErrorResponseException`'s entity): the gathered headers, the length, then the content type
    /// and the security headers its media types choose, by name.
    pub fn json(self, request: &Request, realm: &Realm, status: u16, body: String) -> Response {
        let typed = Response::new(status).header("Content-Type", "application/json");
        let mut sorted =
            crate::admin::security_headers_by_media_type(typed, request, Some(realm)).headers;
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let mut r = Response::new(status);
        for (k, v) in self.0 {
            r = r.header(k, v);
        }
        r = r.header("content-length", body.len().to_string());
        for (k, v) in sorted {
            r = r.header(k, v);
        }
        r.body(body)
    }

    /// [`Headers::redirect`] with another status (`303` for `Response.seeOther`).
    pub fn redirect_with<'a>(
        self,
        realm: &Realm,
        status: u16,
        location: &str,
        set: impl Into<HeaderSet<'a>>,
    ) -> Response {
        let base = match set.into() {
            HeaderSet::Html => html_security_headers(Response::new(status), Some(realm)),
            HeaderSet::Generic => security_headers(Response::new(status), Some(realm), false),
            HeaderSet::Request(request) => crate::admin::security_headers_by_media_type(
                Response::new(status),
                request,
                Some(realm),
            ),
        };
        let mut sorted = base.headers;
        sorted.push(("Location", location.to_owned()));
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let mut r = Response::new(status);
        for (k, v) in self.0 {
            r = r.header(k, v);
        }
        for (k, v) in sorted {
            r = r.header(k, v);
        }
        if status == 303 {
            r = r.reason("See Other");
        }
        r.header("content-length", "0")
    }
}

/// `URLEncoder.encode(value, UTF-8)` as `OIDCRedirectUriBuilder`'s query and fragment parameters carry values.
pub fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b".-*_".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `OIDCRedirectUriBuilder` for `query` and `fragment` response modes: the parameters in the redirect URI's query or
/// fragment. Those of an answer that the redirect URI already carries are taken out of both first, as Keycloak 26.8.4
/// does.
pub fn redirect_with(redirect_uri: &str, fragment: bool, params: &[(&str, &str)]) -> String {
    let mut uri = Parts::of(redirect_uri);
    uri.remove(&redirect_params::RESPONSE_PARAMS);
    if params.is_empty() {
        return uri.to_string();
    }
    let part = if fragment {
        &mut uri.fragment
    } else {
        &mut uri.query
    };
    let names: Vec<&str> = params.iter().map(|(name, _)| *name).collect();
    let mut joined = part
        .take()
        .and_then(|p| redirect_params::without(p, &names))
        .map(Cow::into_owned)
        .unwrap_or_default();
    for (name, value) in params {
        if !joined.is_empty() {
            joined.push('&');
        }
        joined.push_str(name);
        joined.push('=');
        joined.push_str(&form_encode(value));
    }
    *part = Some(Cow::Owned(joined));
    uri.to_string()
}

#[cfg(test)]
mod redirect_tests {
    use super::redirect_with;

    /// `OIDCRedirectUriBuilderTest` of Keycloak 26.8.4, whole addresses compared.
    #[test]
    fn an_answer_replaces_the_parameters_the_redirect_uri_carries() {
        for (uri, fragment, params, expected) in [
            (
                "https://c/cb",
                false,
                &[("code", "a b"), ("state", "s")][..],
                "https://c/cb?code=a+b&state=s",
            ),
            (
                "https://c/cb?code=x&legit=keep",
                false,
                &[("code", "real")],
                "https://c/cb?legit=keep&code=real",
            ),
            (
                "https://c/cb?c%6Fde=x&legit=keep",
                false,
                &[("code", "real")],
                "https://c/cb?legit=keep&code=real",
            ),
            (
                "https://c/cb??code=x&legit=keep",
                false,
                &[("code", "real")],
                "https://c/cb?legit=keep&code=real",
            ),
            (
                "https://c/cb#state=x",
                false,
                &[("state", "real")],
                "https://c/cb?state=real",
            ),
            (
                "https://c/cb?tab=1#part",
                false,
                &[("code", "real")],
                "https://c/cb?tab=1&code=real#part",
            ),
            (
                "https://c/cb",
                true,
                &[("code", "real")],
                "https://c/cb#code=real",
            ),
            (
                "https://c/cb#",
                true,
                &[("code", "real")],
                "https://c/cb#code=real",
            ),
            (
                "https://c/cb#code=x&custom=keep",
                true,
                &[("code", "real")],
                "https://c/cb#custom=keep&code=real",
            ),
            (
                "https://c/cb#?code=x&custom=keep",
                true,
                &[("code", "real")],
                "https://c/cb#custom=keep&code=real",
            ),
            (
                "https://c/cb?code=x",
                true,
                &[("code", "real")],
                "https://c/cb#code=real",
            ),
            (
                "https://c/cb#not-before-policy=x",
                true,
                &[("not-before-policy", "0")],
                "https://c/cb#not-before-policy=0",
            ),
            (
                "https://c/cb?tab=1&code=x#state=x",
                false,
                &[],
                "https://c/cb?tab=1",
            ),
            (
                "https://c/cb?code=a&state=b&iss=c&access_token=d&id_token=e&response=f&session_state=g&legit=keep",
                false,
                &[],
                "https://c/cb?legit=keep",
            ),
            (
                "com.example.app:/cb",
                false,
                &[("code", "real")],
                "com.example.app:/cb?code=real",
            ),
        ] {
            assert_eq!(redirect_with(uri, fragment, params), expected, "{uri}");
        }
    }
}

/// The executions of the realm's browser flow (`RealmModel.getBrowserFlow`), sub-flows nested, by priority.
pub async fn browser_flow(realm: &Realm) -> Result<Vec<Execution>, String> {
    let Some(flow_id) = realm.column_str("browser_flow").map(str::to_owned) else {
        return Ok(Vec::new());
    };
    Box::pin(flow(&flow_id)).await
}

/// `AuthenticationFlowResolver.resolveBrowserFlow`: the client's `browser` binding override
/// (`getAuthenticationFlowBindingOverride(BROWSER_BINDING)`) when it names an existing flow, else (with a WARN for an
/// override whose flow is gone) the realm's browser flow.
pub async fn browser_flow_for(realm: &Realm, client: &Client) -> Result<Vec<Execution>, String> {
    let Some((_, flow_id)) = client
        .flow_bindings
        .iter()
        .find(|(binding, _)| binding == "browser")
    else {
        return crate::stack::debug_boxed(|| browser_flow(realm)).await;
    };
    let exists = !store::backend()
        .select(
            "authentication_flow",
            &[("id", json!(flow_id)), ("realm_id", json!(realm.id))],
        )
        .await?
        .is_empty();
    if exists {
        return Box::pin(flow(flow_id)).await;
    }
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.models.utils.AuthenticationFlowResolver",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!(
            "Client {} has browser flow override, but this flow '{flow_id}' does not exist, fallback to browser flow",
            client.client_id
        ),
    });
    crate::stack::debug_boxed(|| browser_flow(realm)).await
}

/// [`browser_flow_for`] for a login tab: `AuthenticationFlowResolver.resolveBrowserFlow` first honours the flow the
/// authentication session's `requested-authentication-flow` note names (set by the `auth-flow-enforcer` client policy
/// executor), a missing one being a `ModelException`.
pub async fn browser_flow_for_tab(
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab_id: &str,
) -> Result<Vec<Execution>, String> {
    let state = super::login_actions::required_actions::state(root_id, tab_id);
    let Some(alias) = state.note(acr::REQUESTED_AUTHENTICATION_FLOW) else {
        return crate::stack::debug_boxed(|| browser_flow_for(realm, client)).await;
    };
    let rows = store::backend()
        .select(
            "authentication_flow",
            &[("alias", json!(alias)), ("realm_id", json!(realm.id))],
        )
        .await?;
    match rows.first() {
        Some(row) => Box::pin(flow(row.str("id"))).await,
        None => Err(format!(
            "org.keycloak.models.ModelException: Client {} has requested browser flow {alias}, but this flow does not exist.",
            client.client_id
        )),
    }
}

/// The executions of the flow `flow_id`, sub-flows nested, by priority.
pub async fn flow_of(flow_id: &str) -> Result<Vec<Execution>, String> {
    Box::pin(flow(flow_id)).await
}

async fn flow(flow_id: &str) -> Result<Vec<Execution>, String> {
    let rows = store::backend()
        .select("authentication_execution", &[("flow_id", json!(flow_id))])
        .await?;
    let mut out = Vec::new();
    for e in rows.iter() {
        let sub = e
            .opt("auth_flow_id")
            .filter(|_| truthy(e.value("authenticator_flow")))
            .map(str::to_owned);
        let children = match &sub {
            Some(sub) => Box::pin(flow(sub)).await?,
            None => Vec::new(),
        };
        out.push(Execution {
            id: e.str("id").to_owned(),
            authenticator: e.opt("authenticator").map(str::to_owned),
            requirement: int(e.value("requirement")),
            priority: int(e.value("priority")),
            children,
            flow_id: sub,
        });
    }
    crate::realm::model::sort_executions(&mut out);
    Ok(out)
}

fn truthy(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "t" | "1")))
}

fn int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

/// The first enabled execution of `authenticator` in the flow, sub-flows included.
pub fn find_execution<'a>(flow: &'a [Execution], authenticator: &str) -> Option<&'a Execution> {
    flow.iter().filter(|e| e.requirement != 3).find_map(|e| {
        if e.authenticator.as_deref() == Some(authenticator) {
            Some(e)
        } else {
            find_execution(&e.children, authenticator)
        }
    })
}

/// Whether `user-session-limits` follows an execution that challenges this user (OTP, recovery codes, WebAuthn,
/// click-through) in the flow's order: the limits then run after that challenge's answer, not after the login form
/// (`DefaultAuthenticationFlow` runs the executions in order). Conditional sub-flows count as taken.
pub fn limits_after_challenge(flow: &[Execution], user: &UserFacts) -> bool {
    fn visit(flow: &[Execution], user: &UserFacts, seen: &mut bool) -> Option<bool> {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            match e.authenticator.as_deref() {
                Some("user-session-limits") => return Some(*seen),
                // The conditional form counts as a challenge whatever its votes (they read the request).
                Some("auth-otp-form" | conditional_otp::PROVIDER_ID) if user.otp => *seen = true,
                Some("auth-recovery-authn-code-form") if user.recovery => *seen = true,
                Some("webauthn-authenticator") if user.webauthn => *seen = true,
                Some(a) if crate::providers::click_through::is(Some(a)) => *seen = true,
                a if crate::providers::testsuite::is_push_button(a) => *seen = true,
                _ => {}
            }
            if let Some(found) = visit(&e.children, user, seen) {
                return Some(found);
            }
        }
        None
    }
    visit(flow, user, &mut false).unwrap_or(false)
}

/// A form an authenticator of the browser flow challenges with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `auth-username-password-form` (`UsernamePasswordForm`): the login page.
    UsernamePassword,
    /// The test providers' `testsuite-dummy-click-through` (`crate::providers::click_through`): `terms.ftl`.
    ClickThrough,
    /// `auth-otp-form` (`OTPFormAuthenticator`): `login-otp.ftl`.
    Otp,
    /// `auth-recovery-authn-code-form` (`RecoveryAuthnCodesFormAuthenticator`): `login-recovery-authn-code-input.ftl`.
    RecoveryCodes,
    /// `webauthn-authenticator` (`WebAuthnAuthenticator`): `webauthn-authenticate.ftl` for the flow's user.
    WebAuthn,
    /// `webauthn-authenticator-passwordless` (`WebAuthnPasswordlessAuthenticator`): the same page, the flow's user
    /// when it has one.
    WebAuthnPasswordless,
    /// `identity-provider-redirector` (`IdentityProviderAuthenticator`): a `303` to the broker's login endpoint
    /// ([`Redirector::target`]), no page.
    IdpRedirect,
    /// `organization` (`OrganizationAuthenticator`): the identity-first page, `login-username.ftl`
    /// ([`super::organization`]).
    Organization,
    /// `auth-username-form` (`UsernameForm`): the identity-first page, `login-username.ftl` (`createLoginUsername`).
    Username,
    /// `auth-password-form` (`PasswordForm`): the password-only page, `login-password.ftl` (`createLoginPassword`).
    Password,
    /// No form: `AuthenticationFlowException(CREDENTIAL_SETUP_REQUIRED)` of a required execution the user's
    /// credentials do not configure and whose factory allows no setup (`PasswordForm`), the 400 error page
    /// `credentialSetupRequired` (`handleBrowserException`). An alternative catches it (attempted).
    CredentialSetupRequired,
    /// No form: `deny-access-authenticator` (`DenyAccessAuthenticator`): `context.failure(ACCESS_DENIED)` with the 401
    /// error page of the execution's `denyErrorMessage` (default `access-denied`).
    DenyAccess,
    /// The test providers' `push-button-authenticator` (`PushButtonAuthenticator`): its own hand-written
    /// page ([`crate::providers::testsuite::push_button_page`]), whose post always succeeds.
    PushButton,
    /// `auth-x509-client-username-form` (`X509ClientCertificateAuthenticator`): the identity confirmation page,
    /// `login-x509-info.ftl`, for the user the request's client certificate maps to (the tab's user).
    X509,
    /// `auth-spnego` (`SpnegoAuthenticator`) of an `ALTERNATIVE` execution, no `Authorization` header sent: the `401`
    /// `WWW-Authenticate: Negotiate` page whose form posts back (`optionalChallengeRedirect`); the post attempts it.
    Negotiate,
}

/// `SpnegoAuthenticatorFactory.PROVIDER_ID`.
pub const SPNEGO: &str = "auth-spnego";

/// `X509ClientCertificateAuthenticatorFactory.PROVIDER_ID`.
pub const X509_BROWSER: &str = "auth-x509-client-username-form";

/// The organization authenticator's decision for the request (computed before the walk, [`super::organization`]) and
/// whether the walk reached it (its notes are then committed by the caller).
pub struct OrgStep {
    pub outcome: super::organization::Outcome,
    pub tab: super::organization::Tab,
    pub reached: std::sync::atomic::AtomicBool,
}

impl OrgStep {
    pub fn new(outcome: super::organization::Outcome, tab: super::organization::Tab) -> OrgStep {
        OrgStep {
            outcome,
            tab,
            reached: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// What the identity-provider redirector reads at the authorization endpoint: the request's `kc_idp_hint` (`None` when
/// absent) and the realm's enabled identity providers. Elsewhere (login-actions) the walk has none and the redirector
/// is attempted.
pub struct Redirector<'c> {
    pub hint: Option<&'c str>,
    pub enabled: Vec<String>,
}

impl<'c> Redirector<'c> {
    pub fn of(realm: &Realm, hint: Option<&'c str>) -> Redirector<'c> {
        Redirector {
            hint,
            enabled: realm
                .identity_providers
                .iter()
                .filter(|idp| idp.enabled)
                .filter_map(|idp| idp.alias.clone())
                .collect(),
        }
    }

    /// `IdentityProviderAuthenticator.authenticate`: the hint when present (an empty one is attempted), else the
    /// execution config's `defaultProvider`; `None` (attempted) unless it names an enabled identity provider.
    pub fn target(
        &self,
        e: &Execution,
        configs: &HashMap<String, HashMap<String, String>>,
    ) -> Option<String> {
        let alias = match self.hint {
            Some(hint) => hint.to_owned(),
            None => configs.get(&e.id)?.get("defaultProvider")?.clone(),
        };
        (!alias.is_empty() && self.enabled.contains(&alias)).then_some(alias)
    }
}

/// Where the browser flow stops for a user without SSO (`AuthenticationProcessor.authenticateOnly`).
#[derive(Debug)]
pub enum Step<'a> {
    /// An execution challenges with its form.
    Challenge(&'a Execution, Form),
    /// The flow ran to its end without a challenge and without a user: `AuthenticationFlowError.UNKNOWN_USER`.
    NoUser,
}

/// Where the browser flow stops at the authorization endpoint ([`start_at_authorize`]).
#[derive(Debug)]
pub enum Started<'a> {
    Step(Step<'a>),
    /// The flow ran to its end without a challenge with the user set before it: successful, or not
    /// (`authenticateOnly`'s `AuthenticationFlowException` of the flow's exceptions: `invalid_user_credentials`).
    WithUser {
        successful: bool,
    },
}

/// What the walk knows of the user the flow has authenticated so far (`context.getUser()`).
#[derive(Debug, Default, Clone)]
pub struct UserFacts {
    /// The user's id.
    pub user_id: String,
    /// `configuredFor` of `auth-otp-form`: the user has an OTP credential.
    pub otp: bool,
    /// `configuredFor` of `auth-recovery-authn-code-form`: the user has a `recovery-authn-codes` credential.
    pub recovery: bool,
    /// `configuredFor` of `webauthn-authenticator`: the user has a `webauthn` credential.
    pub webauthn: bool,
    /// `configuredFor` of `webauthn-authenticator-passwordless`: the user has a `webauthn-passwordless` credential.
    pub webauthn_passwordless: bool,
    /// `configuredFor` of the password forms: the user has a password.
    pub password: bool,
    /// `AuthenticatorUtil.getAuthnCredentials`: the credential types the flow has used.
    pub credentials: Vec<String>,
    /// The user has a federated identity of an existing identity provider (`UsernameForm.hasLinkedBrokers`): the
    /// username form is not skipped for it. Set by the async callers ([`UserFacts::with_linked_brokers`]).
    pub linked_brokers: bool,
    /// `areRequiredActionsEnabled` is false for the OTP form (`CONFIGURE_TOTP` not registered or disabled in the realm):
    /// a required OTP form the user has no credential for is `CREDENTIAL_SETUP_REQUIRED` instead of `SETUP_REQUIRED`.
    pub otp_setup_disabled: bool,
    /// The same for the WebAuthn form (`webauthn-register`).
    pub webauthn_setup_disabled: bool,
    /// The user itself, for the conditions that read its attributes (`conditional-user-attribute`).
    pub user: Option<std::sync::Arc<User>>,
    /// `getStoredCredentialsStream` types, distinct, in the user's credential order (the selection list's order).
    pub order: Vec<String>,
    /// `RoleUtils.hasRole`'s effective roles in the string form `conditional-user-role` configures: a realm role's
    /// name, a client role's `<clientId>.<name>` (the user's roles and their groups' own, composites expanded).
    pub roles: Vec<String>,
}

impl UserFacts {
    /// `configuredFor` asks `user.credentialManager().isConfiguredFor(type)`: the linked user storage first (a
    /// `dummy` component configures `test-user`'s password and OTP), then the stored credentials.
    pub fn of(realm: &Realm, user: &User, credentials: &[&str]) -> UserFacts {
        use crate::providers::custom_storage::storage_configured;
        UserFacts {
            user_id: user.id.clone(),
            otp: user.otp().is_some() || storage_configured(realm, user, "otp"),
            recovery: user
                .credentials
                .iter()
                .any(|c| c.kind == "recovery-authn-codes"),
            webauthn: user.credentials.iter().any(|c| c.kind == "webauthn"),
            webauthn_passwordless: user
                .credentials
                .iter()
                .any(|c| c.kind == "webauthn-passwordless"),
            password: user.password().is_some() || storage_configured(realm, user, "password"),
            credentials: credentials.iter().map(|c| (*c).to_owned()).collect(),
            order: user.credentials.iter().fold(Vec::new(), |mut order, c| {
                if !order.contains(&c.kind) {
                    order.push(c.kind.clone());
                }
                order
            }),
            roles: effective_roles(realm, user),
            linked_brokers: false,
            otp_setup_disabled: !required_action_enabled(realm, "CONFIGURE_TOTP"),
            webauthn_setup_disabled: !required_action_enabled(realm, "webauthn-register"),
            user: Some(std::sync::Arc::new(user.clone())),
        }
    }

    /// `userHasRole` of a role in its string form (`getRoleFromString`: `<clientId>.<name>` or a realm role's name): the
    /// user's effective roles ([`UserFacts::roles`]) hold it.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// [`UserFacts::of`] with [`UserFacts::linked_brokers`] read from the store.
    pub async fn of_linked(
        realm: &Realm,
        user: &User,
        credentials: &[&str],
    ) -> Result<UserFacts, String> {
        let mut facts = UserFacts::of(realm, user, credentials);
        facts.linked_brokers =
            crate::stack::debug_boxed(|| linked_brokers(realm, &user.id)).await?;
        Ok(facts)
    }
}

/// The cookie's user of a flow walked from its start, with [`UserFacts::linked_brokers`] read when the flow holds the
/// username form.
async fn with_linked_brokers(
    realm: &Realm,
    flow: &[Execution],
    user: Option<&UserFacts>,
) -> Result<Option<UserFacts>, String> {
    let Some(user) = user else {
        return Ok(None);
    };
    let mut user = user.clone();
    if find_execution(flow, "auth-username-form").is_some() {
        user.linked_brokers =
            crate::stack::debug_boxed(|| linked_brokers(realm, &user.user_id)).await?;
    }
    Ok(Some(user))
}

/// `Authenticator.areRequiredActionsEnabled` for one required action: registered in the realm and enabled.
pub(crate) fn required_action_enabled(realm: &Realm, alias: &str) -> bool {
    realm
        .required_actions
        .iter()
        .any(|a| a.alias == alias && a.enabled)
}

/// `UsernameForm.hasLinkedBrokers` (without a brokered context): a federated identity of the user names an identity
/// provider of the realm.
pub async fn linked_brokers(realm: &Realm, user_id: &str) -> Result<bool, String> {
    let links = store::backend()
        .select("federated_identity", &[("user_id", json!(user_id))])
        .await?;
    Ok(links.iter().any(|l| {
        let alias = l.str("identity_provider");
        realm
            .identity_providers
            .iter()
            .any(|idp| idp.alias.as_deref() == Some(alias))
    }))
}

/// The user's roles with their composites, in `conditional-user-role`'s string form (see [`UserFacts::roles`]).
fn effective_roles(realm: &Realm, user: &User) -> Vec<String> {
    let mut seen: Vec<&str> = Vec::new();
    let mut stack: Vec<&str> = user
        .role_ids
        .iter()
        .chain(user.groups.iter().flat_map(|g| g.role_ids.iter()))
        .map(String::as_str)
        .collect();
    let mut out = Vec::new();
    while let Some(id) = stack.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let Some(role) = realm.roles.get(id) else {
            continue;
        };
        stack.extend(role.composites.iter().map(String::as_str));
        match role.client.as_deref() {
            None => out.push(role.name.clone()),
            Some(client) => {
                if let Some(c) = realm.client_by_id(client) {
                    out.push(format!("{}.{}", c.client_id, role.name));
                }
            }
        }
    }
    out
}

/// The state a walk of the flow reads: the executions that succeeded, the user (when known) and the conditions'
/// configurations (`getAuthenticatorConfig`) by execution id.
pub struct Ctx<'c> {
    pub completed: &'c [&'c str],
    pub user: Option<&'c UserFacts>,
    pub configs: &'c HashMap<String, HashMap<String, String>>,
    /// `realm.isOrganizationsEnabled()` (the organization authenticator's `configuredFor`), when known.
    pub organizations: Option<bool>,
    /// The identity-provider redirector's inputs; `None`: attempted.
    pub redirector: Option<&'c Redirector<'c>>,
    /// The organization authenticator's decision; `None`: the walk cannot run it.
    pub organization: Option<&'c OrgStep>,
    /// The request's headers (`ConditionalOtpFormAuthenticator`'s header votes); `None`: a configuration with a header
    /// pattern is not walkable.
    pub headers: Option<&'c [(String, String)]>,
    /// The user the test providers' pass-through sets: the executions after a reached pass-through see
    /// it as the flow's user when `user` is `None` ([`Ctx::user`]).
    pub pass_through: Option<&'c PassThroughUser>,
}

impl<'c> Ctx<'c> {
    /// `context.getUser()` at the walk's current execution: [`Ctx::user`], else the user of a pass-through the walk
    /// has reached ([`Ctx::pass_through`]).
    pub fn user(&self) -> Option<&'c UserFacts> {
        self.user
            .or_else(|| self.pass_through.filter(|p| p.reached()).map(|p| &p.facts))
    }
}

/// The user a successful [`PassThrough`] sets, as a walk carries it: `PassThroughAuthenticator`'s
/// `setUser` makes it the flow's user for the executions after the pass-through.
#[derive(Debug)]
pub struct PassThroughUser {
    pub facts: UserFacts,
    /// Set by the walk (a `Sync` flag: a [`Ctx`] lives across the async callers' awaits).
    reached: std::sync::atomic::AtomicBool,
}

impl PassThroughUser {
    pub fn new(facts: UserFacts) -> PassThroughUser {
        PassThroughUser {
            facts,
            reached: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The last walk over a [`Ctx`] holding this reached a pass-through (the flow's user is this one from there on).
    pub fn reached(&self) -> bool {
        self.reached.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// How one execution or sub-flow ended (`processSingleFlowExecutionModel` and `isSuccessful`).
#[derive(Debug)]
pub enum Walked<'a> {
    Challenge(&'a Execution, Form),
    Successful,
    NotSuccessful,
}

/// [`first_step`]'s walk itself: how the flow ends without a user (a successful end is one a pass-through sets the user
/// of), the executions after a reached pass-through seeing its user `pass`.
pub fn first_walk<'a>(
    flow: &'a [Execution],
    completed: &[&str],
    pass: Option<&PassThroughUser>,
) -> Option<Walked<'a>> {
    let configs = HashMap::new();
    let ctx = Ctx {
        completed,
        user: None,
        configs: &configs,
        // The organization authenticator (identity-first login) is not ported: its conditional sub-flow is left out
        // as for a realm without organizations.
        organizations: Some(false),
        redirector: None,
        organization: None,
        headers: None,
        pass_through: pass,
    };
    walk(flow, &ctx, None)
}

/// The browser flow's first stop (`DefaultAuthenticationFlow.processFlow` from the top, without a user), the
/// executions in `completed` counting as successful. See [`walk_flow`]. `None` when the flow holds an execution this
/// walk cannot run.
pub fn first_step<'a>(flow: &'a [Execution], completed: &[&str]) -> Option<Step<'a>> {
    match first_walk(flow, completed, None)? {
        Walked::Challenge(e, form) => Some(Step::Challenge(e, form)),
        Walked::Successful | Walked::NotSuccessful => Some(Step::NoUser),
    }
}

/// [`first_step`] from the flow's start; a flow the walk cannot run falls back to its first enabled
/// `auth-username-password-form`, as before the walk existed.
pub fn start(flow: &[Execution]) -> Result<Step<'_>, String> {
    if let Some(step) = first_step(flow, &[]) {
        return Ok(step);
    }
    find_execution(flow, "auth-username-password-form")
        .map(|e| Step::Challenge(e, Form::UsernamePassword))
        .ok_or_else(|| "the realm's browser flow has no enabled auth-username-password-form".into())
}

/// [`start`] at the authorization endpoint, where the identity-provider redirector can redirect (its execution
/// configs read), with the user the cookie authenticator set (a re-authentication or step-up of the SSO session's
/// user) and the authentication's step-up state.
pub async fn start_at_authorize<'a>(
    realm: &Realm,
    flow: &'a [Execution],
    hint: Option<&str>,
    organization: Option<&OrgStep>,
    user: Option<&UserFacts>,
    acr_store: &mut AcrStore,
) -> Result<Started<'a>, String> {
    crate::stack::debug_boxed(|| {
        start_at_authorize_after(
            realm,
            flow,
            hint,
            organization,
            user,
            acr_store,
            &[],
            None,
            None,
        )
    })
    .await
}

/// [`start_at_authorize`] with the executions that ended already (the deployed scripts before the login form), the
/// request's headers ([`Ctx::headers`]) and the user a pass-through of the flow sets (`pass`, a [`PassThrough`] with a
/// user): the executions after a reached pass-through see it, and a walk that reached it and ends
/// successful ends [`Started::WithUser`] ([`PassThroughUser::reached`] tells the caller whether the walk reached it).
#[allow(clippy::too_many_arguments)]
pub async fn start_at_authorize_after<'a>(
    realm: &Realm,
    flow: &'a [Execution],
    hint: Option<&str>,
    organization: Option<&OrgStep>,
    user: Option<&UserFacts>,
    acr_store: &mut AcrStore,
    completed: &[&str],
    headers: Option<&[(String, String)]>,
    pass: Option<&PassThroughUser>,
) -> Result<Started<'a>, String> {
    let configs = crate::stack::debug_boxed(|| execution_configs(realm)).await?;
    let linked = crate::stack::debug_boxed(|| with_linked_brokers(realm, flow, user)).await?;
    let user = linked.as_ref();
    let redirector = Redirector::of(realm, hint);
    let ctx = Ctx {
        completed,
        user,
        configs: &configs,
        organizations: Some(organization.is_some() && super::organization::enabled(realm)),
        redirector: Some(&redirector),
        organization,
        headers,
        pass_through: pass,
    };
    let loa = RefCell::new(std::mem::take(acr_store));
    let walked = walk(flow, &ctx, Some(&loa));
    *acr_store = loa.into_inner();
    Ok(match walked {
        Some(Walked::Challenge(e, form)) => Started::Step(Step::Challenge(e, form)),
        Some(Walked::Successful) if ctx.user().is_some() => Started::WithUser { successful: true },
        Some(Walked::NotSuccessful) if user.is_some() => Started::WithUser { successful: false },
        Some(Walked::Successful | Walked::NotSuccessful) => Started::Step(Step::NoUser),
        None => Started::Step(start(flow)?),
    })
}

/// [`start`] at login-actions (a restarted flow, a pushed request's redirect) with the organization authenticator's
/// decision, the user the cookie authenticator set (a re-authentication or step-up) and the authentication's step-up
/// state.
pub async fn start_with_organization<'a>(
    realm: &Realm,
    flow: &'a [Execution],
    organization: Option<&OrgStep>,
    user: Option<&UserFacts>,
    acr_store: &mut AcrStore,
    headers: Option<&[(String, String)]>,
) -> Result<Started<'a>, String> {
    let configs = crate::stack::debug_boxed(|| execution_configs(realm)).await?;
    let linked = crate::stack::debug_boxed(|| with_linked_brokers(realm, flow, user)).await?;
    let user = linked.as_ref();
    // `IdentityProviderAuthenticator` without a request hint (the `kc_idp_hint` is not kept on the tab): its
    // `defaultProvider` only.
    let redirector = Redirector::of(realm, None);
    let ctx = Ctx {
        completed: &[],
        user,
        configs: &configs,
        organizations: Some(organization.is_some() && super::organization::enabled(realm)),
        redirector: Some(&redirector),
        organization,
        headers,
        pass_through: None,
    };
    let loa = RefCell::new(std::mem::take(acr_store));
    let walked = walk(flow, &ctx, Some(&loa));
    *acr_store = loa.into_inner();
    Ok(match walked {
        Some(Walked::Challenge(e, form)) => Started::Step(Step::Challenge(e, form)),
        Some(Walked::Successful) if user.is_some() => Started::WithUser { successful: true },
        Some(Walked::NotSuccessful) if user.is_some() => Started::WithUser { successful: false },
        Some(Walked::Successful | Walked::NotSuccessful) => Started::Step(Step::NoUser),
        None => Started::Step(start(flow)?),
    })
}

/// The broker login endpoint the redirector of `e` sends the tab to (`Urls.identityProviderAuthnRequest`), with the
/// tab's code (`getOrGenerateCode`, kept in `tab`) and its `login_hint` note.
pub async fn idp_redirect_location(
    request: &Request,
    realm: &Realm,
    tab: &mut AuthSession,
    e: &Execution,
    hint: Option<&str>,
) -> Result<Option<String>, String> {
    let configs = crate::stack::debug_boxed(|| execution_configs(realm)).await?;
    let redirector = Redirector::of(realm, hint);
    let Some(alias) = redirector.target(e, &configs) else {
        return Ok(None);
    };
    let login_hint = tab.note("login_hint").map(str::to_owned);
    Ok(Some(broker_location(
        request,
        realm,
        tab,
        &alias,
        login_hint.as_deref(),
    )))
}

/// `Urls.identityProviderAuthnRequest` for the tab (`IdentityProviderAuthenticator.redirect`): the broker's login
/// endpoint with the tab's code (`getOrGenerateCode`, kept in `tab`) and the login hint.
pub fn broker_location(
    request: &Request,
    realm: &Realm,
    tab: &mut AuthSession,
    alias: &str,
    login_hint: Option<&str>,
) -> String {
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let enc = crate::theme::login_forms::encode_query;
    let mut location = format!(
        "{}?session_code={}&client_id={}&tab_id={}&client_data={}",
        super::verify::realm_base(request, realm).join(&format!("/broker/{}/login", enc(&alias))),
        enc(&code),
        enc(&tab.client_id),
        enc(&tab.tab_id),
        enc(&tab.client_data)
    );
    if let Some(login_hint) = login_hint {
        // RESTEasy's `queryParam` encoding: `URLEncoder`'s, a space as `%20`.
        location.push_str(&format!(
            "&login_hint={}",
            form_encode(login_hint).replace('+', "%20")
        ));
    }
    location
}

/// `DefaultAuthenticationFlow.processFlow` from the top after an action: on each level the `REQUIRED` and
/// `CONDITIONAL` executions run in order (conditions themselves left out) and the alternatives only when there are
/// none; an alternative that holds a completed execution is the one the flow resumes in (the ones before it were
/// attempted). A `CONDITIONAL` sub-flow not resumed in is left out when one of its conditions does not match
/// (`isConditionalSubflowDisabled`). The cookie and identity-provider redirector authenticators are attempted (the
/// caller has tried the SSO cookie; `kc_idp_hint` is not ported). `None` when the flow holds an execution or a
/// condition this walk cannot run.
pub fn walk_flow<'a>(flow: &'a [Execution], ctx: &Ctx<'_>) -> Option<Walked<'a>> {
    walk(flow, ctx, None)
}

/// [`walk_flow`] with the authentication's step-up state: `conditional-level-of-authentication` conditions are
/// evaluated over it (`ConditionalLoaAuthenticator.matchCondition`), and a sub-flow holding one that ends successful
/// runs their `onParentFlowSuccess` (once per sub-flow). The caller saves the store whatever the outcome and runs
/// `onTopFlowSuccess` ([`AcrStore::on_top_flow_success`]) when the flow is successful.
pub fn walk_flow_loa<'a>(
    flow: &'a [Execution],
    ctx: &Ctx<'_>,
    loa: &RefCell<AcrStore>,
) -> Option<Walked<'a>> {
    walk(flow, ctx, Some(loa))
}

/// The step-up store of the tab at the start of a walk (its tab state's auth notes, its client notes).
pub fn acr_store(root_id: &str, tab: &AuthSession) -> AcrStore {
    let state = super::login_actions::required_actions::state(root_id, &tab.tab_id);
    AcrStore::load(&state, tab, crate::clock::current_time())
}

/// Saves the store into the tab's state.
pub fn save_acr_store(root_id: &str, tab_id: &str, store: &AcrStore) {
    use super::login_actions::required_actions;
    let mut state = required_actions::state(root_id, tab_id);
    store.save(&mut state);
    required_actions::put_state(root_id, tab_id, state);
}

pub mod selection;

fn is_condition(e: &Execution) -> bool {
    e.authenticator
        .as_deref()
        .is_some_and(|a| a.starts_with("conditional-"))
}

fn holds_completed(e: &Execution, ctx: &Ctx<'_>) -> bool {
    e.children
        .iter()
        .any(|c| ctx.completed.contains(&c.id.as_str()) || holds_completed(c, ctx))
}

type Loa<'l> = Option<&'l RefCell<AcrStore>>;

thread_local! {
    /// The top-level flow of the walk in progress, for `conditional-sub-flow-executed`, which looks for the sub-flow it
    /// checks in the whole top-level flow (`context.getTopLevelFlow()`); set only for a flow that holds such a condition.
    static TOP_FLOW: RefCell<Option<Vec<Execution>>> = const { RefCell::new(None) };
    /// The test providers' `custom-callback-authenticator` ran successfully in the walk in progress: its
    /// `onTopFlowSuccess` runs when the top flow is successful ([`custom_callback_reached`]).
    static CALLBACK_REACHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the last [`walk`] on this thread reached a successful `custom-callback-authenticator` (its factory id is
/// among `AuthenticatorUtil.getAuthCallbacksFactoryIds`, so `onTopFlowSuccess` runs).
pub fn custom_callback_reached() -> bool {
    CALLBACK_REACHED.with(std::cell::Cell::get)
}

fn holds_sub_flow_condition(executions: &[Execution]) -> bool {
    executions.iter().any(|e| {
        e.authenticator.as_deref() == Some("conditional-sub-flow-executed")
            || holds_sub_flow_condition(&e.children)
    })
}

fn walk<'a>(executions: &'a [Execution], ctx: &Ctx<'_>, loa: Loa<'_>) -> Option<Walked<'a>> {
    if let Some(p) = ctx.pass_through {
        p.reached.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    CALLBACK_REACHED.with(|c| c.set(false));
    if !holds_sub_flow_condition(executions) {
        return walk_level(executions, ctx, loa, true);
    }
    let previous = TOP_FLOW.with(|t| t.replace(Some(executions.to_vec())));
    let walked = walk_level(executions, ctx, loa, true);
    TOP_FLOW.with(|t| *t.borrow_mut() = previous);
    walked
}

/// `locateExecutionFlowToCheck`: the execution of the sub-flow `flow_id` in the flow, at any depth.
fn flow_execution<'a>(executions: &'a [Execution], flow_id: &str) -> Option<&'a Execution> {
    executions.iter().find_map(|e| {
        if e.flow_id.as_deref() == Some(flow_id) {
            Some(e)
        } else {
            flow_execution(&e.children, flow_id)
        }
    })
}

/// Whether the sub-flow execution ended `ExecutionStatus.SUCCESS`: recorded so, or entered (a conditional sub-flow
/// whose conditions match, or that holds a completed execution) and walked to a successful end.
fn flow_succeeded(e: &Execution, ctx: &Ctx<'_>, loa: Loa<'_>) -> bool {
    if ctx.completed.contains(&e.id.as_str()) {
        return true;
    }
    if e.requirement == 3 {
        return false;
    }
    if e.requirement == 1
        && !holds_completed(e, ctx)
        && subflow_disabled(e, ctx, loa) != Some(false)
    {
        return false;
    }
    matches!(
        walk_level(&e.children, ctx, loa, false),
        Some(Walked::Successful)
    )
}

/// One level of [`walk`]; `top` for the top-level flow, whose alternatives' caught `AuthenticationFlowException`s
/// (`getFlowExceptions`) are the flow's failure when no alternative succeeds (`authenticateOnly`), while a sub-flow's
/// are dropped (its parent sees it unsuccessful).
fn walk_level<'a>(
    executions: &'a [Execution],
    ctx: &Ctx<'_>,
    loa: Loa<'_>,
    top: bool,
) -> Option<Walked<'a>> {
    let enabled: Vec<&Execution> = executions
        .iter()
        .filter(|e| e.requirement != 3 && !is_condition(e))
        .collect();
    let any_required = enabled.iter().any(|e| matches!(e.requirement, 0 | 1));
    if any_required {
        // `fillListsOfExecutions`: alternatives beside required executions are ignored, so a level whose required
        // executions are all left out (disabled conditional sub-flows) has nothing to succeed with.
        let mut ran = false;
        for e in enabled.iter().filter(|e| matches!(e.requirement, 0 | 1)) {
            if e.requirement == 1 {
                if e.authenticator.is_some() {
                    return None;
                }
                if !ctx.completed.contains(&e.id.as_str())
                    && !holds_completed(e, ctx)
                    && subflow_disabled(e, ctx, loa)?
                {
                    continue;
                }
            }
            ran = true;
            match run(e, ctx, loa)? {
                Walked::Successful => {}
                other => return Some(other),
            }
        }
        return Some(if ran {
            Walked::Successful
        } else {
            Walked::NotSuccessful
        });
    }
    let alternatives: Vec<&Execution> =
        enabled.into_iter().filter(|e| e.requirement == 2).collect();
    if let Some(done) = alternatives
        .iter()
        .find(|e| ctx.completed.contains(&e.id.as_str()))
    {
        // A Kerberos login ahead of the walk sets the user like the pass-through (see `run`).
        if matches!(done.authenticator.as_deref(), Some(PASSTHROUGH | SPNEGO)) {
            reach_pass_through(ctx);
        }
        return Some(Walked::Successful);
    }
    let resumed = alternatives.iter().position(|e| holds_completed(e, ctx));
    // Another option the selection offers: an alternative that is not attempted on every walk (the cookie, the
    // `auth-spnego` (no `requiresUser`, never offered), the redirector, the organization authenticator) and is not the passwordless execution itself.
    let others = alternatives.iter().any(|a| {
        !matches!(
            a.authenticator.as_deref(),
            Some(
                "auth-cookie"
                    | "identity-provider-redirector"
                    | "organization"
                    | "webauthn-authenticator-passwordless"
            )
        )
    });
    let level = alternatives.clone();
    let mut caught = None;
    for e in alternatives.into_iter().skip(resumed.unwrap_or(0)) {
        let e = preferred_option(e, &level, executions, ctx);
        // `processSingleFlowExecutionModel` with `createAuthenticationSelectionList` non-empty: without a user the
        // credential based `webauthn-authenticator-passwordless` is not an option, so the first other option of the
        // level (the username/password form) stands in for it.
        if others
            && ctx.user().is_none()
            && e.authenticator.as_deref() == Some("webauthn-authenticator-passwordless")
        {
            continue;
        }
        match run(e, ctx, loa)? {
            Walked::NotSuccessful => {}
            // An alternative catches `CREDENTIAL_SETUP_REQUIRED` (attempted; `afeList`).
            caught_here @ Walked::Challenge(_, Form::CredentialSetupRequired) => {
                caught.get_or_insert(caught_here);
            }
            other => return Some(other),
        }
    }
    Some(match caught {
        Some(failure) if top => failure,
        _ => Walked::NotSuccessful,
    })
}

/// The credential type an execution validates (`CredentialValidator.getType`), for the executions that are one.
fn credential_kind(e: &Execution) -> Option<&'static str> {
    match e.authenticator.as_deref()? {
        "auth-password-form" => Some("password"),
        "auth-otp-form" | "reset-otp" | conditional_otp::PROVIDER_ID => Some("otp"),
        "auth-recovery-authn-code-form" => Some("recovery-authn-codes"),
        "webauthn-authenticator" => Some("webauthn"),
        "webauthn-authenticator-passwordless" => Some("webauthn-passwordless"),
        _ => None,
    }
}

/// `processSingleFlowExecutionModel` called from a flow: the execution shown is the first of its selection list
/// (`createAuthenticationSelectionList`), the credential based ones in the user's credential order before the others, so
/// a user holding a credential of an alternative's type is offered it before an earlier non-credential alternative.
fn preferred_option<'a>(
    e: &'a Execution,
    level: &[&'a Execution],
    executions: &'a [Execution],
    ctx: &Ctx<'_>,
) -> &'a Execution {
    let Some(user) = ctx.user() else {
        return e;
    };
    if e.authenticator.is_none() {
        return e;
    }
    let processed = |x: &Execution| {
        ctx.completed.contains(&x.id.as_str())
            || ctx
                .completed
                .iter()
                .any(|c| c.strip_prefix(ATTEMPTED) == Some(x.id.as_str()))
    };
    // `createAuthenticationSelectionList`: the level's credential based options, its alternative sub-flows included
    // (`addAllExecutionsFromSubflow`), in the user's credential order; the first is the one shown.
    let mut options = selection::level_credential_options(ctx, executions);
    if options.is_empty() {
        options = level.iter().copied().filter(|a| !processed(a)).collect();
    }
    for kind in &user.order {
        if let Some(found) = options
            .iter()
            .find(|a| credential_kind(a) == Some(kind.as_str()))
        {
            return found;
        }
    }
    e
}

/// The prefix of an entry of [`Ctx::completed`] that names an execution that ended `ATTEMPTED` (`context.attempted()`)
/// instead of successful: the walk does not run it again and it is not successful.
pub const ATTEMPTED: &str = "attempted:";

fn run<'a>(e: &'a Execution, ctx: &Ctx<'_>, loa: Loa<'_>) -> Option<Walked<'a>> {
    if ctx.completed.contains(&e.id.as_str()) {
        // A Kerberos login ahead of the walk ([`crate::kerberos::federation`]) sets the user like the pass-through.
        if matches!(e.authenticator.as_deref(), Some(PASSTHROUGH | SPNEGO)) {
            reach_pass_through(ctx);
        }
        return Some(Walked::Successful);
    }
    if ctx
        .completed
        .iter()
        .any(|c| c.strip_prefix(ATTEMPTED) == Some(e.id.as_str()))
    {
        return Some(Walked::NotSuccessful);
    }
    match e.authenticator.as_deref() {
        None => {
            let walked = walk_level(&e.children, ctx, loa, false)?;
            if let (Walked::Successful, Some(loa)) = (&walked, loa) {
                // `setExecutionStatus(SUCCESS)` of a sub-flow: `checkAuthCallback` of its LoA conditions.
                let conditions: Vec<(Option<i64>, i64)> = e
                    .children
                    .iter()
                    .filter(|c| {
                        c.requirement != 3 && c.authenticator.as_deref() == Some(acr::LOA_CONDITION)
                    })
                    .map(|c| {
                        let config = ctx.configs.get(&c.id);
                        (acr::condition_level(config), acr::condition_max_age(config))
                    })
                    .collect();
                loa.borrow_mut().on_parent_flow_success(&e.id, &conditions);
            }
            Some(walked)
        }
        Some("auth-cookie") => Some(Walked::NotSuccessful),
        // `SpnegoAuthenticator.authenticate` without an `Authorization` header forces the optional challenge (a
        // required execution answers the error page instead, not walked); with one the token is validated.
        Some(SPNEGO)
            if matches!(e.requirement, 0 | 2)
                && ctx.headers.is_some_and(|h| {
                    !h.iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                }) =>
        {
            Some(Walked::Challenge(e, Form::Negotiate))
        }
        // With an `Authorization` header the token was validated ahead of the walk (`completed` holds the execution
        // when it authenticated a user): any other outcome is `attempted()`.
        Some(SPNEGO) if ctx.headers.is_some() => Some(Walked::NotSuccessful),
        // `X509ClientCertificateAuthenticator.authenticate`: no client certificate is attempted; with one the
        // callers decide ahead of the walk ([`crate::oidc::password::x509::browser`]): an attempted one is among
        // `completed` as `ATTEMPTED`, any other shows the confirmation page.
        Some(X509_BROWSER) => Some(if crate::tls::client_certificates().is_empty() {
            Walked::NotSuccessful
        } else {
            Walked::Challenge(e, Form::X509)
        }),
        Some("identity-provider-redirector") => Some(
            match ctx.redirector.and_then(|r| r.target(e, ctx.configs)) {
                Some(_) => Walked::Challenge(e, Form::IdpRedirect),
                None => Walked::NotSuccessful,
            },
        ),
        Some("auth-username-password-form") => Some(Walked::Challenge(e, Form::UsernamePassword)),
        // `UsernameForm.authenticate`: skipped (`success`) for a user already set (a re-authentication) unless the user
        // has a linked identity provider to re-authenticate with.
        // `DenyAccessAuthenticator`, `AllowAccessAuthenticator`.
        Some("deny-access-authenticator") => Some(Walked::Challenge(e, Form::DenyAccess)),
        Some("allow-access-authenticator") => Some(Walked::Successful),
        // The test providers' `DelayedAuthenticator`: succeeds after sleeping its `delay` (a divergence: the walk does
        // not sleep).
        Some("delayed-authenticator")
            if crate::providers::enabled(crate::providers::Known::TestsuiteProviders) =>
        {
            Some(Walked::Successful)
        }
        // The test providers' `SetUserAttributeAuthenticator` (`requiresUser`): succeeds; its write is the caller's
        // ([`set_attribute_executions`]).
        Some("set-attribute") => ctx.user().map(|_| Walked::Successful),
        Some("auth-username-form") => Some(match ctx.user() {
            Some(u) if !u.linked_brokers => Walked::Successful,
            _ => Walked::Challenge(e, Form::Username),
        }),
        // `PasswordForm`: `requiresUser` (none: `UNKNOWN_USER`, not walked); configured for a user with a password; an
        // alternative not configured is attempted, a required one is `CREDENTIAL_SETUP_REQUIRED` (not walked).
        Some("auth-password-form") => match ctx.user() {
            Some(u) if u.password => Some(Walked::Challenge(e, Form::Password)),
            Some(_) if e.requirement == 2 => Some(Walked::NotSuccessful),
            Some(_) => Some(Walked::Challenge(e, Form::CredentialSetupRequired)),
            None => None,
        },
        // `UserSessionLimitsAuthenticator`: `login_actions` runs it ([`limits_after_challenge`] says when);
        // for the walk it passes. Without a user the walk cannot place it.
        Some("user-session-limits") => ctx.user().map(|_| Walked::Successful),
        Some("organization") => {
            let step = ctx.organization?;
            step.reached
                .store(true, std::sync::atomic::Ordering::Relaxed);
            use super::organization::Outcome;
            Some(match step.outcome {
                Outcome::Attempted => Walked::NotSuccessful,
                Outcome::Success => Walked::Successful,
                _ => Walked::Challenge(e, Form::Organization),
            })
        }
        // `requiresUser`; an alternative not configured for the user is attempted (`CREDENTIAL_SETUP_REQUIRED` caught
        // by the alternatives' loop), a required one is `SETUP_REQUIRED` and counts as successful
        // (`DefaultAuthenticationFlow.processSingleFlowExecutionModel`; [`setup_required`] names it).
        // `ConditionalOtpFormAuthenticator` (an `OTPFormAuthenticator`): for a user configured for it the votes decide
        // between the form and `success()`; otherwise as the OTP form ([`conditional_otp_required`] decides its setup
        // action).
        Some(conditional_otp::PROVIDER_ID) => match ctx.user() {
            Some(u) if u.otp => {
                let empty = HashMap::new();
                let config = ctx.configs.get(&e.id).unwrap_or(&empty);
                let headers = if conditional_otp::reads_headers(config) {
                    ctx.headers?
                } else {
                    &[]
                };
                let votes =
                    conditional_otp::votes(u.user.as_deref()?, |r| u.has_role(r), headers, config);
                Some(if conditional_otp::show(votes, config) {
                    Walked::Challenge(e, Form::Otp)
                } else {
                    Walked::Successful
                })
            }
            Some(_) if e.requirement == 2 => Some(Walked::NotSuccessful),
            Some(u) if e.requirement == 0 && u.otp_setup_disabled => {
                Some(Walked::Challenge(e, Form::CredentialSetupRequired))
            }
            Some(_) if e.requirement == 0 => Some(Walked::Successful),
            _ => None,
        },
        Some("auth-otp-form") => match ctx.user() {
            Some(u) if u.otp => Some(Walked::Challenge(e, Form::Otp)),
            Some(_) if e.requirement == 2 => Some(Walked::NotSuccessful),
            Some(u) if e.requirement == 0 && u.otp_setup_disabled => {
                Some(Walked::Challenge(e, Form::CredentialSetupRequired))
            }
            Some(_) if e.requirement == 0 => Some(Walked::Successful),
            _ => None,
        },
        // `RecoveryAuthnCodesFormAuthenticator`: `requiresUser`, configured for a user with the credential.
        Some("auth-recovery-authn-code-form") => match ctx.user() {
            Some(u) if u.recovery => Some(Walked::Challenge(e, Form::RecoveryCodes)),
            Some(_) if e.requirement == 2 => Some(Walked::NotSuccessful),
            Some(_) if e.requirement == 0 => Some(Walked::Successful),
            _ => None,
        },
        // `WebAuthnAuthenticator`: `requiresUser`, configured for a user with a `webauthn` credential.
        Some("webauthn-authenticator") => match ctx.user() {
            Some(u) if u.webauthn => Some(Walked::Challenge(e, Form::WebAuthn)),
            Some(_) if e.requirement == 2 => Some(Walked::NotSuccessful),
            Some(u) if e.requirement == 0 && u.webauthn_setup_disabled => {
                Some(Walked::Challenge(e, Form::CredentialSetupRequired))
            }
            Some(_) if e.requirement == 0 => Some(Walked::Successful),
            _ => None,
        },
        // `WebAuthnPasswordlessAuthenticator`: no `requiresUser`; a user without a passwordless credential is
        // `CREDENTIAL_SETUP_REQUIRED` (the factory allows no user setup), attempted when the execution is an
        // alternative.
        Some("webauthn-authenticator-passwordless") => match ctx.user() {
            Some(u) if !u.webauthn_passwordless => {
                (e.requirement == 2).then_some(Walked::NotSuccessful)
            }
            _ => Some(Walked::Challenge(e, Form::WebAuthnPasswordless)),
        },
        a if crate::providers::click_through::is(a) => {
            Some(Walked::Challenge(e, Form::ClickThrough))
        }
        // `PushButtonAuthenticator.authenticate`: no `requiresUser`, always its page.
        a if crate::providers::testsuite::is_push_button(a) => {
            Some(Walked::Challenge(e, Form::PushButton))
        }
        // The test providers' `CustomAuthenticationFlowCallback`: no `requiresUser`, `authenticate` is `success()`.
        a if is_custom_callback(a) => {
            CALLBACK_REACHED.with(|c| c.set(true));
            Some(Walked::Successful)
        }
        // The test providers' `ExpectedParamAuthenticator` is decided ahead of the walk from the tab's notes
        // ([`expected_param_outcomes`]): it is among `completed` or `ATTEMPTED` then, else not walkable.
        // A deployed script authenticator: `login_actions` runs it at its place in the flow ahead of the
        // walk and counts it among `completed` (or `ATTEMPTED`), so the one not run yet is not this walk's concern.
        // (`script-<file>` ids, `DeployedScriptAuthenticatorFactory`; one that is not deployed is not run at all.)
        Some(a) if a.starts_with("script-") => Some(Walked::Successful),
        // The test providers' pass-through: its outcome is decided ahead of the walk ([`PassThrough`]);
        // one not among the attempted succeeds, and the executions after it see the user it sets.
        Some(PASSTHROUGH) if super::password::test_providers_deployed() => {
            reach_pass_through(ctx);
            Some(Walked::Successful)
        }
        Some(_) => None,
    }
}

/// A successful pass-through reached: its user is the flow's from here on ([`Ctx::user`]).
fn reach_pass_through(ctx: &Ctx<'_>) {
    if let Some(p) = ctx.pass_through {
        p.reached.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The executions the walk of `flow` leaves `SETUP_REQUIRED` for the user in `ctx`: a `REQUIRED` OTP or recovery-code form the
/// user has no credential for (`factory.isUserSetupAllowed() && model.isRequired()`; the status is stored per tab, and the
/// authenticator's `setRequiredActions` adds `CONFIGURE_TOTP` to the authentication session). Sub-flows are entered the way
/// the walk enters them: required ones, conditional ones whose conditions match.
pub fn setup_required<'a>(flow: &'a [Execution], ctx: &Ctx<'_>) -> Vec<&'a Execution> {
    setup_required_from(flow, ctx, None)
}

/// `ConditionalOtpFormAuthenticator.setRequiredActions`: `CONFIGURE_TOTP` only when `isOTPRequired` holds for the
/// walk's user over the realm's conditional OTP configurations (the executions' configurations), with the request's
/// headers.
pub fn conditional_otp_required(ctx: &Ctx<'_>) -> bool {
    let Some((facts, user)) = ctx.user().and_then(|u| Some((u, u.user.as_deref()?))) else {
        return true;
    };
    let headers = ctx.headers.unwrap_or_default();
    conditional_otp::required(ctx.configs.values(), |config| {
        conditional_otp::votes(user, |r| facts.has_role(r), headers, config)
    })
}

/// [`setup_required`] for a flow walked from its start with the user already set (`start`: a step-up after the cookie
/// authenticator, with the authentication's step-up state its LoA conditions read): the first alternative sub-flow, the
/// one the walk enters, is entered too.
pub fn setup_required_from<'a>(
    flow: &'a [Execution],
    ctx: &Ctx<'_>,
    start: Option<&RefCell<AcrStore>>,
) -> Vec<&'a Execution> {
    fn level<'a>(
        executions: &'a [Execution],
        ctx: &Ctx<'_>,
        start: &mut bool,
        loa: Loa<'_>,
        out: &mut Vec<&'a Execution>,
    ) {
        for e in executions
            .iter()
            .filter(|e| e.requirement != 3 && !is_condition(e))
        {
            match e.authenticator.as_deref() {
                Some("auth-otp-form" | conditional_otp::PROVIDER_ID)
                    if e.requirement == 0
                        && ctx.user().is_some_and(|u| !u.otp && !u.otp_setup_disabled) =>
                {
                    out.push(e)
                }
                Some("auth-recovery-authn-code-form")
                    if e.requirement == 0 && ctx.user().is_some_and(|u| !u.recovery) =>
                {
                    out.push(e)
                }
                Some("webauthn-authenticator")
                    if e.requirement == 0
                        && ctx
                            .user()
                            .is_some_and(|u| !u.webauthn && !u.webauthn_setup_disabled) =>
                {
                    out.push(e)
                }
                // The walk resumes in an alternative sub-flow that holds a completed execution.
                None if (e.requirement == 2 && holds_completed(e, ctx))
                    || (e.requirement == 2 && std::mem::take(start))
                    || e.requirement == 0
                    || (e.requirement == 1 && subflow_disabled(e, ctx, loa) == Some(false)) =>
                {
                    level(&e.children, ctx, start, loa, out)
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    let mut entering = start.is_some();
    level(flow, ctx, &mut entering, start, &mut out);
    out
}

/// The test providers' `set-attribute` executions a walk over `ctx` runs before it stops at the execution `stop` (its
/// challenge; `None`: the whole flow), in the flow's order: required ones of the levels it enters (required sub-flows,
/// conditional ones whose conditions match or that it resumes in, alternative sub-flows it resumes in). The conditions
/// are read before any of them writes, as the flow evaluates a sub-flow's conditions before its executions.
pub fn set_attribute_executions<'a>(
    flow: &'a [Execution],
    ctx: &Ctx<'_>,
    stop: Option<&str>,
) -> Vec<&'a Execution> {
    fn level<'a>(
        executions: &'a [Execution],
        ctx: &Ctx<'_>,
        stop: Option<&str>,
        out: &mut Vec<&'a Execution>,
    ) -> bool {
        for e in executions
            .iter()
            .filter(|e| e.requirement != 3 && !is_condition(e))
        {
            if Some(e.id.as_str()) == stop {
                return true;
            }
            match e.authenticator.as_deref() {
                Some("set-attribute") if e.requirement == 0 => out.push(e),
                None if e.requirement == 0
                    || (e.requirement == 2 && holds_completed(e, ctx))
                    || (e.requirement == 1
                        && conditional_subflow_runs(e, ctx, None) == Some(true)) =>
                {
                    if level(&e.children, ctx, stop, out) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
    let mut out = Vec::new();
    level(flow, ctx, stop, &mut out);
    out
}

/// Whether the CONDITIONAL sub-flow `e` is entered by a walk that has not entered it yet: it holds a completed
/// execution (the walk resumes in it) or its conditions match (`isConditionalSubflowDisabled`). `None` for a condition
/// the walk cannot evaluate.
pub fn conditional_subflow_runs(
    e: &Execution,
    ctx: &Ctx<'_>,
    loa: Option<&RefCell<AcrStore>>,
) -> Option<bool> {
    if ctx.completed.contains(&e.id.as_str()) || holds_completed(e, ctx) {
        return Some(true);
    }
    subflow_disabled(e, ctx, loa).map(|disabled| !disabled)
}

/// `isConditionalSubflowDisabled`: no enabled condition, or one that does not match. `None` for a condition the walk
/// cannot evaluate.
fn subflow_disabled(flow: &Execution, ctx: &Ctx<'_>, loa: Loa<'_>) -> Option<bool> {
    let conditions: Vec<&Execution> = flow
        .children
        .iter()
        .filter(|e| e.requirement != 3 && is_condition(e))
        .collect();
    if conditions.is_empty() {
        return Some(true);
    }
    for c in conditions {
        if !matches_condition(c, flow, ctx, loa)? {
            return Some(true);
        }
    }
    Some(false)
}

/// `ConditionalAuthenticator.matchCondition` of the ported conditions.
fn matches_condition(
    condition: &Execution,
    flow: &Execution,
    ctx: &Ctx<'_>,
    loa: Loa<'_>,
) -> Option<bool> {
    match condition.authenticator.as_deref()? {
        // `ConditionalLoaAuthenticator.matchCondition` over the authentication's `AcrStore` (none: not walkable).
        acr::LOA_CONDITION => {
            let config = ctx.configs.get(&condition.id);
            Some(
                loa?.borrow_mut()
                    .match_condition(acr::condition_level(config), acr::condition_max_age(config)),
            )
        }
        // `ConditionalUserConfiguredAuthenticator`: the flow's required authenticators all configured for the user,
        // else any of its alternatives, else true; without a user nothing is configured.
        "conditional-user-configured" => {
            let others: Vec<&Execution> = flow
                .children
                .iter()
                .filter(|e| e.id != condition.id && e.authenticator.is_some() && !is_condition(e))
                .collect();
            let required: Vec<&&Execution> = others.iter().filter(|e| e.requirement == 0).collect();
            let alternatives: Vec<&&Execution> =
                others.iter().filter(|e| e.requirement == 2).collect();
            if !required.is_empty() {
                let mut all = true;
                for e in required {
                    all &= configured_for(e, ctx)?;
                }
                Some(all)
            } else if !alternatives.is_empty() {
                let mut any = false;
                for e in alternatives {
                    any |= configured_for(e, ctx)?;
                }
                Some(any)
            } else {
                Some(true)
            }
        }
        // `ConditionalCredentialAuthenticator`: whether a configured credential type is among the ones the flow used
        // (`none` when it used none), or is not (`included` false).
        "conditional-credential" => {
            let empty = HashMap::new();
            let config = ctx.configs.get(&condition.id).unwrap_or(&empty);
            let wanted: Vec<&str> = config
                .get("credentials")
                .map(|c| c.split("##").collect())
                .unwrap_or_default();
            let included = config
                .get("included")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let none = vec!["none".to_owned()];
            let used = match ctx.user() {
                Some(u) if !u.credentials.is_empty() => &u.credentials,
                _ => &none,
            };
            let hit = wanted.iter().any(|w| used.iter().any(|u| u == w));
            Some(if included { hit } else { !hit })
        }
        // `ConditionalUserAttributeValue.matchCondition`: a value of the user's attribute equals the expected one (or
        // matches it as a regex), else (`include_group_attributes`) one of its groups' values does; `not` inverts. No
        // user (`UNKNOWN_USER`) or no configuration is not walkable.
        "conditional-user-attribute" => {
            let config = ctx.configs.get(&condition.id)?;
            let user = ctx.user()?.user.as_deref()?;
            let flag = |name: &str| {
                config
                    .get(name)
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            };
            let name = config
                .get("attribute_name")
                .map(String::as_str)
                .unwrap_or_default();
            let expected = config
                .get("attribute_expected_value")
                .map(String::as_str)
                .unwrap_or_default();
            let regex = if flag("regex") {
                Some(regex::Regex::new(&format!("^(?:{expected})$")).ok()?)
            } else {
                None
            };
            let matches = |v: &str| match &regex {
                Some(r) => r.is_match(v),
                None => v == expected,
            };
            let mut result = user
                .attribute_values(name)
                .iter()
                .flatten()
                .any(|v| matches(v));
            if !result && flag("include_group_attributes") {
                result = user
                    .resolve_attribute(name, true)
                    .iter()
                    .flatten()
                    .any(|v| matches(v));
            }
            Some(flag("not") != result)
        }
        // `ConditionalSubFlowExecutedAuthenticator.matchCondition`: the checked sub-flow's execution in the top-level flow
        // ended `SUCCESS` (`executed`, the default) or did not (`not-executed`); no configuration, no such realm flow or
        // no such execution in the top-level flow is "nothing executed".
        "conditional-sub-flow-executed" => {
            let Some(config) = ctx.configs.get(&condition.id) else {
                return Some(false);
            };
            let executed = config.get("check_result").map(String::as_str) != Some("not-executed");
            let Some(flow_id) = config.get(SUB_FLOW_ID) else {
                return Some(!executed);
            };
            let success = TOP_FLOW.with(|t| {
                let top = t.borrow();
                let target = flow_execution(top.as_deref()?, flow_id)?;
                Some(flow_succeeded(target, ctx, loa))
            });
            let Some(success) = success else {
                return Some(!executed);
            };
            Some(executed == success)
        }
        // `ConditionalRoleAuthenticator.matchCondition`: the user has the role (`hasRole`: composites included); a role
        // that does not exist is no match, `negate` inverts (a missing configuration or user is not walkable).
        "conditional-user-role" => {
            let config = ctx.configs.get(&condition.id)?;
            let user = ctx.user()?;
            let has = config
                .get("condUserRole")
                .is_some_and(|role| user.roles.iter().any(|r| r == role));
            let negate = config
                .get("negate")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            Some(negate != has)
        }
        _ => None,
    }
}

/// `Authenticator.configuredFor` of the authenticators the walk knows (`requiresUser`: none without a user).
fn configured_for(e: &Execution, ctx: &Ctx<'_>) -> Option<bool> {
    let user = ctx.user();
    match e.authenticator.as_deref()? {
        "auth-otp-form" | conditional_otp::PROVIDER_ID => Some(user.is_some_and(|u| u.otp)),
        "auth-recovery-authn-code-form" => Some(user.is_some_and(|u| u.recovery)),
        "webauthn-authenticator" => Some(user.is_some_and(|u| u.webauthn)),
        "webauthn-authenticator-passwordless" => {
            Some(user.is_some_and(|u| u.webauthn_passwordless))
        }
        "auth-username-password-form" | "auth-password-form" => {
            Some(user.is_some_and(|u| u.password))
        }
        "auth-cookie" | "identity-provider-redirector" | "auth-username-form" => Some(true),
        "organization" => ctx.organizations,
        // `ScriptBasedAuthenticator.configuredFor` is `true`.
        a if a.starts_with("script-") => Some(true),
        _ => None,
    }
}

/// `ConditionalSubFlowExecutedAuthenticatorFactory.FLOW_TO_CHECK`.
const SUB_FLOW_TO_CHECK: &str = "flow_to_check";
/// Not a stored entry: the id of the realm flow `flow_to_check` names, added to a `conditional-sub-flow-executed`
/// configuration by [`execution_configs`] (a key no stored entry can have: it holds a NUL).
const SUB_FLOW_ID: &str = "\0flow_id";

/// The configurations (`AUTHENTICATOR_CONFIG_ENTRY`) of the realm's executions that have one, by execution id.
pub async fn execution_configs(
    realm: &Realm,
) -> Result<HashMap<String, HashMap<String, String>>, String> {
    let backend = store::backend();
    let rows = backend
        .select("authentication_execution", &[("realm_id", json!(realm.id))])
        .await?;
    let mut flows = None;
    let mut out = HashMap::new();
    for e in rows.iter() {
        let Some(config_id) = e.opt("auth_config").filter(|c| !c.is_empty()) else {
            continue;
        };
        let mut config = HashMap::new();
        for entry in backend
            .select(
                "authenticator_config_entry",
                &[("authenticator_id", json!(config_id))],
            )
            .await?
            .iter()
        {
            config.insert(
                entry.str("name").to_owned(),
                entry.opt("value").unwrap_or_default().to_owned(),
            );
        }
        // `ConditionalSubFlowExecutedAuthenticator`: `realm.getFlowByAlias(flow_to_check)`, resolved here for the walk.
        if e.opt("authenticator") == Some("conditional-sub-flow-executed")
            && let Some(alias) = config.get(SUB_FLOW_TO_CHECK).cloned()
        {
            if flows.is_none() {
                flows = Some(
                    backend
                        .select("authentication_flow", &[("realm_id", json!(realm.id))])
                        .await?,
                );
            }
            if let Some(flow) = flows
                .as_ref()
                .and_then(|rows| rows.iter().find(|f| f.opt("alias") == Some(alias.as_str())))
            {
                config.insert(SUB_FLOW_ID.to_owned(), flow.str("id").to_owned());
            }
        }
        out.insert(e.str("id").to_owned(), config);
    }
    Ok(out)
}

/// Whether the execution `id` of the flow is `REQUIRED`.
fn flow_execution_required(flow: &[Execution], id: &str) -> bool {
    flow.iter()
        .any(|e| (e.id == id && e.requirement == 0) || flow_execution_required(&e.children, id))
}

/// The form of the flow's execution `id`, when the walk knows it.
pub fn form_of(flow: &[Execution], id: &str) -> Option<Form> {
    flow.iter().find_map(|e| {
        if e.id == id {
            match e.authenticator.as_deref() {
                Some("auth-username-password-form") => Some(Form::UsernamePassword),
                Some("auth-username-form") => Some(Form::Username),
                Some("auth-password-form") => Some(Form::Password),
                Some("auth-otp-form" | conditional_otp::PROVIDER_ID) => Some(Form::Otp),
                Some("auth-recovery-authn-code-form") => Some(Form::RecoveryCodes),
                Some("webauthn-authenticator") => Some(Form::WebAuthn),
                Some("webauthn-authenticator-passwordless") => Some(Form::WebAuthnPasswordless),
                Some("organization") => Some(Form::Organization),
                Some(X509_BROWSER) => Some(Form::X509),
                Some(SPNEGO) => Some(Form::Negotiate),
                a if crate::providers::click_through::is(a) => Some(Form::ClickThrough),
                a if crate::providers::testsuite::is_push_button(a) => Some(Form::PushButton),
                _ => None,
            }
        } else {
            form_of(&e.children, id)
        }
    })
}

/// The test providers' `PassThroughAuthenticator` (`testsuite-dummy-passthrough`).
pub const PASSTHROUGH: &str = "testsuite-dummy-passthrough";
/// The test providers' `CustomAuthenticationFlowCallbackFactory.PROVIDER_ID`.
const CUSTOM_CALLBACK: &str = "custom-callback-authenticator";
/// `CustomAuthenticationFlowCallback.EXPECTED_ERROR_MESSAGE`, the user message of its `onTopFlowSuccess` exception.
pub const CUSTOM_CALLBACK_MESSAGE: &str = "Custom Authentication Flow Callback message";
/// The test providers' `ErrorEventAuthenticator.PROVIDER_ID`, `FAKE_USERID` and `ERROR_MESSAGE`.
pub const FIRE_ERROR_EVENT: &str = "test-suite-fire-error-event";
pub const FIRE_ERROR_EVENT_USER: &str = "fake-userid";
pub const FIRE_ERROR_EVENT_ERROR: &str = "fire-error-event";

/// Whether `authenticator` names the test providers' custom flow callback and their JAR is deployed.
pub fn is_custom_callback(authenticator: Option<&str>) -> bool {
    authenticator == Some(CUSTOM_CALLBACK) && super::password::test_providers_deployed()
}

/// Whether `authenticator` names the test providers' `ErrorEventAuthenticator` and their JAR is deployed.
pub fn is_fire_error_event(authenticator: Option<&str>) -> bool {
    authenticator == Some(FIRE_ERROR_EVENT) && super::password::test_providers_deployed()
}

/// The test providers' pass-through as the walks see it: `PassThroughAuthenticator.authenticate`
/// (`findUserByNameOrEmail` of its static username, then `setUser` and `success`, else `failure(UNKNOWN_USER)`) reads
/// the store, so the async callers run it ahead of a walk ([`pass_through`]). The walk counts a pass-through it reaches
/// as successful; one whose user is unknown, or another than the flow's user (`setAutheticatedUser`'s
/// `USER_CONFLICT`), is among `attempted` (its failure ends a required level unsuccessful, an alternative's is caught),
/// and a walk that ends successful without a user ends with [`PassThrough::user`].
#[derive(Debug, Default)]
pub struct PassThrough {
    /// The user the pass-through sets, when it succeeds.
    pub user: Option<User>,
    /// The pass-through executions as [`ATTEMPTED`] entries of [`Ctx::completed`], when it fails.
    pub attempted: Vec<String>,
    /// The `ModelDuplicateException` (as Java prints it) the pass-through's lookup threw for an `ldap` duplicate: it
    /// escapes the flow to `handleBrowserException` ([`thrown_page`]).
    pub thrown: Option<String>,
}

/// [`PassThrough`] for `flow` and the flow's user so far (`current`, its id): nothing when the flow holds no
/// pass-through or the test providers are not deployed.
pub async fn pass_through(
    realm: &Realm,
    flow: &[Execution],
    current: Option<&str>,
) -> Result<PassThrough, String> {
    fn collect<'a>(flow: &'a [Execution], out: &mut Vec<&'a str>) {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            if e.authenticator.as_deref() == Some(PASSTHROUGH) {
                out.push(&e.id);
            }
            collect(&e.children, out);
        }
    }
    let mut ids = Vec::new();
    collect(flow, &mut ids);
    if ids.is_empty() || !super::password::test_providers_deployed() {
        return Ok(PassThrough::default());
    }
    let found = match crate::stack::debug_boxed(|| pass_through_user(realm, current)).await {
        Ok(found) => found,
        Err(crate::users::UserError::Duplicate(d)) => {
            crate::ldap::log_model_duplicate(&d);
            return Ok(PassThrough {
                thrown: Some(d.to_string()),
                ..PassThrough::default()
            });
        }
        Err(crate::users::UserError::Failed(e)) => return Err(e),
    };
    Ok(match found {
        Some(user) => PassThrough {
            user: Some(user),
            ..PassThrough::default()
        },
        None => PassThrough {
            attempted: ids.iter().map(|id| format!("{ATTEMPTED}{id}")).collect(),
            ..PassThrough::default()
        },
    })
}

/// A [`PassThroughUser`] that only records whether a walk reaches the pass-through, for the pass-through whose lookup
/// threw: the exception ends the flow where the walk gets to it, not before ([`PassThrough::thrown`]).
pub fn thrown_probe(pass: &PassThrough) -> Option<PassThroughUser> {
    pass.thrown
        .as_ref()
        .map(|_| PassThroughUser::new(UserFacts::default()))
}

/// `PassThroughAuthenticator.authenticate` for the flow's user so far (`current`, its id): the user its static username
/// names (`findUserByNameOrEmail`), `None` when there is none or it is another than `current` (`USER_CONFLICT`).
pub async fn pass_through_user(
    realm: &Realm,
    current: Option<&str>,
) -> Result<Option<User>, crate::users::UserError> {
    let username = super::password::passthrough_username();
    let found = crate::stack::debug_boxed(|| super::password::find_user(realm, &username))
        .await?
        .ok()
        .flatten();
    Ok(found.filter(|user| current.is_none_or(|c| c == user.id)))
}

/// The alternatives that catch the failure of the pass-through executions `pass` holds attempted: each one's nearest
/// `ALTERNATIVE` ancestor or itself (`DefaultAuthenticationFlow.processFlow` consumes the `AuthenticationFlowException`
/// and stores that alternative `ATTEMPTED`, which leaves it out of the try another way options), kept in the tab's state.
pub fn store_pass_through_caught(
    flow: &[Execution],
    root_id: &str,
    tab_id: &str,
    pass: &PassThrough,
) {
    fn each<'a>(
        flow: &'a [Execution],
        alternative: Option<&'a Execution>,
        ids: &[&str],
        out: &mut Vec<&'a str>,
    ) {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            let alternative = if e.requirement == 2 {
                Some(e)
            } else {
                alternative
            };
            if ids.contains(&e.id.as_str())
                && let Some(a) = alternative
            {
                out.push(&a.id);
            }
            each(&e.children, alternative, ids, out);
        }
    }
    let ids: Vec<&str> = pass
        .attempted
        .iter()
        .filter_map(|a| a.strip_prefix(ATTEMPTED))
        .collect();
    let mut caught = Vec::new();
    each(flow, None, &ids, &mut caught);
    if caught.is_empty() {
        return;
    }
    use super::login_actions::required_actions;
    let mut state = required_actions::state(root_id, tab_id);
    for id in caught {
        selection::set_status(&mut state, id, selection::ATTEMPTED);
    }
    required_actions::put_state(root_id, tab_id, state);
}

/// The test providers' `expected-param-authenticator` (`ExpectedParamAuthenticator`).
pub const EXPECTED_PARAM: &str = "expected-param-authenticator";

/// `ExpectedParamAuthenticator.authenticate` of every enabled execution of it in the flow, decided ahead of the walk
/// from the tab's `client_request_param_foo` note: `success` (the execution's id) when it equals the config's
/// `expected_value`, else `attempted` ([`ATTEMPTED`] and the id). An execution whose config names a `logged_user` (it
/// would set the flow's user) is left out, so the walk cannot run it. Only while the test providers' JAR is deployed.
pub fn expected_param_outcomes(
    flow: &[Execution],
    tab: &AuthSession,
    configs: &HashMap<String, HashMap<String, String>>,
) -> Vec<String> {
    fn visit(
        flow: &[Execution],
        foo: Option<&str>,
        configs: &HashMap<String, HashMap<String, String>>,
        out: &mut Vec<String>,
    ) {
        for e in flow.iter().filter(|e| e.requirement != 3) {
            if e.authenticator.as_deref() == Some(EXPECTED_PARAM) {
                let config = configs.get(&e.id);
                if config.is_some_and(|c| c.contains_key("logged_user")) {
                    continue;
                }
                let expected = config
                    .and_then(|c| c.get("expected_value"))
                    .map(String::as_str);
                if foo.is_some() && foo == expected {
                    out.push(e.id.clone());
                } else {
                    out.push(format!("{ATTEMPTED}{}", e.id));
                }
            }
            visit(&e.children, foo, configs, out);
        }
    }
    let mut out = Vec::new();
    if !crate::providers::enabled(crate::providers::Known::TestsuiteProviders) {
        return out;
    }
    let foo = tab.note(&format!(
        "{}foo",
        super::authorize::ADDITIONAL_REQ_PARAMS_PREFIX
    ));
    visit(flow, foo, configs, &mut out);
    out
}

/// Whether an enabled `auth-cookie` execution starts the flow.
pub fn cookie_enabled(flow: &[Execution]) -> bool {
    find_execution(flow, "auth-cookie").is_some()
}

/// `Details.REMEMBER_ME`, the auth note `AbstractUsernameFormAuthenticator.validateUser` sets (kept in the tab's
/// required-action state, which outlives the flow's steps).
const REMEMBER_ME_NOTE: &str = "remember_me";
/// `CookieType.LOGIN_HINT`: the remember-me username, a year.
const REMEMBER_ME_COOKIE: &str = "KEYCLOAK_REMEMBER_ME";
const REMEMBER_ME_COOKIE_MAX_AGE: i64 = 365 * 24 * 60 * 60;

/// `AbstractUsernameFormAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH`.
const USER_SET_BEFORE: &str = "USER_SET_BEFORE_USERNAME_PASSWORD_AUTH";

/// The flow's user is known before the username/password form (a re-authentication): the form asks for the
/// password only.
pub fn set_user_before_password_form(root_id: &str, tab_id: &str, user: &User) {
    use super::login_actions::required_actions;
    let mut state = required_actions::state(root_id, tab_id);
    state.user_id = Some(user.id.clone());
    state.set_note(USER_SET_BEFORE, "true");
    required_actions::put_state(root_id, tab_id, state);
}

/// The user set before the username/password form, if any.
pub fn user_set_before_password_form(root_id: &str, tab_id: &str) -> Option<String> {
    let state = super::login_actions::required_actions::state(root_id, tab_id);
    (state.note(USER_SET_BEFORE) == Some("true"))
        .then_some(state.user_id)
        .flatten()
}

/// Sets or removes the tab's `REMEMBER_ME` auth note.
pub fn set_remember_me(root_id: &str, tab_id: &str, remember: bool) {
    use super::login_actions::required_actions;
    let mut state = required_actions::state(root_id, tab_id);
    if remember {
        state.set_note(REMEMBER_ME_NOTE, "true");
    } else {
        state.remove_note(REMEMBER_ME_NOTE);
    }
    required_actions::put_state(root_id, tab_id, state);
}

fn remember_me(root_id: &str, tab_id: &str) -> bool {
    super::login_actions::required_actions::state(root_id, tab_id).note(REMEMBER_ME_NOTE)
        == Some("true")
}

/// `AuthenticationManager.getRememberMeUsername`: the `KEYCLOAK_REMEMBER_ME` cookie's `username:<encoded>` when the
/// realm has remember me on.
fn remember_me_username(request: &Request, realm: &Realm) -> Option<String> {
    if !realm.column_bool("remember_me") {
        return None;
    }
    let value = super::identity::request_cookie(request, REMEMBER_ME_COOKIE)?;
    let parts: Vec<&str> = value.split(':').collect();
    match parts.as_slice() {
        ["username", name] => Some(crate::realm::http::percent_decode(&name.replace('+', " "))),
        _ => None,
    }
}

/// `UsernamePasswordForm.authenticate`'s form data without a user: the `login_hint` note as the username, else the
/// remember-me username with the box ticked. A page answering a form `POST` keeps the posted data.
fn prefill(request: &Request, realm: &Realm, tab: &AuthSession, state: &mut FormState) {
    if state.replace_history || state.username_hidden || state.form_data.contains_key("username") {
        return;
    }
    if let Some(hint) = tab.note("login_hint") {
        state.form_data.insert("username".into(), hint.to_owned());
    } else if let Some(name) = remember_me_username(request, realm) {
        state.form_data.insert("username".into(), name);
        state.form_data.insert("rememberMe".into(), "on".into());
    }
}

/// `AuthenticationManager.redirectAfterSuccessfulFlow`'s first step: when `KEYCLOAK_SESSION` does not name the new user
/// session (`compareSessionIdWithSessionCookie`), the identity cookie is read without its expiry checks
/// (`authenticateIdentityCookie(session, realm, false)`, which expires a cookie that does not authenticate) and the user
/// session it names, when it is another one, is removed (`removeUserSession`)..
async fn remove_identity_cookie_session(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    sid: &str,
) -> Result<(), String> {
    if compare_session_id_with_session_cookie(request, sid) {
        return Ok(());
    }
    let Some(old) = crate::stack::debug_boxed(|| {
        super::identity::authenticate_inactive(request, realm, cookies)
    })
    .await?
    else {
        return Ok(());
    };
    if old.session.id != sid {
        store::backend()
            .execute(&session::remove_user_session_writes(&old.session.id, false))
            .await?;
    }
    Ok(())
}

/// `AuthenticationManager.compareSessionIdWithSessionCookie`: `KEYCLOAK_SESSION` is the session id's hash, or (backwards
/// compatibility) an old `realm/user/session` value, which upstream counts as a match when its third part differs.
fn compare_session_id_with_session_cookie(request: &Request, sid: &str) -> bool {
    let Some(cookie) = super::identity::request_cookie(request, super::identity::SESSION)
        .filter(|c| !c.is_empty())
    else {
        return false;
    };
    if cookie == super::identity::session_cookie_value(sid) {
        return true;
    }
    // `String.split` drops trailing empty parts.
    let mut split: Vec<&str> = cookie.split('/').collect();
    while split.last() == Some(&"") {
        split.pop();
    }
    if split.len() >= 3 {
        return sid != split[2];
    }
    false
}

/// `UserSessionModel.getLoginUsername()` of the sessions this server created: only the Infinispan cache entry holds
/// it (the persisted rows do not), so it is kept in memory, the oldest forgotten first; a session it does not know
/// (restart, another node) answers with the user's username, as a session loaded from the rows does.
mod login_usernames {
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    const CAPACITY: usize = 100_000;

    static NAMES: Mutex<Option<(HashMap<String, String>, VecDeque<String>)>> = Mutex::new(None);

    pub(super) fn record(session_id: &str, username: &str) {
        let mut guard = NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (names, order) = guard.get_or_insert_with(Default::default);
        if names
            .insert(session_id.to_owned(), username.to_owned())
            .is_none()
        {
            order.push_back(session_id.to_owned());
        }
        while order.len() > CAPACITY {
            if let Some(old) = order.pop_front() {
                names.remove(&old);
            }
        }
    }

    pub(super) fn get(session_id: &str) -> Option<String> {
        let guard = NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref()?.0.get(session_id).cloned()
    }
}

/// `createLoginCookie` and the remember-me cookie (`createRememberMeCookie` / `expireRememberMeCookie`): a
/// remember-me session's identity and session cookies (and the identity token's `exp`) live as long as the realm's
/// remember-me lifespan, or its SSO lifespan when that is unset.
#[allow(clippy::too_many_arguments)]
pub(crate) fn login_cookies(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    user: &User,
    sid: &str,
    state_checker: Option<&str>,
    remember: bool,
) -> Result<(), String> {
    if !remember {
        super::identity::create_login_cookie(
            request,
            realm,
            cookies,
            &user.id,
            sid,
            state_checker,
        )?;
        cookies.expire(REMEMBER_ME_COOKIE);
        return Ok(());
    }
    let now = crate::clock::current_time();
    let max_lifespan = realm.column_i64("sso_max_lifespan");
    let remember_lifespan = realm.column_i64("sso_max_lifespan_remember_me");
    let lifespan = if remember_lifespan > 0 {
        remember_lifespan
    } else {
        max_lifespan
    };
    let mut claims = String::new();
    if lifespan > 0 {
        claims.push_str(&format!(r#""exp":{},"#, now + lifespan));
    }
    let state_checker = state_checker
        .map(str::to_owned)
        .unwrap_or_else(|| crate::crypto::secure_id_b64(32));
    let q = crate::json::json_string;
    let payload = format!(
        r#"{{{claims}"iat":{now},"jti":{},"iss":{},"sub":{},"typ":"Serialized-ID","sid":{},"state_checker":{}}}"#,
        q(&crate::crypto::secure_uuid()),
        q(&super::verify::realm_url(request, realm)),
        q(&user.id),
        q(sid),
        q(&state_checker),
    );
    let identity = super::password::sign(realm, "HS512", "JWT", &payload)?;
    cookies.set_with(
        super::identity::IDENTITY,
        &identity,
        Some(lifespan),
        super::cookies::Scope::Federation,
    );
    cookies.set_with(
        super::identity::SESSION,
        &super::identity::session_cookie_value(sid),
        Some(lifespan),
        super::cookies::Scope::FederationJs,
    );
    // `createRememberMeCookie(userSession.getLoginUsername(), ...)`.
    let login_username = login_usernames::get(sid).unwrap_or_else(|| user.username.clone());
    let value = format!("username:{}", form_encode(&login_username));
    cookies.set_with(
        REMEMBER_ME_COOKIE,
        &value,
        Some(REMEMBER_ME_COOKIE_MAX_AGE),
        super::cookies::Scope::Federation,
    );
    Ok(())
}

/// `ClientBean`'s view of a client.
pub fn client_view(client: &Client) -> ClientView {
    ClientView::of(client)
}

/// `ClientBean` of a login page: the client's `${authBaseUrl}` / `${authAdminUrl}` base URL resolved for the request
/// (`ResolveRelative.resolveRelativeUri`).
pub fn client_view_for(request: &Request, realm: &Realm, client: &Client) -> ClientView {
    ClientView::of(client).with_auth_base(&crate::hostname::frontend(request, Some(realm)))
}

/// The identity providers the login page offers (`IdentityProviderBean`): enabled, not link-only, not hidden on the
/// login page, not of an organization, and for user authentication (a social factory, or a type list with
/// `USER_AUTHENTICATION`).
pub fn login_providers(realm: &Realm) -> Vec<IdentityProviderView> {
    realm
        .identity_providers
        .iter()
        .filter(|idp| idp.enabled)
        .filter(|idp| idp.link_only != Some(true) && idp.hide_on_login() != Some(true))
        .filter(|idp| idp.organization_id.is_none())
        .filter(|idp| {
            let types = crate::realm::idps::types(&idp.provider_id);
            types.is_empty() || types.contains(&"USER_AUTHENTICATION")
        })
        .filter(|idp| crate::realm::idps::known_provider(&idp.provider_id))
        .map(IdentityProviderView::of)
        .collect()
}

/// The browser flow's `AuthenticationProcessor.flowPath` (`LoginActionsService.AUTHENTICATE_PATH`).
pub const AUTHENTICATE_PATH: &str = "authenticate";
/// The direct grant's `flowPath` (`TokenEndpoint` sets `processor.setFlowPath("token")`).
pub const TOKEN_PATH: &str = "token";

/// The login form's action (`AuthenticationProcessor.getActionUrl`): `login-actions/<flow_path>` of the processor that
/// renders it ([`AUTHENTICATE_PATH`] for the browser flow, [`TOKEN_PATH`] for the direct grant).
pub fn action_url(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    code: Option<&str>,
    flow_path: &str,
) -> String {
    let enc = crate::theme::login_forms::encode_query;
    let mut params = Vec::new();
    if let Some(code) = code {
        params.push(format!("session_code={}", enc(code)));
    }
    if let Some(e) = &tab.execution {
        params.push(format!("execution={}", enc(e)));
    }
    // A client id that is a URL (a SAML client's entity id) comes out fully encoded (oracle: `http%3A%2F%2F...`), as in
    // `flow_url`.
    params.push(format!("client_id={}", form_encode(&tab.client_id)));
    params.push(format!("tab_id={}", enc(&tab.tab_id)));
    params.push(format!("client_data={}", enc(&tab.client_data)));
    if let Some(id) = signed_auth_session_param(request, realm, &tab.tab_id) {
        params.push(format!("auth_session_id={}", enc(&id)));
    }
    format!(
        "{}?{}",
        super::verify::realm_base(request, realm).join(&format!("/login-actions/{flow_path}")),
        params.join("&")
    )
}

/// `getSignedAuthSessionId()` for a request with an `auth_session_id` parameter (`AuthenticationProcessor`'s action
/// URLs keep it): the signed id of the root session holding the tab, the parameter's or the cookie's value (the
/// signature is deterministic, so either is the value `signAndEncodeToBase64AuthSessionId` writes); `None` without
/// the parameter.
pub fn signed_auth_session_param(request: &Request, realm: &Realm, tab_id: &str) -> Option<String> {
    let q = super::login_actions::query(request);
    let param = q.first(super::login_actions::session_checks::AUTH_SESSION_ID_PARAM)?;
    [
        Some(param.to_owned()),
        super::identity::request_cookie(request, "AUTH_SESSION_ID"),
    ]
    .into_iter()
    .flatten()
    .find(|v| {
        super::auth_session::verify_cookie_value(realm, v)
            .and_then(|id| super::auth_session::root(realm, &id))
            .is_some_and(|root| root.tabs.iter().any(|t| t.tab_id == tab_id))
    })
}

/// What a login form shows beside the session (`challenge(context, error, field)` and the request's form data).
#[derive(Default)]
pub struct FormState {
    pub error: Option<(String, String)>,
    /// The error message's parameters (`FormMessage.getParameters`).
    pub error_parameters: Vec<String>,
    pub form_data: BTreeMap<String, String>,
    pub attempted_username: Option<String>,
    /// `BrowserHistoryHelper`: the page answers a form `POST`, so the history entry is replaced.
    pub replace_history: bool,
    /// `TotpLoginBean` of the OTP form.
    pub otp_login: Option<crate::theme::login_forms::TotpLoginView>,
    /// `RecoveryAuthnCodeInputLoginBean.codeNumber` of the recovery-code form.
    pub recovery_input_number: Option<i64>,
    /// The WebAuthn execution failed: `webauthn-error.ftl` with this message (`createErrorResponse`,
    /// `setError(errorCase, "")`) instead of `webauthn-authenticate.ftl`.
    pub webauthn_error: Option<&'static str>,
    /// `AuthenticationContextBean.showUsername`: a page after the user is known shows the attempted username.
    pub show_username: bool,
    /// `UsernamePasswordForm.authenticate` with a user already set (a re-authentication): `usernameHidden` and
    /// `registrationDisabled`.
    pub username_hidden: bool,
    /// An info message (`setInfo`, `context.setForwardedInfoMessage`), shown when there is no error.
    pub info: Option<String>,
    /// A success message (`setSuccess`, the processor's `forwardedSuccessMessage` of a forked flow), shown when there
    /// is no error.
    pub success: Option<String>,
    /// The organization authenticator's identity-first page shows only this organization's public brokers and no
    /// registration link (`OrganizationAwareIdentityProviderBean` with `onlyOrganizationBrokers`,
    /// `OrganizationAwareRealmBean`).
    pub organization_brokers: Option<String>,
    /// The organization authenticator's selection page (`select-organization.ftl`) instead of the form: the user's
    /// organizations (alias, name).
    pub select_organizations: Option<Vec<(String, String)>>,
    /// `AuthenticationProcessor.flowPath` of the form's action ([`action_url`]); `None` is the browser flow's
    /// [`AUTHENTICATE_PATH`].
    pub flow_path: Option<&'static str>,
    /// The caller's own `context.setAuthenticationSelections` count for the try another way link (a flow other than
    /// the browser flow: the direct grant); `None` resolves the browser flow's selections.
    pub selections: Option<usize>,
    /// The messages a failed browser x509 attempt put on the session's form provider (`createErrorResponse`), which
    /// the next form shows joined by blanks (`MessageBean.summary`) as errors.
    pub x509_errors: Vec<String>,
}

/// What `DefaultLocaleSelectorProvider` reads: the tab's `locale_user_requested` auth note and
/// `locale_client_requested` client note, the user's `locale` attribute, the `KEYCLOAK_LOCALE` cookie and
/// `Accept-Language`.
pub fn locale_inputs(
    request: &Request,
    tab: Option<&AuthSession>,
    user: Option<&User>,
) -> LocaleInputs {
    LocaleInputs {
        user_requested: tab.and_then(|t| locale::requested(&t.tab_id)),
        user_attribute: user.and_then(|u| u.first_attribute("locale")),
        client_requested: tab
            .and_then(|t| t.note(locale::CLIENT_REQUEST_LOCALE))
            .map(str::to_owned),
        cookie: super::identity::request_cookie(request, super::cookies::LOCALE),
        accept_language: request.header("Accept-Language").map(str::to_owned),
    }
}

/// `LocaleUtil.processLocaleParam`: with internationalization on, the request's `kc_locale` becomes the tab's
/// `locale_user_requested` note and the `KEYCLOAK_LOCALE` cookie.
pub fn process_locale_param(
    realm: &Realm,
    kc_locale: Option<&str>,
    tab: &AuthSession,
    cookies: &mut Cookies<'_>,
) {
    if !realm.column_bool("internationalization_enabled") {
        return;
    }
    if let Some(l) = kc_locale {
        locale::set_requested(&tab.tab_id, l);
        cookies.set(super::cookies::LOCALE, l);
    }
}

/// `UpdateUserLocaleAction.evaluateTriggers` when the realm has it enabled: the tab's requested locale becomes the
/// user's `locale` attribute (`DefaultLocaleUpdaterProvider.updateUsersLocale`: an `UPDATE_PROFILE` event and the
/// cookie, unless it is the attribute already or the user is read only); else the user's attribute is the cookie, or
/// the cookie expires.
pub async fn update_user_locale(
    request: &Request,
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: &mut User,
    cookies: &mut Cookies<'_>,
) -> Result<(), String> {
    let enabled = realm
        .required_actions
        .iter()
        .any(|p| p.enabled && p.provider_id == "update_user_locale");
    if !enabled {
        return Ok(());
    }
    match locale::requested(&tab.tab_id) {
        Some(requested) => {
            let previous = user.first_attribute("locale");
            if previous.as_deref() == Some(requested.as_str())
                || crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, user)).await?
            {
                return Ok(());
            }
            // A transient user's attributes are its model's, serialized with its user session.
            if !crate::lightweight::is_id(&user.id) {
                store::backend()
                    .execute(&[
                        Write::Delete {
                            table: "user_attribute",
                            key: vec![("user_id", json!(user.id)), ("name", json!("locale"))],
                        },
                        Write::Insert {
                            table: "user_attribute",
                            values: crate::admin::users::attribute_row(
                                &user.id, "locale", &requested,
                            ),
                        },
                    ])
                    .await?;
            }
            user.attributes.retain(|(name, _)| name != "locale");
            user.attributes
                .push(("locale".to_owned(), requested.clone()));
            cookies.set(super::cookies::LOCALE, &requested);
            let mut event = EventBuilder::new(realm, request);
            event
                .event("UPDATE_PROFILE")
                .user(Some(&user.id))
                .client(Some(&client.client_id))
                .detail("previous_locale", previous.as_deref())
                .detail("updated_locale", Some(&requested));
            event.success();
            crate::stack::debug_boxed(|| event.flush()).await;
        }
        None => match user.first_attribute("locale") {
            Some(l) => cookies.set(super::cookies::LOCALE, &l),
            None => cookies.expire(super::cookies::LOCALE),
        },
    }
    Ok(())
}

/// `createLoginUsernamePassword`: the tab gets a new active code, and the login page is rendered. `Err` carries the
/// answer when the template fails.
pub async fn login_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &mut AuthSession,
    state: FormState,
    headers: Headers,
) -> Response {
    crate::stack::debug_boxed(|| {
        form_page(
            request,
            realm,
            client,
            root_id,
            tab,
            Form::UsernamePassword,
            state,
            headers,
        )
    })
    .await
}

/// The options of the try another way link of the execution `id` (the walk's context from the tab's state) and the
/// flow they come from.
pub async fn flow_selections(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab_id: &str,
    id: &str,
    state: &super::login_actions::required_actions::TabState,
) -> Result<
    (
        Vec<Execution>,
        Vec<Execution>,
        super::login_actions::required_actions::TabState,
    ),
    String,
> {
    let flow =
        crate::stack::debug_boxed(|| browser_flow_for_tab(realm, client, root_id, tab_id)).await?;
    let configs = crate::stack::debug_boxed(|| execution_configs(realm)).await?;
    let user = match state.user_id.as_deref() {
        Some(u) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, u)).await?,
        None => None,
    };
    let facts = user.as_ref().map(|u| UserFacts::of(realm, u, &[]));
    let completed = super::login_actions::completed_executions(root_id, tab_id);
    let done: Vec<&str> = completed.iter().map(String::as_str).collect();
    let ctx = Ctx {
        completed: &done,
        user: facts.as_ref(),
        configs: &configs,
        organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
        redirector: None,
        organization: None,
        headers: Some(&request.headers),
        pass_through: None,
    };
    // The statuses the walk to this form leaves (`ATTEMPTED`, `SETUP_REQUIRED`) are stored beside it.
    let mut stored = state.clone();
    for (e, status) in selection::derived_statuses(&flow, &ctx, id) {
        if selection::status(&stored, &e.id).is_none() {
            selection::set_status(&mut stored, &e.id, status);
        }
    }
    let options = selection::selections(&flow, &ctx, &stored, user.is_some(), id)
        .into_iter()
        .cloned()
        .collect();
    Ok((options, flow, stored))
}

/// The page of a challenging execution (`AuthenticationFlowContext.form()`, then `createLoginUsernamePassword` or
/// the authenticator's `createForm`): the tab gets a new active code.
#[allow(clippy::too_many_arguments)]
pub async fn form_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &mut AuthSession,
    form: Form,
    mut state: FormState,
    headers: Headers,
) -> Response {
    // `USERNAME_HIDDEN` (`FreeMarkerLoginFormsProvider.createCommonAttributes`, `AuthenticationContextBean
    // .showUsername`): the attempted username shown instead of the username field.
    let tab_state = super::login_actions::required_actions::state(root_id, &tab.tab_id);
    if form == Form::PushButton {
        return crate::stack::debug_boxed(|| {
            push_button_page(
                request,
                realm,
                tab,
                tab_state.user_id.as_deref(),
                state.replace_history,
                headers,
            )
        })
        .await;
    }
    if form == Form::Negotiate {
        // `SpnegoAuthenticator.challengeNegotiation`: a `REQUIRED` execution answers the error page instead of the
        // optional challenge, with the same header.
        let required = match tab.execution.as_deref() {
            Some(id) => match browser_flow_for_tab(realm, client, root_id, &tab.tab_id).await {
                Ok(flow) => flow_execution_required(&flow, id),
                Err(_) => false,
            },
            None => false,
        };
        if required {
            let mut response = tab_error_page(
                request,
                realm,
                client,
                root_id,
                tab,
                headers,
                false,
                401,
                "kerberosNotSetUp",
                &[],
            )
            .await;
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
            return response;
        }
        return negotiate_page(request, realm, tab, headers);
    }
    // `createSuccessResponse`: the confirmation page's `formData` for the tab's user (`context.getUser()`).
    let mut x509_form = None;
    if form == Form::X509 {
        let user = match tab_state.user_id.as_deref() {
            Some(id) => {
                match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await {
                    Ok(user) => user,
                    Err(e) => {
                        super::log_uncaught(&e);
                        return crate::theme::resources::server_error(realm, "unknown_error");
                    }
                }
            }
            None => None,
        };
        let mut data = BTreeMap::new();
        data.insert(
            "username".to_owned(),
            user.map_or_else(|| "unknown user".to_owned(), |u| u.username),
        );
        if let Some(subject) = super::password::x509::browser::subject_dn() {
            data.insert("subjectDN".to_owned(), subject);
        }
        data.insert("isUserEnabled".to_owned(), "true".to_owned());
        x509_form = Some(data);
        // `AuthenticationContextBean.showUsername`: the identity the certificate mapped to.
        state.show_username = true;
        state.attempted_username = tab.attempted_username.clone();
    }
    let username_hidden_note = tab_state.note(super::organization::USERNAME_HIDDEN) == Some("true");
    if username_hidden_note && form == Form::UsernamePassword {
        state.username_hidden = true;
        if state.attempted_username.is_none() {
            state.attempted_username = tab.attempted_username.clone();
        }
        state.show_username = state.attempted_username.is_some();
    }
    // `UsernamePasswordForm.authenticate` / `challenge`: the passkeys conditional UI for the flow's user (a
    // re-authentication's) or for none.
    let mut passkeys = Vec::new();
    if form == Form::Username {
        prefill(request, realm, tab, &mut state);
    }
    // `createLoginPassword`: `AuthenticationContextBean.showUsername` of the flow's user.
    if form == Form::Password
        && !state.show_username
        && let Some(id) = tab_state.user_id.as_deref()
    {
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await {
            Ok(Some(user)) => {
                state.show_username = true;
                state
                    .attempted_username
                    .get_or_insert_with(|| tab.attempted_username.clone().unwrap_or(user.username));
            }
            Ok(None) => {}
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    if form == Form::UsernamePassword {
        prefill(request, realm, tab, &mut state);
        if super::login_actions::passkeys::enabled(realm) {
            // The flow's user (`context.getUser()`): the re-authenticated one, or the typed one of a failed passkey.
            let flow_user = match tab_state.user_id.as_deref() {
                Some(id) => {
                    match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await
                    {
                        Ok(user) => user,
                        Err(e) => {
                            super::log_uncaught(&e);
                            return crate::theme::resources::server_error(realm, "unknown_error");
                        }
                    }
                }
                None => None,
            };
            let mut challenged =
                super::login_actions::required_actions::state(root_id, &tab.tab_id);
            passkeys = super::login_actions::passkeys::conditional_ui(
                request,
                realm,
                &mut challenged,
                flow_user.as_ref(),
            );
            super::login_actions::required_actions::put_state(root_id, &tab.tab_id, challenged);
        }
    }
    // `WebAuthnAuthenticator.fillContextForm` / `createErrorResponse` for the flow's user (the second factor's) or
    // the one the flow has (the passwordless form's).
    let mut webauthn = Vec::new();
    if matches!(form, Form::WebAuthn | Form::WebAuthnPasswordless) {
        let passwordless = form == Form::WebAuthnPasswordless;
        let user = match tab_state.user_id.as_deref() {
            Some(id) => {
                match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await {
                    Ok(user) => user,
                    Err(e) => {
                        super::log_uncaught(&e);
                        return crate::theme::resources::server_error(realm, "unknown_error");
                    }
                }
            }
            None => None,
        };
        if state.webauthn_error.is_some() {
            webauthn =
                super::login_actions::passkeys::error_attributes(user.as_ref(), passwordless);
        } else {
            let mut challenged =
                super::login_actions::required_actions::state(root_id, &tab.tab_id);
            webauthn = super::login_actions::passkeys::authenticate_attributes(
                request,
                realm,
                &mut challenged,
                user.as_ref(),
                passwordless,
            );
            super::login_actions::required_actions::put_state(root_id, &tab.tab_id, challenged);
        }
        if let Some(user) = user {
            // `AuthenticationContextBean.getAttemptedUsername`: the note, else the user's.
            state.show_username = true;
            state
                .attempted_username
                .get_or_insert_with(|| tab.attempted_username.clone().unwrap_or(user.username));
        }
    }
    // `AuthenticationContextBean.showUsername` (`context.getUser() != null`, any page but the error page): the click
    // through form with a user already set on the tab shows the attempted username (the note, else the user's).
    if form == Form::ClickThrough
        && !state.show_username
        && let Some(id) = tab_state.user_id.as_deref()
    {
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await {
            Ok(Some(user)) => {
                state.show_username = true;
                state
                    .attempted_username
                    .get_or_insert_with(|| tab.attempted_username.clone().unwrap_or(user.username));
            }
            Ok(None) => {}
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    // `context.setAuthenticationSelections(createAuthenticationSelectionList(model))` of the form's execution: the
    // try another way link, or (after `tryAnotherWay`) the select-authenticator page. A form that challenges is
    // `CHALLENGED`.
    let mut selector: Option<Vec<SelectionView>> = None;
    let mut try_another_way = false;
    if let Some(count) = state.selections {
        try_another_way = count > 1;
    } else if let (Some(id), None, false) = (
        tab.execution.clone(),
        &state.select_organizations,
        form == Form::IdpRedirect,
    ) {
        match crate::stack::debug_boxed(|| {
            flow_selections(
                request,
                realm,
                client,
                root_id,
                &tab.tab_id,
                &id,
                &tab_state,
            )
        })
        .await
        {
            Ok((options, flow, stored)) => {
                if tab_state.note(selection::SELECTOR_SCREEN).is_some() {
                    selector = Some(options.iter().map(|e| selection::view(e)).collect());
                } else {
                    try_another_way = options.len() > 1;
                    let mut marked =
                        super::login_actions::required_actions::state(root_id, &tab.tab_id);
                    if let Some(statuses) = stored.note(selection::STATUSES) {
                        marked.set_note(selection::STATUSES, statuses);
                    }
                    selection::mark_challenged(&mut marked, &flow, &id);
                    super::login_actions::required_actions::put_state(root_id, &tab.tab_id, marked);
                }
            }
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    let page = match form {
        _ if selector.is_some() => Page::SelectAuthenticator,
        _ if state.select_organizations.is_some() => Page::SelectOrganization,
        Form::UsernamePassword => Page::Login,
        Form::ClickThrough => Page::Terms,
        Form::Otp => Page::LoginTotp,
        Form::RecoveryCodes => Page::LoginRecoveryAuthnCodeInput,
        Form::WebAuthn | Form::WebAuthnPasswordless if state.webauthn_error.is_some() => {
            Page::LoginWebauthnError
        }
        Form::WebAuthn | Form::WebAuthnPasswordless => Page::LoginWebauthn,
        Form::Organization | Form::Username => Page::LoginUsername,
        Form::Password => Page::LoginPassword,
        // Never rendered: the authorization endpoint redirects instead; the flow's error page.
        Form::X509 => Page::LoginX509Info,
        Form::IdpRedirect
        | Form::CredentialSetupRequired
        | Form::DenyAccess
        | Form::PushButton
        | Form::Negotiate => Page::Login,
    };
    // `ClientSessionCode.getOrGenerateCode`: the tab's active code until an action request uses it up.
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let mut forms = LoginForms::new(RealmView::of(realm));
    match crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id)).await
    {
        Ok(texts) => forms.realm.localization_texts = texts,
        Err(e) => {
            super::log_uncaught(&e);
            return crate::theme::resources::server_error(realm, "unknown_error");
        }
    }
    forms.locale_inputs = locale_inputs(request, Some(tab), None);
    forms.request_path = Some(request.path().to_owned());
    forms.client = Some(client_view_for(request, realm, client));
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    forms.access_code = Some(code.clone());
    forms.execution = tab.execution.clone();
    let flow_path = state.flow_path.unwrap_or(AUTHENTICATE_PATH);
    forms.action_uri = Some(action_url(request, realm, tab, Some(&code), flow_path));
    // `createResponse` (the login and OTP pages) puts the `authenticationSession` bean; an authenticator's
    // `createForm` does not.
    if matches!(
        page,
        Page::Login
            | Page::LoginTotp
            | Page::LoginRecoveryAuthnCodeInput
            | Page::LoginUsername
            | Page::LoginPassword
            | Page::LoginWebauthn
            | Page::LoginWebauthnError
            | Page::SelectAuthenticator
            | Page::LoginX509Info
    ) {
        forms.auth_session_id = Some(root_id.to_owned());
    }
    let linked = if form == Form::Organization {
        None
    } else {
        match crate::stack::debug_boxed(|| {
            super::organization::linked_login_providers(
                realm,
                tab_state.user_id.as_deref(),
                tab_state.note(super::organization::ORGANIZATION_ATTRIBUTE),
            )
        })
        .await
        {
            Ok(l) => l,
            Err(_) => return crate::theme::resources::server_error(realm, "unknown_error"),
        }
    };
    forms.identity_providers = if let Some(linked) = linked {
        linked
    } else if !super::organization::enabled(realm) {
        login_providers(realm)
    } else if form == Form::Organization {
        // `createLoginForm` / `unknownUserChallenge`: the realm's brokers, or the organization's public ones.
        match &state.organization_brokers {
            Some(org) => {
                forms.realm.registration_allowed = false;
                super::organization::login_providers(realm, Some(org), true)
            }
            None => login_providers(realm),
        }
    } else {
        // `OrganizationAwareIdentityProviderBean`: `resolveOrganization(session)` is the `kc.org` note's.
        super::organization::login_providers(
            realm,
            tab_state.note(super::organization::ORGANIZATION_ATTRIBUTE),
            false,
        )
    };
    forms.auth = AuthView {
        attempted_username: state.attempted_username.clone(),
        show_username: state.show_username,
        show_try_another_way_link: try_another_way,
        authentication_selections: selector.unwrap_or_default(),
        ..AuthView::default()
    };
    forms.attributes.extend(passkeys);
    forms.attributes.extend(webauthn);
    forms.otp_login = state.otp_login;
    forms.recovery_input_number = state.recovery_input_number;
    forms.user_organizations = state.select_organizations;
    if super::organization::enabled(realm) {
        let user = match tab_state.user_id.as_deref() {
            Some(id) => match crate::stack::debug_boxed(|| crate::users::by_id(id)).await {
                Ok(user) => user,
                Err(e) => {
                    super::log_uncaught(&e);
                    return crate::theme::resources::server_error(realm, "unknown_error");
                }
            },
            None => None,
        };
        let organization = super::organization::Tab {
            tab: tab.clone(),
            state: tab_state.clone(),
        };
        match crate::stack::debug_boxed(|| {
            super::organization::login_view(
                realm,
                &organization,
                state.organization_brokers.as_deref(),
                user.as_ref(),
            )
        })
        .await
        {
            Ok(view) => forms.organization = view,
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    if state.username_hidden {
        forms
            .attributes
            .push(("usernameHidden".into(), AttributeValue::Bool(true)));
        forms
            .attributes
            .push(("registrationDisabled".into(), AttributeValue::Bool(true)));
    }
    if let (None, Some(info)) = (&state.error, &state.info) {
        forms.messages = vec![FormMessage::new(info)];
        forms.message_type = MessageType::Info;
    }
    if let (None, Some(success)) = (&state.error, &state.success) {
        forms.messages = vec![FormMessage::new(success)];
        forms.message_type = MessageType::Success;
    }
    forms.form_data = state.form_data;
    forms.x509_form = x509_form;
    if !state.x509_errors.is_empty() {
        forms.messages = state
            .x509_errors
            .iter()
            .map(|m| FormMessage::new(m))
            .collect();
        forms.message_type = MessageType::Error;
    }
    if let Some((field, message)) = state.error {
        forms.messages = vec![FormMessage {
            field: Some(field),
            message,
            parameters: state.error_parameters,
        }];
        forms.message_type = MessageType::Error;
    }
    if let Some(case) = state.webauthn_error {
        // `setError(errorCase, "")`: the message's `{0}` is the empty string.
        forms.messages = vec![FormMessage {
            field: None,
            message: case.to_owned(),
            parameters: vec![String::new()],
        }];
        forms.message_type = MessageType::Error;
    }
    let locale = forms.locale();
    match forms.render(page) {
        Ok(mut html) => {
            if state.replace_history {
                let url = action_url(request, realm, tab, None, flow_path);
                html = with_history_replace(&html, &url);
            }
            headers.page(realm, 200, &locale.to_language_tag(), html)
        }
        Err(e) => template_failure(realm, page, &e),
    }
}

/// `PushButtonAuthenticator.authenticate`: its hand-written page for the flow's user
/// (`context.getUser()`) with the action URL of the tab's code (`generateAccessCode`: `getOrGenerateCode`), answered as a JAX-RS
/// `text/html` entity (no `Content-Language`); a form post's answer replaces the history entry.
async fn push_button_page(
    request: &Request,
    realm: &Realm,
    tab: &mut AuthSession,
    user_id: Option<&str>,
    replace_history: bool,
    headers: Headers,
) -> Response {
    let user = match user_id {
        Some(id) => match crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await
        {
            Ok(user) => user,
            Err(e) => {
                super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        },
        None => None,
    };
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let action = action_url(request, realm, tab, Some(&code), AUTHENTICATE_PATH);
    let mut html = crate::providers::testsuite::push_button_page(
        user.as_ref().map(|u| u.username.as_str()),
        &action,
    );
    if replace_history {
        html = with_history_replace(
            &html,
            &action_url(request, realm, tab, None, AUTHENTICATE_PATH),
        );
    }
    let mut response = headers.page(realm, 200, "en", html);
    response.headers.retain(|(k, _)| *k != "Content-Language");
    for h in &mut response.headers {
        if h.0 == "Content-Type" {
            h.1 = "text/html".to_owned();
        }
    }
    response
}

/// `SpnegoAuthenticator.optionalChallengeRedirect`: `401` with `WWW-Authenticate: Negotiate` and a hand-written form
/// that posts back to the flow's action (`continue` attempts the execution).
fn negotiate_page(
    request: &Request,
    realm: &Realm,
    tab: &mut AuthSession,
    headers: Headers,
) -> Response {
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let action = action_url(request, realm, tab, Some(&code), AUTHENTICATE_PATH);
    let html = format!(
        "<HTML><HEAD><TITLE>Kerberos Unsupported</TITLE></HEAD><BODY Onload=\"document.forms[0].submit()\"><FORM METHOD=\"POST\" ACTION=\"{action}\"><NOSCRIPT><P>JavaScript is disabled. We strongly recommend to enable it. You were unable to login via Kerberos.  Click the button below to login via an alternative method .</P><INPUT name=\"continue\" TYPE=\"SUBMIT\" VALUE=\"CONTINUE\" /></NOSCRIPT></FORM></BODY></HTML>"
    );
    let mut response = headers.page(realm, 401, "en", html);
    response.headers.retain(|(k, _)| *k != "Content-Language");
    for h in &mut response.headers {
        if h.0 == "Content-Type" {
            h.1 = "text/html".to_owned();
        }
    }
    // Among the sorted trailing headers.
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
    response
}

/// The flow ended without a user (`AuthenticationFlowError.UNKNOWN_USER` in `handleBrowserException`): the
/// `invalid_user_credentials` error and `ErrorPage.error(session, authSession, BAD_REQUEST, invalidUserMessage)`,
/// whose links keep the tab (`prepareBaseUriBuilder`). `replace_history`: the answer to a form `POST`.
pub async fn unknown_user_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    replace_history: bool,
    event: &mut EventBuilder,
) -> Response {
    event.error("invalid_user_credentials");
    crate::stack::debug_boxed(|| {
        tab_error_page(
            request,
            realm,
            client,
            root_id,
            tab,
            headers,
            replace_history,
            400,
            "invalidUserMessage",
            &[],
        )
    })
    .await
}

/// `AuthenticationProcessor.handleBrowserException` of an exception that is not an `AuthenticationFlowException` (a
/// `ModelDuplicateException` an `ldap` import threw outside the catches of the username forms): `failedAuthentication`
/// (`KC-SERVICES0013`), the error event `invalid_user_credentials`, and the 400 error page
/// `unexpectedErrorHandlingRequestMessage` of the tab as it stands.
#[allow(clippy::too_many_arguments)]
pub async fn thrown_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    replace_history: bool,
    event: &mut super::event::EventBuilder,
    exception: &str,
) -> Response {
    thrown_page_at(
        request,
        realm,
        client,
        root_id,
        tab,
        headers,
        replace_history.then_some(None),
        event,
        exception,
    )
    .await
}

/// [`thrown_page`] whose history entry is `history`: `Some(None)` the flow's action URL, `Some(Some(url))` another
/// path's (the registration form's), `None` none.
#[allow(clippy::too_many_arguments)]
pub async fn thrown_page_at(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    history: Option<Option<&str>>,
    event: &mut super::event::EventBuilder,
    exception: &str,
) -> Response {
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
        tab_error_page_with(
            request,
            realm,
            client,
            root_id,
            tab,
            headers,
            history.is_some(),
            400,
            "unexpectedErrorHandlingRequestMessage",
            &[],
            true,
            history.flatten(),
        )
    })
    .await
}

/// `ErrorPage.error(session, authSession, status, message, parameters)`: `error.ftl` for the tab of an authentication
/// session (its restart URLs and session checker).
#[allow(clippy::too_many_arguments)]
pub async fn tab_error_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    replace_history: bool,
    status: u16,
    message: &str,
    parameters: &[&str],
) -> Response {
    crate::stack::debug_boxed(|| {
        tab_error_page_with(
            request,
            realm,
            client,
            root_id,
            tab,
            headers,
            replace_history,
            status,
            message,
            parameters,
            true,
            None,
        )
    })
    .await
}

/// [`tab_error_page`] with or without the `authenticationSession` bean (`createCommonAttributes`: only for a tab whose
/// action is `AUTHENTICATE`, `REQUIRED_ACTIONS` or `OAUTH_GRANT`); without it the page has no session checker. The
/// history entry it replaces is the flow's action URL unless `history_url` names another path's.
#[allow(clippy::too_many_arguments)]
pub async fn tab_error_page_with(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    replace_history: bool,
    status: u16,
    message: &str,
    parameters: &[&str],
    session_bean: bool,
    history_url: Option<&str>,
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
    forms.locale_inputs = locale_inputs(request, Some(tab), None);
    // `createErrorPage` answers a JSON request (`MediaTypeMatcher.isJsonRequest`) with the formatted message.
    if crate::theme::resources::is_json_request(request) {
        let body = crate::theme::resources::json_error_body(&forms, message, parameters);
        return headers.json(request, realm, status, body);
    }
    forms.request_path = Some(request.path().to_owned());
    forms.client = Some(client_view_for(request, realm, client));
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    forms.auth_session_id = session_bean.then(|| root_id.to_owned());
    forms.identity_providers = login_providers(realm);
    forms.messages = vec![FormMessage {
        field: None,
        message: message.into(),
        parameters: parameters.iter().map(|p| (*p).to_owned()).collect(),
    }];
    forms.message_type = MessageType::Error;
    forms.status = Some(status);
    let locale = forms.locale();
    match forms.render(Page::Error) {
        Ok(mut html) => {
            if replace_history {
                let url = history_url
                    .map(str::to_owned)
                    .unwrap_or_else(|| action_url(request, realm, tab, None, AUTHENTICATE_PATH));
                html = with_history_replace(&html, &url);
            }
            headers.page(realm, status, &locale.to_language_tag(), html)
        }
        Err(e) => template_failure(realm, Page::Error, &e),
    }
}

pub fn template_failure(realm: &Realm, page: Page, e: &freemarker::TemplateError) -> Response {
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

/// `BrowserHistoryHelper.JavascriptHistoryReplace`: the `history.replaceState` script before the first `</head>`.
pub fn with_history_replace(html: &str, url: &str) -> String {
    let script = format!(
        "<SCRIPT> if (typeof history.replaceState === 'function') {{  history.replaceState({{}}, \"some title\", \"{url}\"); }}</SCRIPT>"
    );
    match html.to_ascii_lowercase().find("</head>") {
        Some(i) => format!("{}{script}{}", &html[..i], &html[i..]),
        None => html.to_owned(),
    }
}

/// `AuthenticationProcessor.attachSession` onto an existing user session (`TokenManager.attachAuthenticationSession`),
/// the user session refreshed. A valid client session of this client is kept: its notes (`startedAt` among them, so
/// tokens issued in it stay valid) overlaid by the transferred ones, `SSO_AUTH` set or removed as
/// `finishedRequiredActions` does. An invalid one is restarted (`restartClientSession`: the notes cleared,
/// `startedAt` now) and a missing one created, both as a new client session row. `first_offline` sets the client note
/// `first.offline.access`, otherwise it is removed ([`first_offline_access`]).
async fn attach_client_writes(
    stored: &StoredSession,
    user: &User,
    realm: &Realm,
    client: &Client,
    mut client_notes: JMap,
    now: i64,
    first_offline: bool,
) -> Result<Vec<Write>, String> {
    client_notes.insert(
        "userSessionStartedAt".to_owned(),
        JValue::str(stored.started.to_string()),
    );
    let existing = crate::stack::debug_boxed(|| session::load(&stored.id, false, &client.id))
        .await?
        .filter(|s| super::refresh::client_session_valid(realm, client, s, now * 1000));
    let mut writes = Vec::new();
    match existing.as_ref().and_then(|s| s.client.as_ref()) {
        Some(kept) => {
            let mut notes = JMap::new();
            for (k, v) in &kept.notes {
                if let Some(v) = v.as_str() {
                    notes.insert(k.clone(), JValue::str(v));
                }
            }
            let sso = client_notes.contains_key(super::acr::SSO_AUTH);
            let started = kept.note("startedAt").map(str::to_owned);
            notes.extend(client_notes);
            if let Some(started) = started {
                notes.insert("startedAt".to_owned(), JValue::str(started));
            }
            if !sso {
                notes.remove(super::acr::SSO_AUTH);
            }
            set_first_offline_access(&mut notes, first_offline);
            let mut text = String::new();
            crate::json::write_map(&notes, &mut text);
            let data = crate::json::ObjectWriter::new()
                .str("authMethod", Some("openid-connect"))
                .raw("notes", &text)
                .finish();
            writes.push(Write::Update {
                table: "offline_client_session",
                key: vec![
                    ("user_session_id", json!(stored.id)),
                    ("client_id", json!(client.id)),
                    ("offline_flag", json!("0")),
                ],
                set: vec![
                    ("timestamp", json!(now)),
                    ("data", json!(data)),
                    ("version", json!(kept.version + 1)),
                ],
            });
        }
        None => {
            set_first_offline_access(&mut client_notes, first_offline);
            writes.extend(session::detach_client_session_writes(
                &stored.id, false, &client.id,
            ));
            let client_row = NewSession {
                broker_session_id: None,
                broker_user_id: None,
                id: stored.id.clone(),
                user_id: user.id.clone(),
                realm_id: realm.id.clone(),
                started: now,
                ip_address: String::new(),
                auth_method: "openid-connect",
                state: Some("LOGGED_IN"),
                remember_me: false,
                user_notes: JMap::new(),
                client_internal_id: client.id.clone(),
                client_notes,
            }
            .writes("0")
            .into_iter()
            .nth(1);
            writes.extend(client_row);
        }
    }
    writes.push(Write::Update {
        table: "offline_user_session",
        key: vec![
            ("user_session_id", json!(stored.id)),
            ("offline_flag", json!("0")),
        ],
        set: vec![
            ("last_session_refresh", json!(now)),
            ("version", json!(stored.version + 1)),
        ],
    });
    Ok(writes)
}

/// `AuthenticationProcessor.FIRST_OFFLINE_ACCESS`: the client note the code exchange reads to remove an online user
/// session made only for an offline token (`OAuth2GrantTypeBase.createTokenResponseBuilder`).
const FIRST_OFFLINE_ACCESS: &str = "first.offline.access";

fn set_first_offline_access(notes: &mut JMap, first: bool) {
    if first {
        notes.insert(FIRST_OFFLINE_ACCESS.to_owned(), JValue::str("true"));
    } else {
        notes.remove(FIRST_OFFLINE_ACCESS);
    }
}

/// `AuthenticationProcessor.attachSession`: the first access of a user session is for an offline token when the
/// session was just created (`getStarted() == getLastSessionRefresh()`), has no client session yet, and the client
/// session's scope string (`ClientSessionContext.getScopeString`: the scopes permitted to the user) has
/// `offline_access` (`TokenUtil.hasScope`).
async fn first_offline_access(
    realm: &Realm,
    client: &Client,
    user: &User,
    scope: Option<&str>,
    existing: Option<&StoredSession>,
) -> Result<bool, String> {
    if let Some(stored) = existing {
        if stored.started != stored.last_session_refresh
            || crate::stack::debug_boxed(|| session::client_session_count(&stored.id, false))
                .await?
                != 0
        {
            return Ok(false);
        }
    }
    let role_ids = crate::stack::debug_boxed(|| super::verify::user_role_ids(user)).await?;
    let ctx = super::tokens::Context::new(realm, client, user, &role_ids, scope, "na");
    Ok(ctx
        .scope_string(false)
        .split(' ')
        .any(|s| s == "offline_access"))
}

/// `userSession.setNote` for an online user session: its `DATA` rewritten with the notes set.
async fn user_note_writes(id: &str, set: &[(&str, &str)]) -> Result<Vec<Write>, String> {
    crate::stack::debug_boxed(|| user_note_writes_flag(id, "0", set)).await
}

/// [`user_note_writes`] for the session of the given `offline_flag`.
pub(crate) async fn user_note_writes_flag(
    id: &str,
    flag: &str,
    set: &[(&str, &str)],
) -> Result<Vec<Write>, String> {
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?;
    let Some(row) = rows.iter().next() else {
        return Ok(Vec::new());
    };
    let data: Value = row
        .value("data")
        .as_str()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| json!({}));
    // `PersistentUserSessionData` in its own order (`NewSession::user_data`), the notes with the new values.
    let mut notes = JMap::new();
    if let Some(old) = data["notes"].as_object() {
        for (k, v) in old {
            notes.insert(
                k.clone(),
                JValue::str(v.as_str().unwrap_or_default().to_owned()),
            );
        }
    }
    for (k, v) in set {
        notes.insert((*k).to_owned(), JValue::str((*v).to_owned()));
    }
    let mut notes_json = String::new();
    crate::json::write_map(&notes, &mut notes_json);
    let started = data["started"].as_i64().unwrap_or(0);
    let rewritten = crate::json::ObjectWriter::new()
        .str("brokerSessionId", data["brokerSessionId"].as_str())
        .str("brokerUserId", data["brokerUserId"].as_str())
        .str("ipAddress", data["ipAddress"].as_str())
        .str("authMethod", data["authMethod"].as_str())
        .raw(
            "rememberMe",
            if data["rememberMe"].as_bool() == Some(true) {
                "true"
            } else {
                "false"
            },
        )
        .num("started", Some(started))
        .raw("notes", &notes_json)
        .str("state", data["state"].as_str())
        .finish();
    Ok(vec![Write::Update {
        table: "offline_user_session",
        key: vec![
            ("user_session_id", json!(id)),
            ("offline_flag", json!(flag)),
        ],
        set: vec![("data", json!(rewritten))],
    }])
}

/// How the flow established the user.
pub enum Authenticated {
    /// The username/password form: a new user session with the root authentication session's id.
    Form { user: User, executions: Vec<String> },
    /// The identity cookie: its valid user session.
    Cookie {
        user: User,
        session: Box<StoredSession>,
        state_checker: Option<String>,
    },
}

/// The end of a successful browser flow: the user session (new or the SSO one) with this client's session, the
/// identity cookies, the `LOGIN` event and the redirect with a code (`OIDCLoginProtocol.authenticated`). The tab is
/// removed from its root session.
#[allow(clippy::too_many_arguments)]
pub async fn finish<'h>(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    authenticated: Authenticated,
    cookies: Cookies<'_>,
    headers: Headers,
    event: &mut EventBuilder,
    html: impl Into<HeaderSet<'h>> + Copy,
) -> Result<Response, String> {
    crate::stack::debug_boxed(|| {
        finish_with(
            request,
            realm,
            client,
            root_id,
            tab,
            authenticated,
            cookies,
            headers,
            event,
            html,
            true,
        )
    })
    .await
}

/// `Integer.parseInt(authSession.getClientNote(AUTH_TIME_BROKER))` of `finishedRequiredActions`: the `auth_time` the
/// identity provider reported to a login with `passMaxAge`.
fn broker_auth_time(tab: &AuthSession) -> Option<i64> {
    tab.note(super::broker::AUTH_TIME_BROKER)?.parse().ok()
}

/// [`finish`] whose `LOGIN` event carries the flow's `auth_method` and `redirect_uri` details (`flow_details`) or not:
/// `IdentityBrokerService.finishBrokerAuthentication`'s event never had them (`afterFirstBrokerLogin` removes
/// `auth_method`).
#[allow(clippy::too_many_arguments)]
pub async fn finish_with<'h>(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    authenticated: Authenticated,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
    html: impl Into<HeaderSet<'h>> + Copy,
    flow_details: bool,
) -> Result<Response, String> {
    let now = crate::clock::current_time();
    let issuer = super::verify::realm_url(request, realm);
    let scope = tab.note("scope");
    let mut client_notes = session::client_notes(&client.id, &issuer, scope, now);
    for (k, v) in &tab.client_notes {
        if !client_notes.contains_key(k) {
            client_notes.insert(k.clone(), JValue::str(v.clone()));
        }
    }
    // `TokenManager.attachAuthenticationSession`: the level this authentication reached (`AcrStore`).
    let tab_state = super::login_actions::required_actions::state(root_id, &tab.tab_id);
    let mut level = tab_state
        .note(acr::LEVEL_OF_AUTHENTICATION)
        .and_then(|l| l.parse::<i64>().ok())
        .unwrap_or(acr::NO_LOA);
    // `AcrStore.setAuthFlowLevelAuthenticatedToCurrentRequest` (`AuthenticationProcessor.authenticationComplete`): the
    // level the selected flow stands for, when higher.
    if let Some(flow_level) = tab_state
        .note(acr::AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION)
        .and_then(|l| l.parse::<i64>().ok())
        && level < flow_level
    {
        level = flow_level;
    }
    let level = level.to_string();
    client_notes.insert(acr::LEVEL_OF_AUTHENTICATION.to_owned(), JValue::str(level));
    // `SamlProtocol.authenticated`: a SAML tab's client session also holds the name ID it answers with.
    let saml_notes = if tab.protocol() == "saml" {
        let user = match &authenticated {
            Authenticated::Form { user, .. } | Authenticated::Cookie { user, .. } => user,
        };
        // `None` inside: no name ID in the format (`SamlProtocol.authenticated` answers `InvalidNameIDPolicy` after
        // the session was attached).
        let notes = crate::stack::debug_boxed(|| {
            crate::saml::login::client_session_notes(realm, client, tab, user)
        })
        .await?;
        for (k, v) in notes.iter().flatten() {
            client_notes.insert(k.clone(), JValue::str(v.clone()));
        }
        Some(notes)
    } else {
        None
    };
    // The user session's IP address, for the context (`attachSession`'s `setUserSession`).
    let session_ip: Option<String>;
    // Whether this login created the user session (a rollback removes it).
    let mut created = false;
    let (user, sid, state_checker, auth_time, remember) = match authenticated {
        Authenticated::Form { user, executions } => {
            // `attachSession`: the `REMEMBER_ME` auth note makes a remember-me session.
            let remember = realm.column_bool("remember_me") && remember_me(root_id, &tab.tab_id);
            let completed = session::authenticators_completed(&executions, now);
            // `TokenManager.attachAuthenticationSession`: the authentication session's user session notes
            // (`finishBrokerAuthentication`'s) go into the user session.
            let transferred = super::broker::user_session_notes(root_id, &tab.tab_id);
            if remember {
                event.detail("remember_me", Some("true"));
            }
            // `attachSession`: the user session the root authentication session names (a re-authentication of an
            // SSO session: `prompt=login`, `max_age`) is the user's again, with a new `AUTH_TIME`
            // (`redirectAfterSuccessfulFlow`); another user's is replaced.
            let existing =
                crate::stack::debug_boxed(|| session::load(root_id, false, &client.id)).await?;
            let mut writes = Vec::new();
            // `AuthenticationManager.finishedRequiredActions`: an SSO login (`SSO_AUTH`, the cookie's user in an
            // organization's scope) marks the client session and keeps the user session's `AUTH_TIME`.
            let sso = tab_state.note(acr::SSO_AUTH) == Some("true");
            let mut client_notes = client_notes;
            if sso {
                client_notes.insert(acr::SSO_AUTH.to_owned(), JValue::str("true"));
            }
            match existing {
                Some(stored) if stored.user_id == user.id => {
                    let first = crate::stack::debug_boxed(|| {
                        first_offline_access(realm, client, &user, scope, Some(&stored))
                    })
                    .await?;
                    writes.extend(
                        crate::stack::debug_boxed(|| {
                            attach_client_writes(
                                &stored,
                                &user,
                                realm,
                                client,
                                client_notes,
                                now,
                                first,
                            )
                        })
                        .await?,
                    );
                    let auth_time = broker_auth_time(&tab).unwrap_or(now).to_string();
                    // `CookieAuthenticator`: only a step-up (the SSO session's user, no forced re-authentication)
                    // merges the previous user session's note, with the cookie execution; `prompt=login`/`max_age`
                    // is `attempted` before that merge and keeps only this flow's executions.
                    let forced = tab_state.note(acr::FORCED_REAUTHENTICATION) == Some("true");
                    let cookie = find_execution(
                        &crate::stack::debug_boxed(|| {
                            browser_flow_for_tab(realm, client, root_id, &tab.tab_id)
                        })
                        .await?,
                        "auth-cookie",
                    )
                    .map(|cookie| cookie.id.clone());
                    let previous = stored
                        .notes
                        .get("authenticators-completed")
                        .and_then(Value::as_str);
                    let completed = match cookie {
                        Some(cookie) if !sso && !forced => {
                            session::authenticators_completed_step_up(
                                previous,
                                &cookie,
                                &executions,
                                now,
                            )
                        }
                        _ => completed,
                    };
                    let mut set: Vec<(&str, &str)> = if sso {
                        Vec::new()
                    } else {
                        vec![
                            ("AUTH_TIME", &auth_time),
                            ("authenticators-completed", &completed),
                        ]
                    };
                    set.extend(transferred.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                    writes.extend(
                        crate::stack::debug_boxed(|| user_note_writes(&stored.id, &set)).await?,
                    );
                    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
                    session_ip = Some(stored.ip_address.clone());
                    // `createLoginCookie` follows the kept session's own `rememberMe`.
                    (
                        user,
                        stored.id.clone(),
                        None,
                        auth_time.parse().unwrap_or(now),
                        stored.remember_me,
                    )
                }
                other => {
                    if other.is_some() {
                        writes.extend(session::remove_user_session_writes(root_id, false));
                    }
                    let mut notes = JMap::new();
                    let auth_time = broker_auth_time(&tab).unwrap_or(now);
                    notes.insert("AUTH_TIME".to_owned(), JValue::str(auth_time.to_string()));
                    notes.insert(
                        "authenticators-completed".to_owned(),
                        JValue::str(completed),
                    );
                    for (k, v) in transferred {
                        notes.insert(k, JValue::str(v));
                    }
                    session::attach_device(&mut notes, super::cookies::device::note(request));
                    // A transient user lives in its user session's note (`lua.setOwningUserSessionId`).
                    if crate::lightweight::is_id(&user.id) {
                        let light = crate::lightweight::Lightweight::of(&user);
                        notes.insert(
                            crate::lightweight::NOTE.to_owned(),
                            JValue::str(light.serialize()),
                        );
                    }
                    // `attachSession`: a just-created user session with no client session.
                    let first = crate::stack::debug_boxed(|| {
                        first_offline_access(realm, client, &user, scope, None)
                    })
                    .await?;
                    set_first_offline_access(&mut client_notes, first);
                    let new_session = NewSession {
                        broker_session_id: tab_state.note("BROKER_SESSION_ID").map(str::to_owned),
                        broker_user_id: tab_state.note("BROKER_USER_ID").map(str::to_owned),
                        id: root_id.to_owned(),
                        user_id: user.id.clone(),
                        realm_id: realm.id.clone(),
                        started: now,
                        ip_address: request.remote_host().unwrap_or_default(),
                        auth_method: tab.protocol(),
                        state: Some("LOGGED_IN"),
                        remember_me: remember,
                        user_notes: notes,
                        client_internal_id: client.id.clone(),
                        client_notes,
                    };
                    writes.extend(new_session.writes("0"));
                    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
                    created = true;
                    // `attachSession`: the login username is the attempted one when there is one.
                    login_usernames::record(
                        &new_session.id,
                        tab.attempted_username.as_deref().unwrap_or(&user.username),
                    );
                    session_ip = Some(new_session.ip_address.clone());
                    (user, root_id.to_owned(), None, auth_time, remember)
                }
            }
        }
        Authenticated::Cookie {
            user,
            session: stored,
            state_checker,
        } => {
            let auth_time = stored
                .notes
                .get("AUTH_TIME")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(stored.started);
            // `finishedRequiredActions`: a login by the identity cookie alone marks the client session `SSO_AUTH`
            // (the `acr` mapper's level `0`).
            let mut client_notes = client_notes;
            client_notes.insert(super::acr::SSO_AUTH.to_owned(), JValue::str("true"));
            let first = crate::stack::debug_boxed(|| {
                first_offline_access(realm, client, &user, scope, Some(&stored))
            })
            .await?;
            // Concurrent logins of one session create the same client session row: upstream's persistent-session
            // writer merges them (`JpaUserSessionPersisterProvider.createClientSession` updates an existing row), so
            // the request whose insert loses reads the committed row and writes onto it.
            let mut retried = false;
            loop {
                let mut writes = crate::stack::debug_boxed(|| {
                    attach_client_writes(
                        &stored,
                        &user,
                        realm,
                        client,
                        client_notes.clone(),
                        now,
                        first,
                    )
                })
                .await?;
                // `CookieAuthenticator` succeeds through `setSuccessful`, `AuthenticatorUtils.updateCompletedExecutions`:
                // the cookie execution joins the user session's `authenticators-completed` (the previous entries kept).
                if let Some(cookie) = find_execution(
                    &crate::stack::debug_boxed(|| {
                        browser_flow_for_tab(realm, client, root_id, &tab.tab_id)
                    })
                    .await?,
                    "auth-cookie",
                ) {
                    let merged = session::authenticators_completed_merged(
                        stored
                            .notes
                            .get("authenticators-completed")
                            .and_then(Value::as_str),
                        &cookie.id,
                        now,
                    );
                    writes.extend(
                        user_note_writes(&stored.id, &[("authenticators-completed", &merged)])
                            .await?,
                    );
                }
                match crate::stack::debug_boxed(|| store::backend().execute(&writes)).await {
                    Err(e) if !retried && store::unique_violation(&e) => retried = true,
                    done => break done?,
                }
            }
            let remember = stored.remember_me;
            session_ip = Some(stored.ip_address.clone());
            (user, stored.id.clone(), state_checker, auth_time, remember)
        }
    };
    let _ = auth_time;
    // `AuthenticationProcessor.attachSession`: the user session becomes the context's (`setUserSession`: the MDC's
    // `userId`, `sessionId` and `ipAddress`).
    crate::logging::mdc_request_put("userId", Some(&user.id));
    crate::logging::mdc_request_put("sessionId", Some(&sid));
    crate::tracing_provider::trace_attribute(crate::tracing_provider::attributes::SESSION_ID, &sid);
    crate::logging::mdc_request_put(
        "ipAddress",
        session_ip.as_deref().filter(|ip| !ip.is_empty()),
    );
    crate::stack::debug_boxed(|| {
        remove_identity_cookie_session(request, realm, &mut cookies, &sid)
    })
    .await?;
    login_cookies(
        request,
        realm,
        &mut cookies,
        &user,
        &sid,
        state_checker.as_deref(),
        remember,
    )?;
    headers.cookies(cookies);
    // `AuthenticationManager.redirectAfterSuccessfulFlow`: the user has logged in (after the required actions, the
    // consent and the SSO cookie too), so `logSuccess` clears the previous login failures before
    // `protocol.authenticated`.
    super::login_actions::log_success(realm, &user.id);

    if super::device::is_verification_flow(tab) {
        // `OIDCLoginProtocol.authenticated`: the verification flow of the device grant approves its user code
        // instead of answering the client.
        auth_session::after_success(realm, root_id, &tab.tab_id);
        event
            .event("LOGIN")
            .user(Some(&user.id))
            .session(Some(&sid));
        if flow_details {
            event.detail(details::AUTH_METHOD, Some("openid-connect"));
        }
        if !event.has_detail("consent") {
            event.detail("consent", Some("no_consent_required"));
        }
        event.detail("code_id", Some(&sid)).detail(
            details::USERNAME,
            Some(tab.attempted_username.as_deref().unwrap_or(&user.username)),
        );
        let response = super::device::approve(request, realm, tab, &sid, headers);
        event.success();
        return Ok(response);
    }

    if let Some(notes) = saml_notes {
        let Some(notes) = notes else {
            auth_session::after_success(realm, root_id, &tab.tab_id);
            event
                .event("LOGIN")
                .user(Some(&user.id))
                .session(Some(&sid));
            if flow_details {
                event
                    .detail(details::AUTH_METHOD, Some("saml"))
                    .detail("redirect_uri", Some(&tab.redirect_uri));
            }
            if !event.has_detail("consent") {
                event.detail("consent", Some("no_consent_required"));
            }
            event.detail("code_id", Some(&sid)).detail(
                details::USERNAME,
                Some(tab.attempted_username.as_deref().unwrap_or(&user.username)),
            );
            let response = crate::stack::debug_boxed(|| {
                crate::saml::invalid_name_id_policy(request, realm, client, root_id, tab, headers)
            })
            .await?;
            event.success();
            return Ok(response);
        };
        auth_session::after_success(realm, root_id, &tab.tab_id);
        event
            .event("LOGIN")
            .user(Some(&user.id))
            .session(Some(&sid));
        if flow_details {
            event
                .detail(details::AUTH_METHOD, Some("saml"))
                .detail("redirect_uri", Some(&tab.redirect_uri));
        }
        if !event.has_detail("consent") {
            event.detail("consent", Some("no_consent_required"));
        }
        event.detail("code_id", Some(&sid)).detail(
            details::USERNAME,
            Some(tab.attempted_username.as_deref().unwrap_or(&user.username)),
        );
        let response = crate::stack::debug_boxed(|| {
            crate::saml::login::authenticated(
                request,
                realm,
                client,
                tab,
                &user,
                &sid,
                &notes,
                headers,
                html.into().is_html(),
            )
        })
        .await?;
        event.success();
        return Ok(response);
    }

    // `OIDCLoginProtocol.authenticated`: the response type and mode (`setupResponseTypeAndMode`).
    let response_type = tab.note("response_type").unwrap_or("code").to_owned();
    let types = authorize::parse_response_type(&response_type).unwrap_or_else(|| vec!["code"]);
    let mode = authorize::ResponseMode::parse(tab.note("response_mode"), &types)
        .unwrap_or(authorize::ResponseMode::Query);
    let code = types.contains(&"code").then(|| {
        super::code_grant::persist(super::code_grant::CodeData {
            user_session_id: sid.clone(),
            client_uuid: client.id.clone(),
            redirect_uri: tab.note("redirect_uri").map(str::to_owned),
            scope: scope.map(str::to_owned),
            nonce: tab.note("nonce").map(str::to_owned),
            code_challenge: tab.note("code_challenge").map(str::to_owned),
            code_challenge_method: tab.note("code_challenge_method").map(str::to_owned),
            dpop_jkt: tab.note("dpop_jkt").map(str::to_owned),
            expiration: now + realm.column_i64("access_code_lifespan").max(1),
        })
    });
    auth_session::after_success(realm, root_id, &tab.tab_id);

    // The `auth_type` detail is the caller's (the authorization request's `AUTH_TYPE` note, which a registration does
    // not set).
    event
        .event("LOGIN")
        .user(Some(&user.id))
        .session(Some(&sid));
    if flow_details {
        event.detail(details::AUTH_METHOD, Some("openid-connect"));
    }
    event
        .detail("response_type", Some(&response_type))
        .detail("response_mode", Some(mode.detail()));
    if flow_details {
        event.detail("redirect_uri", Some(&tab.redirect_uri));
    }
    // `nextRequiredAction` or `processConsent` set the `consent` detail; other callers need none.
    if !event.has_detail("consent") {
        event.detail("consent", Some("no_consent_required"));
    }
    event
        .detail("code_id", Some(&sid))
        // `attachSession`: the attempted username, else the user's.
        .detail(
            details::USERNAME,
            Some(tab.attempted_username.as_deref().unwrap_or(&user.username)),
        );

    let state = tab.note("state");
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(state) = state {
        params.push(("state", state.to_owned()));
    }
    if !authorize::excludes(client, authorize::EXCLUDE_SESSION_STATE) {
        params.push(("session_state", sid.clone()));
    }
    if !authorize::excludes(client, authorize::EXCLUDE_ISSUER) {
        params.push(("iss", issuer.clone()));
    }
    // `kc_action_status` of an application-initiated action, after the last processed execution as `kc_action`.
    if let Some(status) = tab.note(super::login_actions::required_actions::KC_ACTION_STATUS) {
        use super::login_actions::required_actions;
        let state = required_actions::state(root_id, &tab.tab_id);
        if let Some(last) = state.note(required_actions::LAST_PROCESSED_EXECUTION) {
            params.push(("kc_action", last.to_owned()));
        }
        params.push(("kc_action_status", status.to_owned()));
    }
    if let Some(code) = &code {
        params.push(("code", code.clone()));
    }
    // What `protocol.authenticated` threw (`handleBrowserException`'s input).
    let mut thrown = None;
    let mut browser_failure: Option<String> = None;
    // `LoginActionsService.processConsent`: `event.success()` goes before `redirectAfterSuccessfulFlow`.
    if event.sends_success_early() {
        event.success();
    }
    if authorize::implicit_or_hybrid(&types) {
        let implicit = match crate::stack::debug_boxed(|| {
            implicit_tokens(
                request,
                realm,
                client,
                &user,
                &sid,
                tab,
                &types,
                code.as_deref(),
                now,
                event,
            )
        })
        .await
        {
            Ok(implicit) => implicit,
            // An exception out of `protocol.authenticated` that no `handleBrowserException` catches (the consent
            // endpoint has none): `KeycloakErrorHandler`'s 500 with the cookies gathered so far, the request's
            // transaction rolled back, a user session this login created and the stored success event with it.
            Err(e) if event.sends_success_early() => {
                crate::oidc::log_uncaught(&e);
                if created {
                    store::backend()
                        .execute(&session::remove_user_session_writes(&sid, false))
                        .await?;
                }
                event.uncaught();
                let body = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
                return Ok(headers.json(request, realm, 500, body.to_owned()));
            }
            // `protocol.authenticated` threw (a protocol mapper): `AuthenticationProcessor.handleBrowserException`.
            Err(e) => {
                browser_failure = Some(e);
                Ok(Vec::new())
            }
        };
        match implicit {
            Ok(implicit) => params.extend(implicit),
            Err(e) => thrown = Some(e),
        }
    }

    let token_scope = (response_type == "token").then_some(scope).flatten();
    let borrowed: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let page_headers = headers.clone();
    // The `ErrorResponseException` of `createOrUpdateOfflineSession` (`isOfflineTokenAllowed`) is no browser exception:
    // its JSON answer goes out with the cookies gathered so far, the transaction rolled back (a user session this login
    // created is not kept; recorded: `hybrid_offline_access`), and only its own `LOGIN_ERROR`.
    if let Some(description) = thrown {
        if created {
            store::backend()
                .execute(&session::remove_user_session_writes(&sid, false))
                .await?;
        }
        let body = crate::json::ObjectWriter::new()
            .str("error", Some("not_allowed"))
            .str("error_description", Some(&description))
            .finish();
        return Ok(headers.json(request, realm, 400, body));
    }
    let built = match browser_failure {
        Some(e) => Err(e),
        None => authorize::auth_response(
            request,
            realm,
            client,
            &tab.redirect_uri,
            mode,
            &borrowed,
            &issuer,
            token_scope,
            headers,
        ),
    };
    match built {
        // `finishAuthentication`'s `event.success()`, sent here after the answer is built: see the `Err` arm.
        Ok(Some(response)) => {
            if !event.sends_success_early() {
                event.success();
            }
            Ok(response)
        }
        Ok(None) => Err("authorization response not built".to_owned()),
        // `AuthenticationProcessor.handleBrowserException` of what `protocol.authenticated` threw (the encryption of a
        // JWT-mode response): `failedAuthentication`, the `LOGIN` event as `invalid_user_credentials` and
        // the tab's error page with the identity cookies. The oracle stores no `LOGIN` event then (recorded:
        // `jarm_encrypted`), so the success is never sent.
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.services",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!("KC-SERVICES0013: Failed authentication: {e}"),
            });
            event.error("invalid_user_credentials");
            // The finished tab's page carries no `authenticationSession` bean (recorded from the oracle:
            // `jarm_encrypted`, no session checker) and its history URL no `execution` (`events_uncaught_plain`).
            let finished = AuthSession {
                execution: None,
                ..tab.clone()
            };
            Ok(crate::stack::debug_boxed(|| {
                tab_error_page_with(
                    request,
                    realm,
                    client,
                    root_id,
                    &finished,
                    page_headers,
                    html.into().is_html(),
                    400,
                    "unexpectedErrorHandlingRequestMessage",
                    &[],
                    false,
                    None,
                )
            })
            .await)
        }
    }
}

/// `OIDCLoginProtocol.authenticated` for an implicit or hybrid flow: the access token (`generateAccessToken`, the
/// implicit lifespan for a flow without a code) and, for `id_token`, the ID token with `at_hash` (with `token`),
/// `c_hash` (with `code`) and `s_hash` (a non-empty state); the token details on the event. The parameters in their
/// order: `id_token`, then `access_token`, `token_type`, `expires_in` (with `token`).
#[allow(clippy::too_many_arguments)]
async fn implicit_tokens(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user: &User,
    sid: &str,
    tab: &AuthSession,
    types: &[&str],
    code: Option<&str>,
    now: i64,
    event: &mut EventBuilder,
) -> Result<Result<Vec<(&'static str, String)>, String>, String> {
    use super::password;
    let stored = crate::stack::debug_boxed(|| session::load(sid, false, &client.id))
        .await?
        .ok_or_else(|| "user session not found after login".to_owned())?;
    let client_session = stored.client.clone();
    let role_ids = crate::stack::debug_boxed(|| super::verify::user_role_ids(user)).await?;
    let scope = tab.note("scope");
    let mut ctx = super::tokens::Context::new(realm, client, user, &role_ids, scope, "na");
    ctx.user_session_notes = stored.note_strings();
    if let Some(c) = &client_session {
        ctx.client_session_notes = c.note_strings();
    }
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    // `isOfflineTokenRequested`: the access token's session type and client-session lifespan are the offline ones.
    let offline = ctx.offline_requested();
    let issuer = client_session
        .as_ref()
        .and_then(|c| c.note("iss"))
        .map(str::to_owned)
        .unwrap_or_else(|| super::verify::realm_url(request, realm));
    let client_started = client_session.as_ref().map_or(now, |c| c.started());
    let now_ms = now * 1000;
    // `TokenManager.getTokenExpiration`: `isImplicitFlow` takes the realm's implicit-flow lifespan.
    let exp = if types.contains(&"code") {
        password::access_expiration(
            realm,
            client,
            now_ms,
            client_started,
            stored.started,
            offline,
            stored.remember_me,
        )
    } else {
        let lifespan = realm.column_i64("access_token_life_implicit");
        let mut expiration = if lifespan == -1 {
            password::session_bound_expiration(realm, stored.started, stored.remember_me)
        } else {
            now_ms + lifespan * 1000
        };
        let session_expires = password::client_session_max_lifespan(
            realm,
            client,
            client_started * 1000,
            stored.started * 1000,
            offline,
            stored.remember_me,
        );
        if session_expires > 0 {
            expiration = expiration.min(session_expires);
        }
        expiration / 1000
    };
    let (access, access_token, token_type) =
        password::access_token(&ctx, &issuer, sid, now, exp, offline)?;
    let mut out = Vec::new();
    if types.contains(&"id_token") {
        let state = tab.note("state").filter(|s| !s.is_empty());
        let id_token = implicit_id_token(
            &ctx,
            &access,
            types.contains(&"token").then_some(access_token.as_str()),
            code,
            state,
            now,
            tab.note("nonce"),
        )?;
        out.push(("id_token", id_token));
    }
    password::token_details(event, &access, None, None);
    if types.contains(&"token") {
        out.push(("access_token", access_token));
        out.push(("token_type", token_type.to_owned()));
        out.push(("expires_in", access.exp.map_or(0, |e| e - now).to_string()));
    }
    // "Allow creating offline token early, so the tokens issued from authz-endpoint can lookup offline-user-session if
    // used before code-to-token request": a hybrid (not implicit-only) flow with `offline_access` creates the offline
    // session here (`createOrUpdateOfflineSession`, `isOfflineTokenAllowed` first).
    if types.contains(&"code") && offline {
        if !ctx
            .roles
            .iter()
            .any(|r| r.client.is_none() && r.name == "offline_access")
        {
            let description = "Offline tokens not allowed for the user or client";
            event.detail(details::REASON, Some(description));
            event.error("not_allowed");
            return Ok(Err(description.to_owned()));
        }
        if let Some(c) = &client_session {
            let writes = crate::stack::debug_boxed(|| {
                super::code_grant::offline_session_writes(&stored, c, now)
            })
            .await?;
            crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
        }
    }
    Ok(Ok(out))
}

/// `generateIDToken` (without mappers for a detached signature) with the hashes of `generateAccessTokenHash`,
/// `generateCodeHash` and `generateStateHash`, signed.
fn implicit_id_token(
    ctx: &super::tokens::Context<'_>,
    access: &super::tokens::Claims,
    access_token: Option<&str>,
    code: Option<&str>,
    state: Option<&str>,
    now: i64,
    nonce: Option<&str>,
) -> Result<String, String> {
    use super::password;
    let step_up = crate::realm::features::enabled("step-up-authentication");
    let mut id = super::tokens::Claims {
        jti: Some(crate::crypto::secure_uuid()),
        typ: Some("ID".into()),
        sub: Some(ctx.user.id.clone()),
        aud: vec![ctx.client.client_id.clone()],
        iat: Some(now),
        azp: access.azp.clone(),
        iss: access.iss.clone(),
        nonce: nonce.map(str::to_owned),
        sid: access.sid.clone(),
        exp: access.exp,
        // `generateIDToken`: without step-up the access token's `acr`, as no mapper sets it.
        acr: if step_up { None } else { access.acr.clone() },
        ..Default::default()
    };
    // `generateIDToken(isIdTokenAsDetachedSignature)`: a client with `id.token.as.detached.signature` (FAPI 1.0
    // Advanced) gets the ID token without `transformIDToken`, its protocol mappers.
    let detached = ctx
        .client
        .attribute("id.token.as.detached.signature")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !detached
        && let Err(failure) = super::tokens::apply_mappers(ctx, &mut id, super::tokens::Target::Id)
    {
        return Err(failure.text().into());
    }
    let alg = password::signature_algorithm(ctx.realm, ctx.client, "id.token.signed.response.alg");
    if let Some(token) = access_token {
        id.at_hash = Some(password::oidc_hash(ctx.realm, &alg, token));
    }
    if let Some(code) = code {
        id.other.insert(
            "c_hash".to_owned(),
            JValue::str(password::oidc_hash(ctx.realm, &alg, code)),
        );
    }
    if let Some(state) = state {
        id.other.insert(
            "s_hash".to_owned(),
            JValue::str(password::oidc_hash(ctx.realm, &alg, state)),
        );
    }
    let signed = password::sign(ctx.realm, &alg, "JWT", &id.to_json())?;
    // `session.tokens().encodeAndEncrypt(idToken)`.
    super::authorize::response_jwe::encrypt_by(
        &ctx.realm.id,
        ctx.client,
        &super::authorize::response_jwe::ID,
        Some("JWT"),
        signed,
    )
}
