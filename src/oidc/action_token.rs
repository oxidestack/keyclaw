//! `GET|HEAD /realms/{realm}/login-actions/action-token` (`LoginActionsService.executeActionToken`,
//! `handleActionToken`): the e-mailed links' landing page. The token is checked (`TokenVerifier` with the realm's
//! `HS512` key, [`crate::action_token`]), the authentication session found (`AUTH_SESSION_ID`, `client_id`, `tab_id`
//! and the token's `asid`) or a fresh one started for the token's client (`startFreshAuthenticationSession`), the
//! user and client checked (`LoginActionsServiceChecks`), and the token handed to its handler.
//!
//! Handlers ported: `InviteOrgActionTokenHandler`: a fresh session answers the confirmation page with a
//! link that carries the session (`asid`); following it adds the user to the organization, removes the
//! `ORG_INVITATION` row and goes on as `nextRequiredAction` says: the token's `reduri` when nothing is
//! left, else the required actions or the consent. `ExecuteActionsActionTokenHandler` and
//! `VerifyEmailActionTokenHandler`: the same confirmation page, then the token's required actions
//! (`crate::oidc::login_actions::required_actions`), ending on the "Your account has been updated." page of a session
//! the token started (`END_AFTER_REQUIRED_ACTIONS`). `ResetCredentialsActionTokenHandler`: the
//! reset-credentials flow goes on in the token's session (`crate::oidc::login_actions::reset_credentials`); a
//! `POST login-actions/reset-credentials?key=` is handled here too ([`handle_key`]).
//! `IdpVerifyAccountLinkActionTokenHandler`: the first broker login's email link, which goes on with
//! that flow ([`super::first_broker_login::continue_after_token`]). The other handlers are divergence rows. The registration link (`registrations?token=`) runs `preHandleToken` here ([`pre_handle`]) and the rest in [`super::registration`].

use serde_json::json;

use super::Params;
use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{Headers, NO_BACK_BUTTON};
use super::cookies::{self, Cookies};
use super::event::{EventBuilder, details};
use crate::action_token::{self as token, Parsed, Rejected};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::{percent_decode, security_headers};
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::theme::login_forms::{
    AttributeValue, ClientView, FormMessage, LoginForms, MessageType, Page, RealmView,
};
use crate::theme::resources::is_json_request;
use crate::users::User;

use super::login_actions::required_actions;

/// `Details.ACTION`, `Details.EMAIL`, `Details.ORG_ID`, `Details.CODE_ID`, `Details.REDIRECT_URI`,
/// `Details.RESPONSE_TYPE`, `Details.RESPONSE_MODE`, `Details.REMEMBER_ME`, `Details.EXISTING_USER`.
const ACTION: &str = "action";
const EMAIL: &str = "email";
const ORG_ID: &str = "org_id";
const CODE_ID: &str = "code_id";
const REDIRECT_URI: &str = "redirect_uri";
const RESPONSE_TYPE: &str = "response_type";
const RESPONSE_MODE: &str = "response_mode";
const REMEMBER_ME: &str = "remember_me";
const EXISTING_USER: &str = "existing_user";

/// The answer for `/realms/{realm}/login-actions/action-token`, or `None` for any other path or method.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "login-actions/action-token" || !matches!(request.method.as_str(), "GET" | "HEAD") {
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
    if request.method == "HEAD" {
        // `executeActionTokenHead`: mail servers probing the link get `200` and nothing is processed.
        return Some(head(&realm));
    }
    let mut event = EventBuilder::new(&realm, request);
    let answer = match process(request, &realm, &mut event).await {
        Ok(r) => r,
        Err(e) => {
            super::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    event.flush().await;
    Some(answer)
}

/// `LoginActionsService.resetCredentialsPOST` with a `key`: `handleActionToken` as for `GET action-token`.
pub async fn handle_key(request: &Request, realm: &Realm) -> Response {
    let mut event = EventBuilder::new(realm, request);
    let answer = match process(request, realm, &mut event).await {
        Ok(r) => r,
        Err(e) => {
            super::log_uncaught(&e);
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    };
    event.flush().await;
    answer
}

/// `Response.ok().build()` through the login actions' filters: the no-back-button cache control, then the
/// security headers by name; Vert.x writes no length on a `HEAD` answer.
fn head(realm: &Realm) -> Response {
    let mut sorted = security_headers(Response::new(200), Some(realm), false).headers;
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(200).header("Cache-Control", NO_BACK_BUTTON);
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    r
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

/// The `ActionTokenContext`: the authentication session the token is handled in, and whether it was just started.
struct Context {
    root: RootSession,
    tab: AuthSession,
    fresh: bool,
}

impl Context {
    /// `AuthenticationSessionCompoundId.fromAuthSession(authSession).getEncodedId()`.
    fn compound_id(&self) -> String {
        format!(
            "{}.{}.{}",
            self.root.id, self.tab.tab_id, self.tab.client_uuid
        )
    }

    /// Saves the session as it is, its timestamp included: the handlers' own writes (`setAuthNote`, `setClientNote`,
    /// `setRedirectUri`) do not move `RootAuthenticationSessionModel.setTimestamp`; a tab creation does (the fresh
    /// session's `ctx.save()` after `startFreshAuthenticationSession`).
    fn save(&mut self) {
        if let Some(t) = self
            .root
            .tabs
            .iter_mut()
            .find(|t| t.tab_id == self.tab.tab_id)
        {
            *t = self.tab.clone();
        } else {
            self.root.tabs.push(self.tab.clone());
        }
        auth_session::store_untouched(self.root.clone());
    }
}

/// Every callee is awaited through [`crate::main_plane::boxed`]: inline, a debug build keeps their futures in this
/// poll frame, which outgrew the request chain's stack share.
async fn process(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = query(request);
    let mut cookies = Cookies::new(request, realm);
    // `getCurrentAuthenticationSession(realm, client, tabId)`: only with a known `client_id`.
    let client = q
        .first("client_id")
        .and_then(|c| realm.any_client_by_client_id(c));
    let mut current: Option<(RootSession, AuthSession)> = None;
    if let Some(client) = client {
        if let Some(root) =
            crate::main_plane::boxed(|| super::authorize::current_root(request, realm)).await?
        {
            let tab_id = q.first("tab_id").unwrap_or_default();
            if let Some(tab) = root
                .tabs
                .iter()
                .find(|t| t.tab_id == tab_id && t.client_uuid == client.id)
                .cloned()
            {
                current = Some((root, tab));
            }
        }
    }
    event.event("EXECUTE_ACTION_TOKEN");

    // Resolve the token and its handler.
    let Some(key) = q.first("key") else {
        return Ok(token_failure(
            request,
            realm,
            event,
            None,
            client,
            "not_allowed",
            "invalidRequestMessage",
            "invalidRequestMessage",
        ));
    };
    let parsed = match token::parse(key) {
        Ok(p) => p,
        Err(reason) => {
            return Ok(token_failure(
                request,
                realm,
                event,
                None,
                client,
                "invalid_code",
                "invalidCodeMessage",
                &reason,
            ));
        }
    };
    event
        .detail(details::TOKEN_ID, parsed.id())
        .detail(ACTION, parsed.action())
        .user(parsed.user_id());
    // `resolveActionTokenHandler`.
    let handler = match parsed.action() {
        Some(token::INVITE_ORG) => Handler::InviteOrg,
        Some(token::EXECUTE_ACTIONS) => Handler::ExecuteActions,
        Some(token::VERIFY_EMAIL) => Handler::VerifyEmail,
        Some(token::RESET_CREDENTIALS) => Handler::ResetCredentials,
        Some(token::UPDATE_EMAIL) => Handler::UpdateEmail,
        Some(token::IDP_VERIFY_ACCOUNT) => Handler::IdpVerifyAccount,
        Some(_) => {
            return Ok(token_failure(
                request,
                realm,
                event,
                None,
                client,
                "invalid_code",
                "invalidCodeMessage",
                "Invalid action token operation",
            ));
        }
        None => {
            return Ok(token_failure(
                request,
                realm,
                event,
                None,
                client,
                "invalid_code",
                "invalidCodeMessage",
                "Action token operation not set",
            ));
        }
    };
    let (default_error, default_message) = (handler.default_error(), handler.default_message());
    if !realm.column_bool("enabled") {
        return Ok(token_failure(
            request,
            realm,
            event,
            None,
            client,
            "realm_disabled",
            "realmNotEnabledMessage",
            "realmNotEnabledMessage",
        ));
    }
    if super::ssl_required(realm, request) {
        return Ok(token_failure(
            request,
            realm,
            event,
            None,
            client,
            "ssl_required",
            "httpsRequiredMessage",
            "httpsRequiredMessage",
        ));
    }
    let issuer = super::verify::realm_url(request, realm);
    match token::verify(realm, key, &parsed, &issuer) {
        Ok(()) => {}
        // With an authentication session its flow restarts (`resetFlow`, `processFlowFromPath`) with
        // `expiredActionTokenSessionExistsMessage`; without one the no-session page.
        Err(Rejected::NotActive) => {
            if let Some((root, tab)) = current.take() {
                event.send_copy(|e| e.error("expired_code"));
                if let Some(r) = crate::main_plane::boxed(|| {
                    super::login_actions::restart_flow_with_message(
                        request,
                        realm,
                        root,
                        tab,
                        "expiredActionTokenSessionExistsMessage",
                        event,
                    )
                })
                .await?
                {
                    return Ok(r);
                }
            }
            return Ok(token_failure(
                request,
                realm,
                event,
                None,
                client,
                "expired_code",
                "expiredActionTokenNoSessionMessage",
                "Token is not active",
            ));
        }
        Err(Rejected::Invalid(reason)) => {
            return Ok(token_failure(
                request,
                realm,
                event,
                None,
                client,
                default_error,
                default_message,
                &reason,
            ));
        }
    }

    // The authentication session of the token: the cookie's when the token names it, else a fresh one.
    let mut cookie_session = current;
    let matches = cookie_session.as_ref().is_some_and(|(root, tab)| {
        parsed.compound_session_id()
            == Some(format!("{}.{}.{}", root.id, tab.tab_id, tab.client_uuid).as_str())
    });
    let mut ctx = if matches {
        let (root, tab) = cookie_session.take().expect("matched session");
        Context {
            root,
            tab,
            fresh: false,
        }
    } else {
        let restarted = cookie_session.is_some();
        if let Some((root, tab)) = cookie_session.take() {
            // `removeAuthenticationSession(realm, authSession, false)`.
            auth_session::remove_tab(&root.id, &tab.tab_id);
            required_actions::remove_state(&root.id, &tab.tab_id);
        }
        match crate::main_plane::boxed(|| fresh_session(request, realm, &parsed, &mut cookies))
            .await?
        {
            Some(ctx) => {
                // A session that replaces the cookie's takes the request's `kc_locale` (`processLocaleParam`); a
                // first one does not.
                if restarted {
                    super::browser::process_locale_param(
                        realm,
                        q.first(crate::theme::messages::locale::KC_LOCALE_PARAM),
                        &ctx.tab,
                        &mut cookies,
                    );
                }
                ctx
            }
            None => {
                // `createAuthenticationSessionForClient` of a client that does not exist fails the request.
                return Err(format!(
                    "java.lang.NullPointerException: no client {:?}",
                    parsed.issued_for()
                ));
            }
        }
    };
    // The session's authenticated user (`setAuthenticatedUser` by an earlier request of this session).
    let authenticated = match required_actions::state(&ctx.root.id, &ctx.tab.tab_id).user_id {
        Some(id) => crate::main_plane::boxed(|| crate::users::by_id_in(&realm.id, &id)).await?,
        None => None,
    };
    // `sessionContext.setAuthenticationSession(authSession)` (`LoginActionsService.handleActionToken`).
    auth_session::set_context(&ctx.root, &ctx.tab);
    init_login_event(event, &ctx, authenticated.as_ref());
    event.event(handler.event_type());

    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);

    // `LoginActionsServiceChecks.checkIsUserValid`.
    let user = match parsed.user_id() {
        Some(id) => crate::main_plane::boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let Some(user) = user else {
        return Ok(context_failure(
            request,
            realm,
            event,
            &ctx,
            cookies,
            headers,
            "user_not_found",
            "invalidUserMessage",
        ));
    };
    if !user.enabled {
        return Ok(context_failure(
            request,
            realm,
            event,
            &ctx,
            cookies,
            headers,
            "user_disabled",
            "accountDisabledMessage",
        ));
    }
    if let Some(sso) =
        crate::main_plane::boxed(|| super::identity::authenticate(request, realm, &mut cookies))
            .await?
        && sso.user.id != user.id
    {
        event.detail(EXISTING_USER, Some(&sso.user.id));
        event.error("different_user_authenticated");
        ctx.save();
        headers.cookies(cookies);
        return Ok(error_page(
            request,
            realm,
            Some(&ctx),
            headers,
            "differentUserAuthenticated",
            &[&sso.user.username],
        ));
    }
    // `checkIsClientValid`.
    let client = realm.any_client_by_id(&ctx.tab.client_uuid);
    match client {
        None => {
            return Ok(context_failure(
                request,
                realm,
                event,
                &ctx,
                cookies,
                headers,
                "client_not_found",
                "unknownLoginRequesterMessage",
            ));
        }
        Some(c) if !c.enabled => {
            return Ok(context_failure(
                request,
                realm,
                event,
                &ctx,
                cookies,
                headers,
                "client_not_found",
                "loginRequesterNotEnabledMessage",
            ));
        }
        Some(c) => {
            // `sessionContext.setClient(authSession.getClient())`.
            crate::logging::mdc_request_put("clientId", Some(&c.client_id));
        }
    }
    // `checkIsUserValid`'s user setter: `authSession.setAuthenticatedUser(user)`.
    let mut state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    if state.has_other_user(&user.id) {
        // The token's user does not replace the one the tab's flow selected (Keycloak 26.8.4).
        return Err(super::broker::CHANGED_USER.into());
    }
    state.user_id = Some(user.id.clone());
    // `handler.getVerifiers`.
    if let Some((error, message)) = handler.verify(request, realm, &parsed, &ctx, &user) {
        return Ok(context_failure(
            request, realm, event, &ctx, cookies, headers, error, message,
        ));
    }
    // `ResetCredentialsActionTokenHandler`'s `IsActionRequired(AUTHENTICATE)`: a session at its required actions
    // goes on with them, any other action is refused.
    if handler == Handler::ResetCredentials && ctx.tab.action != "AUTHENTICATE" {
        if ctx.tab.action == required_actions::REQUIRED_ACTIONS
            && let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid)
        {
            let phase = required_actions::Phase {
                request,
                realm,
                client,
                root: ctx.root,
                tab: ctx.tab,
                state,
                user,
            };
            return crate::main_plane::boxed(|| {
                required_actions::next_action_after_authentication(
                    phase, cookies, headers, event, false,
                )
            })
            .await;
        }
        return Ok(context_failure(
            request,
            realm,
            event,
            &ctx,
            cookies,
            headers,
            "invalid_token",
            "invalidCodeMessage",
        ));
    }
    event.event(handler.event_type());
    if !handler.can_use_repeatedly(realm, &parsed) {
        // `checkTokenWasNotUsedYet`.
        let key = token_key(&parsed);
        if required_actions::token_used(&key) {
            return Ok(context_failure(
                request,
                realm,
                event,
                &ctx,
                cookies,
                headers,
                "expired_code",
                "expiredActionMessage",
            ));
        }
        state.set_note(required_actions::INVALIDATE_ACTION_TOKEN, &key);
    }
    if let Some(id) = parsed.user_id() {
        state.set_note("ACTION_TOKEN_USER", id);
    }
    state.set_note("key", key);
    required_actions::put_state(&ctx.root.id, &ctx.tab.tab_id, state);
    match handler {
        Handler::InviteOrg => {
            // Boxed: the handler's required-action and consent chain would otherwise widen every request's future
            // past the debug stack.
            crate::main_plane::boxed(|| {
                invite_org(request, realm, event, &parsed, ctx, user, cookies, headers)
            })
            .await
        }
        Handler::ExecuteActions => {
            crate::main_plane::boxed(|| {
                execute_actions(request, realm, event, &parsed, ctx, user, cookies, headers)
            })
            .await
        }
        Handler::VerifyEmail => {
            crate::main_plane::boxed(|| {
                verify_email(request, realm, event, &parsed, ctx, user, cookies, headers)
            })
            .await
        }
        Handler::ResetCredentials => {
            let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid) else {
                return Err("the session's client is gone".into());
            };
            crate::main_plane::boxed(|| {
                super::login_actions::reset_credentials::continue_after_token(
                    request, realm, client, ctx.root, ctx.tab, cookies, headers, event,
                )
            })
            .await
        }
        Handler::UpdateEmail => {
            crate::main_plane::boxed(|| {
                update_email(request, realm, event, &parsed, ctx, user, cookies, headers)
            })
            .await
        }
        Handler::IdpVerifyAccount => {
            let execution = q.first("execution").map(str::to_owned);
            crate::main_plane::boxed(|| {
                idp_verify_account(
                    request, realm, event, &parsed, ctx, user, cookies, headers, execution,
                )
            })
            .await
        }
    }
}

/// The ported `ActionTokenHandler`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handler {
    InviteOrg,
    ExecuteActions,
    VerifyEmail,
    ResetCredentials,
    UpdateEmail,
    IdpVerifyAccount,
}

impl Handler {
    /// `getDefaultEventError`.
    fn default_error(self) -> &'static str {
        match self {
            Handler::InviteOrg
            | Handler::VerifyEmail
            | Handler::UpdateEmail
            | Handler::IdpVerifyAccount => "invalid_token",
            Handler::ExecuteActions | Handler::ResetCredentials => "not_allowed",
        }
    }

    /// `getDefaultErrorMessage`.
    fn default_message(self) -> &'static str {
        match self {
            Handler::InviteOrg => "staleInviteOrgLink",
            Handler::ExecuteActions => "invalidCodeMessage",
            Handler::VerifyEmail | Handler::UpdateEmail => "staleEmailVerificationLink",
            Handler::ResetCredentials => "resetCredentialNotAllowedMessage",
            Handler::IdpVerifyAccount => "staleCodeMessage",
        }
    }

    /// `eventType`.
    fn event_type(self) -> &'static str {
        match self {
            Handler::InviteOrg => "INVITE_ORG",
            Handler::ExecuteActions | Handler::UpdateEmail => "EXECUTE_ACTIONS",
            Handler::VerifyEmail => "VERIFY_EMAIL",
            Handler::ResetCredentials => "RESET_PASSWORD",
            Handler::IdpVerifyAccount => "IDENTITY_PROVIDER_LINK_ACCOUNT",
        }
    }

    /// `getVerifiers` in order: the first failing check's error and message.
    fn verify(
        self,
        request: &Request,
        realm: &Realm,
        parsed: &Parsed,
        ctx: &Context,
        user: &User,
    ) -> Option<(&'static str, &'static str)> {
        match self {
            Handler::InviteOrg | Handler::VerifyEmail | Handler::IdpVerifyAccount => {
                (parsed.email() != user.email.as_deref())
                    .then_some(("invalid_email", self.default_message()))
            }
            Handler::ExecuteActions => {
                let client = realm.any_client_by_id(&ctx.tab.client_uuid)?;
                if let Some(r) = parsed.redirect_uri()
                    && crate::admin::redirect_uri::verify(request, realm, client, r).is_none()
                {
                    return Some(("invalid_redirect_uri", "invalidRedirectUriMessage"));
                }
                if parsed
                    .email()
                    .is_some_and(|e| Some(e) != user.email.as_deref())
                {
                    return Some(("invalid_email", "invalidEmailMessage"));
                }
                if !required_actions::valid_required_actions(&required_actions_of(parsed)) {
                    return Some(("resolve_required_actions", "invalidTokenRequiredActions"));
                }
                None
            }
            // `UpdateEmailActionTokenHandler.getVerifiers`: the token's old address is the user's.
            Handler::UpdateEmail => (parsed.old_email() != user.email.as_deref())
                .then_some(("invalid_email", self.default_message())),
            Handler::ResetCredentials => {
                if !realm.column_bool("reset_password_allowed") {
                    return Some(("not_allowed", "resetCredentialNotAllowedMessage"));
                }
                // `verifyEmail`: the token's email is the session user's.
                if parsed
                    .email()
                    .is_some_and(|e| Some(e) != user.email.as_deref())
                {
                    return Some(("invalid_email", "invalidEmailMessage"));
                }
                None
            }
        }
    }

    /// `canUseTokenRepeatedly`.
    fn can_use_repeatedly(self, realm: &Realm, parsed: &Parsed) -> bool {
        match self {
            Handler::ExecuteActions => {
                required_actions::can_use_repeatedly(realm, &required_actions_of(parsed))
            }
            Handler::InviteOrg | Handler::VerifyEmail | Handler::IdpVerifyAccount => true,
            Handler::ResetCredentials | Handler::UpdateEmail => false,
        }
    }
}

/// `ExecuteActionsActionToken.getRequiredActions`.
fn required_actions_of(parsed: &Parsed) -> Vec<String> {
    parsed
        .claims
        .get("rqac")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// `SingleUseObjectKeyModel.serializeKey`: the user id in Base64, the expiration, the nonce and the action.
fn token_key(parsed: &Parsed) -> String {
    let user = parsed
        .user_id()
        .map(|u| crate::crypto::b64(u.as_bytes()))
        .unwrap_or_default();
    let exp = parsed
        .claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .map_or_else(|| "null".to_owned(), |e| e.to_string());
    format!(
        "{user}.{exp}.{}.{}",
        parsed.text("nonce").unwrap_or("null"),
        parsed.action().unwrap_or("null")
    )
}

/// `Urls.actionTokenBuilder(...)`: the link that hands the token, now carrying this session, back.
fn confirm_uri(request: &Request, realm: &Realm, ctx: &Context, token: &str) -> String {
    let enc = crate::theme::login_forms::encode_query;
    let mut url = format!(
        "{}?key={}&client_id={}&tab_id={}",
        super::verify::realm_base(request, realm).join("/login-actions/action-token"),
        enc(token),
        enc(&ctx.tab.client_id),
        enc(&ctx.tab.tab_id)
    );
    if !ctx.tab.client_data.trim().is_empty() {
        url.push_str(&format!("&client_data={}", enc(&ctx.tab.client_data)));
    }
    url
}

/// `user.setEmailVerified(true)`.
async fn set_email_verified(user: &mut User) -> Result<(), String> {
    if user.email_verified {
        return Ok(());
    }
    user.email_verified = true;
    // A federated user's goes to its provider's attributes (`AbstractUserAdapterFederatedStorage`).
    let writes = required_actions::through_storage(
        user,
        vec![Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user.id))],
            set: vec![("email_verified", json!(true))],
        }],
    );
    store::backend().execute(&writes).await
}

/// The redirect URI of the token, checked for the session's client: the session ends there after the actions
/// (`SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS`).
fn apply_redirect_uri(
    request: &Request,
    realm: &Realm,
    parsed: &Parsed,
    phase: &mut required_actions::Phase<'_>,
) {
    let Some(r) = parsed.redirect_uri() else {
        return;
    };
    let Some(verified) = crate::admin::redirect_uri::verify(request, realm, phase.client, r) else {
        return;
    };
    phase.state.set_note(
        required_actions::SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS,
        "true",
    );
    phase.tab.redirect_uri = verified.clone();
    phase.tab.set_note("redirect_uri", &verified);
}

/// `ExecuteActionsActionTokenHandler.handleToken`.
#[allow(clippy::too_many_arguments)]
async fn execute_actions(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    parsed: &Parsed,
    mut ctx: Context,
    mut user: User,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Response, String> {
    headers.cookies(cookies);
    if ctx.fresh {
        let issuer = super::verify::realm_url(request, realm);
        let confirm = parsed.serialize(realm, &issuer, &ctx.compound_id())?;
        let url = confirm_uri(request, realm, &ctx, &confirm);
        ctx.save();
        let mut forms = forms_for_user(request, realm, Some(&ctx), &user);
        forms.messages = vec![message_with("confirmExecutionOfActions", &[])];
        forms.message_type = MessageType::Success;
        forms
            .attributes
            .push(("actionUri".into(), AttributeValue::Str(url)));
        forms.attributes.push((
            "requiredActions".into(),
            AttributeValue::List(required_actions_of(parsed)),
        ));
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "confirmExecutionOfActions",
        ));
    }
    let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid) else {
        return Err("the session's client is gone".into());
    };
    set_email_verified(&mut user).await?;
    let state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    let mut phase = required_actions::Phase {
        request,
        realm,
        client,
        root: ctx.root,
        tab: ctx.tab,
        state,
        user,
    };
    apply_redirect_uri(request, realm, parsed, &mut phase);
    for a in required_actions_of(parsed) {
        phase.state.add_required_action(&a);
    }
    let next = required_actions::next_required_action(&phase, event).await?;
    Ok(required_actions::redirect_to_required_actions(
        &mut phase,
        next.as_deref(),
        headers,
        false,
    ))
}

/// `VerifyEmailActionTokenHandler.handleToken`.
#[allow(clippy::too_many_arguments)]
async fn verify_email(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    parsed: &Parsed,
    mut ctx: Context,
    mut user: User,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Response, String> {
    headers.cookies(cookies);
    let email = user.email.clone().unwrap_or_default();
    event
        .event("VERIFY_EMAIL")
        .detail(EMAIL, user.email.as_deref());
    let state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    let action_set = user
        .required_actions
        .iter()
        .chain(state.required_actions.iter())
        .any(|a| a == "VERIFY_EMAIL");
    if user.email_verified && !action_set {
        event.user(Some(&user.id)).error("email_already_verified");
        ctx.save();
        let mut forms = forms_for_user(request, realm, Some(&ctx), &user);
        forms.attributes.push((
            "messageHeader".into(),
            AttributeValue::Str("emailVerifiedAlreadyMessageHeader".into()),
        ));
        forms.messages = vec![message_with("emailVerifiedAlreadyMessage", &[&email])];
        forms.message_type = MessageType::Info;
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "emailVerifiedAlreadyMessage",
        ));
    }
    if ctx.fresh {
        // `setCompoundOriginalAuthenticationSessionId(getCompoundAuthenticationSessionId())`, then this session.
        let mut confirm = parsed.clone();
        if let Some(obj) = confirm.claims.as_object_mut() {
            match parsed.compound_session_id() {
                Some(asid) => {
                    obj.insert("oasid".into(), json!(asid));
                }
                None => {
                    obj.remove("oasid");
                }
            }
        }
        let issuer = super::verify::realm_url(request, realm);
        let confirm = confirm.serialize(realm, &issuer, &ctx.compound_id())?;
        let url = confirm_uri(request, realm, &ctx, &confirm);
        ctx.save();
        let mut forms = forms_for_user(request, realm, Some(&ctx), &user);
        forms.attributes.push((
            "messageHeader".into(),
            AttributeValue::Str("confirmEmailAddressVerificationHeader".into()),
        ));
        forms.messages = vec![message_with("confirmEmailAddressVerification", &[&email])];
        forms.message_type = MessageType::Success;
        forms
            .attributes
            .push(("actionUri".into(), AttributeValue::Str(url)));
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "confirmEmailAddressVerification",
        ));
    }
    let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid) else {
        return Err("the session's client is gone".into());
    };
    set_email_verified(&mut user).await?;
    required_actions::remove_user_required_action(&mut user, "VERIFY_EMAIL").await?;
    let mut phase = required_actions::Phase {
        request,
        realm,
        client,
        root: ctx.root,
        tab: ctx.tab,
        state,
        user,
    };
    phase.state.remove_required_action("VERIFY_EMAIL");
    apply_redirect_uri(request, realm, parsed, &mut phase);
    event.success();
    if parsed.text("oasid").is_some() {
        // The link came from a login of another session: this one ends here.
        auth_session::remove_tab(&phase.root.id, &phase.tab.tab_id);
        required_actions::remove_state(&phase.root.id, &phase.tab.tab_id);
        let ctx = Context {
            root: phase.root,
            tab: phase.tab,
            fresh: false,
        };
        let mut forms = forms_for_user(request, realm, Some(&ctx), &phase.user);
        // `removeAuthenticationSession(realm, authSession, true)`: `setDetachedAuthSession()`, no
        // `authenticationSession` bean on the page.
        forms.auth_session_id = None;
        forms.attributes.push((
            "messageHeader".into(),
            AttributeValue::Str("emailVerifiedMessageHeader".into()),
        ));
        forms.messages = vec![message_with("emailVerifiedMessage", &[])];
        forms.message_type = MessageType::Success;
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "emailVerifiedMessage",
        ));
    }
    // `tokenContext.setEvent(event.clone().removeDetail(EMAIL).event(LOGIN))`: nothing sends it before the redirect.
    let next = required_actions::next_required_action(&phase, event).await?;
    Ok(required_actions::redirect_to_required_actions(
        &mut phase,
        next.as_deref(),
        headers,
        false,
    ))
}

/// The authentication session a compound id (`<root>.<tab>.<client uuid>`) names, if it still exists.
fn session_of(realm: &Realm, compound: &str) -> Option<(RootSession, AuthSession)> {
    let mut parts = compound.splitn(3, '.');
    let (root_id, tab_id, client_uuid) = (parts.next()?, parts.next()?, parts.next()?);
    let root = auth_session::root(realm, root_id)?;
    let tab = root
        .tabs
        .iter()
        .find(|t| t.tab_id == tab_id && t.client_uuid == client_uuid)
        .cloned()?;
    Some((root, tab))
}

/// `IdpVerifyAccountLinkActionTokenHandler.handleToken`: a session that followed a link already answers the
/// already-verified page; a fresh session (another browser) the confirmation page with a link carrying it; the
/// confirmed link verifies the email, marks the original session (`VERIFY_ACCOUNT_IDP_USERNAME`) and answers the
/// link success page; the link in the original session marks it and goes on with its first broker login flow
/// (`brokerFlow`).
#[allow(clippy::too_many_arguments)]
async fn idp_verify_account(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    parsed: &Parsed,
    mut ctx: Context,
    mut user: User,
    cookies: Cookies<'_>,
    mut headers: Headers,
    execution: Option<String>,
) -> Result<Response, String> {
    use super::first_broker_login::VERIFY_ACCOUNT_IDP_USERNAME as VERIFIED;
    headers.cookies(cookies);
    let idp_username = parsed.text("idpu").unwrap_or_default().to_owned();
    let idp_alias = parsed.text("idpa").unwrap_or_default().to_owned();
    event
        .event("IDENTITY_PROVIDER_LINK_ACCOUNT")
        .detail(EMAIL, user.email.as_deref())
        .detail("identity_provider", Some(&idp_alias))
        .detail("identity_provider_identity", Some(&idp_username));
    let already_verified =
        |event: &mut EventBuilder, ctx: &mut Context, user: &User, headers: Headers| {
            event.user(Some(&user.id)).error("email_already_verified");
            ctx.save();
            let mut forms = forms_for_user(request, realm, Some(ctx), user);
            forms.messages = vec![message_with(
                "emailVerifiedAlreadyMessage",
                &[user.email.as_deref().unwrap_or_default()],
            )];
            forms.message_type = MessageType::Info;
            render(
                realm,
                headers,
                forms,
                Page::Info,
                200,
                "emailVerifiedAlreadyMessage",
            )
        };
    let mut state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    if state.note(VERIFIED).is_some() {
        return Ok(already_verified(event, &mut ctx, &user, headers));
    }
    if ctx.fresh {
        let original = parsed
            .compound_session_id()
            .and_then(|c| session_of(realm, c));
        let marked = original.as_ref().is_some_and(|(root, tab)| {
            required_actions::state(&root.id, &tab.tab_id)
                .note(VERIFIED)
                .is_some()
        });
        if original.is_none() || marked {
            return Ok(already_verified(event, &mut ctx, &user, headers));
        }
        // `setOriginalCompoundAuthenticationSessionId(getCompoundAuthenticationSessionId())`, then this session.
        let mut confirm = parsed.clone();
        if let (Some(obj), Some(asid)) =
            (confirm.claims.as_object_mut(), parsed.compound_session_id())
        {
            obj.insert("oasid".into(), json!(asid));
        }
        let issuer = super::verify::realm_url(request, realm);
        let confirm = confirm.serialize(realm, &issuer, &ctx.compound_id())?;
        let url = confirm_uri(request, realm, &ctx, &confirm);
        ctx.save();
        let mut forms = forms_for_user(request, realm, Some(&ctx), &user);
        let header = forms.get_message("confirmAccountLinking", &[&idp_username, &idp_alias])?;
        forms
            .attributes
            .push(("messageHeader".into(), AttributeValue::Str(header)));
        forms.messages = vec![message_with(
            "confirmAccountLinkingBody",
            &[&idp_username, &idp_alias],
        )];
        forms.message_type = MessageType::Success;
        forms
            .attributes
            .push(("actionUri".into(), AttributeValue::Str(url)));
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "confirmAccountLinkingBody",
        ));
    }
    set_email_verified(&mut user).await?;
    event.success();
    if let Some(oasid) = parsed.text("oasid") {
        // `removeAuthenticationSession(realm, authSession, true)`; the original session is told.
        auth_session::remove_tab(&ctx.root.id, &ctx.tab.tab_id);
        required_actions::remove_state(&ctx.root.id, &ctx.tab.tab_id);
        let original = session_of(realm, oasid);
        if let Some((root, tab)) = &original {
            let mut orig = required_actions::state(&root.id, &tab.tab_id);
            orig.set_note(VERIFIED, &idp_username);
            required_actions::put_state(&root.id, &tab.tab_id, orig);
        }
        // `setUserVerifiedSingleObject`: a new first broker login of the user succeeds with it once.
        super::first_broker_login::put_user_verified(realm, &user.id, &idp_alias);
        let mut forms = match &original {
            Some((root, tab)) => forms_for(
                request,
                realm,
                Some(&Context {
                    root: root.clone(),
                    tab: tab.clone(),
                    fresh: false,
                }),
            ),
            None => forms_for(request, realm, None),
        };
        // The request's session was removed (`setDetachedAuthSession()`): no `authenticationSession` bean.
        forms.auth_session_id = None;
        forms.messages = vec![message_with(
            "identityProviderLinkSuccess",
            &[&idp_alias, &idp_username],
        )];
        forms.message_type = MessageType::Success;
        forms
            .attributes
            .push(("skipLink".into(), AttributeValue::Bool(true)));
        return Ok(render(
            realm,
            headers,
            forms,
            Page::Info,
            200,
            "identityProviderLinkSuccess",
        ));
    }
    state.set_note(VERIFIED, &idp_username);
    required_actions::put_state(&ctx.root.id, &ctx.tab.tab_id, state);
    super::first_broker_login::continue_after_token(
        request,
        realm,
        ctx.root,
        ctx.tab,
        execution.as_deref(),
        event,
    )
    .await
}

/// `UpdateEmailActionTokenHandler.handleToken`: the token's address must still be the pending one
/// (`emailVerificationCancelled` otherwise); it is validated, stored (`UpdateEmail.updateEmailNow`) and verified,
/// the other sessions logged out when the token asks, and the info page links back to the token's redirect URI.
#[allow(clippy::too_many_arguments)]
async fn update_email(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    parsed: &Parsed,
    ctx: Context,
    user: User,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Response, String> {
    headers.cookies(cookies);
    let new_email = parsed.new_email().map(str::to_owned);
    let pending = user.first_attribute("kc.email.pending");
    if pending.is_none() || pending != new_email {
        let mut forms = forms_for(request, realm, Some(&ctx));
        forms.locale_inputs = super::browser::locale_inputs(request, Some(&ctx.tab), Some(&user));
        return Ok(render_error(
            request,
            realm,
            headers,
            forms,
            "emailVerificationCancelled",
            &[],
        ));
    }
    let errors =
        required_actions::validate_email_update(realm, &user, new_email.as_deref()).await?;
    if !errors.is_empty() {
        let mut forms = forms_for(request, realm, Some(&ctx));
        forms.locale_inputs = super::browser::locale_inputs(request, Some(&ctx.tab), Some(&user));
        forms.messages = errors;
        forms.message_type = MessageType::Error;
        forms.status = Some(400);
        return Ok(render_error_page(
            request,
            realm,
            headers,
            forms,
            400,
            "emailVerificationCancelled",
        ));
    }
    let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid) else {
        return Err("the session's client is gone".into());
    };
    let state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    let mut phase = required_actions::Phase {
        request,
        realm,
        client,
        root: ctx.root,
        tab: ctx.tab,
        state,
        user,
    };
    required_actions::update_email_now(&mut phase, new_email.as_deref(), event).await?;
    if parsed.logout_sessions() {
        let (user_id, root_id) = (phase.user.id.clone(), phase.root.id.clone());
        required_actions::logout_other_sessions(
            request,
            realm,
            &user_id,
            &root_id,
            event,
            ("logout_triggered_by_action_token", token::UPDATE_EMAIL),
        )
        .await?;
    }
    event.success();
    set_email_verified(&mut phase.user).await?;
    phase.state.remove_required_action("UPDATE_EMAIL");
    required_actions::remove_user_required_action(&mut phase.user, "VERIFY_EMAIL").await?;
    phase.state.remove_required_action("VERIFY_EMAIL");
    // `RedirectUtils.verifyRedirectUri(token.getRedirectUri(), client)`.
    let redirect = parsed
        .redirect_uri()
        .and_then(|r| crate::admin::redirect_uri::verify(request, realm, client, r));
    phase.save();
    let ctx = Context {
        root: phase.root,
        tab: phase.tab,
        fresh: false,
    };
    let mut forms = forms_for(request, realm, Some(&ctx));
    forms.locale_inputs = super::browser::locale_inputs(request, Some(&ctx.tab), Some(&phase.user));
    forms.attributes.push((
        "messageHeader".into(),
        AttributeValue::Str("emailUpdatedTitle".into()),
    ));
    if let Some(r) = redirect {
        forms
            .attributes
            .push(("pageRedirectUri".into(), AttributeValue::Str(r)));
    }
    forms.messages = vec![message_with(
        "emailUpdated",
        &[new_email.as_deref().unwrap_or_default()],
    )];
    forms.message_type = MessageType::Success;
    Ok(render(
        realm,
        headers,
        forms,
        Page::Info,
        200,
        "emailUpdated",
    ))
}

/// `startFreshAuthenticationSession`: a new root session with a tab for the token's client
/// (`createAuthenticationSessionForClient`: the account console's URL as redirect URI, response type `code`), and its
/// cookies. `None` when the client does not exist.
async fn fresh_session(
    request: &Request,
    realm: &Realm,
    parsed: &Parsed,
    cookies: &mut Cookies<'_>,
) -> Result<Option<Context>, String> {
    let Some(client) = parsed
        .issued_for()
        .and_then(|c| realm.any_client_by_client_id(c))
    else {
        return Ok(None);
    };
    let root = auth_session::create_root(realm);
    let value = auth_session::signed_cookie_value(realm, &root.id).await?;
    cookies.set("AUTH_SESSION_ID", &value);
    cookies.set_with(
        "KC_AUTH_SESSION_HASH",
        &auth_session::id_hash(&root.id),
        Some(60),
        super::cookies::Scope::FederationJs,
    );
    let issuer = super::verify::realm_url(request, realm);
    let redirect_uri = super::verify::realm_base(request, realm).join("/account/");
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: auth_session::client_data(Some(&redirect_uri), Some("code"), None, None),
    };
    tab.set_note("redirect_uri", &redirect_uri);
    tab.set_note("response_type", "code");
    tab.set_note("iss", &issuer);
    let mut ctx = Context {
        root,
        tab,
        fresh: true,
    };
    // `createAuthenticationSession`: the new tab sets the root session's timestamp.
    ctx.root.timestamp = crate::clock::current_time();
    ctx.save();
    // `AbstractActionTokenHandler.startFreshAuthenticationSession`.
    let mut state = required_actions::TabState::default();
    state.set_note(required_actions::END_AFTER_REQUIRED_ACTIONS, "true");
    required_actions::put_state(&ctx.root.id, &ctx.tab.tab_id, state);
    Ok(Some(ctx))
}

/// `LoginActionsService.initLoginEvent`.
fn init_login_event(event: &mut EventBuilder, ctx: &Context, authenticated: Option<&User>) {
    let response_type = ctx.tab.note("response_type").unwrap_or("code");
    let response_mode = match ctx.tab.note("response_mode") {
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
        .client(Some(&ctx.tab.client_id))
        .detail(CODE_ID, Some(&ctx.root.id))
        .detail(REDIRECT_URI, Some(&ctx.tab.redirect_uri))
        .detail(details::AUTH_METHOD, Some("openid-connect"))
        .detail(RESPONSE_TYPE, Some(response_type))
        .detail(RESPONSE_MODE, Some(&response_mode));
    if let Some(u) = authenticated {
        event
            .user(Some(&u.id))
            .detail(details::USERNAME, Some(&u.username));
    }
    if let Some(u) = &ctx.tab.attempted_username {
        event.detail(details::USERNAME, Some(u));
    }
    event.detail(REMEMBER_ME, Some("false"));
}

/// One stored organization as the invitation handler reads it.
struct Org {
    alias: String,
    group_id: String,
    name: String,
    redirect_url: Option<String>,
    enabled: bool,
}

/// `OrganizationProvider.getById`: an organization of the realm.
async fn organization(realm: &Realm, id: &str) -> Result<Option<Org>, String> {
    let rows = store::backend()
        .select("org", &[("id", json!(id)), ("realm_id", json!(realm.id))])
        .await?;
    Ok(rows.first().map(|r| Org {
        alias: r.str("alias").to_owned(),
        group_id: r.str("group_id").to_owned(),
        name: r.str("name").to_owned(),
        redirect_url: r.opt("redirect_url").map(str::to_owned),
        enabled: r
            .value("enabled")
            .as_bool()
            .unwrap_or_else(|| matches!(r.value("enabled").as_str(), Some("true" | "t" | "1"))),
    }))
}

/// `OrganizationModel.isMember`: the user is in the organization's group, whatever the membership type.
async fn is_member(org: &Org, user_id: &str) -> Result<bool, String> {
    let rows = store::backend()
        .select(
            "user_group_membership",
            &[
                ("group_id", json!(org.group_id)),
                ("user_id", json!(user_id)),
            ],
        )
        .await?;
    Ok(!rows.is_empty())
}

/// `InvitationManager.getById` with `isExpired`: whether the invitation row exists and has not expired.
async fn invitation_valid(id: &str) -> Result<bool, String> {
    let rows = store::backend()
        .select("org_invitation", &[("id", json!(id))])
        .await?;
    let now = crate::clock::current_time();
    Ok(rows.first().is_some_and(|r| {
        let expires = match r.value("expires_at") {
            serde_json::Value::Number(n) => n.as_i64().unwrap_or(0),
            serde_json::Value::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        };
        now <= expires
    }))
}

/// `InviteOrgActionTokenHandler.handleToken`.
#[allow(clippy::too_many_arguments)]
async fn invite_org(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    parsed: &Parsed,
    mut ctx: Context,
    user: User,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Response, String> {
    event.detail(details::USERNAME, Some(&user.username));
    headers.cookies(cookies);
    let org_id = parsed.org_id().unwrap_or_default();
    let Some(org) = organization(realm, org_id).await? else {
        info_failure(event, parsed, "org_not_found");
        ctx.save();
        return Ok(info_page(
            request,
            realm,
            &ctx,
            headers,
            400,
            "orgNotFoundMessage",
            &[org_id],
            &[],
        ));
    };
    if is_member(&org, &user.id).await? {
        info_failure(event, parsed, "user_org_member_already");
        ctx.save();
        let mut attributes = Vec::new();
        if let Some(r) = &org.redirect_url {
            attributes.push(("pageRedirectUri", r.clone()));
        }
        return Ok(info_page(
            request,
            realm,
            &ctx,
            headers,
            400,
            "orgMemberAlready",
            &[&user.username, &org.name],
            &attributes,
        ));
    }
    let invitation_id = parsed.id().unwrap_or_default();
    if !invitation_valid(invitation_id).await? {
        info_failure(event, parsed, "invalid_token");
        ctx.save();
        return Ok(info_page(
            request,
            realm,
            &ctx,
            headers,
            400,
            "staleInviteOrgLink",
            &[],
            &[],
        ));
    }
    if ctx.fresh {
        // `confirmMembershipResponse`: the token again, carrying this session, as the page's link.
        let issuer = super::verify::realm_url(request, realm);
        let confirm = parsed.serialize(realm, &issuer, &ctx.compound_id())?;
        let enc = crate::theme::login_forms::encode_query;
        let mut url = format!(
            "{}?key={}&client_id={}&tab_id={}",
            super::verify::realm_base(request, realm).join("/login-actions/action-token"),
            enc(&confirm),
            enc(&ctx.tab.client_id),
            enc(&ctx.tab.tab_id)
        );
        if !ctx.tab.client_data.trim().is_empty() {
            url.push_str(&format!("&client_data={}", enc(&ctx.tab.client_data)));
        }
        ctx.save();
        return Ok(confirmation_page(
            request, realm, &ctx, headers, &org.name, &url,
        ));
    }
    // The user joins (`addMember`: an unmanaged membership) and the invitation is used up.
    store::backend()
        .execute(&[
            Write::Insert {
                table: "user_group_membership",
                values: vec![
                    ("group_id", json!(org.group_id)),
                    ("user_id", json!(user.id)),
                    ("membership_type", json!("UNMANAGED")),
                ],
            },
            Write::Delete {
                table: "org_invitation",
                key: vec![("id", json!(invitation_id))],
            },
        ])
        .await?;
    let Some(client) = realm.any_client_by_id(&ctx.tab.client_uuid) else {
        return Err("the session's client is gone".into());
    };
    let state = required_actions::state(&ctx.root.id, &ctx.tab.tab_id);
    let mut phase = required_actions::Phase {
        request,
        realm,
        client,
        root: ctx.root,
        tab: ctx.tab,
        state,
        user,
    };
    // The token's redirect URI, as it is (no redirect URI check): the end of the required actions links there.
    let redirect_uri = parsed.redirect_uri().map(str::to_owned);
    if let Some(r) = &redirect_uri {
        phase.state.set_note(
            required_actions::SET_REDIRECT_URI_AFTER_REQUIRED_ACTIONS,
            "true",
        );
        phase.tab.redirect_uri = r.clone();
        phase.tab.set_note("redirect_uri", r);
    }
    event.success();
    // `tokenContext.setEvent(event.clone().removeDetail(EMAIL).event(LOGIN))`: nothing sends it before the answer.
    let next =
        crate::main_plane::boxed(|| required_actions::next_required_action(&phase, event)).await?;
    if next.is_none() {
        // "do not show account updated page"
        phase
            .state
            .remove_note(required_actions::END_AFTER_REQUIRED_ACTIONS);
        if let Some(r) = redirect_uri {
            // "always redirect to the expected URI if provided"
            phase.save();
            return Ok(headers.redirect(realm, &r, request));
        }
    }
    Ok(required_actions::redirect_to_required_actions(
        &mut phase,
        next.as_deref(),
        headers,
        false,
    ))
}

/// The error details every invitation failure adds before `error(...)`.
fn info_failure(event: &mut EventBuilder, parsed: &Parsed, error: &str) {
    event
        .detail(details::TOKEN_ID, parsed.id())
        .detail(EMAIL, parsed.email())
        .detail(ORG_ID, parsed.org_id());
    event.error(error);
}

/// `handleActionTokenVerificationException(null, ...)`: the `reason` detail, the error, and the error page with the
/// request's client, if any (no authentication session).
#[allow(clippy::too_many_arguments)]
fn token_failure(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    ctx: Option<&Context>,
    client: Option<&Client>,
    error: &str,
    message: &str,
    reason: &str,
) -> Response {
    event.detail(details::REASON, Some(reason));
    event.error(error);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut forms = forms_for(request, realm, ctx);
    forms.client = client.map(|c| client_view(request, realm, c));
    if ctx.is_none()
        && client.is_none()
        && !is_json_request(request)
        && let Err(e) = detach(
            request,
            realm,
            &mut headers,
            &mut forms,
            message,
            MessageType::Error,
            &[],
        )
    {
        crate::oidc::log_uncaught(&e);
        return crate::theme::resources::server_error(realm, "unknown_error");
    }
    render_error(request, realm, headers, forms, message, &[])
}

/// `handleActionTokenVerificationException(tokenContext, ...)`: the authentication session is removed (and a
/// `KC_RESTART` the request carries expired), the `reason` is the message key, and the error page names the
/// session's client.
#[allow(clippy::too_many_arguments)]
fn context_failure(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    ctx: &Context,
    mut cookies: Cookies<'_>,
    mut headers: Headers,
    error: &str,
    message: &str,
) -> Response {
    auth_session::remove_tab(&ctx.root.id, &ctx.tab.tab_id);
    required_actions::remove_state(&ctx.root.id, &ctx.tab.tab_id);
    cookies.expire(cookies::AUTH_RESTART);
    headers.cookies(cookies);
    event.detail(details::REASON, Some(message));
    event.error(error);
    let mut forms = forms_for(request, realm, None);
    forms.client = realm
        .any_client_by_id(&ctx.tab.client_uuid)
        .map(|c| client_view(request, realm, c));
    render_error(request, realm, headers, forms, message, &[])
}

/// `ClientBean` with the root URL's `${authBaseUrl}` resolved for the request.
fn client_view(request: &Request, realm: &Realm, client: &Client) -> ClientView {
    ClientView::of(client).with_auth_base(&crate::hostname::frontend(request, Some(realm)))
}

/// A `LoginFormsProvider` for the realm, set up with the authentication session when there is one
/// (`setAuthenticationSession`: its client, tab id and client data, and the root id for `authenticationSession`).
/// [`forms_for`] for a page of the token's user (`authSession.getAuthenticatedUser()`): the locale resolves with the
/// user's `locale` attribute (`resolveLocale(realm, user)`).
fn forms_for_user(
    request: &Request,
    realm: &Realm,
    ctx: Option<&Context>,
    user: &User,
) -> LoginForms {
    let mut forms = forms_for(request, realm, ctx);
    if let Some(ctx) = ctx {
        forms.locale_inputs = super::browser::locale_inputs(request, Some(&ctx.tab), Some(user));
    }
    forms
}

fn forms_for(request: &Request, realm: &Realm, ctx: Option<&Context>) -> LoginForms {
    let mut forms = LoginForms::new(RealmView::of(realm));
    if let Some(ctx) = ctx {
        forms.client = realm
            .any_client_by_id(&ctx.tab.client_uuid)
            .map(|c| client_view(request, realm, c));
        forms.tab_id = Some(ctx.tab.tab_id.clone());
        forms.client_data = Some(ctx.tab.client_data.clone());
        forms.auth_session_id = Some(ctx.root.id.clone());
        // `resolveLocale`: the session's requested locale (`kc_locale`), then the request's cookie and languages.
        forms.locale_inputs = super::browser::locale_inputs(request, Some(&ctx.tab), None);
        // `uriInfo.getPath()` and the session's `key` note for the language links (`createCommonAttributes`).
        forms.request_path = Some(request.path().to_owned());
        forms.action_key = required_actions::state(&ctx.root.id, &ctx.tab.tab_id)
            .note("key")
            .map(str::to_owned);
    }
    // "changing locale should forward the action token" (`FreeMarkerLoginFormsProvider.createCommonAttributes`).
    if forms.action_key.is_none() {
        forms.action_token = query(request).first("token").map(str::to_owned);
    }
    forms
}

/// `ErrorPage.error`: `error.ftl` with the message, status 400.
fn error_page(
    request: &Request,
    realm: &Realm,
    ctx: Option<&Context>,
    mut headers: Headers,
    message: &str,
    parameters: &[&str],
) -> Response {
    let mut forms = forms_for(request, realm, ctx);
    if ctx.is_none()
        && !is_json_request(request)
        && let Err(e) = detach(
            request,
            realm,
            &mut headers,
            &mut forms,
            message,
            MessageType::Error,
            parameters,
        )
    {
        crate::oidc::log_uncaught(&e);
        return crate::theme::resources::server_error(realm, "unknown_error");
    }
    render_error(request, realm, headers, forms, message, parameters)
}

/// `setDetachedAuthSession()` of a page without authentication session: in a realm with internationalization the
/// message goes into the `KC_STATE_CHECKER` cookie and the language links to `login-actions/detached-info`
/// (`DetachedInfoStateChecker.generateAndSetCookie`).
fn detach(
    request: &Request,
    realm: &Realm,
    headers: &mut Headers,
    forms: &mut LoginForms,
    message: &str,
    message_type: MessageType,
    parameters: &[&str],
) -> Result<(), String> {
    if !forms.realm.internationalization_enabled {
        return Ok(());
    }
    let mut cookies = Cookies::new(request, realm);
    let parameters: Vec<String> = parameters.iter().map(|p| (*p).to_owned()).collect();
    forms.detached_state = Some(
        super::login_actions::detached_info::generate_and_set_cookie(
            request,
            realm,
            &mut cookies,
            message,
            message_type,
            Some(400),
            None,
            &parameters,
        )?,
    );
    for c in cookies.into_headers() {
        headers.push("Set-Cookie", c);
    }
    Ok(())
}

fn render_error(
    request: &Request,
    realm: &Realm,
    headers: Headers,
    mut forms: LoginForms,
    message: &str,
    parameters: &[&str],
) -> Response {
    forms.messages = vec![message_with(message, parameters)];
    forms.message_type = MessageType::Error;
    forms.status = Some(400);
    render_error_page(request, realm, headers, forms, 400, message)
}

/// `createErrorPage(status)` of forms holding their messages: for a JSON request (`MediaTypeMatcher.isJsonRequest`)
/// the first message as `{"error": ...}` with the headers gathered so far, else `error.ftl`. A detached page's state
/// cookie belongs to `createResponse`, so its caller skips it for a JSON request.
fn render_error_page(
    request: &Request,
    realm: &Realm,
    headers: Headers,
    forms: LoginForms,
    status: u16,
    message: &str,
) -> Response {
    if is_json_request(request)
        && let Some(body) = crate::theme::resources::json_error_of(&forms)
    {
        return headers.json(request, realm, status, body);
    }
    render(realm, headers, forms, Page::Error, status, message)
}

fn message_with(message: &str, parameters: &[&str]) -> FormMessage {
    let mut m = FormMessage::new(message);
    m.parameters = parameters.iter().map(|p| (*p).to_owned()).collect();
    m
}

/// The handler's info pages for a refused invitation: `setInfo(message, ...)` under the `expiredActionMessage`
/// header, status 400.
#[allow(clippy::too_many_arguments)]
fn info_page(
    request: &Request,
    realm: &Realm,
    ctx: &Context,
    headers: Headers,
    status: u16,
    message: &str,
    parameters: &[&str],
    attributes: &[(&str, String)],
) -> Response {
    let mut forms = forms_for(request, realm, Some(ctx));
    forms.status = Some(status);
    forms.messages = vec![message_with(message, parameters)];
    forms.message_type = MessageType::Info;
    forms.attributes.push((
        "messageHeader".into(),
        AttributeValue::Str("expiredActionMessage".into()),
    ));
    for (k, v) in attributes {
        forms
            .attributes
            .push(((*k).to_owned(), AttributeValue::Str(v.clone())));
    }
    render(realm, headers, forms, Page::Info, status, message)
}

/// `confirmMembershipResponse`: the info page asking the user to follow the link that joins the organization.
fn confirmation_page(
    request: &Request,
    realm: &Realm,
    ctx: &Context,
    headers: Headers,
    org_name: &str,
    confirm_uri: &str,
) -> Response {
    let mut forms = forms_for(request, realm, Some(ctx));
    forms.messages = vec![message_with("organization.confirm-membership", &[org_name])];
    forms.message_type = MessageType::Success;
    forms.attributes.push((
        "messageHeader".into(),
        AttributeValue::Str("organization.confirm-membership.title".into()),
    ));
    forms.attributes.push((
        "actionUri".into(),
        AttributeValue::Str(confirm_uri.to_owned()),
    ));
    forms.attributes.push((
        "kc.org.name".into(),
        AttributeValue::Str(org_name.to_owned()),
    ));
    render(
        realm,
        headers,
        forms,
        Page::Info,
        200,
        "organization.confirm-membership",
    )
}

fn render(
    realm: &Realm,
    headers: Headers,
    forms: LoginForms,
    page: Page,
    status: u16,
    message: &str,
) -> Response {
    let locale = forms.locale();
    match forms.render(page) {
        Ok(html) => headers.page(realm, status, &locale.to_language_tag(), html),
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
            crate::theme::resources::server_error(realm, message)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The registration link
// ---------------------------------------------------------------------------------------------------------------

/// An organization invitation the registration flow carries: the verified token's invitation id, organization,
/// email and redirect URI, with the organization's name and state at the time it was read.
#[derive(Clone, Debug)]
pub struct Invitation {
    pub id: String,
    pub org_id: String,
    pub org_name: String,
    pub org_group_id: String,
    pub org_enabled: bool,
    pub email: Option<String>,
    pub redirect_uri: Option<String>,
}

/// The authentication session `preHandleToken` runs in, when there is one.
pub struct Session<'a> {
    pub root: &'a RootSession,
    pub tab: &'a AuthSession,
    /// The tab's `ORGANIZATION_ATTRIBUTE` auth note.
    pub organization: Option<&'a str>,
}

/// `LoginActionsService.preHandleActionToken(tokenString)`: `handleActionToken`'s token checks (the event becomes
/// `EXECUTE_ACTION_TOKEN`), then `InviteOrgActionTokenHandler.preHandleToken`: the organization must exist, and the
/// invitation must still be valid unless the session already carries the token's organization. `Ok(Err(answer))` is
/// the refusal page; `Ok(Ok(invitation))` lets the registration go on in the organization.
pub async fn pre_handle(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    key: &str,
    session: Option<Session<'_>>,
) -> Result<Result<Invitation, Response>, String> {
    event.event("EXECUTE_ACTION_TOKEN");
    let ctx = session.as_ref().map(|s| Context {
        root: s.root.clone(),
        tab: s.tab.clone(),
        fresh: false,
    });
    // The refusal page names the session's client (the context's client is set by the registration entry point's
    // checks, `ErrorPage.error(session, null, ...)` still reads it for the restart and back links).
    let session_client = ctx
        .as_ref()
        .and_then(|c| realm.any_client_by_id(&c.tab.client_uuid));
    let fail = |event: &mut EventBuilder, error: &str, message: &str, reason: &str| {
        token_failure(
            request,
            realm,
            event,
            None,
            session_client,
            error,
            message,
            reason,
        )
    };
    let parsed = match token::parse(key) {
        Ok(p) => p,
        Err(reason) => {
            return Ok(Err(fail(
                event,
                "invalid_code",
                "invalidCodeMessage",
                &reason,
            )));
        }
    };
    event
        .detail(details::TOKEN_ID, parsed.id())
        .detail(ACTION, parsed.action())
        .user(parsed.user_id());
    let (default_error, default_message) = match parsed.action() {
        Some(token::INVITE_ORG) => ("invalid_token", "staleInviteOrgLink"),
        Some(_) => {
            return Ok(Err(fail(
                event,
                "invalid_code",
                "invalidCodeMessage",
                "Invalid action token operation",
            )));
        }
        None => {
            return Ok(Err(fail(
                event,
                "invalid_code",
                "invalidCodeMessage",
                "Action token operation not set",
            )));
        }
    };
    if !realm.column_bool("enabled") {
        return Ok(Err(fail(
            event,
            "realm_disabled",
            "realmNotEnabledMessage",
            "realmNotEnabledMessage",
        )));
    }
    if super::ssl_required(realm, request) {
        return Ok(Err(fail(
            event,
            "ssl_required",
            "httpsRequiredMessage",
            "httpsRequiredMessage",
        )));
    }
    let issuer = super::verify::realm_url(request, realm);
    match token::verify(realm, key, &parsed, &issuer) {
        Ok(()) => {}
        // With an authentication session Keycloak restarts its flow (`processFlowFromPath`), not ported.
        Err(Rejected::NotActive) => {
            return Ok(Err(fail(
                event,
                "expired_code",
                "expiredActionTokenNoSessionMessage",
                "Token is not active",
            )));
        }
        Err(Rejected::Invalid(reason)) => {
            return Ok(Err(fail(event, default_error, default_message, &reason)));
        }
    }
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let org_id = parsed.org_id().unwrap_or_default().to_owned();
    let Some(org) = organization(realm, &org_id).await? else {
        info_failure(event, &parsed, "org_not_found");
        return Ok(Err(stale_page(
            request,
            realm,
            ctx.as_ref(),
            headers,
            "orgNotFoundMessage",
            &[&org_id],
        )));
    };
    let id = parsed.id().unwrap_or_default().to_owned();
    if !invitation_valid(&id).await?
        && session.as_ref().and_then(|s| s.organization) != Some(org_id.as_str())
    {
        info_failure(event, &parsed, "invalid_token");
        return Ok(Err(stale_page(
            request,
            realm,
            ctx.as_ref(),
            headers,
            "staleInviteOrgLink",
            &[],
        )));
    }
    // `session.getContext().setOrganization(organization)` (`InviteOrgActionTokenHandler.preHandleToken`).
    crate::logging::mdc_request_put("org", Some(&org.alias));
    Ok(Ok(Invitation {
        id,
        org_id,
        org_name: org.name,
        org_group_id: org.group_id,
        org_enabled: org.enabled,
        email: parsed.email().map(str::to_owned),
        redirect_uri: parsed.redirect_uri().map(str::to_owned),
    }))
}

/// `Organizations.parseInvitationToken` as the registration form reads the request's `token` again
/// (`RegistrationUserCreation.validateOrganizationInvitation`, `RegistrationPage.render`): the token's claims
/// without a signature check, `Err` when it does not parse. `Ok(None)` without a token.
pub fn parse_invitation(key: Option<&str>) -> Result<Option<Parsed>, String> {
    key.map(token::parse).transpose()
}

/// [`Invitation`] of a parsed token as the form reads it: the organization (`None`: gone) and whether the invitation
/// row is still valid.
pub async fn invitation_of(
    realm: &Realm,
    parsed: &Parsed,
) -> Result<(Option<Invitation>, bool), String> {
    let org_id = parsed.org_id().unwrap_or_default().to_owned();
    let id = parsed.id().unwrap_or_default().to_owned();
    let valid = invitation_valid(&id).await?;
    let org = organization(realm, &org_id).await?;
    if let Some(org) = &org {
        // `RegistrationUserCreation.validateOrganizationInvitation`: `session.getContext().setOrganization`.
        crate::logging::mdc_request_put("org", Some(&org.alias));
    }
    Ok((
        org.map(|org| Invitation {
            id,
            org_id,
            org_name: org.name,
            org_group_id: org.group_id,
            org_enabled: org.enabled,
            email: parsed.email().map(str::to_owned),
            redirect_uri: parsed.redirect_uri().map(str::to_owned),
        }),
        valid,
    ))
}

/// The invitation handler's refusal info page (`invalidTokenResponse`, `invalidOrganizationResponse`) in the
/// registration's session, if any.
fn stale_page(
    request: &Request,
    realm: &Realm,
    ctx: Option<&Context>,
    mut headers: Headers,
    message: &str,
    parameters: &[&str],
) -> Response {
    let mut forms = forms_for(request, realm, ctx);
    if ctx.is_none()
        && let Err(e) = detach(
            request,
            realm,
            &mut headers,
            &mut forms,
            message,
            MessageType::Info,
            parameters,
        )
    {
        crate::oidc::log_uncaught(&e);
        return crate::theme::resources::server_error(realm, "unknown_error");
    }
    forms.status = Some(400);
    forms.messages = vec![message_with(message, parameters)];
    forms.message_type = MessageType::Info;
    forms.attributes.push((
        "messageHeader".into(),
        AttributeValue::Str("expiredActionMessage".into()),
    ));
    render(realm, headers, forms, Page::Info, 400, message)
}

/// The organization's managed membership of a new member (`OrganizationProvider.addManagedMember`) and the used
/// invitation's removal (`InvitationManager.remove`).
pub fn registered_member_writes(invitation: &Invitation, user_id: &str) -> Vec<Write> {
    vec![
        Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(invitation.org_group_id)),
                ("user_id", json!(user_id)),
                ("membership_type", json!("MANAGED")),
            ],
        },
        Write::Delete {
            table: "org_invitation",
            key: vec![("id", json!(invitation.id))],
        },
    ]
}
