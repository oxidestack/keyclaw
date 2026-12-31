//! Account linking through the broker (`IdentityBrokerService.performAccountLinking`): the user is signed in already
//! and an identity provider's login adds a federated identity to that user instead of signing in. Two starts feed it:
//! the `idp_link` required action (`kc_action=idp_link:<alias>`, [`super::login_actions::required_actions`]) and the
//! deprecated client-initiated account linking (`GET /realms/{realm}/broker/{alias}/link`). The start leaves the
//! `LINKING_IDENTITY_PROVIDER` auth note in the tab's state; the broker callback ([`super::broker`]) finds it here.

use serde_json::{Value, json};

use super::auth_session::{AuthSession, RootSession};
use super::broker::Identity;
use super::browser::Headers;
use super::cookies::Cookies;
use super::event::EventBuilder;
use super::login_actions::required_actions::{
    self, IDP_LINK_ERROR, IDP_LINK_STATUS, KC_ACTION_LINKING_IDENTITY_PROVIDER,
    LINKING_IDENTITY_PROVIDER,
};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;
use crate::realm::model::Client;
use crate::users::User;

/// What `isDoingAccountLinking(authSession, true, alias)` finds.
pub(super) enum Linking {
    No,
    Yes,
    /// The note names another session, client or provider: `BROKER_LINKING_SESSION_EXPIRED`.
    Expired,
}

/// `IdentityBrokerService.isDoingAccountLinking(authSession, true, providerAlias)`: a valid note is consumed.
pub(super) fn doing_account_linking(
    root: &RootSession,
    tab: &AuthSession,
    client: &Client,
    alias: &str,
) -> Linking {
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let Some(note) = state.note(LINKING_IDENTITY_PROVIDER) else {
        return Linking::No;
    };
    let expected = format!("{}{}{}", root.id, client.client_id, alias);
    if note != expected {
        return Linking::Expired;
    }
    state.remove_note(LINKING_IDENTITY_PROVIDER);
    required_actions::put_state(&root.id, &tab.tab_id, state);
    Linking::Yes
}

/// `ErrorPageException(BAD_REQUEST, BROKER_LINKING_SESSION_EXPIRED)`.
pub(super) fn session_expired(request: &Request, realm: &Realm) -> Response {
    crate::theme::resources::error_page(realm, request, 400, "brokerLinkingSessionExpired")
}

/// `performAccountLinking`'s checks and write, then `redirectAfterIDPLinking`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn perform_account_linking(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    identity: Identity,
    federated: Option<User>,
    cookies: Option<Cookies<'_>>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let alias = idp.alias.clone().unwrap_or_default();
    event.event("FEDERATED_IDENTITY_LINK");
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let user = match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let Some(user) = user else {
        return Err(
            "java.lang.NullPointerException: the authentication session has no user".into(),
        );
    };
    let by_action = state.note(KC_ACTION_LINKING_IDENTITY_PROVIDER) == Some("true");
    let shown = crate::theme::login_forms::IdentityProviderView::of(idp).shown_name();
    let failed = |state: &mut required_actions::TabState, message: &str, parameters: &[&str]| {
        let serialized = json!({
            "field": Value::Null,
            "message": message,
            "parameters": parameters,
        });
        state.set_note(IDP_LINK_STATUS, "ERROR");
        state.set_note(IDP_LINK_ERROR, &serialized.to_string());
    };
    if let Some(other) = &federated
        && other.id != user.id
    {
        failed(
            &mut state,
            "identityProviderAlreadyLinkedMessage",
            &[&shown],
        );
        return crate::stack::debug_boxed(|| {
            redirect_after_linking(
                request, realm, client, root, tab, state, user, cookies, event,
            )
        })
        .await;
    }
    if !crate::stack::debug_boxed(|| holds_account_role(realm, &user)).await? {
        // `redirectToErrorPage(authSession, FORBIDDEN, INSUFFICIENT_PERMISSION)`.
        required_actions::put_state(&root.id, &tab.tab_id, state);
        return Ok(crate::stack::debug_boxed(|| {
            super::browser::tab_error_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                Headers::default(),
                false,
                403,
                "insufficientPermissionMessage",
                &[],
            )
        })
        .await);
    }
    if !user.enabled {
        failed(&mut state, "accountDisabledMessage", &[]);
        return crate::stack::debug_boxed(|| {
            redirect_after_linking(
                request, realm, client, root, tab, state, user, cookies, event,
            )
        })
        .await;
    }
    if federated.is_none()
        && let Some(response) = crate::stack::debug_boxed(|| {
            super::broker::add_federated_identity(realm, idp, &user, &identity)
        })
        .await?
    {
        return Ok(response);
    }
    // `context.getIdp().authenticationFinished`: the provider's tokens in the user session's notes.
    match &identity.oauth2_access_token {
        Some(token) => super::broker::finish_oauth2_broker_authentication(
            &mut state,
            &alias,
            &identity.username,
            token,
        ),
        None => super::broker::finish_broker_authentication(
            &mut state,
            &alias,
            &identity.username,
            &identity.token_response,
        ),
    }
    state.set_note(IDP_LINK_STATUS, "SUCCESS");
    if !by_action {
        // Legacy client-initiated linking: the event is this request's own.
        event
            .user(Some(&user.id))
            .detail("username", Some(&user.username))
            .detail("identity_provider", Some(&alias))
            .detail("identity_provider_identity", Some(&identity.username));
        event.success();
    }
    crate::stack::debug_boxed(|| {
        redirect_after_linking(
            request, realm, client, root, tab, state, user, cookies, event,
        )
    })
    .await
}

/// `cancelled(idpConfig)` (`failure` is `None`: the status is `CANCELLED`) and `error(idpConfig, message)`
/// (`redirectToErrorWhenLinkingFailed`: the message's key) of an account linking, then `redirectAfterIDPLinking`.
pub(super) async fn finish_without_link(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    failure: Option<&str>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    match failure {
        None => state.set_note(IDP_LINK_STATUS, "CANCELLED"),
        Some(message) => {
            state.set_note(IDP_LINK_STATUS, "ERROR");
            state.set_note(
                IDP_LINK_ERROR,
                &json!({"field": Value::Null, "message": message, "parameters": []}).to_string(),
            );
        }
    }
    let user = match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    };
    let Some(user) = user else {
        return Err(
            "java.lang.NullPointerException: the authentication session has no user".into(),
        );
    };
    crate::stack::debug_boxed(|| {
        redirect_after_linking(request, realm, client, root, tab, state, user, None, event)
    })
    .await
}

/// `redirectAfterIDPLinking`: the `idp_link` action goes on with the status, a legacy client-initiated linking goes
/// back to the client's redirect URI.
#[allow(clippy::too_many_arguments)]
async fn redirect_after_linking(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    tab: AuthSession,
    state: required_actions::TabState,
    user: User,
    cookies: Option<Cookies<'_>>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let cookies = cookies.unwrap_or_else(|| Cookies::new(request, realm));
    if state.note(KC_ACTION_LINKING_IDENTITY_PROVIDER) == Some("true") {
        required_actions::put_state(&root.id, &tab.tab_id, state.clone());
        if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
            *t = tab.clone();
        }
        super::auth_session::store(root.clone());
        return crate::stack::debug_boxed(|| {
            required_actions::resume_idp_link(
                request, realm, client, root, tab, state, user, cookies, event,
            )
        })
        .await;
    }
    required_actions::put_state(&root.id, &tab.tab_id, state);
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab.clone();
    }
    super::auth_session::store(root);
    let mut headers = Headers::default();
    headers.cookies(cookies);
    Ok(headers.redirect(realm, &tab.redirect_uri, false))
}

/// `user.hasRole(manage-account)` or `hasRole(manage-account-links)` of the account client.
async fn holds_account_role(realm: &Realm, user: &User) -> Result<bool, String> {
    let Some(account) = realm.clients.iter().find(|c| c.client_id == "account") else {
        return Err("java.lang.NullPointerException: the account client is missing".into());
    };
    let user_roles = crate::realm::client_policies::expand_role_ids(
        realm,
        crate::stack::debug_boxed(|| crate::oidc::verify::user_role_ids(user)).await?,
    );
    Ok(["manage-account", "manage-account-links"]
        .iter()
        .any(|name| {
            realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(account.id.as_str()) && r.name == *name)
                .is_some_and(|r| user_roles.contains(&r.id))
        }))
}

/// `clientIntiatedAccountLinkingPreflight`: no preflight is allowed, a bare `403`.
pub(super) fn preflight_closed(realm: &Realm) -> Response {
    let mut sorted =
        crate::realm::http::security_headers(Response::new(403), Some(realm), false).headers;
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(403);
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    r.header("content-length", "0")
}

/// `IdentityBrokerService.clientInitiatedAccountLinking` (`GET /realms/{realm}/broker/{alias}/link`, deprecated): the
/// signed-in user's session is checked against the request's `nonce` and `hash`, then the browser goes to the
/// provider as a linking login of a tab that takes the user session's id.
pub(super) async fn client_initiated_link(
    request: &Request,
    realm: &Realm,
    alias: &str,
) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    event.event("CLIENT_INITIATED_ACCOUNT_LINKING");
    let answer =
        crate::stack::debug_boxed(|| client_initiated_link_in(request, realm, alias, &mut event))
            .await;
    crate::stack::debug_boxed(|| event.flush()).await;
    answer
}

async fn client_initiated_link_in(
    request: &Request,
    realm: &Realm,
    alias: &str,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = super::login_actions::query(request);
    let invalid = |event: &mut EventBuilder, error: &str| {
        event.error(error);
        crate::theme::resources::error_page(realm, request, 400, "invalidRequestMessage")
    };
    let redirect_param = q.first("redirect_uri");
    let nonce = q.first("nonce");
    let hash = q.first("hash");
    // `checkClient`.
    let client = match q.first("client_id") {
        None => return Ok(invalid(event, "client_not_found")),
        Some(id) => match realm.client_by_client_id(id) {
            Some(c) => c.clone(),
            None => {
                event.client(Some(id));
                return Ok(invalid(event, "client_not_found"));
            }
        },
    };
    event.client(Some(&client.client_id));
    if !client.enabled {
        return Ok(invalid(event, "client_disabled"));
    }
    let Some(redirect_uri) =
        super::authorize::verify_redirect(request, realm, &client, redirect_param, true)
    else {
        return Ok(invalid(event, "invalid_redirect_uri"));
    };
    event.detail("redirect_uri", Some(&redirect_uri));
    let (Some(nonce), Some(hash)) = (nonce, hash) else {
        return Ok(invalid(event, "invalid_redirect_uri"));
    };
    let with_error = |error: &str| {
        let separator = if redirect_uri.contains('?') { '&' } else { '?' };
        let location = format!(
            "{redirect_uri}{separator}link_error={error}&nonce={}",
            super::browser::form_encode(nonce)
        );
        let mut headers = Headers::default();
        headers.push("Cache-Control", "no-cache");
        headers.redirect(realm, &location, false)
    };
    let mut cookies = Cookies::new(request, realm);
    let Some(sso) =
        crate::stack::debug_boxed(|| super::identity::authenticate(request, realm, &mut cookies))
            .await?
    else {
        event.error("not_logged_in");
        return Ok(with_error("not_logged_in"));
    };
    event.session(Some(&sso.session.id));
    event.user(Some(&sso.user.id));
    event.detail("username", Some(&sso.user.username));
    // The client session whose hash the link carries.
    let expected = crate::crypto::b64url(&crate::crypto::sha256(
        format!("{nonce}{}{}{alias}", sso.session.id, client.client_id).as_bytes(),
    ));
    let sessions =
        crate::stack::debug_boxed(|| super::session::client_sessions(&sso.session.id, false))
            .await?;
    let client_session = sessions.iter().any(|c| c.client_id == client.id);
    let decoded = crate::crypto::b64url_decode(hash);
    let matches = decoded.as_deref() == crate::crypto::b64url_decode(&expected).as_deref();
    if !client_session || !matches {
        return Ok(invalid(event, "invalid_token"));
    }
    event.detail("identity_provider", Some(alias));
    let account_client = realm.clients.iter().find(|c| c.client_id == "account");
    if account_client.is_some_and(|a| a.id != client.id)
        && !crate::stack::debug_boxed(|| account_role_in_scope(realm, &sso.user, &client)).await?
    {
        event.error("not_allowed");
        return Ok(with_error("not_allowed"));
    }
    if !realm
        .identity_providers
        .iter()
        .any(|i| i.alias.as_deref() == Some(alias))
    {
        event.error("unknown_identity_provider");
        return Ok(with_error("unknown_identity_provider"));
    }
    // A tab of the root session that has the user session's id, the authentication session cookie refreshed.
    let mut root = match super::auth_session::root(realm, &sso.session.id) {
        Some(root) => root,
        None => {
            let root = RootSession {
                id: sso.session.id.clone(),
                realm_id: realm.id.clone(),
                timestamp: crate::clock::current_time(),
                tabs: Vec::new(),
            };
            super::auth_session::store(root.clone());
            root
        }
    };
    let state_param = crate::crypto::secure_uuid();
    let mut tab = AuthSession {
        tab_id: super::auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    tab.set_note("state", &state_param);
    tab.client_data =
        super::auth_session::client_data(Some(&redirect_uri), None, None, Some(&state_param));
    let value =
        crate::stack::debug_boxed(|| super::auth_session::signed_cookie_value(realm, &root.id))
            .await?;
    cookies.set("AUTH_SESSION_ID", &value);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.user_id = Some(sso.user.id.clone());
    state.set_note(
        LINKING_IDENTITY_PROVIDER,
        &format!("{}{}{alias}", sso.session.id, client.client_id),
    );
    let location = super::broker::client_initiated_login(request, realm, alias, &mut tab)?;
    root.tabs.push(tab.clone());
    super::auth_session::store(root);
    required_actions::put_state(&sso.session.id, &tab.tab_id, state);
    event.detail("code_id", Some(&sso.session.id));
    event.success();
    let mut headers = Headers::default();
    headers.cookies(cookies);
    headers.push("Cache-Control", "no-cache");
    Ok(headers.redirect_with(realm, 303, &location, false))
}

/// `ctx.getRolesStream()` of the client session holds `manage-account` or `manage-account-links` of the account
/// client: the user has the role and the client's scope includes it.
async fn account_role_in_scope(
    realm: &Realm,
    user: &User,
    client: &Client,
) -> Result<bool, String> {
    let Some(account) = realm.clients.iter().find(|c| c.client_id == "account") else {
        return Err("java.lang.NullPointerException: the account client is missing".into());
    };
    let user_roles = crate::realm::client_policies::expand_role_ids(
        realm,
        crate::stack::debug_boxed(|| crate::oidc::verify::user_role_ids(user)).await?,
    );
    let scope = if client.full_scope_allowed {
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
    Ok(["manage-account", "manage-account-links"]
        .iter()
        .any(|name| {
            realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(account.id.as_str()) && r.name == *name)
                .is_some_and(|r| {
                    user_roles.contains(&r.id)
                        && (client.full_scope_allowed || scope.contains(&r.id))
                })
        }))
}
