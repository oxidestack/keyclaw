//! `SessionCodeChecks` as the login actions share it, and what rests on it:
//!
//! - [`auth_session`]: `initialVerifyAuthSession`, the tab of the `AUTH_SESSION_ID` cookie and the request's
//!   `tab_id`/`client_id`; without one the login restarts from the `KC_RESTART` cookie
//!   (`restartAuthenticationSessionFromCookie`, `RestartLoginCookie.restartSession`), else the cookie-not-found page.
//! - [`page_expired`], [`flow_url`]: `AuthenticationFlowURLHelper`.
//! - [`handle`]: `GET login-actions/restart` (`LoginActionsService.restartSession`), and the answers of
//!   `first-broker-login` and `post-broker-login` for a request without its authentication session (their flows are
//!   `first_broker_login` and `first_broker_login::post_broker`, which answer the requests that have one).
//!   `reset-credentials` is [`super::reset_credentials`].

use super::required_actions::{self, TabState};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, Headers, NO_BACK_BUTTON};
use crate::oidc::cookies::{self, Cookies};
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::{Params, jose};
use crate::realm::model::Client;
use crate::realm::{Material, Realm};
use crate::theme::login_forms::{LoginForms, MessageType, Page, RealmView};
use crate::theme::resources::DetachedPage;

/// `LoginActionsService.FORWARDED_ERROR_MESSAGE_NOTE`: the error the next form shows.
pub const FORWARDED_ERROR_MESSAGE: &str = "forwardedErrorMessage";
/// `AuthenticationProcessor.CURRENT_FLOW_PATH` (an auth note, kept in the tab's state).
pub const CURRENT_FLOW_PATH: &str = "current.flow.path";
/// `AuthorizationEndpointBase.APP_INITIATED_FLOW` (a client note).
pub const APP_INITIATED_FLOW: &str = "APP_INITIATED_FLOW";
/// `LoginActionsService.AUTHENTICATE_PATH`.
pub const AUTHENTICATE_PATH: &str = "authenticate";

/// What `initialVerifyAuthSession` ends with: the request's tab, or the answer.
pub enum Lookup {
    Found(RootSession, AuthSession),
    Answer(Response),
}

/// `LoginActionsService.AUTH_SESSION_ID`: the encoded root authentication session id a link may carry instead of the
/// cookie.
pub const AUTH_SESSION_ID_PARAM: &str = "auth_session_id";

/// `SessionCodeChecks.initialVerifyAuthSession` for a request whose event type is set: the realm checks (HTTPS
/// required, realm enabled), the `client_id` parameter's client to the event, the tab of `tab_id` and that client in
/// the root session the `auth_session_id` parameter names, else in the cookie's; a `client_data` parameter that does
/// not decode is an `invalid_request`; without a tab the login restarts from the `KC_RESTART` cookie, else a valid
/// identity cookie answers `ALREADY_LOGGED_IN`, else the cookie-not-found page.
pub async fn auth_session(
    request: &Request,
    realm: &Realm,
    q: &Params,
    event: &mut EventBuilder,
) -> Result<Lookup, String> {
    if crate::oidc::ssl_required(realm, request) {
        event.error("ssl_required");
        return Ok(Lookup::Answer(error_page(
            request,
            realm,
            None,
            "httpsRequiredMessage",
        )));
    }
    if !realm.column_bool("enabled") {
        event.error("realm_disabled");
        return Ok(Lookup::Answer(error_page(
            request,
            realm,
            None,
            "realmNotEnabledMessage",
        )));
    }
    let client_id = q.first("client_id");
    let client = client_id.and_then(|id| realm.any_client_by_client_id(&id));
    if let Some(c) = client {
        // `session.getContext().setClient(client)` (`SessionCodeChecks.java:159`).
        crate::logging::mdc_request_put("clientId", Some(&c.client_id));
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::CLIENT_ID,
            &c.client_id,
        );
        event.client(Some(&c.client_id));
    }
    let Tabs {
        root,
        from_param,
        from_cookie,
    } = crate::stack::debug_boxed(|| tabs(request, realm, q, client)).await?;
    if let (Some((param, _)), Some((cookie, _))) = (&from_param, &from_cookie)
        && param.id != cookie.id
    {
        event.detail(
            details::REASON,
            Some("cookie does not match auth_session query parameter"),
        );
        event.error("invalid_code");
        return Ok(Lookup::Answer(error_page(
            request,
            realm,
            client,
            "invalidCodeMessage",
        )));
    }
    let client_data = match q.first("client_data").map(decode_client_data) {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(data))) => Some(data),
        Some(Err(reason)) => {
            event.detail(
                details::REASON,
                Some(&format!("Invalid client data: {reason}")),
            );
            event.error("invalid_request");
            return Ok(Lookup::Answer(error_page(
                request,
                realm,
                client,
                "invalidRequestMessage",
            )));
        }
    };
    if let Some((root, tab)) = from_param.or(from_cookie) {
        // `initialVerify`: the tab becomes the context's authentication session, its client the context's client
        // (`SessionCodeChecks.java:249,269`).
        auth_session::set_context(&root, &tab);
        crate::logging::mdc_request_put("clientId", Some(&tab.client_id));
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::CLIENT_ID,
            &tab.client_id,
        );
        return Ok(Lookup::Found(root, tab));
    }
    // `restartAuthenticationSessionFromCookie`.
    let restarted =
        crate::stack::debug_boxed(|| restart_from_cookie(request, realm, root, q, event)).await?;
    if let Some(response) = restarted {
        return Ok(Lookup::Answer(response));
    }
    // `authenticateIdentityCookie(session, realm, false)` (`SessionCodeChecks.java:207`): the token's expiry and the
    // realm's not-before are not checked; a cookie that does not authenticate is expired.
    let mut cookies = Cookies::new(request, realm);
    let mut answer = if crate::stack::debug_boxed(|| {
        crate::oidc::identity::authenticate_inactive(request, realm, &mut cookies)
    })
    .await?
    .is_some()
    {
        crate::stack::debug_boxed(|| {
            already_logged_in(request, realm, client, client_data, &mut cookies, event)
        })
        .await?
    } else {
        event.error("cookie_not_found");
        let message =
            if crate::oidc::identity::request_cookie(request, cookies::AUTH_RESTART).is_some() {
                "invalidCodeMessage"
            } else {
                "cookieNotFoundMessage"
            };
        error_page(request, realm, client, message)
    };
    // The expired identity cookies come before the page's own.
    let at = answer
        .headers
        .iter()
        .position(|(k, _)| *k == "Set-Cookie")
        .unwrap_or(1.min(answer.headers.len()));
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        answer.headers.insert(at + i, ("Set-Cookie", c));
    }
    Ok(Lookup::Answer(answer))
}

/// The two lookups of `initialVerifyAuthSession`: the root session of the `AUTH_SESSION_ID` cookie, and the tab of
/// `tab_id` and the client in the root session the `auth_session_id` parameter names and in the cookie's.
struct Tabs {
    root: Option<RootSession>,
    from_param: Option<(RootSession, AuthSession)>,
    from_cookie: Option<(RootSession, AuthSession)>,
}

async fn tabs(
    request: &Request,
    realm: &Realm,
    q: &Params,
    client: Option<&Client>,
) -> Result<Tabs, String> {
    // `getAuthenticationSessionByIdAndClient`: the tab of `tab_id` and the client in a root session; a tab found
    // becomes the context's authentication session (`RootAuthenticationSessionAdapter.getAuthenticationSession`).
    let tab_of = |root: RootSession| {
        let c = client?;
        let tab = root
            .tabs
            .iter()
            .find(|t| Some(t.tab_id.as_str()) == q.first("tab_id") && t.client_uuid == c.id)
            .cloned()?;
        auth_session::set_context(&root, &tab);
        Some((root, tab))
    };
    let root =
        crate::stack::debug_boxed(|| crate::oidc::authorize::current_root(request, realm)).await?;
    let from_param = q
        .first(AUTH_SESSION_ID_PARAM)
        .and_then(|v| auth_session::verify_cookie_value(realm, v))
        .and_then(|id| auth_session::root(realm, &id))
        .and_then(tab_of);
    let from_cookie = root.clone().and_then(tab_of);
    Ok(Tabs {
        root,
        from_param,
        from_cookie,
    })
}

/// The tab [`auth_session`] found for a request it let through ([`Lookup::Found`]), for the handlers behind
/// [`handle`]: the parameter's root session's, else the cookie's.
pub async fn found_tab(
    request: &Request,
    realm: &Realm,
    q: &Params,
) -> Result<Option<(RootSession, AuthSession)>, String> {
    let client = q
        .first("client_id")
        .and_then(|id| realm.any_client_by_client_id(&id));
    let found = crate::stack::debug_boxed(|| tabs(request, realm, q, client)).await?;
    Ok(found.from_param.or(found.from_cookie))
}

/// `initialVerifyAuthSession` with a valid identity cookie and no authentication session: with a client and a
/// `client_data` parameter the client gets `ALREADY_LOGGED_IN` (`OIDCLoginProtocol.sendError`), else the
/// `alreadyLoggedIn` info page (no link back without a client).
async fn already_logged_in(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    client_data: Option<ClientData>,
    cookies: &mut Cookies<'_>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    if let (Some(client), Some(data)) = (client, client_data) {
        if client.protocol.as_deref() == Some("saml") {
            return crate::stack::debug_boxed(|| {
                send_saml_already_logged_in(request, realm, client, &data, event)
            })
            .await;
        }
        return Ok(
            match send_already_logged_in(request, realm, client, &data, event) {
                Ok(r) => {
                    event.detail("redirected_to_client", Some("true"));
                    event.error("already_logged_in");
                    r
                }
                Err(page) => page,
            },
        );
    }
    // The provider still holds the status of the cookie-not-found page it rendered first.
    let client = client.map(|c| with_auth_base(request, realm, c));
    let page = DetachedPage {
        client: client.as_ref(),
        page: Page::Info,
        message_type: MessageType::Success,
        status: Some(400),
        message: "alreadyLoggedIn".to_owned(),
        parameters: Vec::new(),
        skip_link: client.is_none(),
        user_requested: None,
        attributes: Vec::new(),
        execution: None,
        no_message: false,
        header: None,
    };
    let mut r = crate::theme::resources::detached_page(realm, request, cookies, &page);
    r.headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    event.detail("redirected_to_client", Some("false"));
    event.error("already_logged_in");
    Ok(r)
}

/// `SamlProtocol.sendError(client, clientData, ALREADY_LOGGED_IN)`: the client data's redirect URI verified against the
/// client (`RedirectUtils.verifyRedirectUri`; a failure is the `invalidRedirectUriMessage` error page), then
/// [`crate::saml::already_logged_in`]'s response to it.
async fn send_saml_already_logged_in(
    request: &Request,
    realm: &Realm,
    client: &Client,
    data: &ClientData,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.detail("redirect_uri", data.redirect_uri.as_deref());
    let Some(verified) = crate::oidc::authorize::verify_redirect(
        request,
        realm,
        client,
        data.redirect_uri.as_deref(),
        false,
    ) else {
        event.error("invalid_redirect_uri");
        let client = with_auth_base(request, realm, client);
        let mut r = crate::theme::resources::error_page_with(
            realm,
            request,
            Some(&client),
            400,
            "invalidRedirectUriMessage",
            &[],
        );
        r.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        return Ok(r);
    };
    let mut r = crate::stack::debug_boxed(|| {
        crate::saml::already_logged_in(
            request,
            realm,
            client,
            &verified,
            data.response_mode.as_deref(),
            data.state.as_deref(),
            // `restartAuthenticationSessionFromCookie`: the invalid-code page when a restart cookie was there, else
            // the cookie-not-found page.
            if crate::oidc::identity::request_cookie(request, cookies::AUTH_RESTART).is_some() {
                "invalidCodeMessage"
            } else {
                "cookieNotFoundMessage"
            },
        )
    })
    .await?;
    r.headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    event.detail("redirected_to_client", Some("true"));
    event.error("already_logged_in");
    Ok(r)
}

/// `OIDCLoginProtocol.sendError(client, clientData, ALREADY_LOGGED_IN)`: the client data's response type and
/// redirect URI checked (`AuthorizationEndpointChecker`; a failure is its error page), then the
/// `temporarily_unavailable` / `authentication_expired` redirect in the response mode.
fn send_already_logged_in(
    request: &Request,
    realm: &Realm,
    client: &Client,
    data: &ClientData,
    event: &mut EventBuilder,
) -> Result<Response, Response> {
    use crate::oidc::authorize::{
        flow_not_allowed, parse_response_type, redirect_error_in, response_mode_check,
        response_type_reason, verify_redirect,
    };
    let fail =
        |event: &mut EventBuilder, error: &str, status: u16, message: &str, parameters: &[&str]| {
            event.error(error);
            let client = with_auth_base(request, realm, client);
            let mut r = crate::theme::resources::error_page_with(
                realm,
                request,
                Some(&client),
                status,
                message,
                parameters,
            );
            r.headers
                .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
            r
        };
    // `checkResponseType`.
    let Some(response_type) = data.response_type.as_deref() else {
        let description = "Missing parameter: response_type";
        event.detail(details::REASON, Some(description));
        return Err(fail(
            event,
            "invalid_request",
            400,
            "invalid_request",
            &[description],
        ));
    };
    event.detail("response_type", Some(response_type));
    let Some(types) = parse_response_type(response_type) else {
        if let Some(reason) = response_type_reason(response_type) {
            event.detail(details::REASON, Some(reason));
        }
        return Err(fail(
            event,
            "invalid_request",
            400,
            "unsupported_response_type",
            &[],
        ));
    };
    let mode = match response_mode_check(client, &types, data.response_mode.as_deref(), event) {
        Ok(mode) => mode,
        Err((_, description)) => {
            event.detail(details::REASON, Some(description));
            return Err(fail(
                event,
                "invalid_request",
                400,
                "invalid_request",
                &[description],
            ));
        }
    };
    if let Some(description) = flow_not_allowed(client, &types) {
        event.detail(details::REASON, Some(description));
        return Err(fail(
            event,
            "not_allowed",
            401,
            "unauthorized_client",
            &[description],
        ));
    }
    // `checkRedirectUri`: the client data carries no scope, so the request is not OpenID Connect.
    event.detail("redirect_uri", data.redirect_uri.as_deref());
    let Some(verified) =
        verify_redirect(request, realm, client, data.redirect_uri.as_deref(), false)
    else {
        return Err(fail(
            event,
            "invalid_redirect_uri",
            400,
            "invalidParameterMessage",
            &["redirect_uri"],
        ));
    };
    let target = data.redirect_uri.clone().unwrap_or(verified);
    Ok(redirect_error_in(
        request,
        realm,
        client,
        &target,
        mode,
        "temporarily_unavailable",
        Some("authentication_expired"),
        data.state.as_deref(),
    )
    .unwrap_or_else(|| crate::theme::resources::server_error(realm, "unknown_error")))
}

/// The root session a login-actions request names: the `auth_session_id` parameter's when it holds the request's
/// `tab_id`, else the `AUTH_SESSION_ID` cookie's (`initialVerifyAuthSession`'s two lookups, for the handlers that find
/// the tab themselves once [`auth_session`] found it).
pub async fn request_root(request: &Request, realm: &Realm) -> Result<Option<RootSession>, String> {
    let q = super::query(request);
    let from_param = q
        .first(AUTH_SESSION_ID_PARAM)
        .and_then(|v| auth_session::verify_cookie_value(realm, v))
        .and_then(|id| auth_session::root(realm, &id))
        .filter(|root| {
            root.tabs
                .iter()
                .any(|t| Some(t.tab_id.as_str()) == q.first("tab_id"))
        });
    match from_param {
        Some(root) => Ok(Some(root)),
        None => {
            crate::stack::debug_boxed(|| crate::oidc::authorize::current_root(request, realm)).await
        }
    }
}

/// `ErrorPage.error(session, null, BAD_REQUEST, message)` with the request's client, after the no-back-button
/// cache control.
pub(crate) fn error_page(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    message: &str,
) -> Response {
    let client = client.map(|c| with_auth_base(request, realm, c));
    let mut r = crate::theme::resources::error_page_with(
        realm,
        request,
        client.as_ref(),
        400,
        message,
        &[],
    );
    r.headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    r
}

/// The client with its root and base URL's `${authBaseUrl}` / `${authAdminUrl}` resolved for the request, as
/// `ClientBean` shows them (`ResolveRelative.resolveRelativeUri`).
fn with_auth_base(request: &Request, realm: &Realm, client: &Client) -> Client {
    let base = crate::hostname::frontend(request, Some(realm));
    let mut c = client.clone();
    for column in ["root_url", "base_url"] {
        if let Some(url) = c.columns.get(column).and_then(serde_json::Value::as_str) {
            for var in ["${authBaseUrl}", "${authAdminUrl}"] {
                if let Some(rest) = url.strip_prefix(var) {
                    let resolved = format!("{base}{rest}");
                    c.columns
                        .insert(column.to_owned(), serde_json::Value::String(resolved));
                    break;
                }
            }
        }
    }
    c
}

use super::client_data::{ClientData, decode as decode_client_data};

/// A `KC_RESTART` cookie's content (`RestartLoginCookie`).
struct RestartCookie {
    client_id: String,
    redirect_uri: Option<String>,
    action: Option<String>,
    notes: Vec<(String, String)>,
}

fn secret(key: &crate::realm::Key) -> Option<&[u8]> {
    match &key.material {
        Material::Secret(s) => Some(s),
        _ => None,
    }
}

/// `RestartLoginCookie.decryptAndDecode`: the direct JWE under the realm's active AES and `HS512` keys, else (an older
/// cookie) the signed token itself; `None` when neither verifies.
async fn decode_restart(realm: &Realm, value: &str) -> Result<Option<RestartCookie>, String> {
    let sign =
        crate::stack::debug_boxed(|| crate::realm::keys::active_or_fallback(realm, "SIG", "HS512"))
            .await?;
    let enc =
        crate::stack::debug_boxed(|| crate::realm::keys::active_or_fallback(realm, "ENC", "AES"))
            .await?;
    let jws = match (secret(&enc), secret(&sign)) {
        (Some(aes), Some(hmac)) => auth_session::jwe_direct_decode(aes, hmac, value)
            .and_then(|b| String::from_utf8(b).ok()),
        _ => None,
    }
    .unwrap_or_else(|| value.to_owned());
    let Some((_, payload)) = jose::verify(&jws, &sign) else {
        return Ok(None);
    };
    let Some(client_id) = payload.get("cid").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let text = |k: &str| payload.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    let notes = payload
        .get("notes")
        .and_then(|n| n.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(RestartCookie {
        client_id: client_id.to_owned(),
        redirect_uri: text("ruri"),
        action: text("act"),
        notes,
    }))
}

/// `restartAuthenticationSessionFromCookie`: `Some` answer when the cookie restarts the login (a `302` to the flow) or
/// does not verify (`invalid_code`, then the caller's `cookie_not_found`); `None` without a cookie.
async fn restart_from_cookie(
    request: &Request,
    realm: &Realm,
    existing: Option<RootSession>,
    q: &Params,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let Some(value) = crate::oidc::identity::request_cookie(request, cookies::AUTH_RESTART) else {
        return Ok(None);
    };
    let restart = crate::stack::debug_boxed(|| decode_restart(realm, &value)).await?;
    let client = restart.as_ref().and_then(|r| {
        realm
            .clients
            .iter()
            .find(|c| c.client_id == r.client_id)
            .filter(|c| Some(c.client_id.as_str()) == q.first("client_id"))
    });
    let (Some(restart), Some(client)) = (restart, client) else {
        event.error("invalid_code");
        return Ok(None);
    };
    let mut cookies = Cookies::new(request, realm);
    let mut root = match existing {
        Some(root) => root,
        None => {
            // `createAuthenticationSession(realm, true)`: the session and its hash cookies.
            let root = auth_session::create_root(realm);
            let value =
                crate::stack::debug_boxed(|| auth_session::signed_cookie_value(realm, &root.id))
                    .await?;
            cookies.set("AUTH_SESSION_ID", &value);
            cookies.set_with(
                "KC_AUTH_SESSION_HASH",
                &auth_session::id_hash(&root.id),
                Some(60),
                crate::oidc::cookies::Scope::FederationJs,
            );
            root
        }
    };
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: restart.redirect_uri.unwrap_or_default(),
        action: restart.action.unwrap_or_else(|| "AUTHENTICATE".into()),
        client_notes: restart.notes,
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    event.detail("restart_after_timeout", Some("true"));
    event.error("expired_code");
    let mut state = TabState::default();
    state.set_note(FORWARDED_ERROR_MESSAGE, "loginTimeout");
    // The redirect URI and response parameters of the `client_data` parameter, when the URI is valid for the client.
    if let Some(data) = q
        .first("client_data")
        .and_then(|d| decode_client_data(d).ok().flatten())
        && let Some(uri) = data.redirect_uri.as_deref()
        && crate::admin::redirect_uri::verify(request, realm, client, uri).is_some()
    {
        tab.redirect_uri = uri.to_owned();
        set_or_remove(&mut tab, "response_type", data.response_type.as_deref());
        set_or_remove(&mut tab, "response_mode", data.response_mode.as_deref());
        set_or_remove(&mut tab, "state", data.state.as_deref());
    }
    tab.client_data = auth_session::client_data(
        Some(&tab.redirect_uri),
        tab.note("response_type"),
        tab.note("response_mode"),
        tab.note("state"),
    );
    let path = tab
        .note(APP_INITIATED_FLOW)
        .unwrap_or(AUTHENTICATE_PATH)
        .to_owned();
    required_actions::put_state(&root.id, &tab.tab_id, state);
    let location = flow_url(request, realm, &tab, &path, None);
    root.tabs.push(tab);
    auth_session::store(root);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    headers.cookies(cookies);
    Ok(Some(headers.redirect(
        realm,
        &location,
        request.method == "POST",
    )))
}

/// `setClientNote(name, value)`: a null value removes the note.
fn set_or_remove(tab: &mut AuthSession, name: &str, value: Option<&str>) {
    match value {
        Some(v) => tab.set_note(name, v),
        None => tab.client_notes.retain(|(k, _)| k != name),
    }
}

/// [`challenged`] over the statuses the browser flow stores per tab (`browser::selection::CHALLENGED`):
/// an execution left through try another way stays `CHALLENGED`. A tab that stored none yet (no form rendered) falls
/// back to the derived statuses.
pub fn challenged_stored(
    state: &TabState,
    flow: &[crate::realm::model::Execution],
    current: Option<&str>,
    execution: &str,
) -> bool {
    match browser::selection::stored(state) {
        Some(ids) => ids.contains(&execution),
        None => challenged(flow, current, execution),
    }
}

/// Whether `execution` is `CHALLENGED` in the tab's flow (`SessionCodeChecks.java:297` lets a request without a code
/// for a challenged execution refresh the current step). `DefaultAuthenticationFlow` marks a sub-flow `CHALLENGED`
/// while an execution inside it challenges (`DefaultAuthenticationFlow.java:139,418`), so these are the sub-flow
/// executions on the path from the flow's top to the `current` execution.
pub fn challenged(
    flow: &[crate::realm::model::Execution],
    current: Option<&str>,
    execution: &str,
) -> bool {
    fn path<'a>(
        flow: &'a [crate::realm::model::Execution],
        current: &str,
        out: &mut Vec<&'a str>,
    ) -> bool {
        for e in flow {
            if e.id == current {
                return true;
            }
            out.push(&e.id);
            if path(&e.children, current, out) {
                return true;
            }
            out.pop();
        }
        false
    }
    let Some(current) = current else {
        return false;
    };
    let mut ancestors = Vec::new();
    path(flow, current, &mut ancestors) && ancestors.contains(&execution)
}

#[cfg(test)]
mod challenged_tests {
    use super::challenged;
    use crate::realm::model::Execution;

    fn e(id: &str, children: Vec<Execution>) -> Execution {
        Execution {
            id: id.to_owned(),
            authenticator: None,
            requirement: 0,
            priority: 0,
            children,
            flow_id: None,
        }
    }

    #[test]
    fn sub_flows_above_the_current_execution_are_challenged() {
        let flow = vec![
            e("cookie", vec![]),
            e(
                "forms",
                vec![e("password", vec![]), e("2fa", vec![e("otp", vec![])])],
            ),
        ];
        assert!(challenged(&flow, Some("password"), "forms"));
        assert!(!challenged(&flow, Some("password"), "2fa"));
        assert!(!challenged(&flow, Some("password"), "cookie"));
        assert!(!challenged(&flow, Some("password"), "password"));
        assert!(challenged(&flow, Some("otp"), "2fa"));
        assert!(challenged(&flow, Some("otp"), "forms"));
        assert!(!challenged(&flow, None, "forms"));
        assert!(!challenged(&flow, Some("unknown"), "forms"));
    }
}

/// The flow path of a tab: the `CURRENT_FLOW_PATH` auth note, else the `APP_INITIATED_FLOW` client note, else
/// `authenticate` (`AuthenticationFlowURLHelper.getLastExecutionUrl`).
pub fn flow_path(state: &TabState, tab: &AuthSession) -> String {
    state
        .note(CURRENT_FLOW_PATH)
        .or_else(|| tab.note(APP_INITIATED_FLOW))
        .unwrap_or(AUTHENTICATE_PATH)
        .to_owned()
}

/// `AuthenticationFlowURLHelper.getLastExecutionUrl(flowPath, execution, clientId, tabId, clientData)`.
pub fn flow_url(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    path: &str,
    execution: Option<&str>,
) -> String {
    let enc = crate::theme::login_forms::encode_query;
    let mut params = Vec::new();
    if let Some(e) = execution {
        params.push(format!("execution={}", enc(e)));
    }
    // A client id that is a URL (a SAML client's entity id) comes out fully encoded (oracle: `http%3A%2F%2F...`).
    params.push(format!(
        "client_id={}",
        crate::oidc::browser::form_encode(&tab.client_id)
    ));
    params.push(format!("tab_id={}", enc(&tab.tab_id)));
    params.push(format!("client_data={}", enc(&tab.client_data)));
    format!(
        "{}?{}",
        crate::oidc::verify::realm_base(request, realm).join(&format!("/login-actions/{path}")),
        params.join("&")
    )
}

/// `AuthenticationFlowURLHelper.showPageExpired`: `login-page-expired.ftl` whose links go to the last execution.
pub async fn page_expired(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
    replace_history: bool,
) -> Response {
    let state = required_actions::state(root_id, &tab.tab_id);
    let mut forms = LoginForms::new(RealmView::of(realm));
    match crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id)).await
    {
        Ok(texts) => forms.realm.localization_texts = texts,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return crate::theme::resources::server_error(realm, "unknown_error");
        }
    }
    forms.locale_inputs = browser::locale_inputs(request, Some(tab), None);
    forms.request_path = Some(request.path().to_owned());
    forms.client = Some(browser::client_view_for(request, realm, client));
    forms.auth_session_id = Some(root_id.to_owned());
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    let path = flow_path(&state, tab);
    forms.action_uri = Some(flow_url(
        request,
        realm,
        tab,
        &path,
        tab.execution.as_deref(),
    ));
    forms.execution = tab.execution.clone();
    let locale = forms.locale();
    match forms.render(Page::PageExpired) {
        Ok(html) => {
            // `BrowserHistoryHelper.saveResponseAndRedirect` for an action request: the history entry rewritten.
            let html = if replace_history {
                let url = flow_url(request, realm, tab, &path, tab.execution.as_deref());
                browser::with_history_replace(&html, &url)
            } else {
                html
            };
            headers.page(realm, 200, &locale.to_language_tag(), html)
        }
        Err(e) => browser::template_failure(realm, Page::PageExpired, &e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// login-actions/restart and the paths whose flows live elsewhere
// ---------------------------------------------------------------------------------------------------------------

/// The answer for `GET login-actions/restart`, and for `first-broker-login`, `post-broker-login`,
/// `required-action`, `registration` and `POST consent` without their authentication session; `None` otherwise.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let path = tail.strip_prefix("login-actions/")?;
    let (event_type, broker) = match (path, request.method.as_str()) {
        ("restart", "GET") => ("RESTART_AUTHENTICATION", false),
        ("first-broker-login", "GET" | "POST") => ("IDENTITY_PROVIDER_FIRST_LOGIN", true),
        ("post-broker-login", "GET" | "POST") => ("IDENTITY_PROVIDER_POST_LOGIN", true),
        // Served elsewhere once their session is found.
        ("required-action", "GET" | "POST") => ("CUSTOM_REQUIRED_ACTION", false),
        ("registration", "GET" | "POST") => ("REGISTER", false),
        ("consent", "POST") => ("LOGIN", false),
        _ => return None,
    };
    let realm = crate::realm::realm(&crate::realm::http::percent_decode(name))?;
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
    let mut event = EventBuilder::new(&realm, request);
    event.event(event_type);
    let answer = match crate::stack::debug_boxed(|| auth_session(request, &realm, &q, &mut event))
        .await
    {
        Ok(Lookup::Answer(r)) => {
            if broker {
                // `parseSessionCode` failed: `brokerLoginFlow`'s own error after the checks'.
                event.error("Failed to verify login action");
            }
            r
        }
        Ok(Lookup::Found(root, tab)) if path == "restart" => {
            match crate::main_plane::boxed(|| restart(request, &realm, &q, root, tab, &mut event))
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    crate::oidc::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            }
        }
        // The flows of these paths answer a request that has its session (`first_broker_login`,
        // `first_broker_login::post_broker`, `required_actions`, ...); this function only answers one without.
        Ok(Lookup::Found(..)) => return None,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            crate::theme::resources::server_error(&realm, "unknown_error")
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// `LoginActionsService.restartSession` for a found tab: without `skip_logout` the user session attached to the
/// tab's root session (the one of its id: a re-authentication) is logged out (`backchannelLogout`: the clients'
/// back-channel requests, the identity cookies when they name it) and the authentication session recreated
/// (`AuthenticationProcessor.recreate`: a new root session and tab, the cookies, `KC_RESTART` of the old tab); then
/// the flow reset (`AuthenticationProcessor.resetFlow`) and a `302` to its first step.
async fn restart(
    request: &Request,
    realm: &Realm,
    q: &Params,
    mut root: RootSession,
    mut tab: AuthSession,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    event.user(state.user_id.as_deref());
    event.detail(details::USERNAME, tab.attempted_username.as_deref());
    event.detail(details::AUTH_METHOD, Some("openid-connect"));
    let path = tab
        .note(APP_INITIATED_FLOW)
        .unwrap_or(AUTHENTICATE_PATH)
        .to_owned();
    let mut cookies = Cookies::new(request, realm);
    if q.first("skip_logout") != Some("true") {
        let user_session =
            crate::stack::debug_boxed(|| crate::oidc::session::load(&root.id, false, "")).await?;
        if let Some(us) = user_session {
            crate::stack::debug_boxed(|| logout_user_session(request, realm, &us, &mut cookies))
                .await?;
            // `recreate`.
            let mut new_root = auth_session::create_root(realm);
            let value = crate::stack::debug_boxed(|| {
                auth_session::signed_cookie_value(realm, &new_root.id)
            })
            .await?;
            cookies.set("AUTH_SESSION_ID", &value);
            cookies.set_with(
                "KC_AUTH_SESSION_HASH",
                &auth_session::id_hash(&new_root.id),
                Some(60),
                cookies::Scope::FederationJs,
            );
            let mut new_tab =
                auth_session::create_tab(&mut new_root, &tab.client_uuid, &tab.client_id);
            new_tab.redirect_uri = tab.redirect_uri.clone();
            new_tab.client_notes = tab.client_notes.clone();
            new_tab.client_data = tab.client_data.clone();
            // `removeAuthenticationSession(.., true)`: the old tab's root session goes, its restart cookie expires.
            auth_session::remove_tab(&root.id, &tab.tab_id);
            cookies.expire(cookies::AUTH_RESTART);
            let restart =
                crate::stack::debug_boxed(|| auth_session::restart_cookie(realm, &tab)).await?;
            cookies.set(cookies::AUTH_RESTART, &restart);
            root = new_root;
            tab = new_tab;
        }
    }
    reset_flow(&root, &mut tab, &path);
    let location = flow_url(request, realm, &tab, &path, None);
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab;
    }
    auth_session::store(root);
    event.success();
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    headers.cookies(cookies);
    Ok(headers.redirect(realm, &location, request))
}

/// `AuthenticationManager.backchannelLogout(session, userSession, false)` of a restart: the identity cookies expire
/// when they name the session (`expireUserSessionCookie`), the clients' back-channel logout requests go out and the
/// user session is removed. No `LOGOUT` event.
async fn logout_user_session(
    request: &Request,
    realm: &Realm,
    us: &crate::oidc::session::StoredSession,
    cookies: &mut Cookies<'_>,
) -> Result<(), String> {
    if crate::oidc::identity::cookie_names_session(request, realm, us) {
        cookies.expire(crate::oidc::identity::IDENTITY);
        cookies.expire(crate::oidc::identity::SESSION);
    }
    let now = crate::clock::current_time();
    for out in crate::stack::debug_boxed(|| {
        crate::oidc::logout::backchannel_logout_requests(request, realm, us, now)
    })
    .await?
    {
        out.send();
    }
    crate::store::backend()
        .execute(&crate::oidc::session::remove_user_session_writes(
            &us.id, us.offline,
        ))
        .await?;
    // `backchannelLogout`'s `finally`: the root authentication session of the user session's id, with its other tabs
    // . The restart's new root is created after this.
    auth_session::remove_root(&us.id);
    Ok(())
}

/// `SessionCodeChecks.isActionActive(actionType)`: `None` while the action is active; once it is older than its
/// lifespan (`ClientSessionCode.isActionActive` against the root session's timestamp) an `expired_code` error event,
/// `AuthenticationProcessor.resetFlow` to the `authenticate` path with the `loginTimeout` message forwarded, and a 302
/// to that flow's last execution URL (no execution).
pub fn action_timed_out(
    request: &Request,
    realm: &Realm,
    root: &mut RootSession,
    tab: &mut AuthSession,
    action: auth_session::ActionType,
    event: &mut EventBuilder,
) -> Option<Response> {
    if auth_session::is_action_active(realm, root, action) {
        return None;
    }
    event.send_copy(|e| e.error("expired_code"));
    reset_flow(root, tab, AUTHENTICATE_PATH);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.set_note(FORWARDED_ERROR_MESSAGE, "loginTimeout");
    required_actions::put_state(&root.id, &tab.tab_id, state);
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab.clone();
    }
    auth_session::store(root.clone());
    let location = flow_url(request, realm, tab, AUTHENTICATE_PATH, None);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    Some(headers.redirect(realm, &location, request.method == "POST"))
}

/// `AuthenticationProcessor.resetFlow(authSession, flowPath)`: no user, no execution status, no auth notes or
/// required actions, the action `AUTHENTICATE`, and the flow path.
pub fn reset_flow(root: &RootSession, tab: &mut AuthSession, path: &str) {
    tab.execution = None;
    tab.active_code = None;
    tab.attempted_username = None;
    tab.action = "AUTHENTICATE".into();
    crate::theme::messages::locale::forget_requested(&tab.tab_id);
    let mut state = TabState::default();
    state.set_note(CURRENT_FLOW_PATH, path);
    required_actions::put_state(&root.id, &tab.tab_id, state);
}
