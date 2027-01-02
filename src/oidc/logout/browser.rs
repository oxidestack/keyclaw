//! RP-initiated browser logout (`LogoutEndpoint.logout`): `GET /realms/{realm}/protocol/openid-connect/logout` with
//! query parameters, or a `POST` of the same parameters as a form without `refresh_token`
//! (`services/src/main/java/org/keycloak/protocol/oidc/endpoints/LogoutEndpoint.java:152-318`, `:385-460`).
//!
//! Ported: the parameter checks and their error pages (`error.ftl`), the `id_token_hint` verification, the
//! post-logout redirect URI validation, the logout without confirmation (`doBrowserLogout`): the browser logout of the
//! identity cookie's session or of the hint's session matching `KEYCLOAK_SESSION` (`AuthenticationManager
//! .browserLogout` / `finishBrowserLogout`: backchannel logout requests, the SSO cookies expired, the session and the
//! root authentication session removed), the non-browser logout of the hint's session (`backchannelLogout`), then the
//! 302 to the validated redirect URI with `state` or the info page "You are logged out" (`LogoutUtil
//! .sendResponseAfterLogoutFinished`), with the logout session's `AUTH_SESSION_ID` cookie.
//!
//! With client sessions of OIDC clients that log out through the front channel, the answer is the front-channel
//! logout page instead (`FrontChannelLogoutHandler.renderLogoutPage`, `frontchannel-logout.ftl`: an iframe per client,
//! the CSP's `frame-src` extended by their authorities, the continue link to the redirect URI).
//!
//! A request without a client or a hint, or whose hint names another session than the browser's, gets the
//! confirmation page (`displayLogoutConfirmationScreen`, `logout-confirm.ftl`): the logout session
//! (`createOrJoinLogoutSession`: the cookie's root, else the user session's id, and its `LOGGING_OUT` tab of the same
//! client) saved with its notes and a code, which [`confirm`] (`logout/logout-confirm`) checks before
//! `doBrowserLogout`. A client with `logout.confirmation.enabled` gets the info page with `pageRedirectUri` instead of
//! the 302.
//!
//! A SAML client session whose client has front-channel logout and a redirect-binding logout URL is visited first
//! (`frontchannelLogoutClientSession` with `SamlProtocol.frontchannelLogout`, [`saml_frontchannel_logout`]): the answer is
//! the redirect carrying the client's `LogoutRequest`, the user session stays `LOGGING_OUT` and the logout session (with
//! the clients' logout states) is kept; the client's `LogoutResponse` at `protocol/saml` resumes the logout
//! ([`resume_browser_logout`], `SamlService.handleSamlResponse`).
//!
//! A session brokered by an OIDC provider with a logout URL and without `backchannelSupported` is sent to the
//! provider's logout first (`OIDCIdentityProvider.keycloakInitiatedBrowserLogout`): the logout session
//! is kept, and [`logout_response`] (`broker/{alias}/endpoint/logout_response`) finishes the logout from it. A session
//! brokered by a SAML provider with a single logout URL is sent the provider's `LogoutRequest` over the redirect or POST
//! binding (`SAMLIdentityProvider.keycloakInitiatedBrowserLogout`, [`crate::saml::broker_logout`]), or
//! the request goes server to server first (`backchannelSupported`); the provider's `LogoutResponse` at
//! `broker/{alias}/endpoint` finishes the logout ([`finish_saml_brokered_logout`]).
//!
//! A SAML client's `LogoutRequest` with the identity cookie logs the session out through
//! [`saml_browser_logout`]; the logout's end is then the SAML protocol's ([`crate::saml::idp_logout`]'s
//! `LogoutResponse` instead of the redirect or the info page). A brokered session goes to its provider first, as
//! above, and the provider's answer resumes into that end.
//!
//! Not ported (the answer is `None`, which falls through to the 404 as before): the identity provider logout of
//! sessions brokered by a provider that is neither OIDC nor SAML (no other provider type is brokered); the SAML
//! clients' artifact binding logout.

use super::super::broker::BrowserLogout;
use super::super::cookies::{AUTH_RESTART, Cookies};
use super::super::event::{EventBuilder, details};
use super::super::login_actions::detached_info;
use super::super::session::{self, StoredSession};
use super::super::{Params, auth_session, identity, verify};
use super::backchannel_logout_requests;
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::add_frame_src;
use crate::realm::model::Client;
use crate::store;
use crate::theme::login_forms::{
    AttributeValue, ClientView, FormMessage, FrontChannelLogoutView, LoginForms, MessageType, Page,
    RealmView,
};
use crate::theme::messages::locale::LocaleInputs;

/// `Details.REDIRECT_URI`.
const REDIRECT_URI: &str = "redirect_uri";

const CATEGORY: &str = "org.keycloak.protocol.oidc.endpoints.LogoutEndpoint";

/// `CookieType.LOGIN_HINT`.
const REMEMBER_ME: &str = "KEYCLOAK_REMEMBER_ME";

/// `LogoutEndpoint.logout(...)` for a GET or a POST without `refresh_token`; `None` for what is not ported.
pub async fn handle(request: &Request, realm: &Realm) -> Option<Response> {
    let mut event = EventBuilder::new(realm, request);
    let answer = crate::stack::debug_boxed(|| logout(request, realm, &mut event)).await;
    crate::stack::debug_boxed(|| event.flush()).await;
    match answer {
        Ok(r) => r,
        Err(e) => {
            super::super::log_uncaught(&e);
            Some(crate::theme::resources::server_error(
                realm,
                "unknown_error",
            ))
        }
    }
}

fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: CATEGORY,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// What the request asked for.
struct Asked<'a> {
    id_token_hint: Option<&'a str>,
    client_id: Option<&'a str>,
    post_logout_redirect_uri: Option<&'a str>,
    state: Option<&'a str>,
    ui_locales: Option<&'a str>,
    initiating_idp: Option<&'a str>,
}

async fn logout(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let params = if request.method == "GET" {
        super::super::login_actions::query(request)
    } else {
        Params(super::super::form(request))
    };
    let asked = Asked {
        id_token_hint: params.first("id_token_hint"),
        client_id: params.first("client_id"),
        post_logout_redirect_uri: params.first("post_logout_redirect_uri"),
        state: params.first("state"),
        ui_locales: params.first("ui_locales"),
        // `AuthenticationManager.INITIATING_IDP_PARAM`.
        initiating_idp: params.first("initiating_idp"),
    };
    let mut cookies = Cookies::new(request, realm);

    if asked.post_logout_redirect_uri.is_some()
        && asked.id_token_hint.is_none()
        && asked.client_id.is_none()
    {
        let message = "Either the parameter 'client_id' or the parameter 'id_token_hint' is required when 'post_logout_redirect_uri' is used.";
        event.event("LOGOUT").detail(details::REASON, Some(message));
        event.error("invalid_request");
        warn(message);
        return Ok(Some(
            crate::stack::debug_boxed(|| {
                error_page(
                    request,
                    realm,
                    cookies,
                    None,
                    "missingParameterMessage",
                    &["id_token_hint"],
                )
            })
            .await,
        ));
    }

    let mut confirmation_needed = true;
    let mut forced_confirmation = false;
    let mut client = asked
        .client_id
        .and_then(|id| realm.any_client_by_client_id(id));
    if let Some(id) = asked.client_id
        && client.is_none()
    {
        warn(&format!("Client '{id}' not found."));
        forced_confirmation = true;
    }

    // `tokenManager.verifyIDTokenSignature` (`session.tokens().decode`: the signature only, no expiry or issuer),
    // then the `ID` token type.
    let id_token = match asked.id_token_hint {
        None => None,
        Some(hint) => {
            let decoded = verify::decode(realm, hint);
            let refused = match &decoded {
                None => Some("Invalid IDToken".to_owned()),
                Some(t) if t.typ() != Some("ID") => Some(format!(
                    "Token type is incorrect. Expected '[ID]' but was '{}'",
                    t.typ().unwrap_or("null")
                )),
                Some(_) => None,
            };
            if let Some(reason) = refused {
                event.event("LOGOUT").detail(details::REASON, Some(&reason));
                event.error("invalid_token");
                return Ok(Some(
                    crate::stack::debug_boxed(|| {
                        error_page(
                            request,
                            realm,
                            cookies,
                            None,
                            "invalidParameterMessage",
                            &["id_token_hint"],
                        )
                    })
                    .await,
                ));
            }
            decoded
        }
    };
    let issued_for = id_token
        .as_ref()
        .and_then(|t| t.text("azp"))
        .map(str::to_owned);
    let hint_sid = id_token
        .as_ref()
        .and_then(|t| t.text("sid"))
        .map(str::to_owned);

    match asked.client_id {
        None => {
            client = issued_for
                .as_deref()
                .and_then(|id| realm.any_client_by_client_id(id));
            if client.is_some() {
                confirmation_needed = false;
            }
        }
        Some(client_id) => {
            if let Some(azp) = issued_for.as_deref() {
                if azp != client_id {
                    let message = "Parameter client_id is different than the client for which ID Token was issued.";
                    event
                        .event("LOGOUT")
                        .client(Some(client_id))
                        .detail(details::REASON, Some(message));
                    event.error("invalid_token");
                    warn(&format!(
                        "{message} Parameter client_id: '{client_id}', ID Token issued for: '{azp}'."
                    ));
                    return Ok(Some(
                        crate::stack::debug_boxed(|| {
                            error_page(
                                request,
                                realm,
                                cookies,
                                None,
                                "invalidParameterMessage",
                                &["id_token_hint"],
                            )
                        })
                        .await,
                    ));
                }
                confirmation_needed = false;
            }
        }
    }
    if let Some(c) = client {
        event.client(Some(&c.client_id));
        // Keycloak 26.8.4's check, before the client is the context's.
        if !c.enabled {
            event.event("LOGOUT").error("client_disabled");
            return Ok(Some(
                crate::stack::debug_boxed(|| {
                    error_page(request, realm, cookies, None, "clientDisabledMessage", &[])
                })
                .await,
            ));
        }
        // `session.getContext().setClient(client)` (`LogoutEndpoint.java:215`).
        crate::logging::mdc_request_put("clientId", Some(&c.client_id));
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::CLIENT_ID,
            &c.client_id,
        );
    }

    let validated_redirect = match asked.post_logout_redirect_uri {
        None => None,
        Some(uri) => {
            let validated =
                client.and_then(|c| verify_post_logout_redirect(request, realm, c, uri));
            if validated.is_none() {
                event.event("LOGOUT").detail(REDIRECT_URI, Some(uri));
                event.error("invalid_redirect_uri");
                return Ok(Some(
                    crate::stack::debug_boxed(|| {
                        error_page(
                            request,
                            realm,
                            cookies,
                            client,
                            "invalidRedirectUriMessage",
                            &[],
                        )
                    })
                    .await,
                ));
            }
            validated
        }
    };

    // A session in the browser that is not the hint's asks for confirmation.
    let auth =
        crate::stack::debug_boxed(|| identity::authenticate_inactive(request, realm, &mut cookies))
            .await?;
    let mut user_session: Option<StoredSession> = None;
    match &auth {
        Some(a) => {
            user_session = Some(a.session.clone());
            if hint_sid.as_deref().is_some_and(|sid| sid != a.session.id) {
                forced_confirmation = true;
            }
        }
        None => {
            // No browser session, no hint, and a valid redirect for the client: nothing to log out, redirect at once.
            if asked.id_token_hint.is_none() && client.is_some() && validated_redirect.is_some() {
                confirmation_needed = false;
            }
        }
    }
    if user_session.is_none()
        && let Some(sid) = hint_sid.as_deref()
    {
        user_session = crate::stack::debug_boxed(|| session::load(sid, false, "")).await?;
    }
    // "Try to figure user because of localization": `setAuthenticatedUser` and `loginForm.setUser`.
    let user = match &user_session {
        Some(us) => crate::stack::debug_boxed(|| crate::users::by_id(&us.user_id)).await?,
        None => None,
    };
    let user_locale = user.as_ref().and_then(|u| u.first_attribute("locale"));

    // `createOrJoinLogoutSession(..., browserCookie = true, initiateLogout = true)`: the client of the context, else
    // the system client; the root session of the `AUTH_SESSION_ID` cookie, else the user session's id, else a new id,
    // whose cookie is then set; its `LOGGING_OUT` tab for the same client, else a new tab.
    // `SystemClientUtil.getSystemClient` creates the `_system` client when `account` is missing or disabled and the
    // realm has none: persisted, then the logout goes on against the realm as it is afterwards.
    if client.is_none() && system_client(realm).is_none() {
        let created = crate::stack::debug_boxed(|| {
            super::super::login_actions::reset_credentials::create_system_client(realm)
        })
        .await?;
        return Box::pin(logout(request, &created, event)).await;
    }
    let logout_client = client.or_else(|| system_client(realm));
    let cookie_root =
        crate::stack::debug_boxed(|| super::super::authorize::current_root(request, realm)).await?;
    let (mut root, tab_id) = crate::stack::debug_boxed(|| {
        create_or_join_logout_session(
            realm,
            &mut cookies,
            cookie_root.clone(),
            user_session.as_ref(),
            logout_client,
        )
    })
    .await?;
    crate::logging::mdc_request_put("authenticationSessionId", Some(&root.id));
    crate::logging::mdc_request_put("authenticationTabId", Some(&tab_id));
    crate::logging::mdc_request_put("clientId", logout_client.map(|c| c.client_id.as_str()));
    // The same context writes reach the request trace (`DefaultKeycloakContext.trace`).
    trace_logout_session(&root.id, &tab_id, logout_client);
    event.auth_session(&root.id, &tab_id);
    let hint = hint_sid
        .as_deref()
        .zip(id_token.as_ref())
        .map(|(sid, token)| (sid.to_owned(), token.iat()));
    let logout = LogoutSession {
        root_id: root.id.clone(),
        tab_id,
        client: logout_client,
        redirect: validated_redirect,
        state: asked.state.map(str::to_owned),
        ui_locales: asked.ui_locales.map(str::to_owned),
        user_locale,
    };

    if confirmation_needed || forced_confirmation {
        // `displayLogoutConfirmationScreen`: the logout session saved with its notes and a new code.
        let tab = root
            .tabs
            .iter_mut()
            .find(|t| t.tab_id == logout.tab_id)
            .expect("the logout tab");
        set_logout_notes(tab, &logout, asked.initiating_idp, hint.as_ref());
        if let Some(u) = &user {
            tab.set_note(LOGOUT_AUTHENTICATED_USER, &u.id);
        }
        let code = tab
            .active_code
            .clone()
            .unwrap_or_else(auth_session::new_code);
        tab.active_code = Some(code.clone());
        auth_session::store(root);
        return Ok(Some(
            crate::stack::debug_boxed(|| confirmation_page(request, realm, cookies, &logout, code))
                .await,
        ));
    }
    crate::stack::debug_boxed(|| {
        do_browser_logout(
            request,
            realm,
            cookies,
            event,
            auth,
            logout,
            hint,
            cookie_root,
            asked.initiating_idp,
        )
    })
    .await
}

/// `POST` (`logoutConfirmAction`) and `GET` (`logoutConfirmGet`, the confirmation page's language links)
/// `/realms/{realm}/protocol/openid-connect/logout/logout-confirm`: the logout session of the `AUTH_SESSION_ID` cookie's
/// root and the `tab_id` (`LogoutSessionCodeChecks`); a confirmed `session_code` goes on to `doBrowserLogout`. `None`
/// for what `doBrowserLogout` does not port (as [`handle`]).
pub async fn confirm(request: &Request, realm: &Realm) -> Option<Response> {
    let mut event = EventBuilder::new(realm, request);
    let answer = crate::stack::debug_boxed(|| confirm_inner(request, realm, &mut event)).await;
    crate::stack::debug_boxed(|| event.flush()).await;
    answer.unwrap_or_else(|e| Some(uncaught(request, realm, &e)))
}

/// What `SessionCodeChecks.initialVerify` throws on a logout session without a matching code.
const NO_PROTOCOL: &str = "java.lang.NullPointerException";

/// `UriBuilder.build()` without values for the URI template `queryParam` kept in `state`.
const TEMPLATE_UNRESOLVED: &str = "java.lang.IllegalArgumentException";

/// A `state` that RESTEasy's `UriBuilder` keeps as a URI template (`PathHelper.URI_PARAM_PATTERN`, Java's ASCII
/// `\w` and `\s`), which `build()` then cannot resolve.
fn is_uri_template(state: &str) -> bool {
    static PATTERN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\{[ \t\n\x0B\f\r]*[A-Za-z0-9_][A-Za-z0-9_.-]*[ \t\n\x0B\f\r]*(:[ \t\n\x0B\f\r]*[^{}][^{}]*)?\}")
            .expect("a valid pattern")
    });
    PATTERN.is_match(state)
}

/// The 500 of a `state` template, after the cookies the logout set.
fn template_failure(request: &Request, realm: &Realm, cookies: Cookies<'_>) -> Response {
    let mut r = uncaught(request, realm, TEMPLATE_UNRESOLVED);
    prepend_cookies(&mut r, cookies);
    r
}

/// `KeycloakErrorHandler`'s answer to an uncaught exception.
fn uncaught(request: &Request, realm: &Realm, exception: &str) -> Response {
    super::super::log_uncaught(exception);
    super::super::reply::json(
        request,
        realm,
        500,
        r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#
            .to_owned(),
        super::super::CorsMode::None,
        &[],
        &[],
    )
}

async fn confirm_inner(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let post = request.method == "POST";
    event.event("LOGOUT");
    let query = super::super::login_actions::query(request);
    let form = Params(if post {
        super::super::form(request)
    } else {
        Vec::new()
    });
    let code = form.first("session_code");
    let client_id = query.first("client_id");
    let tab_id = query.first("tab_id");
    let mut cookies = Cookies::new(request, realm);
    // `initialVerifyAuthSession`: the client of `client_id` for the error page's link, the cookie's root and its tab of
    // that client.
    let context_client = client_id.and_then(|id| realm.any_client_by_client_id(id));
    let cookie_root =
        crate::stack::debug_boxed(|| super::super::authorize::current_root(request, realm)).await?;
    let found = cookie_root.and_then(|root| {
        let tab = root
            .tabs
            .iter()
            .find(|t| {
                Some(t.tab_id.as_str()) == tab_id
                    && context_client.is_some_and(|c| c.id == t.client_uuid)
            })?
            .clone();
        Some((root, tab))
    });
    // `SystemClientUtil.checkSkipLink` without a logout session: the `client_id` parameter is the system client's.
    let skip_link =
        client_id.is_some_and(|id| system_client(realm).is_some_and(|c| c.client_id == id));
    let failed = |page: Page, message: &'static str| PageOf {
        client: context_client,
        tab_id: None,
        ui_locales: None,
        page,
        message_type: if page == Page::Info {
            MessageType::Success
        } else {
            MessageType::Error
        },
        // The info page keeps the status of the error page `restartAuthenticationSessionFromCookie` made first.
        status: Some(400),
        message,
        parameters: &[],
        skip_link,
        frontchannel: None,
        page_redirect_uri: None,
        logout_confirm: None,
        user_locale: None,
    };
    let Some((mut root, mut tab)) = found else {
        // `restartAuthenticationSessionFromCookie`: no restart during logout, but its error page is made (and, in a
        // realm with internationalization, its `KC_STATE_CHECKER` cookie set) before the page answered. For a JSON
        // request that page is `createErrorPage`'s JSON answer, which sets no cookie.
        event.error(verify::SESSION_EXPIRED);
        let mut first = Cookies::new(request, realm);
        if realm.column_bool("internationalization_enabled")
            && !crate::theme::resources::is_json_request(request)
        {
            detached_info::generate_and_set_cookie(
                request,
                realm,
                &mut first,
                "failedLogout",
                MessageType::Error,
                Some(400),
                context_client.map(|c| c.id.as_str()),
                &[],
            )?;
        }
        let auth = crate::stack::debug_boxed(|| {
            identity::authenticate_inactive(request, realm, &mut cookies)
        })
        .await?;
        // `initialVerifyAuthSession`'s identity check (no `client_data`, so no redirect to the client).
        event.error(if auth.is_some() {
            "already_logged_in"
        } else {
            "cookie_not_found"
        });
        if post {
            event.detail(details::REASON, Some("Failed verification during logout."));
            event.error(verify::SESSION_EXPIRED);
        } else if auth.is_some() {
            event.detail(
                details::REASON,
                Some("Failed verification when changing locale during logout."),
            );
            event.error("logout_failed");
        }
        let page = if !post && auth.is_none() {
            // Probably the locale changed after the logout: the info page, with the error page's status.
            failed(Page::Info, "successLogout")
        } else {
            failed(Page::Error, "failedLogout")
        };
        let mut r = crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await;
        for (i, c) in first.into_headers().into_iter().enumerate() {
            r.headers.insert(i, ("Set-Cookie", c));
        }
        return Ok(Some(r));
    };
    auth_session::set_context(&root, &tab);
    event.auth_session(&root.id, &tab.tab_id);
    let client = realm.any_client_by_id(&tab.client_uuid);
    if !post {
        // `logoutConfirmGet`: the language, then the confirmation page again.
        super::super::browser::process_locale_param(
            realm,
            query.first(crate::theme::messages::locale::KC_LOCALE_PARAM),
            &tab,
            &mut cookies,
        );
        let code = tab
            .active_code
            .clone()
            .unwrap_or_else(auth_session::new_code);
        tab.active_code = Some(code.clone());
        let mut logout = logout_session_of(&root, &tab, client);
        // `setUser(logoutSession.getAuthenticatedUser())`.
        if let Some(id) = tab.note(LOGOUT_AUTHENTICATED_USER) {
            logout.user_locale = crate::stack::debug_boxed(|| crate::users::by_id(id))
                .await?
                .and_then(|u| u.first_attribute("locale"));
        }
        // `displayLogoutConfirmationScreen`: `ClientSessionCode.setAction` sets the root session's timestamp again
        // (the scenario `logout_session_timestamp`).
        match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
            Some(t) => *t = tab,
            None => root.tabs.push(tab),
        }
        auth_session::store(root);
        return Ok(Some(
            crate::stack::debug_boxed(|| confirmation_page(request, realm, cookies, &logout, code))
                .await,
        ));
    }
    // `initialVerify`: without a code, the flow path check fails (`LogoutSessionCodeChecks` has none); a code is used
    // up whatever it was (`ClientSessionCode.parseResult`), and another code is `showPageExpired`, which fails without
    // a protocol on the logout session.
    let Some(code) = code else {
        return Ok(Some(uncaught(request, realm, NO_PROTOCOL)));
    };
    let valid = tab.active_code.as_deref() == Some(code);
    tab.active_code = None;
    save_tab(&mut root, tab.clone());
    if !valid {
        return Ok(Some(uncaught(request, realm, NO_PROTOCOL)));
    }
    // `verifyActiveAndValidAction(LOGGING_OUT, USER)`.
    let active = auth_session::is_action_active(realm, &root, auth_session::ActionType::User);
    if tab.action != LOGGING_OUT || !active {
        if !active {
            event.send_copy(|e| e.error("expired_code"));
        }
        event.detail(details::REASON, Some("Failed verification during logout."));
        event.error(verify::SESSION_EXPIRED);
        let skip_link = client.is_some_and(|c| is_system_client(realm, c));
        let page = PageOf {
            client,
            tab_id: Some(&tab.tab_id),
            ui_locales: tab.note(CLIENT_REQUEST_LOCALE),
            page: Page::Error,
            message_type: MessageType::Error,
            status: Some(400),
            message: "failedLogout",
            parameters: &[],
            skip_link,
            frontchannel: None,
            page_redirect_uri: None,
            logout_confirm: None,
            user_locale: None,
        };
        return Ok(Some(
            crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await,
        ));
    }
    if let Some(c) = client {
        crate::logging::mdc_request_put("clientId", Some(&c.client_id));
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::CLIENT_ID,
            &c.client_id,
        );
        event.client(Some(&c.client_id));
    }
    let logout = logout_session_of(&root, &tab, client);
    let hint = tab
        .note(LOGOUT_ID_TOKEN_SESSION_STATE)
        .zip(tab.note(LOGOUT_ID_TOKEN_ISSUED_AT))
        .and_then(|(sid, iat)| Some((sid.to_owned(), iat.parse::<i64>().ok()?)));
    let initiating_idp = tab.note(LOGOUT_INITIATING_IDP).map(str::to_owned);
    let auth =
        crate::stack::debug_boxed(|| identity::authenticate_inactive(request, realm, &mut cookies))
            .await?;
    crate::stack::debug_boxed(|| {
        do_browser_logout(
            request,
            realm,
            cookies,
            event,
            auth,
            logout,
            hint,
            Some(root),
            initiating_idp.as_deref(),
        )
    })
    .await
}

/// The logout session as `doBrowserLogout` reads it from a saved tab.
fn logout_session_of<'a>(
    root: &auth_session::RootSession,
    tab: &auth_session::AuthSession,
    client: Option<&'a Client>,
) -> LogoutSession<'a> {
    LogoutSession {
        root_id: root.id.clone(),
        tab_id: tab.tab_id.clone(),
        client,
        redirect: tab.note(LOGOUT_REDIRECT_URI).map(str::to_owned),
        state: tab.note(LOGOUT_STATE_PARAM).map(str::to_owned),
        ui_locales: tab.note(CLIENT_REQUEST_LOCALE).map(str::to_owned),
        user_locale: None,
    }
}

/// The tab saved back into its root, whose timestamp a note's change leaves as it was.
fn save_tab(root: &mut auth_session::RootSession, tab: auth_session::AuthSession) {
    match root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        Some(t) => *t = tab,
        None => root.tabs.push(tab),
    }
    auth_session::store_untouched(root.clone());
}

/// `AuthenticationManager.createOrJoinLogoutSession` with `browserCookie` and `initiateLogout`: the root session (the
/// cookie's, else the user session's id, else a new id; the `AUTH_SESSION_ID` cookie set when it was not the
/// cookie's) and the logout tab's id: the root's `LOGGING_OUT` tab of the same client, else a new tab (the root's
/// `LOGGING_OUT` tab of another client removed). The root comes back with the tab in it, not saved.
async fn create_or_join_logout_session(
    realm: &Realm,
    cookies: &mut Cookies<'_>,
    cookie_root: Option<auth_session::RootSession>,
    user_session: Option<&StoredSession>,
    client: Option<&Client>,
) -> Result<(auth_session::RootSession, String), String> {
    let mut root = match cookie_root {
        Some(root) => root,
        None => {
            let id = match user_session {
                Some(s) => s.id.clone(),
                None => crate::crypto::secure_uuid(),
            };
            let value =
                crate::stack::debug_boxed(|| auth_session::signed_cookie_value(realm, &id)).await?;
            cookies.set("AUTH_SESSION_ID", &value);
            auth_session::root(realm, &id).unwrap_or_else(|| auth_session::RootSession {
                id,
                realm_id: realm.id.clone(),
                timestamp: crate::clock::current_time(),
                tabs: Vec::new(),
            })
        }
    };
    let client_uuid = client.map(|c| c.id.clone()).unwrap_or_default();
    let found = root
        .tabs
        .iter()
        .find(|t| t.action == LOGGING_OUT)
        .map(|t| (t.tab_id.clone(), t.client_uuid == client_uuid));
    if let Some((tab_id, true)) = &found {
        return Ok((root, tab_id.clone()));
    }
    if let Some((previous, false)) = &found {
        root.tabs.retain(|t| &t.tab_id != previous);
    }
    let tab_id = auth_session::new_tab_id();
    root.tabs.push(auth_session::AuthSession {
        tab_id: tab_id.clone(),
        client_uuid,
        client_id: client.map(|c| c.client_id.clone()).unwrap_or_default(),
        redirect_uri: String::new(),
        action: LOGGING_OUT.to_owned(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    });
    Ok((root, tab_id))
}

/// `userSession.setNote(KEYCLOAK_LOGOUT_PROTOCOL, "openid-connect")` of a logout at the OIDC endpoint, written only
/// over a SAML logout left unfinished: without the note the end of the logout is OIDC's already.
async fn take_over_saml_logout(us: &mut StoredSession) -> Result<(), String> {
    const PROTOCOL: &str = crate::saml::idp_logout::LOGOUT_PROTOCOL;
    if us.notes.get(PROTOCOL).is_none_or(|p| p != "saml") {
        return Ok(());
    }
    us.notes
        .insert(PROTOCOL.to_owned(), "openid-connect".into());
    session::change_user_data(&us.id, us.offline, |data| {
        data["notes"][PROTOCOL] = "openid-connect".into();
        true
    })
    .await
}

/// The notes `LogoutEndpoint.logout` sets on the logout session, set again (as upstream overwrites them) on a joined
/// one.
fn set_logout_notes(
    tab: &mut auth_session::AuthSession,
    logout: &LogoutSession<'_>,
    initiating_idp: Option<&str>,
    hint: Option<&(String, i64)>,
) {
    let iat = hint.map(|(_, iat)| iat.to_string());
    for (name, value) in [
        (CLIENT_REQUEST_LOCALE, logout.ui_locales.as_deref()),
        (LOGOUT_REDIRECT_URI, logout.redirect.as_deref()),
        (LOGOUT_STATE_PARAM, logout.state.as_deref()),
        (LOGOUT_INITIATING_IDP, initiating_idp),
        (
            LOGOUT_ID_TOKEN_SESSION_STATE,
            hint.map(|(sid, _)| sid.as_str()),
        ),
        (LOGOUT_ID_TOKEN_ISSUED_AT, iat.as_deref()),
    ] {
        if let Some(v) = value {
            tab.set_note(name, v);
        }
    }
}

/// `displayLogoutConfirmationScreen`: `logout-confirm.ftl` with the logout session's client, tab and code.
async fn confirmation_page(
    request: &Request,
    realm: &Realm,
    cookies: Cookies<'_>,
    logout: &LogoutSession<'_>,
    code: String,
) -> Response {
    let skip_link = logout.client.is_none_or(|c| is_system_client(realm, c));
    let page = PageOf {
        client: logout.client,
        tab_id: Some(&logout.tab_id),
        ui_locales: logout.ui_locales.as_deref(),
        page: Page::LogoutConfirm,
        message_type: MessageType::Success,
        status: None,
        message: "",
        parameters: &[],
        skip_link: false,
        frontchannel: None,
        page_redirect_uri: None,
        logout_confirm: Some((code, skip_link)),
        user_locale: logout.user_locale.clone(),
    };
    crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await
}

/// `LogoutEndpoint.doBrowserLogout`: the hint's session checked, then the browser logout of the identity cookie's
/// session (or of the hint's session matching `KEYCLOAK_SESSION`), else the non-browser logout of the hint's session;
/// then the logout session's tab removed and `sendResponseAfterLogoutFinished`.
#[allow(clippy::too_many_arguments)]
async fn do_browser_logout(
    request: &Request,
    realm: &Realm,
    mut cookies: Cookies<'_>,
    event: &mut EventBuilder,
    auth: Option<identity::AuthResult>,
    logout: LogoutSession<'_>,
    hint: Option<(String, i64)>,
    cookie_root: Option<auth_session::RootSession>,
    initiating_idp: Option<&str>,
) -> Result<Option<Response>, String> {
    let hint_sid = hint.as_ref().map(|(sid, _)| sid.as_str());
    let mut hinted_session: Option<StoredSession> = None;
    if let Some((sid, iat)) = &hint {
        hinted_session = match crate::stack::debug_boxed(|| session::load(sid, false, "")).await? {
            Some(s) => Some(s),
            None => crate::stack::debug_boxed(|| session::load(sid, true, "")).await?,
        };
        match &hinted_session {
            None => {
                event.event("LOGOUT");
                event.error(verify::SESSION_EXPIRED);
                // `removeAuthenticationSession(realm, authSession, true)`: the restart cookie expired.
                cookies.expire(AUTH_RESTART);
            }
            Some(s) => {
                // `checkTokenIssuedAt`.
                if iat + 1 < s.started {
                    event.event("LOGOUT").detail(
                        details::REASON,
                        Some("Toked issued before the user session started"),
                    );
                    event.error("invalid_token");
                    let page = PageOf {
                        client: None,
                        tab_id: Some(&logout.tab_id),
                        ui_locales: logout.ui_locales.as_deref(),
                        page: Page::Error,
                        message_type: MessageType::Error,
                        status: Some(400),
                        message: "sessionNotActiveMessage",
                        parameters: &[],
                        skip_link: false,
                        frontchannel: None,
                        page_redirect_uri: None,
                        logout_confirm: None,
                        user_locale: logout.user_locale.clone(),
                    };
                    return Ok(Some(
                        crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await,
                    ));
                }
            }
        }
    }

    let browser_session = match &auth {
        Some(a) => Some(hinted_session.clone().unwrap_or_else(|| a.session.clone())),
        None => hinted_session.clone().filter(|_| {
            hint_sid.is_some_and(|sid| {
                identity::request_cookie(request, identity::SESSION)
                    .is_some_and(|c| c == identity::session_cookie_value(sid))
            })
        }),
    };
    // `LogoutUtil.getRedirectUriWithAttachedState` fails on a URI template in `state` once the logout is done, and the
    // request's transaction rolls back: the sessions stay, only the cookies and the back-channel requests went out.
    let template_state =
        logout.redirect.is_some() && logout.state.as_deref().is_some_and(is_uri_template);
    if let Some(mut us) = browser_session {
        crate::stack::debug_boxed(|| take_over_saml_logout(&mut us)).await?;
        // `initiateBrowserLogout` -> `AuthenticationManager.browserLogout`: `keycloakInitiatedBrowserLogout` of the
        // brokering provider first.
        match super::super::broker::browser_logout(request, realm, &us, initiating_idp) {
            BrowserLogout::NotPorted => return Ok(None),
            BrowserLogout::Redirect(location) => {
                // The user session `LOGGING_OUT` and the logout session kept for `logout_response`.
                crate::stack::debug_boxed(|| session::set_logging_out(&us)).await?;
                keep_logout_session(realm, cookie_root, &logout, initiating_idp);
                // The endpoint's `@NoCache`.
                let mut headers = super::super::browser::Headers::default();
                headers.push("Cache-Control", "no-cache");
                let mut r = headers.redirect(realm, &location, request);
                prepend_cookies(&mut r, cookies);
                return Ok(Some(r));
            }
            BrowserLogout::Saml(pending) => {
                // As for the OIDC provider: the user session `LOGGING_OUT`, the logout session kept for the
                // provider's `LogoutResponse` (`SAMLEndpoint.handleLogoutResponse`), whose page this is.
                crate::stack::debug_boxed(|| session::set_logging_out(&us)).await?;
                keep_logout_session(realm, cookie_root, &logout, initiating_idp);
                let tab = auth_session::root(realm, &logout.root_id)
                    .and_then(|r| r.tabs.into_iter().find(|t| t.tab_id == logout.tab_id))
                    .ok_or("the logout session's tab is gone")?;
                let mut r =
                    crate::stack::debug_boxed(|| pending.answer(request, realm, &tab)).await?;
                prepend_cookies(&mut r, cookies);
                return Ok(Some(r));
            }
            BrowserLogout::Failed(e) => return Err(e),
            BrowserLogout::Finish => {}
        }
        if template_state {
            // `browserLogout`'s `setState(LOGGING_OUT)` (`AuthenticationManager.java:714-715`) outlives the rollback.
            crate::stack::debug_boxed(|| session::set_logging_out(&us)).await?;
            let now = crate::clock::current_time();
            for request_out in
                crate::stack::debug_boxed(|| backchannel_logout_requests(request, realm, &us, now))
                    .await?
            {
                request_out.send();
            }
            cookies.expire(identity::IDENTITY);
            cookies.expire(identity::SESSION);
            cookies.expire(REMEMBER_ME);
            return Ok(Some(template_failure(request, realm, cookies)));
        }
        return crate::stack::debug_boxed(|| {
            finish_browser_logout(request, realm, cookies, event, &us, &logout, logout.client)
        })
        .await
        .map(Some);
    }
    // A session already logging out is left alone (`LogoutEndpoint.java:453`): a logout that failed after
    // `backchannelLogout`'s `setState(LOGGING_OUT)` (`AuthenticationManager.java:315-316`) leaves it so.
    let hinted_session = hinted_session.filter(|s| !s.logging_out);
    if template_state {
        if let Some(us) = &hinted_session {
            crate::stack::debug_boxed(|| session::set_logging_out(us)).await?;
            let now = crate::clock::current_time();
            for request_out in
                crate::stack::debug_boxed(|| backchannel_logout_requests(request, realm, us, now))
                    .await?
            {
                request_out.send();
            }
        }
        return Ok(Some(template_failure(request, realm, cookies)));
    }
    if let Some(us) = hinted_session {
        // The hint's session without the browser's: `backchannelLogout(..., logoutBroker = true)`.
        let now_ms = crate::clock::current_time_millis();
        event.event("LOGOUT");
        crate::stack::debug_boxed(|| {
            backchannel_logout_at(request, realm, &us, crate::clock::seconds(now_ms), true)
        })
        .await?;
        event
            .detail(REDIRECT_URI, logout.redirect.as_deref())
            .user(Some(&us.user_id))
            .session(Some(&us.id));
        event.success();
    }
    // `removeAuthenticationSessionByTabId`.
    auth_session::remove_tab(&logout.root_id, &logout.tab_id);
    Ok(Some(
        crate::stack::debug_boxed(|| after_logout(request, realm, cookies, &logout)).await,
    ))
}

/// `AuthenticationManager.backchannelLogout(..., logoutBroker = true)` of a user session: the clients' backchannel
/// logout requests, the brokering provider's backchannel logout, the session removed (an offline session with its
/// online one). `SamlService.logoutRequest`'s session index logout calls it too.
pub(crate) async fn backchannel_logout_session(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
) -> Result<(), String> {
    crate::stack::debug_boxed(|| {
        backchannel_logout_at(request, realm, us, crate::clock::current_time(), true)
    })
    .await
}

/// [`backchannel_logout_session`] with `logoutBroker = false`: the brokering provider is not asked to log out (the
/// SAML broker endpoint answers the provider's own `LogoutRequest` with it).
pub(crate) async fn backchannel_logout_session_local(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
) -> Result<(), String> {
    crate::stack::debug_boxed(|| {
        backchannel_logout_at(request, realm, us, crate::clock::current_time(), false)
    })
    .await
}

async fn backchannel_logout_at(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
    now: i64,
    logout_broker: bool,
) -> Result<(), String> {
    for logout in
        crate::stack::debug_boxed(|| backchannel_logout_requests(request, realm, us, now)).await?
    {
        logout.send();
    }
    if logout_broker {
        super::super::broker::backchannel_logout(request, realm, us);
    }
    let mut writes = session::remove_user_session_writes(&us.id, us.offline);
    if us.offline {
        // The online session of the same id goes too.
        writes.extend(session::remove_user_session_writes(&us.id, false));
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    // `backchannelLogout`'s `finally`: the root authentication session of the user session's id.
    auth_session::remove_root(&us.id);
    Ok(())
}

/// The logout session (`createOrJoinLogoutSession`) as the end of the logout reads it: its root and tab, its client,
/// and the notes `LogoutEndpoint` set (`OIDC_LOGOUT_REDIRECT_URI`, `OIDC_LOGOUT_STATE_PARAM`, the client note
/// `locale_client_requested`).
struct LogoutSession<'a> {
    root_id: String,
    tab_id: String,
    client: Option<&'a Client>,
    redirect: Option<String>,
    state: Option<String>,
    ui_locales: Option<String>,
    /// The `locale` attribute of the user `LogoutEndpoint` set on the page (`loginForm.setUser`).
    user_locale: Option<String>,
}

/// `AuthenticationSessionModel.getAuthenticatedUser` of the logout session, kept as a tab note: the user whose
/// `locale` attribute `logoutConfirmGet` puts on the page again.
const LOGOUT_AUTHENTICATED_USER: &str = "keyclaw.logout.authenticated.user";
/// `AuthenticationSessionModel.Action.LOGGING_OUT`.
const LOGGING_OUT: &str = "LOGGING_OUT";
/// The logout session's notes, kept in the tab's notes while the browser is at the brokering provider.
const LOGOUT_REDIRECT_URI: &str = "OIDC_LOGOUT_REDIRECT_URI";
const LOGOUT_STATE_PARAM: &str = "OIDC_LOGOUT_STATE_PARAM";
const LOGOUT_INITIATING_IDP: &str = "LOGOUT_INITIATING_IDP";
/// `OIDCLoginProtocol.LOGOUT_VALIDATED_ID_TOKEN_SESSION_STATE` and `LOGOUT_VALIDATED_ID_TOKEN_ISSUED_AT`: the hint's
/// `sid` and `iat`, which the confirmed logout reads.
const LOGOUT_ID_TOKEN_SESSION_STATE: &str = "logout.validated.id.token.session.state";
const LOGOUT_ID_TOKEN_ISSUED_AT: &str = "logout.validated.id.token.issued.at";
/// `LocaleSelectorProvider.CLIENT_REQUEST_LOCALE`.
const CLIENT_REQUEST_LOCALE: &str = "locale_client_requested";

/// The logout session saved in its root (the cookie's, else a new root of that id), as upstream's logout session
/// lives on in the authentication session cache: action `LOGGING_OUT`, the logout's client and notes.
fn keep_logout_session(
    realm: &Realm,
    cookie_root: Option<auth_session::RootSession>,
    logout: &LogoutSession<'_>,
    initiating_idp: Option<&str>,
) {
    let mut root = cookie_root
        .or_else(|| auth_session::root(realm, &logout.root_id))
        .unwrap_or_else(|| auth_session::RootSession {
            id: logout.root_id.clone(),
            realm_id: realm.id.clone(),
            timestamp: crate::clock::current_time(),
            tabs: Vec::new(),
        });
    let mut notes = Vec::new();
    for (name, value) in [
        (CLIENT_REQUEST_LOCALE, logout.ui_locales.as_deref()),
        (LOGOUT_REDIRECT_URI, logout.redirect.as_deref()),
        (LOGOUT_STATE_PARAM, logout.state.as_deref()),
        (LOGOUT_INITIATING_IDP, initiating_idp),
    ] {
        if let Some(v) = value {
            notes.push((name.to_owned(), v.to_owned()));
        }
    }
    root.tabs.retain(|t| t.tab_id != logout.tab_id);
    root.tabs.push(auth_session::AuthSession {
        tab_id: logout.tab_id.clone(),
        client_uuid: logout.client.map(|c| c.id.clone()).unwrap_or_default(),
        client_id: logout
            .client
            .map(|c| c.client_id.clone())
            .unwrap_or_default(),
        redirect_uri: String::new(),
        action: LOGGING_OUT.to_owned(),
        client_notes: notes,
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    });
    auth_session::store(root);
}

/// `AuthenticationManager.finishBrowserLogout`: `browserLogoutAllClients` (the backchannel half, then the front-channel
/// clients collected by `OIDCLoginProtocol.frontchannelLogout`), the SSO cookies expired, `OIDCLoginProtocol
/// .finishBrowserLogout` (the `LOGOUT` event, the front-channel logout page or `sendResponseAfterLogoutFinished`), the
/// user session and the logout's root session removed.
async fn finish_browser_logout(
    request: &Request,
    realm: &Realm,
    mut cookies: Cookies<'_>,
    event: &mut EventBuilder,
    us: &StoredSession,
    logout: &LogoutSession<'_>,
    context_client: Option<&Client>,
) -> Result<Response, String> {
    let now_ms = crate::clock::current_time_millis();
    for request_out in crate::stack::debug_boxed(|| {
        backchannel_logout_requests(request, realm, us, crate::clock::seconds(now_ms))
    })
    .await?
    {
        request_out.send();
    }
    if let Some(mut refused) =
        crate::stack::debug_boxed(|| frontchannel_policy(request, realm, event, us, logout.client))
            .await?
    {
        prepend_cookies(&mut refused, cookies);
        return Ok(refused);
    }
    if let Some(mut redirect) =
        crate::stack::debug_boxed(|| saml_frontchannel_logout(request, realm, us, logout)).await?
    {
        prepend_cookies(&mut redirect, cookies);
        return Ok(redirect);
    }
    // `KEYCLOAK_LOGOUT_PROTOCOL = saml`: `SamlProtocol.finishBrowserLogout` answers.
    if let Some(notes) = crate::saml::idp_logout::logout_notes(us) {
        cookies.expire(identity::IDENTITY);
        cookies.expire(identity::SESSION);
        cookies.expire(REMEMBER_ME);
        let tab = auth_session::AuthSession {
            tab_id: logout.tab_id.clone(),
            client_uuid: context_client.map(|c| c.id.clone()).unwrap_or_default(),
            client_id: context_client
                .map(|c| c.client_id.clone())
                .unwrap_or_default(),
            redirect_uri: String::new(),
            action: LOGGING_OUT.to_owned(),
            client_notes: Vec::new(),
            active_code: None,
            execution: None,
            attempted_username: None,
            client_data: String::new(),
        };
        let mut response = crate::stack::debug_boxed(|| {
            crate::saml::idp_logout::finish_browser_logout(
                request,
                realm,
                us,
                &notes,
                context_client,
                &tab,
            )
        })
        .await?;
        crate::stack::debug_boxed(|| session::end_browser_session(us)).await?;
        remove_root(realm, &logout.root_id);
        prepend_cookies(&mut response, cookies);
        return Ok(response);
    }
    let frontchannel = crate::stack::debug_boxed(|| frontchannel_logout_handler(realm, us)).await?;
    cookies.expire(identity::IDENTITY);
    cookies.expire(identity::SESSION);
    cookies.expire(REMEMBER_ME);
    event
        .event("LOGOUT")
        .client(logout.client.map(|c| c.client_id.as_str()))
        .detail(REDIRECT_URI, logout.redirect.as_deref())
        .user(Some(&us.user_id))
        .session(Some(&us.id));
    event.success();
    crate::stack::debug_boxed(|| session::end_browser_session(us)).await?;
    // `removeRootAuthenticationSession`.
    remove_root(realm, &logout.root_id);
    if let Some(handler) = frontchannel {
        // `FrontChannelLogoutHandler.renderLogoutPage` with `LogoutUtil.getRedirectUriWithAttachedState`.
        let redirect = logout.redirect.as_deref().map(|r| match &logout.state {
            Some(state) => with_query_param(r, "state", state),
            None => r.to_owned(),
        });
        let frame_src = handler.allowed_frame_src();
        let page = PageOf {
            client: logout.client,
            tab_id: Some(&logout.tab_id),
            ui_locales: logout.ui_locales.as_deref(),
            page: Page::FrontChannelLogout,
            message_type: MessageType::Error,
            status: None,
            message: "",
            parameters: &[],
            skip_link: false,
            frontchannel: Some(FrontChannelLogoutView {
                clients: handler.clients,
                logout_redirect_uri: redirect,
            }),
            page_redirect_uri: None,
            logout_confirm: None,
            user_locale: logout.user_locale.clone(),
        };
        let mut r = crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await;
        for (name, value) in &mut r.headers {
            if *name == "Content-Security-Policy" {
                *value = add_frame_src(value, &frame_src);
            }
        }
        return Ok(r);
    }
    Ok(crate::stack::debug_boxed(|| after_logout(request, realm, cookies, logout)).await)
}

/// `AuthenticationManager.CLIENT_LOGOUT_STATE`: the logout session's note prefix for a client's logout state.
const CLIENT_LOGOUT_STATE: &str = "logout.state.";

/// `getClientLogoutAction`: the state the logout session's tab holds for a client.
fn client_logout_state(
    realm: &Realm,
    logout: &LogoutSession<'_>,
    client_uuid: &str,
) -> Option<String> {
    let root = auth_session::root(realm, &logout.root_id)?;
    let tab = root.tabs.iter().find(|t| t.tab_id == logout.tab_id)?;
    tab.note(&format!("{CLIENT_LOGOUT_STATE}{client_uuid}"))
        .map(str::to_owned)
}

/// `setClientLogoutAction`: the logout session is saved first when it was not yet (it lives on in the authentication
/// session cache while the browser visits a client).
fn set_client_logout_state(
    realm: &Realm,
    logout: &LogoutSession<'_>,
    client_uuid: &str,
    state: &str,
) {
    let saved = auth_session::root(realm, &logout.root_id)
        .is_some_and(|r| r.tabs.iter().any(|t| t.tab_id == logout.tab_id));
    if !saved {
        keep_logout_session(realm, None, logout, None);
    }
    let Some(mut root) = auth_session::root(realm, &logout.root_id) else {
        return;
    };
    let Some(mut tab) = root
        .tabs
        .iter()
        .find(|t| t.tab_id == logout.tab_id)
        .cloned()
    else {
        return;
    };
    tab.set_note(&format!("{CLIENT_LOGOUT_STATE}{client_uuid}"), state);
    save_tab(&mut root, tab);
}

/// The SAML clients' half of `AuthenticationManager.browserLogoutAllClients`' front channel loop
/// (`frontchannelLogoutClientSession` with `SamlProtocol.frontchannelLogout`): for each client session of a SAML client
/// with front-channel logout whose logout state in the logout session is not `LOGGING_OUT`/`LOGGED_OUT`, the state
/// becomes `LOGGING_OUT` and the client's `LogoutRequest` redirect, when there is one, is the answer (the state then
/// `LOGGED_OUT`, the user session `LOGGING_OUT`): the client's `LogoutResponse` resumes the logout
/// ([`resume_browser_logout`]), where the clients done are skipped.
async fn saml_frontchannel_logout(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
    logout: &LogoutSession<'_>,
) -> Result<Option<Response>, String> {
    for cs in crate::stack::debug_boxed(|| session::client_sessions(&us.id, us.offline)).await? {
        let Some(client) = realm.any_client_by_id(&cs.client_id) else {
            continue;
        };
        let frontchannel = client
            .columns
            .get("frontchannel_logout")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if client.protocol.as_deref() != Some("saml") || !frontchannel {
            continue;
        }
        // The client session's own action outlives the logout session.
        if matches!(cs.action.as_deref(), Some("LOGGED_OUT" | "LOGGING_OUT")) {
            continue;
        }
        if matches!(
            client_logout_state(realm, logout, &client.id).as_deref(),
            Some("LOGGED_OUT" | "LOGGING_OUT")
        ) {
            continue;
        }
        set_client_logout_state(realm, logout, &client.id, LOGGING_OUT);
        let mut tab = auth_session::root(realm, &logout.root_id)
            .and_then(|r| r.tabs.iter().find(|t| t.tab_id == logout.tab_id).cloned())
            .ok_or("the logout session's tab is gone")?;
        if crate::saml::idp_logout::logout_notes(us).is_some() {
            // A logout the SAML endpoint started: its forms provider predates the logout session and names no tab.
            tab.tab_id.clear();
        }
        if let Some(response) = crate::stack::debug_boxed(|| {
            crate::saml::logout::frontchannel_logout(request, realm, client, &us.id, &cs, &tab)
        })
        .await?
        {
            set_client_logout_state(realm, logout, &client.id, "LOGGED_OUT");
            crate::stack::debug_boxed(|| session::set_logging_out(us)).await?;
            return Ok(Some(response));
        }
    }
    Ok(None)
}

/// `LogoutUtil.sendResponseAfterLogoutFinished`: the 302 to the redirect URI with `state`, else the info page "You
/// are logged out".
async fn after_logout(
    request: &Request,
    realm: &Realm,
    cookies: Cookies<'_>,
    logout: &LogoutSession<'_>,
) -> Response {
    let location = logout.redirect.as_deref().map(|r| match &logout.state {
        Some(state) => with_query_param(r, "state", state),
        None => r.to_owned(),
    });
    // `OIDCAdvancedConfigWrapper.isLogoutConfirmationEnabled`: the info page links to the redirect instead.
    let confirmation_enabled = logout.client.is_some_and(|c| {
        c.attribute("logout.confirmation.enabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    });
    let mut page_redirect_uri = None;
    if let Some(location) = location {
        if confirmation_enabled {
            page_redirect_uri = Some(location);
        } else {
            let mut headers = super::super::browser::Headers::default();
            headers.push("Cache-Control", "no-cache");
            // The answer to a form POST carries the HTML security headers.
            let mut r = headers.redirect(realm, &location, request.method == "POST");
            prepend_cookies(&mut r, cookies);
            return r;
        }
    }
    let skip_link = logout.client.is_some_and(|c| is_system_client(realm, c));
    let page = PageOf {
        client: logout.client,
        tab_id: Some(&logout.tab_id),
        ui_locales: logout.ui_locales.as_deref(),
        page: Page::Info,
        message_type: MessageType::Success,
        status: None,
        message: "successLogout",
        parameters: &[],
        skip_link,
        frontchannel: None,
        page_redirect_uri,
        logout_confirm: None,
        user_locale: logout.user_locale.clone(),
    };
    crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await
}

/// The logout session's root id: the joined root's, else the user session's id.
fn tab_root_id(root: Option<&auth_session::RootSession>, session_id: &str) -> String {
    root.map_or_else(|| session_id.to_owned(), |r| r.id.clone())
}

/// `GET /realms/{realm}/broker/{alias}/endpoint/logout_response` (`OIDCIdentityProvider.OIDCEndpoint
/// .logoutResponse`): the brokering provider's logout came back. The `state` names a user session in `LOGGING_OUT`,
/// whose logout `finishBrowserLogout` completes with the logout session of the browser's `AUTH_SESSION_ID` root (else
/// the root of the user session's id), as `createOrJoinLogoutSession` joins it.
pub async fn logout_response(request: &Request, realm: &Realm) -> Response {
    let mut event = EventBuilder::new(realm, request);
    let answer =
        crate::stack::debug_boxed(|| logout_response_inner(request, realm, &mut event)).await;
    crate::stack::debug_boxed(|| event.flush()).await;
    match answer {
        Ok(mut r) => {
            // The pages and redirects carry `LogoutEndpoint`'s `@NoCache`; this resource method has none. A SAML
            // client's `LogoutResponse` redirect keeps its binding's `no-cache, no-store` (oracle).
            r.headers
                .retain(|(k, v)| !(k.eq_ignore_ascii_case("Cache-Control") && v == "no-cache"));
            r
        }
        Err(e) => {
            super::super::log_uncaught(&e);
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    }
}

async fn logout_response_inner(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    const BROKER: &str = "org.keycloak.broker.oidc.OIDCIdentityProvider";
    let params = super::super::login_actions::query(request);
    let mut cookies = Cookies::new(request, realm);
    let refuse = |event: &mut EventBuilder, log: &str| {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: BROKER,
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: log,
        });
        event.event("LOGOUT");
        event.error("user_session_not_found");
    };
    let Some(state) = params.first("state") else {
        refuse(event, "no state parameter returned");
        return Ok(crate::stack::debug_boxed(|| {
            error_page(
                request,
                realm,
                cookies,
                None,
                "identityProviderUnexpectedErrorMessage",
                &[],
            )
        })
        .await);
    };
    let Some(us) = crate::stack::debug_boxed(|| session::load(state, false, "")).await? else {
        refuse(event, "no valid user session");
        return Ok(crate::stack::debug_boxed(|| {
            error_page(
                request,
                realm,
                cookies,
                None,
                "identityProviderUnexpectedErrorMessage",
                &[],
            )
        })
        .await);
    };
    if !us.logging_out {
        refuse(event, "usersession in different state");
        return Ok(crate::stack::debug_boxed(|| {
            error_page(
                request,
                realm,
                cookies,
                None,
                "sessionNotActiveMessage",
                &[],
            )
        })
        .await);
    }
    crate::stack::debug_boxed(|| {
        resume_browser_logout(request, realm, cookies, event, &us, system_client(realm))
    })
    .await
}

/// `AuthenticationManager.finishBrowserLogout` as `SAMLEndpoint.handleLogoutResponse` calls it for a user session
/// `LOGGING_OUT` at a SAML provider: the logout session joined as [`resume_browser_logout`] does, its own event builder.
pub(crate) async fn finish_saml_brokered_logout(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    let cookies = Cookies::new(request, realm);
    let answer = crate::stack::debug_boxed(|| {
        resume_browser_logout(
            request,
            realm,
            cookies,
            &mut event,
            us,
            system_client(realm),
        )
    })
    .await;
    crate::stack::debug_boxed(|| event.flush()).await;
    answer
}

/// `AuthenticationManager.browserLogout` of a user session already `LOGGING_OUT`, as a client's answer resumes it
/// (`logout_response` of a brokering provider, a SAML client's `LogoutResponse`, `SamlService.handleSamlResponse`):
/// `createOrJoinLogoutSession(..., browserCookie = true, initiateLogout = false)` (the cookie's root, else the user
/// session's, whose cookie is then set; its `LOGGING_OUT` tab, else a new tab for `new_tab_client`), then
/// `finishBrowserLogout`.
pub(crate) async fn resume_browser_logout(
    request: &Request,
    realm: &Realm,
    cookies: Cookies<'_>,
    event: &mut EventBuilder,
    us: &StoredSession,
    new_tab_client: Option<&Client>,
) -> Result<Response, String> {
    crate::stack::debug_boxed(|| {
        join_and_finish(request, realm, cookies, event, us, new_tab_client)
    })
    .await
}

/// `AuthenticationManager.browserLogout` as `SamlService.logoutRequest` calls it for the identity cookie's session
/// : the session `LOGGING_OUT`, the logout session created or joined as [`resume_browser_logout`]
/// does (a new tab of the requesting client), the requesting client left out (`clientSession.setAction(LOGGED_OUT)`,
/// here its logout state), then the brokering provider's `keycloakInitiatedBrowserLogout`: its redirect or
/// `LogoutRequest` answers with the logout session kept, and the provider's answer resumes the logout
/// ([`resume_browser_logout`], [`finish_saml_brokered_logout`]). Otherwise `finishBrowserLogout`, which ends in
/// `SamlProtocol.finishBrowserLogout` for the session's SAML logout notes
/// ([`crate::saml::idp_logout::finish_browser_logout`]). `None` (not ported) for a session brokered by a provider
/// that is neither OIDC nor SAML.
pub(crate) async fn saml_browser_logout(
    request: &Request,
    realm: &Realm,
    cookies: Cookies<'_>,
    us: &StoredSession,
    client: &Client,
) -> Result<Option<Response>, String> {
    crate::stack::debug_boxed(|| session::set_logging_out(us)).await?;
    let mut event = EventBuilder::new(realm, request);
    let answer = crate::stack::debug_boxed(|| {
        saml_browser_logout_inner(request, realm, cookies, &mut event, us, client)
    })
    .await;
    crate::stack::debug_boxed(|| event.flush()).await;
    if matches!(answer, Ok(None)) {
        crate::stack::debug_boxed(|| session::set_state(us, "LOGGED_IN")).await?;
    }
    answer
}

async fn saml_browser_logout_inner(
    request: &Request,
    realm: &Realm,
    mut cookies: Cookies<'_>,
    event: &mut EventBuilder,
    us: &StoredSession,
    client: &Client,
) -> Result<Option<Response>, String> {
    let logout = crate::stack::debug_boxed(|| {
        join_logout_session(request, realm, &mut cookies, event, us, Some(client))
    })
    .await?;
    set_client_logout_state(realm, &logout, &client.id, "LOGGED_OUT");
    let initiating_idp = auth_session::root(realm, &logout.root_id)
        .and_then(|r| r.tabs.into_iter().find(|t| t.tab_id == logout.tab_id))
        .and_then(|t| t.note(LOGOUT_INITIATING_IDP).map(str::to_owned));
    match super::super::broker::browser_logout(request, realm, us, initiating_idp.as_deref()) {
        BrowserLogout::NotPorted => Ok(None),
        BrowserLogout::Failed(e) => Err(e),
        BrowserLogout::Redirect(location) => {
            // The logout session stays saved (with the requester's `LOGGED_OUT`) for `logout_response`.
            let headers = super::super::browser::Headers::default();
            let mut r = headers.redirect(realm, &location, request);
            prepend_cookies(&mut r, cookies);
            Ok(Some(r))
        }
        BrowserLogout::Saml(pending) => {
            let tab = auth_session::root(realm, &logout.root_id)
                .and_then(|r| r.tabs.into_iter().find(|t| t.tab_id == logout.tab_id))
                .ok_or("the logout session's tab is gone")?;
            let mut r = crate::stack::debug_boxed(|| pending.answer(request, realm, &tab)).await?;
            // `SamlService` has no `@NoCache`: the redirect binding's own `no-cache, no-store` stays.
            if r.status == 302 {
                for (k, v) in &mut r.headers {
                    if k.eq_ignore_ascii_case("Cache-Control") && v == "no-cache" {
                        *v = "no-cache, no-store".to_owned();
                    }
                }
            }
            prepend_cookies(&mut r, cookies);
            Ok(Some(r))
        }
        BrowserLogout::Finish => {
            let context_client = Some(client);
            crate::stack::debug_boxed(|| {
                finish_browser_logout(request, realm, cookies, event, us, &logout, context_client)
            })
            .await
            .map(Some)
        }
    }
}

/// `createOrJoinLogoutSession(..., browserCookie = true, initiateLogout = false)` and `finishBrowserLogout`.
async fn join_and_finish(
    request: &Request,
    realm: &Realm,
    mut cookies: Cookies<'_>,
    event: &mut EventBuilder,
    us: &StoredSession,
    new_tab_client: Option<&Client>,
) -> Result<Response, String> {
    let logout = crate::stack::debug_boxed(|| {
        join_logout_session(request, realm, &mut cookies, event, us, new_tab_client)
    })
    .await?;
    // `session.getContext().getClient()`: the client of the request that resumed or started the logout (a joined
    // logout session keeps its own client).
    let context_client = new_tab_client.or(logout.client);
    crate::stack::debug_boxed(|| {
        finish_browser_logout(request, realm, cookies, event, us, &logout, context_client)
    })
    .await
}

/// `createOrJoinLogoutSession(..., browserCookie = true, initiateLogout = false)`: the cookie's root, else the user
/// session's (whose cookie is then set); its `LOGGING_OUT` tab, else a new tab for `new_tab_client`.
async fn join_logout_session<'r>(
    request: &Request,
    realm: &'r Realm,
    cookies: &mut Cookies<'_>,
    event: &mut EventBuilder,
    us: &StoredSession,
    new_tab_client: Option<&'r Client>,
) -> Result<LogoutSession<'r>, String> {
    us.set_context();
    let cookie_root =
        crate::stack::debug_boxed(|| super::super::authorize::current_root(request, realm)).await?;
    let root = match &cookie_root {
        Some(root) => Some(root.clone()),
        None => {
            let value =
                crate::stack::debug_boxed(|| auth_session::signed_cookie_value(realm, &us.id))
                    .await?;
            cookies.set("AUTH_SESSION_ID", &value);
            auth_session::root(realm, &us.id)
        }
    };
    let joined = root
        .as_ref()
        .and_then(|r| r.tabs.iter().find(|t| t.action == LOGGING_OUT));
    let logout = match joined {
        Some(tab) => {
            let client = realm.any_client_by_id(&tab.client_uuid);
            LogoutSession {
                root_id: tab_root_id(root.as_ref(), &us.id),
                tab_id: tab.tab_id.clone(),
                client,
                redirect: tab.note(LOGOUT_REDIRECT_URI).map(str::to_owned),
                state: tab.note(LOGOUT_STATE_PARAM).map(str::to_owned),
                ui_locales: tab.note(CLIENT_REQUEST_LOCALE).map(str::to_owned),
                user_locale: None,
            }
        }
        None => LogoutSession {
            root_id: tab_root_id(root.as_ref(), &us.id),
            tab_id: auth_session::new_tab_id(),
            client: new_tab_client,
            redirect: None,
            state: None,
            ui_locales: None,
            user_locale: None,
        },
    };
    crate::logging::mdc_request_put("authenticationSessionId", Some(&logout.root_id));
    crate::logging::mdc_request_put("authenticationTabId", Some(&logout.tab_id));
    event.auth_session(&logout.root_id, &logout.tab_id);
    if let Some(c) = logout.client {
        crate::logging::mdc_request_put("clientId", Some(&c.client_id));
    }
    trace_logout_session(&logout.root_id, &logout.tab_id, logout.client);
    Ok(logout)
}

/// `createOrJoinLogoutSession`'s `setAuthenticationSession(logoutAuthSession)` and `setClient(client)`
/// (`AuthenticationManager.java:430-431`) on the request trace: the logout session's ids and its client.
fn trace_logout_session(root_id: &str, tab_id: &str, client: Option<&Client>) {
    use crate::tracing_provider::{attributes, trace_attribute};
    trace_attribute(attributes::AUTH_SESSION_ID, root_id);
    trace_attribute(attributes::AUTH_TAB_ID, tab_id);
    if let Some(c) = client {
        trace_attribute(attributes::CLIENT_ID, &c.client_id);
    }
}

/// A page of `FreeMarkerLoginFormsProvider` as this endpoint creates it: `createInfoPage` after the logout (a
/// detached authentication session, so in a realm with internationalization the language links go through
/// `detached-info`) or `ErrorPage.error`; with the logout session's tab once it exists, which the page's restart
/// link carries.
struct PageOf<'a> {
    client: Option<&'a Client>,
    tab_id: Option<&'a str>,
    ui_locales: Option<&'a str>,
    page: Page,
    message_type: MessageType,
    status: Option<u16>,
    message: &'a str,
    parameters: &'a [&'a str],
    skip_link: bool,
    /// The front-channel logout page's clients and redirect; the page has no message.
    frontchannel: Option<FrontChannelLogoutView>,
    /// The info page's `pageRedirectUri` (a client with `logout.confirmation.enabled`).
    page_redirect_uri: Option<String>,
    /// The confirmation page's `LogoutConfirmBean` (code, skip link); the page has no message.
    logout_confirm: Option<(String, bool)>,
    /// `LoginFormsProvider.setUser`: the user's `locale` attribute, which picks the page's language before
    /// `ui_locales`.
    user_locale: Option<String>,
}

async fn render(
    request: &Request,
    realm: &Realm,
    mut cookies: Cookies<'_>,
    page: &PageOf<'_>,
) -> Response {
    let mut forms = LoginForms::new(RealmView::of(realm));
    if let Some(Ok(texts)) = Some(
        crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id)).await,
    ) {
        forms.realm.localization_texts = texts;
    }
    forms.client = page.client.map(|c| {
        ClientView::of(c).with_auth_base(&crate::hostname::frontend(request, Some(realm)))
    });
    forms.tab_id = page.tab_id.map(str::to_owned);
    if page.frontchannel.is_none() && page.logout_confirm.is_none() {
        let mut message = FormMessage::new(page.message);
        message.parameters = page.parameters.iter().map(|p| (*p).to_owned()).collect();
        forms.messages = vec![message];
    }
    forms.frontchannel_logout = page.frontchannel.clone();
    forms.logout_confirm = page.logout_confirm.clone();
    if let Some(uri) = &page.page_redirect_uri {
        forms.attributes.push((
            "pageRedirectUri".to_owned(),
            AttributeValue::Str(uri.clone()),
        ));
    }
    forms.message_type = page.message_type;
    forms.status = page.status;
    if page.skip_link {
        forms
            .attributes
            .push(("skipLink".to_owned(), AttributeValue::Bool(true)));
    }
    forms.locale_inputs = LocaleInputs {
        // The logout session's `locale_user_requested` (`kc_locale` on the confirmation page).
        user_requested: page
            .tab_id
            .and_then(crate::theme::messages::locale::requested),
        user_attribute: page.user_locale.clone(),
        client_requested: page.ui_locales.map(str::to_owned),
        cookie: identity::request_cookie(request, super::super::cookies::LOCALE),
        accept_language: request.header("Accept-Language").map(str::to_owned),
        ..LocaleInputs::default()
    };
    forms.request_path = Some(request.path().to_owned());
    // `createErrorPage` answers a JSON request (`MediaTypeMatcher.isJsonRequest`) with the first message, before
    // `createResponse` (no detached state cookie).
    let json = if page.page == Page::Error && crate::theme::resources::is_json_request(request) {
        crate::theme::resources::json_error_of(&forms)
    } else {
        None
    };
    if let Some(body) = json {
        let mut r = super::super::browser::Headers::default().json(
            request,
            realm,
            page.status.unwrap_or(200),
            body,
        );
        no_cache(&mut r);
        prepend_cookies(&mut r, cookies);
        return r;
    }
    // `isDetachedAuthenticationSession`: the info and error pages only; the front-channel logout page keeps the
    // logout session's links.
    if forms.realm.internationalization_enabled && matches!(page.page, Page::Info | Page::Error) {
        let parameters: Vec<String> = page.parameters.iter().map(|p| (*p).to_owned()).collect();
        match detached_info::generate_and_set_cookie(
            request,
            realm,
            &mut cookies,
            page.message,
            page.message_type,
            page.status,
            page.client.map(|c| c.id.as_str()),
            &parameters,
        ) {
            Ok(state) => forms.detached_state = Some(state),
            Err(e) => {
                super::super::log_uncaught(&e);
                return crate::theme::resources::server_error(realm, "unknown_error");
            }
        }
    }
    let locale = forms.locale();
    let mut r = match forms.render(page.page) {
        Ok(html) => crate::theme::resources::html_page(
            realm,
            page.status.unwrap_or(200),
            &locale.to_language_tag(),
            html,
        ),
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProvider",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!(
                    "Failed to process template: org.keycloak.theme.FreeMarkerException: Failed to process template {}\n{}: {}",
                    page.page.template(),
                    e.class,
                    e.message
                ),
            });
            return crate::theme::resources::server_error(realm, page.message);
        }
    };
    no_cache(&mut r);
    prepend_cookies(&mut r, cookies);
    r
}

/// `@NoCache`: `Cache-Control: no-cache` among the sorted headers after the length.
fn no_cache(r: &mut Response) {
    let at = r
        .headers
        .iter()
        .position(|(k, _)| *k == "content-length")
        .map_or(0, |i| i + 1);
    r.headers
        .insert(at, ("Cache-Control", "no-cache".to_owned()));
}

/// `ErrorPage.error(session, null, BAD_REQUEST, message, parameters)` before the logout session exists, with the
/// cookies this request set so far.
async fn error_page(
    request: &Request,
    realm: &Realm,
    cookies: Cookies<'_>,
    client: Option<&Client>,
    message: &str,
    parameters: &[&str],
) -> Response {
    let page = PageOf {
        client,
        tab_id: None,
        ui_locales: None,
        page: Page::Error,
        message_type: MessageType::Error,
        status: Some(400),
        message,
        parameters,
        skip_link: false,
        frontchannel: None,
        page_redirect_uri: None,
        logout_confirm: None,
        user_locale: None,
    };
    crate::stack::debug_boxed(|| render(request, realm, cookies, &page)).await
}

/// The `Set-Cookie` headers first, as `HttpResponse.setCookieIfAbsent` puts them before the answer's own headers.
fn prepend_cookies(r: &mut Response, cookies: Cookies<'_>) {
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        r.headers.insert(i, ("Set-Cookie", c));
    }
}

/// `SystemClientUtil.getSystemClient` without the creation: the enabled `account` client, else the realm's `_system`
/// client.
fn system_client(realm: &Realm) -> Option<&Client> {
    realm
        .client_by_client_id("account")
        .filter(|c| c.enabled)
        .or_else(|| realm.client_by_client_id("_system"))
}

/// `SystemClientUtil.checkSkipLink`: the logout session's client is the system client.
fn is_system_client(realm: &Realm, client: &Client) -> bool {
    system_client(realm).is_some_and(|s| s.id == client.id)
}

/// `RedirectUtils.verifyRedirectUri(session, client.getRootUrl(), uri, postLogoutRedirectUris, true)` with
/// `OIDCAdvancedConfigWrapper.getPostLogoutRedirectUris`: the `post.logout.redirect.uris` attribute split at `##`;
/// absent or empty, the client's redirect URIs; `-` first, none; with `+`, the others plus the redirect URIs.
fn verify_post_logout_redirect(
    request: &Request,
    realm: &Realm,
    client: &Client,
    uri: &str,
) -> Option<String> {
    let configured: Vec<String> = client
        .attribute("post.logout.redirect.uris")
        .filter(|v| !v.is_empty())
        .map(|v| v.split("##").map(str::to_owned).collect())
        .unwrap_or_default();
    let valid: Vec<String> = if configured.is_empty() {
        client.redirect_uris.clone()
    } else if configured[0] == "-" {
        Vec::new()
    } else if configured.iter().any(|u| u == "+") {
        let mut all: Vec<String> = configured.into_iter().filter(|u| u != "+").collect();
        for r in &client.redirect_uris {
            if !all.contains(r) {
                all.push(r.clone());
            }
        }
        all
    } else {
        configured
    };
    let mut with_valid = client.clone();
    with_valid.redirect_uris = valid;
    // `LogoutEndpoint` asks for the OpenID Connect check whatever the client's protocol: it adds `state` itself.
    with_valid.protocol = None;
    crate::admin::redirect_uri::verify(request, realm, &with_valid, uri)
}

/// `AuthenticationManager.frontchannelLogoutClientSession`'s `triggerOnEvent(new LogoutRequestContext())`: run for the
/// first client session whose client has front-channel logout enabled (whatever its URL); a refusal is an
/// `ErrorResponseException` after the `LOGOUT` error event, and the logout stops there.
async fn frontchannel_policy(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    us: &StoredSession,
    logout_client: Option<&Client>,
) -> Result<Option<Response>, String> {
    use crate::realm::client_policies::{ClientFacts, Event, Refusal, Trigger};
    for cs in crate::stack::debug_boxed(|| session::client_sessions(&us.id, us.offline)).await? {
        let Some(client) = realm.any_client_by_id(&cs.client_id) else {
            continue;
        };
        let frontchannel = client
            .columns
            .get("frontchannel_logout")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if !frontchannel {
            continue;
        }
        let facts = logout_client.map(|c| ClientFacts::of(realm, c));
        let mut trigger = Trigger::new(Event::LogoutRequest);
        trigger.client = facts.as_ref();
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => return Ok(None),
            Err(Refusal::Runtime(m)) => return Err(m),
            Err(Refusal::Policy {
                error: code,
                detail,
            }) => {
                event
                    .event("LOGOUT")
                    .client(None)
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&code))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&code);
                let status = super::super::mtls::policy_status(&code, &detail);
                return Ok(Some(super::super::reply::json_error(
                    request,
                    realm,
                    status,
                    &code,
                    &detail,
                    super::super::CorsMode::None,
                    &[],
                )));
            }
        }
    }
    Ok(None)
}

/// `FrontChannelLogoutHandler` as `browserLogoutAllClients` leaves it: `None` when no client session's client logs out
/// through the front channel with a URL (`OIDCAdvancedConfigWrapper.isFrontChannelLogoutEnabled`), otherwise the
/// handler created by the first such client session (its user session id as `sid`, its `iss` note as issuer) with
/// one `ClientInfo` per such client, in the order of the client sessions.
async fn frontchannel_logout_handler(
    realm: &Realm,
    us: &StoredSession,
) -> Result<Option<FrontChannelLogoutHandler>, String> {
    let mut handler: Option<FrontChannelLogoutHandler> = None;
    for cs in crate::stack::debug_boxed(|| session::client_sessions(&us.id, us.offline)).await? {
        let Some(client) = realm.any_client_by_id(&cs.client_id) else {
            continue;
        };
        // Only `OIDCLoginProtocol.frontchannelLogout` is ported; other protocols' front-channel logout is not.
        if client
            .protocol
            .as_deref()
            .is_some_and(|p| p != "openid-connect")
        {
            continue;
        }
        let frontchannel = client
            .columns
            .get("frontchannel_logout")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let url = client
            .attribute("frontchannel.logout.url")
            .filter(|u| !u.trim().is_empty());
        let (true, Some(url)) = (frontchannel, url) else {
            continue;
        };
        // `FrontChannelLogoutHandler.currentOrCreate`.
        let h = handler.get_or_insert_with(|| FrontChannelLogoutHandler {
            sid: us.id.clone(),
            issuer: cs.note("iss").map(str::to_owned),
            clients: Vec::new(),
        });
        // `createFrontChannelLogoutUrl`: `sid` and `iss` unless `frontchannel.logout.session.required` is `false`
        // (`Boolean.parseBoolean`; absent means required).
        let session_required = client
            .attribute("frontchannel.logout.session.required")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
        let url = if !session_required {
            url.to_owned()
        } else if let Some(iss) = &h.issuer {
            with_query_param(&with_query_param(url, "sid", &h.sid), "iss", iss)
        } else {
            // `UriBuilder.queryParam` refuses a null value; `frontchannelLogoutClientSession` logs it and goes on.
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.services",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: "KC-SERVICES0051: Failed to logout client, continuing: java.lang.IllegalArgumentException: Value is null",
            });
            continue;
        };
        // `ClientInfo.getName`: the name, else the client id.
        let name = client
            .columns
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&client.client_id)
            .to_owned();
        h.clients.push((name, url));
    }
    Ok(handler)
}

/// What `FrontChannelLogoutHandler` holds for the page: `(name, frontChannelLogoutUrl)` per client.
struct FrontChannelLogoutHandler {
    sid: String,
    issuer: Option<String>,
    clients: Vec<(String, String)>,
}

impl FrontChannelLogoutHandler {
    /// `configureCSP`: each URL's authority followed by a space.
    fn allowed_frame_src(&self) -> String {
        self.clients
            .iter()
            .map(|(_, url)| format!("{} ", uri_authority(url)))
            .collect()
    }
}

/// `URI.getAuthority()` of an absolute URL: what lies between `//` and the path, query or fragment.
fn uri_authority(url: &str) -> &str {
    let after = url.split_once("//").map_or("", |(_, a)| a);
    after.split(['/', '?', '#']).next().unwrap_or("")
}

/// `RootAuthenticationSessionModel` removal: every tab, and with the last one the root.
fn remove_root(realm: &Realm, root_id: &str) {
    match auth_session::root(realm, root_id) {
        Some(root) if !root.tabs.is_empty() => {
            for tab in &root.tabs {
                auth_session::remove_tab(root_id, &tab.tab_id);
            }
        }
        Some(_) => auth_session::remove_tab(root_id, ""),
        None => {}
    }
}

/// `UriBuilder.fromUri(uri).queryParam(name, value).build()`.
pub(crate) fn with_query_param(uri: &str, name: &str, value: &str) -> String {
    let (base, fragment) = match uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (uri, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut out = format!("{base}{sep}{name}={}", encode_query_param(value));
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// `Encode.encodeQueryParamAsIs` of RESTEasy's `UriBuilder`: letters, digits, `-._~*` kept, a space as `+`, a `%`
/// that starts an escape (two hex digits) kept (`encodeNonCodes`), every other byte of the UTF-8 form escaped.
/// (A `{…}` in the value is a URI template there, which `build()` refuses with a 500: [`is_uri_template`].)
fn encode_query_param(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::new();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            b'%' if bytes.len() > i + 2
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                out.push('%')
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The oracle: `{x}` and `{x}{y}` answer 500; `a{b`, `a}b` and `{}` are encoded into the 302.
    #[test]
    fn uri_templates_in_state() {
        for t in ["{x}", "{x}{y}", "a{ b.c-d }z", "{x:[0-9]+}"] {
            assert!(is_uri_template(t), "{t}");
        }
        for t in ["a{b", "a}b", "{}", "{-x}", "{x:}", "{\u{e9}}"] {
            assert!(!is_uri_template(t), "{t}");
        }
    }

    /// What the oracle's 302 carried for `state=a*b~c%zz%41!$'(),;:@[]=+"<|^\``.
    #[test]
    fn state_is_encoded_as_the_oracle_does() {
        assert_eq!(
            with_query_param("http://h/after", "state", "a*b~c%zz%41!$'(),;:@[]=+\"<|^`"),
            "http://h/after?state=a*b~c%25zz%41%21%24%27%28%29%2C%3B%3A%40%5B%5D%3D%2B%22%3C%7C%5E%60"
        );
        assert_eq!(
            with_query_param("http://h/after", "state", "s 1&x/y?\u{e9}"),
            "http://h/after?state=s+1%26x%2Fy%3F%C3%A9"
        );
    }
}
