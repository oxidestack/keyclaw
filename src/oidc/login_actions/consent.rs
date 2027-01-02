//! Consent (`OAUTH_GRANT`): `AuthenticationManager.nextRequiredAction` / `actionRequired`'s consent part, the consent
//! screen (`createOAuthGrant`, `login-oauth-grant.ftl`) that a `GET` of `login-actions/required-action?execution=
//! OAUTH_GRANT` renders, and `POST login-actions/consent` (`LoginActionsService.processConsent`), which stores the
//! grant (`UserConsentManager`) and ends the login, or answers the client `access_denied`.
//!
//! The tab's authenticated user and completed executions live in the required-action phase's tab state
//! ([`required_actions::TabState`]), the tab's action is `REQUIRED_ACTIONS` and its execution `OAUTH_GRANT`, as
//! `redirectToRequiredActions` leaves them.

use serde_json::{Value, json};

use super::required_actions::{self, Phase, REQUIRED_ACTIONS};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, Authenticated, HeaderSet, Headers, NO_BACK_BUTTON};
use crate::oidc::cookies::{self, Cookies};
use crate::oidc::event::EventBuilder;
use crate::oidc::tokens::{self, Scope};
use crate::oidc::{Params, form};
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::theme::login_forms::{LoginForms, OAuthGrantView, Page, RealmView};
use crate::users::User;

/// `AuthenticatedClientSessionModel.Action.OAUTH_GRANT`.
pub const OAUTH_GRANT: &str = "OAUTH_GRANT";
/// The tab-state note with the browser flow's completed executions (the required-action phase's name for it).
const COMPLETED_EXECUTIONS: &str = "completed.executions";

/// `Details.CONSENT` values.
const NO_CONSENT_REQUIRED: &str = "no_consent_required";
const PERSISTED_CONSENT: &str = "persistent_consent";
const CONSENT_GRANTED: &str = "consent_granted";

/// The ids of `authSession.getClientScopes()` as the authorization request resolved them (a tab state note).
pub const CLIENT_SCOPES_NOTE: &str = "kc.client.scopes";

/// A client scope the session requests, as the consent screen needs it.
struct Requested {
    id: String,
    display: bool,
    text: String,
    gui_order: Option<String>,
    /// `AuthorizationDetails.getDynamicScopeParam`: a dynamic scope's matched parameter. An entry with one
    /// (`isDynamicScopeWithParam`) is shown on the consent screen even when granted, as `text: <b>parameter</b>`.
    parameter: Option<String>,
}

/// `isDisplayOnConsentScreen`, `getConsentScreenText` and `getGuiOrder` of one requested scope: a client scope's
/// default to shown and its name, the client's to hidden and its name, then its client id.
fn requested_of(scope: Scope<'_>, parameter: Option<String>) -> (String, Requested) {
    let blank = |v: Option<&String>| v.filter(|s| !s.trim().is_empty()).cloned();
    match scope {
        Scope::Scope(cs) | Scope::Dynamic(cs, _) => (
            cs.name.clone(),
            Requested {
                id: cs.id.clone(),
                display: cs
                    .attributes
                    .get("display.on.consent.screen")
                    .is_none_or(|v| v.eq_ignore_ascii_case("true")),
                text: blank(cs.attributes.get("consent.screen.text"))
                    .unwrap_or_else(|| cs.name.clone()),
                gui_order: cs.attributes.get("gui.order").cloned(),
                parameter,
            },
        ),
        Scope::Client(c) => (
            c.client_id.clone(),
            Requested {
                id: c.id.clone(),
                display: c.attribute_true("display.on.consent.screen"),
                text: c
                    .attribute("consent.screen.text")
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        c.columns
                            .get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| c.client_id.clone()),
                gui_order: c.attribute("gui.order").map(str::to_owned),
                parameter: None,
            },
        ),
    }
}

/// In name order (a `HashSet` upstream; its order is not contract).
fn by_name(mut out: Vec<(String, Requested)>) -> Vec<Requested> {
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.into_iter().map(|(_, r)| r).collect()
}

/// `authSession.getClientScopes()`: `setClientScopesInSession`'s `TokenManager.getRequestedClientScopes` of the `scope`
/// note, which resolves optional scopes by name whatever the `dynamic-scopes` feature (`dyn:5` is no scope there).
fn requested(realm: &Realm, client: &Client, tab: &AuthSession) -> Vec<Requested> {
    by_name(
        tokens::requested_client_scopes(realm, client, tab.note("scope"))
            .into_iter()
            .map(|s| requested_of(s, None))
            .collect(),
    )
}

/// `getClientScopeModelStream`, what the consent screen considers: [`requested`], or with dynamic scopes on the
/// parser's entries for the `scope` note plus the client (`getAuthorizationRequestsStreamFromScopesWithClient`), one
/// per entry, so `dyn:1 dyn:2` are two.
fn considered(realm: &Realm, client: &Client, tab: &AuthSession) -> Vec<Requested> {
    if !tokens::dynamic_scopes() {
        return requested(realm, client, tab);
    }
    let mut out: Vec<(String, Requested)> = tokens::parse_scopes(realm, client, tab.note("scope"))
        .into_iter()
        .map(|e| requested_of(Scope::Scope(e.scope), e.parameter))
        .collect();
    out.push(requested_of(Scope::Client(client), None));
    by_name(out)
}

/// A user's stored consent to a client (`UserConsentManager.getConsentByClient`): its id and granted scope ids.
async fn granted(user: &User, client: &Client) -> Result<Option<(String, Vec<String>)>, String> {
    if crate::lightweight::is_id(&user.id) {
        // A transient user's consents are in its user session's note.
        return Ok(
            crate::stack::debug_boxed(|| crate::lightweight::consents(&user.id))
                .await?
                .into_iter()
                .find(|c| c.client_id == client.id)
                .map(|c| (c.client_id, c.granted_client_scopes_ids)),
        );
    }
    let backend = store::backend();
    let (table, scope_table) = crate::users::consent_tables(&user.id);
    let rows = backend
        .select(
            table,
            &[("user_id", json!(user.id)), ("client_id", json!(client.id))],
        )
        .await?;
    let Some(row) = rows.iter().next() else {
        return Ok(None);
    };
    let id = row.str("id").to_owned();
    let scopes = backend
        .select(scope_table, &[("user_consent_id", json!(id))])
        .await?
        .iter()
        .map(|r| r.str("scope_id").to_owned())
        .collect();
    Ok(Some((id, scopes)))
}

/// `TokenManager.verifyConsentStillAvailable`: whether `user`'s stored grant to a consent-requiring `client` still
/// covers every scope of `scopes` (the client session context's `getClientScopesStream()`) shown on the consent screen.
pub async fn still_available(
    client: &Client,
    user: &User,
    scopes: &[Scope<'_>],
) -> Result<bool, String> {
    if !client.consent_required {
        return Ok(true);
    }
    let grant = crate::stack::debug_boxed(|| granted(user, client)).await?;
    Ok(scopes
        .iter()
        .map(|s| requested_of(*s, None).1)
        .filter(|r| r.display)
        .all(|r| grant.as_ref().is_some_and(|(_, g)| g.contains(&r.id))))
}

/// `TokenUtil.hasPrompt(prompt, value)`.
pub fn has_prompt(tab: &AuthSession, value: &str) -> bool {
    tab.note("prompt")
        .is_some_and(|p| p.split(' ').any(|v| v == value))
}

/// The scopes the consent screen asks for (`getClientScopesToApproveOnConsentScreen`) and the effective stored grant
/// (`getEffectiveGrantedConsent`: none for `prompt=consent`).
async fn to_approve(
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: &User,
) -> Result<(Vec<Requested>, bool), String> {
    // The device grant's verification flow always asks: "so we ignore existing persistent consent to display the
    // consent screen always" (`getEffectiveGrantedConsent`).
    let device = crate::oidc::device::is_verification_flow(tab);
    let grant = if device || has_prompt(tab, "consent") {
        None
    } else {
        crate::stack::debug_boxed(|| granted(user, client)).await?
    };
    // A dynamic scope with its parameter is asked for every time ("for now", upstream says).
    let mut scopes: Vec<Requested> = considered(realm, client, tab)
        .into_iter()
        .filter(|r| r.display)
        .filter(|r| r.parameter.is_some() || grant.as_ref().is_none_or(|(_, g)| !g.contains(&r.id)))
        .collect();
    // "force consent when running a verification flow of OAuth 2.0 Device Authorization Grant": the client itself.
    if scopes.is_empty() && device {
        scopes.push(requested_of(Scope::Client(client), None).1);
    }
    Ok((scopes, grant.is_some()))
}

/// The consent part of `nextRequiredAction`: whether the consent screen comes next; otherwise the event's `consent`
/// detail says why not.
pub async fn required(
    realm: &Realm,
    client: &Client,
    tab: &AuthSession,
    user: &User,
    event: &mut EventBuilder,
) -> Result<bool, String> {
    if !client.consent_required && !crate::oidc::device::is_verification_flow(tab) {
        event.detail("consent", Some(NO_CONSENT_REQUIRED));
        return Ok(false);
    }
    let (scopes, persisted) =
        crate::stack::debug_boxed(|| to_approve(realm, client, tab, user)).await?;
    if !scopes.is_empty() {
        return Ok(true);
    }
    event.detail(
        "consent",
        Some(if persisted {
            PERSISTED_CONSENT
        } else {
            NO_CONSENT_REQUIRED
        }),
    );
    Ok(false)
}

/// `redirectToRequiredActions(OAUTH_GRANT)` after the flow authenticated `user`: the tab remembers the user and the
/// completed executions, its action becomes `REQUIRED_ACTIONS`, and the answer is a `302` to the consent screen.
#[allow(clippy::too_many_arguments)]
pub fn redirect<'h>(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: RootSession,
    mut tab: AuthSession,
    user: User,
    executions: &[String],
    headers: Headers,
    html: impl Into<HeaderSet<'h>> + Copy,
) -> Response {
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.user_id = Some(user.id.clone());
    state.set_note(COMPLETED_EXECUTIONS, &executions.join(","));
    tab.active_code = None;
    let mut phase = Phase {
        request,
        realm,
        client,
        root,
        tab,
        state,
        user,
    };
    required_actions::redirect_to_required_actions(&mut phase, Some(OAUTH_GRANT), headers, html)
}

/// The tab of a login-actions request (`SessionCodeChecks.initialVerifyAuthSession`).
async fn tab_of(
    request: &Request,
    realm: &Realm,
    q: &Params,
) -> Result<Option<(RootSession, AuthSession)>, String> {
    crate::stack::debug_boxed(|| super::session_checks::found_tab(request, realm, q)).await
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

/// The realm of a `/realms/{realm}/login-actions/{tail}` request.
fn realm_of(request: &Request, tail: &str) -> Option<std::sync::Arc<Realm>> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, t) = rest.split_once('/')?;
    if t != tail {
        return None;
    }
    crate::realm::realm(&percent_decode(name))
}

/// The answer for the consent screen (`GET login-actions/required-action` of a tab at `OAUTH_GRANT`, no code) and
/// for `POST login-actions/consent`; `None` for anything else, which the required-action endpoint handles.
pub async fn handle(request: &Request) -> Option<Response> {
    if request.method == "GET"
        && let Some(realm) = realm_of(request, "login-actions/required-action")
    {
        let q = query(request);
        if q.first("session_code").is_some()
            || q.first("execution").is_some_and(|e| e != OAUTH_GRANT)
        {
            return None;
        }
        let (root, tab) = match crate::stack::debug_boxed(|| tab_of(request, &realm, &q)).await {
            Ok(Some(found)) => found,
            Ok(None) => return None,
            Err(e) => return Some(failure(&realm, &e)),
        };
        if tab.action != REQUIRED_ACTIONS || tab.execution.as_deref() != Some(OAUTH_GRANT) {
            return None;
        }
        return Some(
            crate::stack::debug_boxed(|| screen(request, &realm, root, tab))
                .await
                .unwrap_or_else(|e| failure(&realm, &e)),
        );
    }
    if request.method == "POST"
        && let Some(realm) = realm_of(request, "login-actions/consent")
    {
        if let Some(e) = crate::oidc::uri_failure(request, &realm) {
            return Some(failure(&realm, &e));
        }
        let mut event = EventBuilder::new(&realm, request);
        let answer = crate::stack::debug_boxed(|| process_consent(request, &realm, &mut event))
            .await
            .unwrap_or_else(|e| failure(&realm, &e));
        crate::stack::debug_boxed(|| event.flush()).await;
        return Some(answer);
    }
    None
}

fn failure(realm: &Realm, e: &str) -> Response {
    crate::oidc::log_uncaught(e);
    crate::theme::resources::server_error(realm, "unknown_error")
}

/// The tab's user (the required-action phase's state).
async fn user_of(
    realm: &Realm,
    root: &RootSession,
    tab: &AuthSession,
) -> Result<Option<User>, String> {
    let state = required_actions::state(&root.id, &tab.tab_id);
    Ok(match state.user_id.as_deref() {
        Some(id) => crate::stack::debug_boxed(|| crate::users::by_id_in(&realm.id, id)).await?,
        None => None,
    })
}

/// `actionRequired` at `OAUTH_GRANT`: the consent screen with the tab's active code (`getOrGenerateCode`), or the
/// end of the login when nothing is left to approve.
async fn screen(
    request: &Request,
    realm: &Realm,
    mut root: RootSession,
    mut tab: AuthSession,
) -> Result<Response, String> {
    let Some(client) = realm.any_client_by_id(&tab.client_uuid) else {
        return Ok(crate::theme::resources::error_page(
            realm,
            request,
            400,
            "clientNotFoundMessage",
        ));
    };
    let Some(user) = crate::stack::debug_boxed(|| user_of(realm, &root, &tab)).await? else {
        return Err("the consent screen's tab has no authenticated user".into());
    };
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut cookies = Cookies::new(request, realm);
    browser::process_locale_param(
        realm,
        query(request).first(crate::theme::messages::locale::KC_LOCALE_PARAM),
        &tab,
        &mut cookies,
    );
    headers.cookies(cookies);
    let code = match &tab.active_code {
        Some(c) => c.clone(),
        None => auth_session::new_code(),
    };
    tab.active_code = Some(code.clone());
    if let Some(t) = root.tabs.iter_mut().find(|t| t.tab_id == tab.tab_id) {
        *t = tab.clone();
    }
    auth_session::store(root.clone());
    crate::stack::debug_boxed(|| {
        grant_page(request, realm, client, &root.id, &tab, &user, headers, None)
    })
    .await
}

/// `actionRequired`'s consent screen once the required actions are done (`AuthenticationManager.java:1189`): the tab
/// stays at `REQUIRED_ACTIONS` with `OAUTH_GRANT` as its execution and the page is the answer itself, not a redirect;
/// `history` is `BrowserHistoryHelper`'s URL when it answers a form `POST`. The caller saves the phase.
pub async fn screen_after_required_actions(
    phase: &mut Phase<'_>,
    headers: Headers,
    history: Option<String>,
) -> Result<Response, String> {
    phase.tab.action = REQUIRED_ACTIONS.to_owned();
    phase.tab.execution = Some(OAUTH_GRANT.to_owned());
    phase.state.user_id = Some(phase.user.id.clone());
    // `ClientSessionCode.getOrGenerateCode`.
    let code = match &phase.tab.active_code {
        Some(c) => c.clone(),
        None => auth_session::new_code(),
    };
    phase.tab.active_code = Some(code);
    crate::stack::debug_boxed(|| {
        grant_page(
            phase.request,
            phase.realm,
            phase.client,
            &phase.root.id,
            &phase.tab,
            &phase.user,
            headers,
            history,
        )
    })
    .await
}

/// `createOAuthGrant`: `login-oauth-grant.ftl` with the tab's active code and the scopes left to approve.
#[allow(clippy::too_many_arguments)]
async fn grant_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    user: &User,
    headers: Headers,
    history: Option<String>,
) -> Result<Response, String> {
    let (scopes, _) = crate::stack::debug_boxed(|| to_approve(realm, client, tab, user)).await?;
    let code = tab.active_code.clone().unwrap_or_default();
    let mut forms = LoginForms::new(RealmView::of(realm));
    forms.realm.localization_texts =
        crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id))
            .await?;
    forms.locale_inputs = browser::locale_inputs(request, Some(tab), Some(user));
    forms.request_path = Some(request.path().to_owned());
    forms.client = Some(browser::client_view_for(request, realm, client));
    forms.tab_id = Some(tab.tab_id.clone());
    forms.client_data = Some(tab.client_data.clone());
    forms.access_code = Some(code.clone());
    forms.execution = Some(OAUTH_GRANT.to_owned());
    forms.auth_session_id = Some(root_id.to_owned());
    forms.oauth = Some(OAuthGrantView {
        code,
        client_id: client.client_id.clone(),
        scopes: scopes
            .into_iter()
            .map(|r| (r.text, r.gui_order, r.parameter))
            .collect(),
    });
    let locale = forms.locale();
    Ok(match forms.render(Page::OAuthGrant) {
        Ok(mut html) => {
            if let Some(url) = history {
                html = browser::with_history_replace(&html, &url);
            }
            headers.page(realm, 200, &locale.to_language_tag(), html)
        }
        Err(e) => {
            crate::oidc::log_uncaught(&format!("{}: {}", e.class, e.message));
            crate::theme::resources::server_error(realm, "Failed to process template")
        }
    })
}

/// `LoginActionsService.processConsent`.
async fn process_consent(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = query(request);
    event.event("LOGIN");
    if let Some(c) = q.first("client_id") {
        event.client(Some(c));
    }
    // `session_checks::handle` answers a request without its authentication session before this endpoint sees it.
    let Some((root, tab)) = crate::stack::debug_boxed(|| tab_of(request, realm, &q)).await? else {
        return Err("consent request without its authentication session".into());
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
    let user = crate::stack::debug_boxed(|| user_of(realm, &root, &tab)).await?;
    let (true, Some(user)) = (tab.action == REQUIRED_ACTIONS, user) else {
        // `verifyRequiredAction`: the session is not in its required actions (the page-expired answer is the
        // required-action endpoint's; not ported here).
        event.error("invalid_code");
        return Err("consent for a session that is not at its required actions".into());
    };
    // `verifyRequiredAction`: `isActionActive(USER)`.
    let (mut root, mut tab) = (root, tab);
    if let Some(response) = super::session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::User,
        event,
    ) {
        return Ok(response);
    }
    required_actions::init_login_event(event, &root.id, &tab, Some(&user));

    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let mut cookies = Cookies::new(request, realm);
    let posted = Params(form(request));
    let cancelled = posted.0.iter().any(|(k, _)| k == "cancel");
    if crate::oidc::device::is_verification_flow(&tab)
        && (cancelled || crate::oidc::device::is_denied(realm, &tab))
    {
        // `OIDCLoginProtocol.sendError(CONSENT_DENIED)` of the device grant's verification flow, or a user code that
        // was denied meanwhile (`isDeviceCodeDeniedForDeviceVerificationFlow`): the user code is denied and the
        // answer is the redirect to the status page; the tab stays.
        headers.cookies(cookies);
        let answer = crate::oidc::device::deny(request, realm, &tab, true, headers);
        event.error("rejected_by_user");
        return Ok(answer);
    }
    if posted.0.iter().any(|(k, _)| k == "cancel") && tab.protocol() == "saml" {
        // `SamlProtocol.sendError(CONSENT_DENIED)`: the answer is built first, then the tab goes
        // (`removeTabIdInAuthenticationSession`: with its last tab the root goes and the restart cookie expires).
        let last_tab = root.tabs.iter().all(|t| t.tab_id == tab.tab_id);
        if last_tab {
            cookies.expire(cookies::AUTH_RESTART);
        }
        headers.cookies(cookies);
        let answer = crate::stack::debug_boxed(|| {
            crate::saml::consent_denied(request, realm, client, &root.id, &tab, headers)
        })
        .await;
        auth_session::remove_tab(&root.id, &tab.tab_id);
        required_actions::remove_state(&root.id, &tab.tab_id);
        event.error("rejected_by_user");
        return answer;
    }
    if posted.0.iter().any(|(k, _)| k == "cancel") {
        // `OIDCLoginProtocol.sendError(CONSENT_DENIED)`: the auth session goes with the restart cookie.
        cookies.expire(cookies::AUTH_RESTART);
        headers.cookies(cookies);
        auth_session::remove_tab(&root.id, &tab.tab_id);
        required_actions::remove_state(&root.id, &tab.tab_id);
        let issuer = crate::oidc::verify::realm_url(request, realm);
        let fragment = matches!(tab.note("response_mode"), Some("fragment"));
        let mut params: Vec<(&str, &str)> = vec![("error", "access_denied")];
        if let Some(s) = tab.note("state") {
            params.push(("state", s));
        }
        params.push(("iss", &issuer));
        let location = browser::redirect_with(&tab.redirect_uri, fragment, &params);
        event.error("rejected_by_user");
        return Ok(headers.redirect(realm, &location, request));
    }

    let undo =
        crate::stack::debug_boxed(|| store_grant(realm, client, &root.id, &tab, &user)).await?;
    event.detail("consent", Some(CONSENT_GRANTED));
    event.send_success_early();

    let state = required_actions::state(&root.id, &tab.tab_id);
    let executions: Vec<String> = state
        .note(COMPLETED_EXECUTIONS)
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    // Of the auth notes only whose single sign-on it is matters from here on (`attachSession`).
    let mut finished = required_actions::TabState::default();
    finished.user_id = state.user_id.clone();
    if let Some(sso) = state.note(crate::oidc::acr::SSO_AUTH) {
        finished.set_note(crate::oidc::acr::SSO_AUTH, sso);
    }
    required_actions::put_state(&root.id, &tab.tab_id, finished);
    cookies.expire(cookies::AUTH_RESTART);
    // `attachSession`: the user session the root authentication session names (an SSO login), else a new one.
    let authenticated =
        match crate::stack::debug_boxed(|| crate::oidc::session::load(&root.id, false, &client.id))
            .await?
        {
            Some(stored) if stored.user_id == user.id => {
                let state_checker = crate::stack::debug_boxed(|| {
                    crate::oidc::identity::authenticate(request, realm, &mut cookies)
                })
                .await?
                .filter(|sso| sso.session.id == stored.id)
                .and_then(|sso| sso.state_checker);
                Authenticated::Cookie {
                    user,
                    session: Box::new(stored),
                    state_checker,
                }
            }
            _ => Authenticated::Form { user, executions },
        };
    let answer = crate::stack::debug_boxed(|| {
        browser::finish(
            request,
            realm,
            client,
            &root.id,
            &tab,
            authenticated,
            cookies,
            headers,
            event,
            true,
        )
    })
    .await;
    required_actions::remove_state(&root.id, &tab.tab_id);
    // An exception out of the endpoint rolls the grant back with the request's transaction.
    if answer.is_err() {
        event.uncaught();
    }
    if event.was_uncaught() {
        crate::stack::debug_boxed(|| store::backend().execute(&undo)).await?;
    }
    answer
}

/// `processConsent`'s grant: the user's consent to the client (created when absent), with each requested scope shown
/// on the consent screen and not yet granted (`addConsent`, `updateConsent`). Returns the writes that undo it: the
/// grant is stored in the request's transaction upstream, which an exception escaping the endpoint rolls back.
async fn store_grant(
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    user: &User,
) -> Result<Vec<Write>, String> {
    let now = crate::clock::current_time_millis();
    if crate::lightweight::is_id(&user.id) {
        return crate::stack::debug_boxed(|| {
            store_transient_grant(realm, client, root_id, tab, user, now)
        })
        .await;
    }
    let mut writes = Vec::new();
    let mut undo = Vec::new();
    let (table, scope_table) = crate::users::consent_tables(&user.id);
    let (id, scopes) = match crate::stack::debug_boxed(|| granted(user, client)).await? {
        Some(found) => found,
        None => {
            let id = crate::crypto::uuid_v4();
            writes.extend(
                crate::stack::debug_boxed(|| {
                    crate::users::consent_insert(&realm.id, &user.id, &id, &client.id, now)
                })
                .await?,
            );
            undo.push(Write::Delete {
                table,
                key: vec![("id", json!(id))],
            });
            (id, Vec::new())
        }
    };
    let created = undo.len();
    let before = store::backend()
        .select(table, &[("id", json!(id))])
        .await?
        .iter()
        .next()
        .map(|r| r.get("last_updated_date").clone());
    let mut updated = false;
    // `authSession.getClientScopes()`: those of the authorization request, not the client's current ones.
    let snapshot = required_actions::state(root_id, &tab.tab_id)
        .note(CLIENT_SCOPES_NOTE)
        .map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>());
    for r in requested(realm, client, tab) {
        if snapshot.as_ref().is_some_and(|ids| !ids.contains(&r.id)) {
            continue;
        }
        if r.display && !scopes.contains(&r.id) {
            writes.push(Write::Insert {
                table: scope_table,
                values: vec![("user_consent_id", json!(id)), ("scope_id", json!(r.id))],
            });
            undo.push(Write::Delete {
                table: scope_table,
                key: vec![("user_consent_id", json!(id)), ("scope_id", json!(r.id))],
            });
            updated = true;
        }
    }
    if updated {
        writes.push(Write::Update {
            table,
            key: vec![("id", json!(id))],
            set: vec![("last_updated_date", json!(now))],
        });
        if let (0, Some(date)) = (created, before) {
            undo.push(Write::Update {
                table,
                key: vec![("id", json!(id))],
                set: vec![("last_updated_date", json!(date))],
            });
        }
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    // The scope rows go before the consent row they belong to.
    undo.reverse();
    Ok(undo)
}

/// [`store_grant`] for a transient user (`UserConsentManager`'s `LightweightUserAdapter` branches): the consent is a
/// member of the user's note.
async fn store_transient_grant(
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    user: &User,
    now: i64,
) -> Result<Vec<Write>, String> {
    let mut consents = crate::stack::debug_boxed(|| crate::lightweight::consents(&user.id)).await?;
    let at = consents.iter().position(|c| c.client_id == client.id);
    let mut scopes = at.map_or_else(Vec::new, |i| consents[i].granted_client_scopes_ids.clone());
    let snapshot = required_actions::state(root_id, &tab.tab_id)
        .note(CLIENT_SCOPES_NOTE)
        .map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>());
    let mut updated = false;
    for r in requested(realm, client, tab) {
        if snapshot.as_ref().is_some_and(|ids| !ids.contains(&r.id)) {
            continue;
        }
        if r.display && !scopes.contains(&r.id) {
            scopes.push(r.id);
            updated = true;
        }
    }
    match at {
        Some(i) if updated => {
            consents[i].granted_client_scopes_ids = scopes;
            consents[i].last_updated_date = now;
        }
        Some(_) => {}
        None => consents.push(crate::lightweight::Consent {
            client_id: client.id.clone(),
            created_date: now,
            last_updated_date: now,
            granted_client_scopes_ids: scopes,
        }),
    }
    let writes =
        crate::stack::debug_boxed(|| crate::lightweight::save_consents(&user.id, consents)).await?;
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    Ok(Vec::new())
}
