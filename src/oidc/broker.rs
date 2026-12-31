//! The browser broker login of an OIDC identity provider (`oidc`, `keycloak-oidc`):
//!
//! - `GET|POST /realms/{realm}/broker/{alias}/login` (`IdentityBrokerService.performLogin`): the session code of the
//!   login page's link checked (`parseSessionCode`), then a `303` to the provider's authorization endpoint
//!   (`AbstractOAuth2IdentityProvider.createAuthorizationUrl`, `OIDCIdentityProvider.createAuthorizationUrl`).
//! - `GET /realms/{realm}/broker/{alias}/endpoint` (`AbstractOAuth2IdentityProvider.Endpoint.authResponse`): the
//!   state's authentication session, the provider's `error`, the code exchanged at the token endpoint, the ID token
//!   validated (`OIDCIdentityProvider.validateToken`: signature through [`super::federated`]'s keys, the
//!   `<realm>::idp::<internal id>` entry of the `keys` cache), the identity (`extractIdentity`, the user info
//!   endpoint), the nonce, then `IdentityBrokerService.authenticated`: a linked user logs in, an unknown one goes to
//!   first broker login.
//!
//! It lives under `src/oidc/` because it is a step of the OIDC browser login: it shares the authentication sessions,
//! session code checks, login forms, events and the `pub(super)` authorization response helpers of this module.
//!
//! Not ported here: the first broker login flow itself (`login-actions/first-broker-login`, its review profile page
//! and user creation), the post broker login flow (`first_broker_login::post_broker`), identity
//! provider mappers, JWE ID tokens, JWT client authentication towards the provider, account linking
//! (`kc_action=idp_link`) and SAML.

use serde_json::{Value, json};

use super::Params;
use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{self, FormState, Headers};
use super::client_jws::Jws;
use super::event::EventBuilder;
use super::login_actions::required_actions;
use super::login_actions::session_checks::{self, Lookup};
use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::idps::IdentityProvider;
use crate::realm::model::Client;
use crate::users::User;

/// `IdentityBrokerService`'s event type.
const IDENTITY_PROVIDER_LOGIN: &str = "IDENTITY_PROVIDER_LOGIN";
/// `AuthenticationManager.AUTH_TIME_BROKER` (a client note): the provider's `auth_time`, the session's `AUTH_TIME`.
pub(crate) const AUTH_TIME_BROKER: &str = "AUTH_TIME_BROKER";
/// `OIDCIdentityProvider.BROKER_NONCE_PARAM` (a client note).
const BROKER_NONCE: &str = "BROKER_NONCE";
/// `UserStorageManager.addFederatedIdentity` of an account linking: the identity's row (its token unless the provider
/// stores none), which also reaches the workflows' event listener. `Some` is the workflows' own refusal.
pub(super) async fn add_federated_identity(
    realm: &Realm,
    idp: &IdentityProvider,
    user: &User,
    identity: &Identity,
) -> Result<Option<Response>, String> {
    let token = (idp.store_token != Some(false))
        .then(|| identity.token.clone())
        .flatten();
    let writes = vec![crate::store::Write::Insert {
        table: "federated_identity",
        values: vec![
            ("identity_provider", json!(idp.alias)),
            ("realm_id", json!(realm.id)),
            ("federated_user_id", json!(identity.id)),
            ("federated_username", json!(identity.username)),
            ("token", token.map_or(Value::Null, Value::String)),
            ("user_id", json!(user.id)),
        ],
    }];
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(realm, &writes, Vec::new())
    })
    .await
    {
        Ok(events) => events,
        Err(response) => return Ok(Some(response)),
    };
    crate::stack::debug_boxed(|| crate::store::backend().execute(&writes)).await?;
    if let Err(response) =
        crate::workflows::engine::submit_or_timeout(&realm.id, workflow_events).await
    {
        return Ok(Some(response));
    }
    Ok(None)
}

/// `AbstractOAuth2IdentityProvider.BROKER_CODE_CHALLENGE_PARAM` / `_METHOD_PARAM` (client notes).
const BROKER_CODE_CHALLENGE: &str = "BROKER_CODE_CHALLENGE";
const BROKER_CODE_CHALLENGE_METHOD: &str = "BROKER_CODE_CHALLENGE_METHOD";
/// `AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE`: the serialized brokered identity of a first broker login (kept
/// in the tab's state as JSON).
pub const BROKERED_CONTEXT_NOTE: &str = "BROKERED_CONTEXT";
/// `LoginActionsService.FIRST_BROKER_LOGIN_PATH`.
const FIRST_BROKER_LOGIN_PATH: &str = "first-broker-login";

/// The answer for `/realms/{realm}/broker/{alias}/login`, `/endpoint` and `/endpoint/logout_response` of an OIDC
/// provider, `None` for anything else.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let tail = tail.strip_prefix("broker/")?;
    if tail == "after-first-broker-login" && request.method == "GET" {
        let realm = crate::realm::realm(&percent_decode(name))?;
        return Some(
            crate::stack::debug_boxed(|| {
                super::first_broker_login::after_first_broker_login(request, &realm)
            })
            .await,
        );
    }
    if tail == "after-post-broker-login" && request.method == "GET" {
        let realm = crate::realm::realm(&percent_decode(name))?;
        return Some(
            crate::stack::debug_boxed(|| {
                super::first_broker_login::post_broker::after_post_broker_login(request, &realm)
            })
            .await,
        );
    }
    let (alias, resource) = tail.split_once('/')?;
    let alias = percent_decode(alias);
    let realm = crate::realm::realm(&percent_decode(name))?;
    if let Some(idp) = saml_provider(&realm, &alias)
        && let Some(answer) =
            crate::stack::debug_boxed(|| saml_endpoint(request, &realm, &idp, resource)).await
    {
        return Some(answer);
    }
    match (resource, request.method.as_str()) {
        // `clientInitiatedAccountLinking`; its CORS preflight is closed off.
        ("link", "OPTIONS") => Some(super::broker_link::preflight_closed(&realm)),
        ("link", "GET") => Some(
            match boxed(|| super::broker_link::client_initiated_link(request, &realm, &alias)).await
            {
                Ok(r) => r,
                Err(e) => {
                    super::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            },
        ),
        ("login", "GET" | "POST") => {
            let mut event = EventBuilder::new(&realm, request);
            event.event(IDENTITY_PROVIDER_LOGIN);
            let answer = match boxed(|| perform_login(request, &realm, &alias, &mut event)).await {
                Ok(r) => r,
                Err(e) => {
                    super::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            };
            crate::stack::debug_boxed(|| event.flush()).await;
            Some(answer)
        }
        ("endpoint", "POST") if realm.identity_provider(&alias).is_none() => {
            Some(provider_not_found(request, &realm, &alias))
        }
        ("endpoint", "GET") => {
            let Some(idp) = code_endpoint_provider(&realm, &alias) else {
                return Some(provider_not_found(request, &realm, &alias));
            };
            let mut event = EventBuilder::new(&realm, request);
            event.event(IDENTITY_PROVIDER_LOGIN);
            let answer = match boxed(|| auth_response(request, &realm, &idp, &mut event)).await {
                Ok(r) => r,
                Err(e) => {
                    super::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            };
            crate::stack::debug_boxed(|| event.flush()).await;
            Some(answer)
        }
        ("token", "OPTIONS") => Some(super::reply::preflight(
            request,
            Some(&realm),
            "GET, HEAD, OPTIONS",
        )),
        ("token", "GET") => Some(
            match boxed(|| super::broker_token::retrieve_token(request, &realm, &alias)).await {
                Ok(r) => r,
                Err(e) => {
                    super::log_uncaught(&e);
                    crate::theme::resources::server_error(&realm, "unknown_error")
                }
            },
        ),
        ("endpoint/descriptor", "GET") if realm.identity_provider(&alias).is_none() => {
            // `getEndpoint` before `SAMLEndpoint.getSPDescriptor`.
            Some(provider_not_found(request, &realm, &alias))
        }
        ("endpoint/logout_response", "GET") => {
            // `getEndpoint`, then `OIDCEndpoint.logoutResponse`.
            if oidc_provider(&realm, &alias).is_none() {
                return Some(provider_not_found(request, &realm, &alias));
            }
            Some(boxed(|| super::logout::browser::logout_response(request, &realm)).await)
        }
        _ => None,
    }
}

/// The SAML provider of that alias (`SAMLIdentityProviderFactory`).
fn saml_provider(realm: &Realm, alias: &str) -> Option<IdentityProvider> {
    realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias) && i.provider_id == "saml")
        .cloned()
}

/// `getEndpoint` of a SAML provider: `SAMLEndpoint`'s bindings ([`crate::saml::broker_endpoint`]).
/// `None` for what it does not answer.
async fn saml_endpoint(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    resource: &str,
) -> Option<Response> {
    if resource == "endpoint/descriptor" && request.method == "GET" {
        return Some(saml_descriptor(request, realm, idp));
    }
    // `SAMLEndpoint`'s `clients/{client_id}` methods: the IdP-initiated bindings.
    let client_name = resource
        .strip_prefix("endpoint/clients/")
        .filter(|c| !c.contains('/'));
    if resource != "endpoint" && client_name.is_none() {
        return None;
    }
    let client_name = client_name.map(percent_decode);
    let post = match request.method.as_str() {
        "GET" => false,
        "POST" => true,
        _ => return None,
    };
    let answer = match boxed(|| {
        crate::saml::broker_endpoint::endpoint(request, realm, idp, post, client_name.as_deref())
    })
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            super::log_uncaught(&e);
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    };
    Some(answer)
}

/// `SAMLEndpoint.getSPDescriptor` (`@NoCache`): `SAMLIdentityProvider.export` as the admin export builds it, as
/// `application/xml`; a failure is the export's `RuntimeException`.
fn saml_descriptor(request: &Request, realm: &Realm, idp: &IdentityProvider) -> Response {
    let xml = crate::hostname::try_base(request, Some(realm), crate::hostname::UrlType::Frontend)
        .map_err(|_| "the request's base URI does not build".to_owned())
        .and_then(|base| crate::saml::broker::export(&base, realm, idp));
    match xml {
        Ok(xml) => {
            let mut r = crate::admin::entity_with(Some(realm), xml, true);
            for (name, value) in r.headers.iter_mut() {
                if name.eq_ignore_ascii_case("Content-Type") {
                    *value = "application/xml".to_owned();
                }
            }
            r
        }
        Err(e) => {
            super::log_uncaught(&format!(
                "java.lang.RuntimeException: Failed to export SAML SP Metadata!: {e}"
            ));
            crate::theme::resources::server_error(realm, "unknown_error")
        }
    }
}

/// `getEndpoint` for a provider that is not there: the `NotFoundException` with its message, which an HTML request
/// gets as the error page (`KeycloakErrorHandler`, "Page not found").
fn provider_not_found(request: &Request, realm: &Realm, alias: &str) -> Response {
    if let Some(page) = crate::theme::resources::error_handler_page(request, realm, 404) {
        return page;
    }
    let body = format!(
        r#"{{"error":{}}}"#,
        crate::json::json_string(&format!("Identity Provider [{alias}] not found."))
    );
    let r = Response::new(404)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    crate::realm::http::security_headers(r, Some(realm), true).body(body)
}

/// `IdentityBrokerService.getIdentityProvider` for the OIDC factories this module serves.
fn oidc_provider(realm: &Realm, alias: &str) -> Option<IdentityProvider> {
    realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
        .filter(|i| crate::realm::idps::is_oidc_broker(&i.provider_id))
        .cloned()
}

/// The `oauth2` factory's id: `OAuth2IdentityProvider`, an `AbstractOAuth2IdentityProvider` without the OpenID
/// Connect layer (no ID token, nonce or `max_age`; the identity comes from the user info endpoint).
const OAUTH2: &str = "oauth2";

/// `getEndpoint`'s provider for the code endpoint: `oidc_provider`'s, or an `oauth2` one.
fn code_endpoint_provider(realm: &Realm, alias: &str) -> Option<IdentityProvider> {
    oidc_provider(realm, alias).or_else(|| {
        realm
            .identity_providers
            .iter()
            .find(|i| i.alias.as_deref() == Some(alias) && i.provider_id == OAUTH2)
            .cloned()
    })
}

pub(super) fn config_true(idp: &IdentityProvider, key: &str) -> bool {
    idp.config(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// The answer's `Cache-Control` replaced: `None` drops it, `Some` puts it after the length (an answer a JAX-RS
/// `@NoCache` method returned, its header added on the way out).
fn cache_control(mut r: Response, value: Option<&str>) -> Response {
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("Cache-Control"));
    if let Some(v) = value {
        let at = r
            .headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |i| i + 1);
        r.headers.insert(at, ("Cache-Control", v.to_owned()));
    }
    r
}

/// `redirectToErrorPage(authSession, status, message)`: the error event, then `ErrorPageException` (the context's
/// client on the page).
pub(super) fn error_page(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    status: u16,
    message: &str,
    event: &mut EventBuilder,
) -> Response {
    event.error(message);
    with_reason(crate::theme::resources::error_page_with(
        realm,
        request,
        client,
        status,
        message,
        &[],
    ))
}

/// The reason phrase of a `502` (`Bad Gateway`), which the shared status table lacks.
pub(super) fn with_reason(r: Response) -> Response {
    if r.status == 502 {
        r.reason("Bad Gateway")
    } else {
        r
    }
}

/// What `parseSessionCode` ends with.
pub(super) enum Parsed {
    Found(RootSession, AuthSession),
    Answer(Response),
}

/// `IdentityBrokerService.parseSessionCode`: all three of code, client id and tab id, the authentication session
/// (`SessionCodeChecks.initialVerify`), then `verifyActiveAndValidAction(AUTHENTICATE, LOGIN)`: the code used up,
/// the action's lifespan, the action.
pub(super) async fn parse_session_code(
    request: &Request,
    realm: &Realm,
    q: &Params,
    event: &mut EventBuilder,
) -> Result<Parsed, String> {
    let (Some(code), Some(_), Some(_)) = (
        q.first("session_code"),
        q.first("client_id"),
        q.first("tab_id"),
    ) else {
        let r = error_page(request, realm, None, 400, "invalidRequestMessage", event);
        return Ok(Parsed::Answer(r));
    };
    let (mut root, mut tab) =
        match crate::stack::debug_boxed(|| session_checks::auth_session(request, realm, q, event))
            .await?
        {
            Lookup::Found(root, tab) => (root, tab),
            Lookup::Answer(r) => return Ok(Parsed::Answer(r)),
        };
    event.detail("code_id", Some(&root.id));
    let Some(client) = realm.any_client_by_id(&tab.client_uuid) else {
        event.error("client_not_found");
        return Ok(Parsed::Answer(crate::theme::resources::error_page(
            realm,
            request,
            400,
            "clientNotFoundMessage",
        )));
    };
    // `verifyCode`: the active code is used up whether it matches or not.
    let valid = tab.active_code.as_deref() == Some(code);
    tab.active_code = None;
    save_untouched(&mut root, tab.clone());
    if !valid {
        // `BrowserHistoryHelper.saveResponseAndRedirect(.., true, ..)`: the code leaves the browser history.
        let r = crate::stack::debug_boxed(|| {
            session_checks::page_expired(
                request,
                realm,
                client,
                &root.id,
                &tab,
                Headers::default(),
                true,
            )
        })
        .await;
        return Ok(Parsed::Answer(r));
    }
    if let Some(r) = session_checks::action_timed_out(
        request,
        realm,
        &mut root,
        &mut tab,
        auth_session::ActionType::Login,
        event,
    ) {
        return Ok(Parsed::Answer(r));
    }
    if tab.action != "AUTHENTICATE" {
        let r = crate::stack::debug_boxed(|| {
            session_checks::page_expired(
                request,
                realm,
                client,
                &root.id,
                &tab,
                Headers::default(),
                false,
            )
        })
        .await;
        return Ok(Parsed::Answer(r));
    }
    Ok(Parsed::Found(root, tab))
}

fn save(root: &mut RootSession, tab: AuthSession) {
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

// ---------------------------------------------------------------------------------------------------------------
// broker/{alias}/login
// ---------------------------------------------------------------------------------------------------------------

async fn perform_login(
    request: &Request,
    realm: &Realm,
    alias: &str,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.detail("identity_provider", Some(alias));
    let q = super::login_actions::query(request);
    let (mut root, mut tab) =
        match crate::stack::debug_boxed(|| parse_session_code(request, realm, &q, event)).await? {
            Parsed::Found(root, tab) => (root, tab),
            // `@NoCache`: the answers the method returns itself.
            Parsed::Answer(r) => return Ok(cache_control(r, Some("no-cache"))),
        };
    let client = realm.any_client_by_id(&tab.client_uuid).cloned();
    let couldnt_send = |event: &mut EventBuilder| {
        error_page(
            request,
            realm,
            client.as_ref(),
            502,
            "couldNotSendAuthenticationRequestMessage",
            event,
        )
    };
    let idp = realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
        .cloned();
    let Some(idp) = idp.filter(|i| i.link_only != Some(true)) else {
        save(&mut root, tab);
        return Ok(couldnt_send(event));
    };
    if let Some(hint) = q.first("login_hint") {
        tab.set_note("login_hint", hint);
    }
    if idp.provider_id == "saml" {
        let mut headers = Headers::default();
        headers.push("Cache-Control", "no-cache");
        let answer = crate::stack::debug_boxed(|| {
            saml_perform_login(request, realm, &idp, &mut root, tab, headers)
        })
        .await;
        return match answer {
            Ok(r) => Ok(r),
            Err(e) => {
                super::log_uncaught(&e);
                Ok(couldnt_send(event))
            }
        };
    }
    if !crate::realm::idps::is_oidc_broker(&idp.provider_id) && idp.provider_id != OAUTH2 {
        save(&mut root, tab);
        return Err(format!(
            "the broker login of a {} provider is not supported",
            idp.provider_id
        ));
    }
    let location = authorization_url(request, realm, &idp, &mut tab);
    save(&mut root, tab);
    let mut headers = Headers::default();
    headers.push("Cache-Control", "no-cache");
    Ok(headers.redirect_with(realm, 303, &location, false))
}

/// `IdentityBrokerService.performClientInitiatedAccountLogin`: the provider's authorization URL for the tab, whose
/// code the URL's state carries. `Err` is an exception of the upstream's `redirectToErrorPage` kind.
pub(crate) fn client_initiated_login(
    request: &Request,
    realm: &Realm,
    alias: &str,
    tab: &mut AuthSession,
) -> Result<String, String> {
    let idp = realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
        .cloned()
        .ok_or_else(|| format!("Identity Provider [{alias}] not found."))?;
    if !crate::realm::idps::is_oidc_broker(&idp.provider_id) && idp.provider_id != OAUTH2 {
        return Err(format!(
            "the account linking of a {} provider is not supported",
            idp.provider_id
        ));
    }
    Ok(authorization_url(request, realm, &idp, tab))
}

/// `SAMLIdentityProvider.performLogin` for the tab, saved afterwards: `getOrGenerateCode` for the state's
/// code; `supportsLongStateParameter()` is false for SAML, so no client data in the `RelayState`.
async fn saml_perform_login(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    root: &mut RootSession,
    mut tab: AuthSession,
    headers: Headers,
) -> Result<Response, String> {
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let state = encoded_state(&code, &tab);
    let state = state.splitn(4, '.').take(3).collect::<Vec<_>>().join(".");
    let answer = crate::stack::debug_boxed(|| {
        crate::saml::broker::perform_login(request, realm, idp, &mut tab, &state, &root.id, headers)
    })
    .await;
    save(root, tab);
    answer
}

/// `IdentityBrokerState.decoded(code, client.id, client.clientId, tabId, clientData)`: the client's UUID as its 16
/// bytes in base64url, else its client id's UTF-8 bytes.
fn encoded_state(code: &str, tab: &AuthSession) -> String {
    let client = match uuid_bytes(&tab.client_uuid) {
        Some(bytes) => crate::crypto::b64url(&bytes),
        None => crate::crypto::b64url(tab.client_id.as_bytes()),
    };
    format!("{code}.{}.{client}.{}", tab.tab_id, tab.client_data)
}

/// `UUID.fromString`'s 16 bytes of a canonical UUID.
fn uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = s.split('-').collect();
    if groups.iter().map(|g| g.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
        return None;
    }
    let hex: String = groups.concat();
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The UUID of 16 bytes, in its canonical text.
fn uuid_text(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// An `ERROR` record of `AbstractOAuth2IdentityProvider`'s logger.
fn log_error(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// `Urls.identityProviderAuthnResponse`.
pub(crate) fn endpoint_url(request: &Request, realm: &Realm, alias: &str) -> String {
    let enc = crate::theme::login_forms::encode_query;
    super::verify::realm_base(request, realm).join(&format!("/broker/{}/endpoint", enc(alias)))
}

/// `UriBuilder.queryParam`'s encoding of a value (as `URLEncoder`: a space is `+`).
fn qp(s: &str) -> String {
    browser::form_encode(s)
}

/// `OIDCIdentityProvider.createAuthorizationUrl` with the tab's new code in the state.
fn authorization_url(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    tab: &mut AuthSession,
) -> String {
    // `getOrGenerateCode`.
    let code = tab
        .active_code
        .clone()
        .unwrap_or_else(auth_session::new_code);
    tab.active_code = Some(code.clone());
    let state = encoded_state(&code, tab);
    // `supportsLongStateParameter`: `requiresShortStateParameter` leaves the client data out of the state.
    let state = if config_true(idp, "requiresShortStateParameter") {
        state.splitn(4, '.').take(3).collect::<Vec<_>>().join(".")
    } else {
        state
    };
    let oauth2 = idp.provider_id == OAUTH2;
    // `AbstractOAuth2IdentityProvider.createAuthorizationUrl` takes the configured scope as it is; the OpenID Connect
    // provider's constructor makes it start with `openid`.
    let scope = if oauth2 {
        idp.config("defaultScope").unwrap_or_default().to_owned()
    } else {
        default_scope(idp)
    };
    let base = idp.config("authorizationUrl").unwrap_or_default();
    let mut params: Vec<String> = vec![
        format!("scope={}", qp(&scope)),
        format!("state={}", qp(&state)),
        "response_type=code".to_owned(),
        format!(
            "client_id={}",
            qp(idp.config("clientId").unwrap_or_default())
        ),
        format!(
            "redirect_uri={}",
            qp(&endpoint_url(
                request,
                realm,
                idp.alias.as_deref().unwrap_or_default()
            ))
        ),
    ];
    if config_true(idp, "loginHint")
        && let Some(hint) = tab.note("login_hint")
    {
        params.push(format!("login_hint={}", qp(hint)));
    }
    if config_true(idp, "uiLocales") {
        // `session.getContext().resolveLocale(null).toLanguageTag()`: the whole selector, `ui_locales` of the
        // authorization request (the client note) included.
        let i18n = crate::theme::messages::locale::RealmI18n {
            internationalization_enabled: realm.column_bool("internationalization_enabled"),
            default_locale: realm.column_str("default_locale").map(str::to_owned),
            supported_locales: realm.supported_locales(),
        };
        let inputs = super::browser::locale_inputs(request, Some(tab), None);
        let locale = crate::theme::messages::locale::resolve(&i18n, &inputs).to_language_tag();
        params.push(format!("ui_locales={}", qp(&locale)));
    }
    let prompt = idp
        .config("prompt")
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .or_else(|| tab.note("prompt").map(str::to_owned));
    if let Some(prompt) = prompt {
        params.push(format!("prompt={}", qp(&prompt)));
    }
    if config_true(idp, "pkceEnabled") {
        let verifier = crate::crypto::b64url(&crate::crypto::random_bytes(64));
        let method = idp.config("pkceMethod").unwrap_or_default().to_owned();
        let challenge = if method == "S256" {
            crate::crypto::b64url(&crate::crypto::sha256(verifier.as_bytes()))
        } else {
            verifier.clone()
        };
        tab.set_note(BROKER_CODE_CHALLENGE, &verifier);
        tab.set_note(BROKER_CODE_CHALLENGE_METHOD, &method);
        params.push(format!("code_challenge={}", qp(&challenge)));
        params.push(format!("code_challenge_method={}", qp(&method)));
    }
    // `appendForwardedParameters`: `acr_values` unless configured otherwise, from the request's notes.
    let forward = idp
        .config("forwardParameters")
        .unwrap_or("acr_values")
        .to_owned();
    for name in forward.split(',').map(str::trim) {
        let value = tab
            .note(&format!("client_request_param_{name}"))
            .or_else(|| tab.note(name))
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        if let Some(v) = value {
            params.push(format!("{name}={}", qp(&v)));
        }
    }
    if !oauth2 && !config_true(idp, "disableNonce") {
        let nonce = crate::crypto::b64url(&crate::crypto::random_bytes(16));
        tab.set_note(BROKER_NONCE, &nonce);
        params.push(format!("nonce={}", qp(&nonce)));
    }
    // `TestKeycloakOidcIdentityProviderFactory.createAuthorizationUrl` drops the client's `max_age` first when the
    // provider's `ignore-max-age-param` is set.
    let ignores_max_age = idp.provider_id == crate::realm::idps::TEST_KEYCLOAK_OIDC
        && config_true(idp, "ignore-max-age-param");
    if !oauth2
        && config_true(idp, "passMaxAge")
        && !ignores_max_age
        && let Some(max_age) = tab.note("max_age")
    {
        params.push(format!("max_age={}", qp(max_age)));
    }
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", params.join("&"))
}

/// `OAuth2IdentityProviderConfig.getDefaultScope` as the OIDC provider's constructor leaves it: `openid` when empty,
/// prefixed with `openid` when it lacks it.
fn default_scope(idp: &IdentityProvider) -> String {
    let scope = idp
        .config("defaultScope")
        .filter(|s| !s.is_empty())
        .unwrap_or("openid");
    if scope.contains("openid") {
        scope.to_owned()
    } else {
        format!("openid {scope}").trim().to_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// broker/{alias}/endpoint
// ---------------------------------------------------------------------------------------------------------------

/// `errorIdentityProviderLogin`: the `identity_provider_login_failure` event and a `502` error page of the context's
/// client.
fn login_failure(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    message: &str,
    event: &mut EventBuilder,
) -> Response {
    event.event(IDENTITY_PROVIDER_LOGIN);
    event.error("identity_provider_login_failure");
    with_reason(crate::theme::resources::error_page_with(
        realm,
        request,
        client,
        502,
        message,
        &[],
    ))
}

/// `IdentityBrokerState.encoded(state, realm)`: code, tab id, client id (a UUID's bytes, else the client id's) and
/// client data. `Err` when the client part is not base64url.
fn decode_state(realm: &Realm, state: &str) -> Result<Params, String> {
    let mut parts = state.splitn(4, '.');
    let code = parts.next();
    let tab_id = parts.next();
    let client = parts.next();
    let client_data = parts.next();
    let client_id = match client {
        None => None,
        Some(c) => {
            let bytes = crate::crypto::b64url_decode(c).ok_or_else(|| {
                format!("java.lang.IllegalArgumentException: Illegal base64 character in {c}")
            })?;
            let by_uuid = (bytes.len() >= 16)
                .then(|| uuid_text(&bytes[..16]))
                .and_then(|u| realm.any_client_by_id(&u))
                .map(|c| c.client_id.clone());
            Some(by_uuid.unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned()))
        }
    };
    let mut q = Vec::new();
    for (k, v) in [
        ("session_code", code.map(str::to_owned)),
        ("tab_id", tab_id.map(str::to_owned)),
        ("client_id", client_id),
        ("client_data", client_data.map(str::to_owned)),
    ] {
        if let Some(v) = v {
            q.push((k.to_owned(), v));
        }
    }
    Ok(Params(q))
}

async fn auth_response(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let q = super::login_actions::query(request);
    let Some(state) = q.first("state") else {
        log_redirect_error(
            "Redirection URL does not contain a state parameter",
            request,
            idp,
        );
        return Ok(login_failure(
            request,
            realm,
            None,
            "identityProviderMissingStateMessage",
            event,
        ));
    };
    let params = match decode_state(realm, state) {
        Ok(p) => p,
        Err(e) => {
            log_callback_failure(&e);
            return Ok(login_failure(
                request,
                realm,
                None,
                "identityProviderUnexpectedErrorMessage",
                event,
            ));
        }
    };
    let (mut root, mut tab) =
        match crate::stack::debug_boxed(|| parse_session_code(request, realm, &params, event))
            .await?
        {
            Parsed::Found(root, tab) => (root, tab),
            Parsed::Answer(r) => return Ok(cache_control(r, None)),
        };
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    if let Some(error) = q.first("error") {
        log_redirect_error("Redirection URL contains an error", request, idp);
        let alias = idp.alias.clone().unwrap_or_default();
        // `callback.cancelled` / `callback.error` of an account linking (`isDoingAccountLinking`).
        let retry = error == "temporarily_unavailable"
            && q.first("error_description") == Some("authentication_expired");
        if !retry {
            match super::broker_link::doing_account_linking(&root, &tab, &client, &alias) {
                super::broker_link::Linking::No => {}
                super::broker_link::Linking::Expired => {
                    save_untouched(&mut root, tab);
                    return Ok(super::broker_link::session_expired(request, realm));
                }
                super::broker_link::Linking::Yes => {
                    event.detail("identity_provider", Some(&alias));
                    let failure = match error {
                        "access_denied" => None,
                        "login_required" | "interaction_required" => Some(error),
                        _ => Some("identityProviderUnexpectedErrorMessage"),
                    };
                    return boxed(|| {
                        super::broker_link::finish_without_link(
                            request, realm, &client, root, tab, failure, event,
                        )
                    })
                    .await;
                }
            }
        }
        return match error {
            "access_denied" => {
                // `cancelled`: the browser flow again with the message.
                event.detail("identity_provider", Some(&alias));
                let name = crate::theme::login_forms::IdentityProviderView::of(idp).shown_name();
                crate::stack::debug_boxed(|| {
                    browser_authentication(
                        request,
                        realm,
                        &client,
                        root,
                        tab,
                        "access-denied-when-idp-auth",
                        vec![name],
                        event,
                    )
                })
                .await
            }
            "login_required" | "interaction_required" => {
                event.detail("identity_provider", Some(&alias));
                Ok(passive_error(request, realm, &client, &root, &tab, error))
            }
            "temporarily_unavailable"
                if q.first("error_description") == Some("authentication_expired") =>
            {
                // `retryLogin`.
                let location = authorization_url(request, realm, idp, &mut tab);
                save(&mut root, tab);
                event
                    .detail("identity_provider", Some(&alias))
                    .detail("login_retry", Some("true"));
                event.success();
                Ok(Headers::default().redirect_with(realm, 303, &location, false))
            }
            _ => {
                event.detail("identity_provider", Some(&alias));
                crate::stack::debug_boxed(|| {
                    browser_authentication(
                        request,
                        realm,
                        &client,
                        root,
                        tab,
                        "identityProviderUnexpectedErrorMessage",
                        Vec::new(),
                        event,
                    )
                })
                .await
            }
        };
    }
    let Some(code) = q.first("code") else {
        log_redirect_error(
            "Redirection URL neither contains a code nor error parameter",
            request,
            idp,
        );
        save_untouched(&mut root, tab);
        return Ok(login_failure(
            request,
            realm,
            Some(&client),
            "identityProviderMissingCodeOrErrorMessage",
            event,
        ));
    };
    let identity = match federated_identity(request, realm, idp, &tab, code) {
        Ok(identity) => identity,
        Err(Failure::Exception(e)) => {
            log_callback_failure(&e);
            save_untouched(&mut root, tab);
            return Ok(login_failure(
                request,
                realm,
                Some(&client),
                "identityProviderUnexpectedErrorMessage",
                event,
            ));
        }
        Err(Failure::Message(m)) => {
            save_untouched(&mut root, tab);
            return Ok(login_failure(request, realm, Some(&client), m, event));
        }
        Err(Failure::Answer(r)) => return Ok(r),
    };
    // `AUTH_TIME_BROKER`: with `passMaxAge`, the provider's `auth_time` is the new session's `AUTH_TIME`.
    if config_true(idp, "passMaxAge")
        && let Some(auth_time) = identity.id_token.get("auth_time")
    {
        tab.set_note(AUTH_TIME_BROKER, &java_string(auth_time));
    }
    boxed(|| {
        authenticated(
            request, realm, idp, &client, root, tab, identity, None, event,
        )
    })
    .await
}

/// `logErroneousRedirectUrlError`.
fn log_redirect_error(main: &str, request: &Request, idp: &IdentityProvider) {
    let url = format!(
        "{}{}",
        crate::hostname::frontend(request, None),
        request.target
    );
    log_error(&format!(
        "{main}. providerId={}, redirectionUrl={url}",
        idp.provider_id
    ));
}

/// `logger.error("Failed to make identity provider oauth callback", e)`.
fn log_callback_failure(e: &str) {
    log_error(&format!(
        "Failed to make identity provider oauth callback: {e}"
    ));
}

/// `IdentityBrokerService.browserAuthentication(authSession, message, parameters)`: the browser flow from the top
/// with the forwarded error, which shows its first form.
#[allow(clippy::too_many_arguments)]
async fn browser_authentication(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    message: &str,
    parameters: Vec<String>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.event("LOGIN");
    let flow = crate::stack::debug_boxed(|| browser::browser_flow_for(realm, client)).await?;
    let browser::Step::Challenge(e, form) = browser::start(&flow)? else {
        save(&mut root, tab);
        return Err("the browser flow without a form is not supported after a broker error".into());
    };
    tab.execution = Some(e.id.clone());
    let mut headers = Headers::default();
    headers.push("Cache-Control", browser::NO_BACK_BUTTON);
    let state = FormState {
        error: Some(("global".to_owned(), message.to_owned())),
        error_parameters: parameters,
        ..FormState::default()
    };
    let response = crate::stack::debug_boxed(|| {
        browser::form_page(
            request, realm, client, &root.id, &mut tab, form, state, headers,
        )
    })
    .await;
    save(&mut root, tab);
    event.rollback();
    Ok(response)
}

/// `checkPassiveLoginError`: `OIDCLoginProtocol.sendError` of `login_required` / `interaction_required` to the
/// client; the tab goes.
fn passive_error(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &RootSession,
    tab: &AuthSession,
    error: &str,
) -> Response {
    let types: Vec<&str> = tab
        .note("response_type")
        .unwrap_or("code")
        .split(' ')
        .collect();
    let mode = super::authorize::ResponseMode::parse(tab.note("response_mode"), &types)
        .unwrap_or(super::authorize::ResponseMode::Query);
    let target = tab
        .note("redirect_uri")
        .unwrap_or(&tab.redirect_uri)
        .to_owned();
    auth_session::remove_tab(&root.id, &tab.tab_id);
    let r = super::authorize::redirect_error_in(
        request,
        realm,
        client,
        &target,
        mode,
        error,
        None,
        tab.note("state"),
    )
    .unwrap_or_else(|| crate::theme::resources::server_error(realm, "unknown_error"));
    cache_control(r, None)
}

/// Why the code exchange or the identity failed.
pub(super) enum Failure {
    /// An exception: `identityProviderUnexpectedErrorMessage`, logged.
    Exception(String),
    /// An `IdentityBrokerException` with a message code.
    Message(&'static str),
    /// A `WebApplicationException`'s own answer.
    Answer(Response),
}

/// What `extractIdentity` gathers (`BrokeredIdentityContext`).
#[derive(Clone, Debug, Default)]
pub struct Identity {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub name: Option<String>,
    pub broker_user_id: String,
    pub broker_session_id: Option<String>,
    pub token_response: Value,
    pub id_token: Value,
    /// A SAML provider's data for `SAMLIdentityProvider.authenticationFinished`: the subject's NameID
    /// and the session index, as [`crate::saml::broker_endpoint::finished_notes`] reads them.
    pub saml: Option<Value>,
    /// `BrokeredIdentityContext.modelUsername` where an identity provider mapper set it
    /// ([`crate::saml::broker_endpoint`]'s username template mapper).
    pub model_username: Option<String>,
    /// `BrokeredIdentityContext.setUserAttribute`: the attributes the identity provider mappers import (name, values).
    pub attributes: Vec<(String, Vec<String>)>,
    /// The user info claim set (`AbstractJsonUserAttributeMapper.storeUserProfileForMapper`), when it was fetched.
    pub user_info: Option<Value>,
    /// The access token's claims when the provider's `isAccessTokenJWT` is set (`VALIDATED_ACCESS_TOKEN`).
    pub access_token: Option<Value>,
    /// An `oauth2` provider's access token (`AbstractOAuth2IdentityProvider.FEDERATED_ACCESS_TOKEN` in the context's
    /// data): the one thing its `authenticationFinished` puts in the user session.
    pub oauth2_access_token: Option<String>,
    /// `BrokeredIdentityContext.getToken`: the token response the provider's `storeToken` keeps on the federated
    /// identity ([`super::broker_token`]).
    pub token: Option<String>,
}

impl Identity {
    /// `BrokeredIdentityContext.getContextData` as the serialized context keeps it, for the mappers' claim lookups.
    pub(crate) fn context(&self) -> Value {
        let mut data = serde_json::Map::new();
        match &self.oauth2_access_token {
            Some(token) => {
                data.insert(FEDERATED_ACCESS_TOKEN.to_owned(), json!(token));
            }
            None => {
                data.insert(
                    FEDERATED_ACCESS_TOKEN_RESPONSE.to_owned(),
                    self.token_response.clone(),
                );
            }
        }
        if !self.id_token.is_null() {
            data.insert(
                super::broker_mappers::VALIDATED_ID_TOKEN.to_owned(),
                self.id_token.clone(),
            );
        }
        if let Some(t) = &self.access_token {
            data.insert(
                super::broker_mappers::VALIDATED_ACCESS_TOKEN.to_owned(),
                t.clone(),
            );
        }
        if let Some(i) = &self.user_info {
            data.insert(super::broker_mappers::USER_INFO.to_owned(), i.clone());
        }
        // The SAML provider's data, where the SAML mappers read the assertion's attributes.
        if let Some(saml) = &self.saml {
            data.insert(SAML_CONTEXT.to_owned(), saml.clone());
        }
        json!({ "contextData": data })
    }
}

fn exception(e: impl Into<String>) -> Failure {
    Failure::Exception(format!(
        "org.keycloak.broker.provider.IdentityBrokerException: {}",
        e.into()
    ))
}

/// `generateTokenRequest`, the token endpoint's answer, then `OIDCIdentityProvider.getFederatedIdentity` and the
/// nonce check of `preprocessFederatedIdentity`.
fn federated_identity(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    tab: &AuthSession,
    code: &str,
) -> Result<Identity, Failure> {
    let token_url = idp.config("tokenUrl").unwrap_or_default().to_owned();
    let redirect_uri = endpoint_url(request, realm, idp.alias.as_deref().unwrap_or_default());
    let mut params: Vec<(&str, String)> = vec![
        ("code", code.to_owned()),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code".to_owned()),
    ];
    if config_true(idp, "pkceEnabled")
        && let Some(verifier) = tab.note(BROKER_CODE_CHALLENGE)
    {
        params.push(("code_verifier", verifier.to_owned()));
    }
    let mut headers: Vec<(&str, String)> = Vec::new();
    authenticate_token_request(realm, idp, &token_url, &mut headers, &mut params)?;
    if crate::realm::idps::is_keycloak_oidc(&idp.provider_id) {
        params.push(("client_session_state", "n/a".to_owned()));
    }
    let form = params;
    let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let answer = crate::outgoing::blocking(|| {
        crate::outgoing::post_form_simple_http(&token_url, &header_refs, &form_refs)
    })
    .map_err(Failure::Exception)?;
    let body = String::from_utf8_lossy(&answer.body).into_owned();
    if !(200..400).contains(&answer.status) {
        log_error(&format!(
            "Unexpected response from token endpoint {token_url}. status={}, response={body}",
            answer.status
        ));
        return Err(Failure::Message("identityProviderUnexpectedErrorMessage"));
    }
    let now = crate::clock::seconds(crate::clock::current_time_millis());
    if idp.provider_id == OAUTH2 {
        let mut identity = oauth2_identity(idp, &body)?;
        if idp.store_token == Some(true) {
            identity.token = super::broker_token::oauth2_login_token(&body, now);
        }
        return Ok(identity);
    }
    let token_response: Value = serde_json::from_str(&body)
        .map_err(|_| exception("Could not decode access token response."))?;
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let Some(access_token) = text(&token_response, "access_token") else {
        return Err(exception(format!(
            "No access_token from server. error='{}', error_description='{}', error_uri='{}'",
            text(&token_response, "error").unwrap_or("null".into()),
            text(&token_response, "error_description").unwrap_or("null".into()),
            text(&token_response, "error_uri").unwrap_or("null".into()),
        )));
    };
    let id_token = validate_token(realm, idp, text(&token_response, "id_token").as_deref())?;
    // `isAuthTimeExpired`: with `passMaxAge`, an ID token whose `auth_time` plus the client's `max_age` is past was
    // not a re-authentication.
    if config_true(idp, "passMaxAge")
        && let Some(max_age) = tab.note("max_age")
    {
        let auth_time = id_token
            .get("auth_time")
            .map_or(0, |v| java_string(v).parse::<i64>().unwrap_or(0));
        let max_age = max_age
            .parse::<i64>()
            .map_err(|e| Failure::Exception(e.to_string()))?;
        if auth_time + max_age < crate::clock::current_time() {
            return Err(exception(
                "User not re-authenticated by the target OpenID Provider",
            ));
        }
    }
    let mut identity =
        extract_identity(realm, idp, &token_response, Some(&access_token), &id_token)?;
    if Some(identity.id.as_str()) != id_token.get("sub").and_then(Value::as_str) {
        return Err(exception(
            "Mismatch between the subject in the id_token and the subject from the user_info endpoint",
        ));
    }
    if config_true(idp, "filteredByClaim") {
        let name = idp.config("claimFilterName").unwrap_or_default();
        let wanted = idp.config("claimFilterValue").unwrap_or_default();
        let values: Vec<String> = match id_token.get(name) {
            None => {
                return Err(Failure::Message(
                    "federatedIdentityUnmatchedEssentialClaimMessage",
                ));
            }
            Some(Value::Array(a)) => a.iter().map(java_string).collect(),
            Some(v) => vec![java_string(v)],
        };
        let re = regex::Regex::new(&format!("^(?:{wanted})$"))
            .map_err(|e| Failure::Exception(e.to_string()))?;
        if !values.iter().any(|v| re.is_match(v)) {
            return Err(Failure::Message(
                "federatedIdentityUnmatchedEssentialClaimMessage",
            ));
        }
    }
    identity.token_response = token_response;
    if idp.store_token == Some(true) {
        identity.token = Some(super::broker_token::oidc_login_token(&body, now));
    }
    if idp.provider_id == crate::realm::idps::TEST_KEYCLOAK_OIDC {
        test_keycloak_oidc_identity(idp, &mut identity);
    }
    // `preprocessFederatedIdentity`: the nonce the login sent comes back in the ID token.
    if !config_true(idp, "disableNonce") {
        let Some(nonce) = id_token.get("nonce").and_then(Value::as_str) else {
            return Err(exception(format!(
                "OpenID Provider [{}] did not return a nonce",
                idp.provider_id
            )));
        };
        if tab.note(BROKER_NONCE) != Some(nonce) {
            let body = r#"{"error":"invalid_token","error_description":"invalid nonce"}"#;
            let r = Response::new(400)
                .header("content-length", body.len().to_string())
                .header("Content-Type", "application/json");
            return Err(Failure::Answer(
                crate::realm::http::security_headers(r, Some(realm), false).body(body),
            ));
        }
    }
    Ok(identity)
}

/// `AbstractOAuth2IdentityProvider.authenticateTokenRequest`: the provider's client authentication on the token
/// request, by `clientAuthMethod`: a signed assertion (`client_secret_jwt`, `private_key_jwt`), an `Authorization:
/// Basic` header (`client_secret_basic` with `BasicAuthHelper.RFC6749`'s URL-encoded credentials,
/// `client_secret_basic_unencoded` with `SimpleHttp.authBasic`'s raw ones) or the `client_id` and `client_secret`
/// form parameters (`client_secret_post`, and any other value).
pub(super) fn authenticate_token_request(
    realm: &Realm,
    idp: &IdentityProvider,
    token_url: &str,
    headers: &mut Vec<(&'static str, String)>,
    params: &mut Vec<(&'static str, String)>,
) -> Result<(), Failure> {
    let client_id = idp.config("clientId").unwrap_or_default().to_owned();
    // `session.vault().getStringSecret(getConfig().getClientSecret())`, `.orElse` the value itself.
    let secret = crate::realm::keys::vault_secret(
        idp.config("clientSecret").unwrap_or_default(),
        &realm.name,
    );
    let method = idp
        .config("clientAuthMethod")
        .unwrap_or("client_secret_post");
    match method {
        "client_secret_jwt" | "private_key_jwt" => {
            let assertion = client_assertion(realm, idp, token_url, method, &client_id, &secret)?;
            params.push((
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ));
            params.push(("client_assertion", assertion));
            params.push(("client_id", client_id));
        }
        "client_secret_basic" => {
            let credentials = format!(
                "{}:{}",
                crate::outgoing::form_encode(&client_id),
                crate::outgoing::form_encode(&secret)
            );
            headers.push((
                "Authorization",
                format!("Basic {}", crate::crypto::b64(credentials.as_bytes())),
            ));
        }
        "client_secret_basic_unencoded" => {
            let credentials = format!("{client_id}:{secret}");
            headers.push((
                "Authorization",
                format!("Basic {}", crate::crypto::b64(credentials.as_bytes())),
            ));
        }
        _ => {
            params.push(("client_id", client_id));
            params.push(("client_secret", secret));
        }
    }
    Ok(())
}

/// `generateToken` signed as `getSignatureContext` signs it (`JWSBuilder` with `type(JWT)`, the header `{"alg":..,
/// "typ" : "JWT","kid" : ..,"x5t" : ..}`, the last two when there are any): `client_secret_jwt` is an HMAC with the
/// client secret (HS256 unless `clientAssertionSigningAlg`), `private_key_jwt` the realm's active key of that
/// algorithm (RS256 by default), with `x5t` when `jwtX509HeadersEnabled` and the key is RSA.
fn client_assertion(
    realm: &Realm,
    idp: &IdentityProvider,
    token_url: &str,
    method: &str,
    client_id: &str,
    secret: &str,
) -> Result<String, Failure> {
    use crate::oidc::jose;
    use crate::realm::Material;
    let configured = idp
        .config("clientAssertionSigningAlg")
        .filter(|a| !a.is_empty());
    let audience = idp
        .config("clientAssertionAudience")
        .filter(|a| !a.trim().is_empty())
        .unwrap_or(token_url);
    let now = crate::clock::current_time();
    let json = |s: &str| serde_json::to_string(s).unwrap_or_default();
    // `JsonWebToken`'s properties as Jackson writes them: exp, iat, jti, iss, aud, sub, typ.
    let payload = format!(
        r#"{{"exp":{},"iat":{now},"jti":{},"iss":{},"aud":{},"sub":{},"typ":"JWT"}}"#,
        now + realm.column_i64("access_code_lifespan"),
        json(&crate::crypto::secure_uuid()),
        json(client_id),
        json(audience),
        json(client_id),
    );
    let (alg, kid, x5t, sign): (
        String,
        Option<String>,
        Option<String>,
        Box<dyn Fn(&[u8]) -> Option<Vec<u8>>>,
    ) = if method == "client_secret_jwt" {
        let alg = configured.unwrap_or("HS256").to_owned();
        let secret = secret.as_bytes().to_vec();
        let mac_alg = alg.clone();
        let sign = move |data: &[u8]| match mac_alg.as_str() {
            "HS256" => Some(jose::hmac_sha256(&secret, data)),
            "HS384" => Some(jose::hmac_sha384(&secret, data)),
            "HS512" => Some(jose::hmac_sha512(&secret, data)),
            _ => None,
        };
        (alg, None, None, Box::new(sign))
    } else {
        let alg = configured.unwrap_or("RS256").to_owned();
        let key = realm
            .active_key("SIG", &alg)
            .ok_or_else(|| {
                exception(format!(
                    "No active key for {alg} to sign the client assertion"
                ))
            })?
            .clone();
        let x5t = match &key.material {
            Material::Rsa {
                certificate: Some(cert),
                ..
            } if config_true(idp, "jwtX509HeadersEnabled") => Some(cert.x5t()),
            _ => None,
        };
        let kid = key.kid.clone();
        let sign_alg = alg.clone();
        let sign = move |data: &[u8]| match &key.material {
            Material::Rsa { key, .. } => key.sign_jws(&sign_alg, data),
            Material::Ec { key, .. } => {
                Some(key.sign_jws(&crate::crypto::jws_digest(&sign_alg, data)?))
            }
            Material::Okp { key, .. } if sign_alg == "EdDSA" => key.sign(data),
            Material::Okp { .. } | Material::Secret(_) => None,
        };
        (alg, Some(kid), x5t, Box::new(sign))
    };
    let mut header = format!(r#"{{"alg":{},"typ" : "JWT""#, json(&alg));
    if let Some(kid) = &kid {
        header.push_str(&format!(r#","kid" : {}"#, json(kid)));
    }
    if let Some(x5t) = &x5t {
        header.push_str(&format!(r#","x5t" : {}"#, json(x5t)));
    }
    header.push('}');
    let input = format!(
        "{}.{}",
        crate::crypto::b64url(header.as_bytes()),
        crate::crypto::b64url(payload.as_bytes())
    );
    let signature = sign(input.as_bytes())
        .ok_or_else(|| exception(format!("Cannot sign the client assertion with {alg}")))?;
    Ok(format!("{input}.{}", crate::crypto::b64url(&signature)))
}

/// `Objects.toString` of a claim value.
fn java_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `OIDCIdentityProvider.parseTokenInput`: a JWE is decrypted with the realm's `ENC` key (the header's `kid`, else the
/// active key of the header's `alg`), and its content is a JWS whose signature verifies when `validateSignature` is
/// on, or, for the user info (`should_be_signed` false), the plain content. Returns the claims' bytes.
fn parse_token_input(
    realm: &Realm,
    idp: &IdentityProvider,
    encoded: &str,
    should_be_signed: bool,
) -> Result<Vec<u8>, Failure> {
    use super::authorize::request_jwe::{self, Decrypted};
    let verified = |jws: Jws| -> Result<Vec<u8>, Failure> {
        if config_true(idp, "validateSignature")
            && !crate::outgoing::blocking(|| {
                super::federated::verify_signature(&realm.id, idp, &jws)
            })
        {
            return Err(exception("token signature validation failed"));
        }
        Ok(jws.content)
    };
    if encoded.split('.').count() != 5 {
        let jws = Jws::parse(encoded).map_err(|e| exception(format!("Invalid token: {e}")))?;
        return verified(jws);
    }
    // `JOSEParser.parse`: the header of a JWE is JSON.
    let header: Value = encoded
        .split('.')
        .next()
        .and_then(|h| crate::oidc::client_jws::java_b64url_decode(h).ok())
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or_else(|| exception("Invalid token type"))?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("null");
    let kid = header.get("kid").and_then(Value::as_str);
    let has_key = realm.keys.iter().any(|k| {
        k.key_use == "ENC"
            && kid.is_none_or(|kid| k.kid == kid)
            && (kid.is_some() || k.public_key_der().is_some())
    });
    if !has_key {
        return Err(exception(format!(
            "Private key not found in the realm to decrypt token algorithm {alg}"
        )));
    }
    let content = match request_jwe::decrypt(realm, encoded, &header) {
        Ok(Decrypted::Content(c)) => c,
        _ => return Err(exception("Invalid token")),
    };
    let text = String::from_utf8_lossy(&content).into_owned();
    match Jws::parse(&text) {
        Ok(jws) => verified(jws),
        Err(_) if should_be_signed => Err(exception("Token is not a signed JWS")),
        // The token is only encrypted (user info).
        Err(_) => Ok(content),
    }
}

/// `OIDCIdentityProvider.validateToken(encodedToken, false)`: `parseTokenInput` (a JWE is decrypted, a JWS whose
/// signature verifies when `validateSignature` is on), then active, audience, `azp` and issuer.
pub(super) fn validate_token(
    realm: &Realm,
    idp: &IdentityProvider,
    encoded: Option<&str>,
) -> Result<Value, Failure> {
    validate_token_with(realm, idp, encoded, false)
}

/// `OIDCIdentityProvider.validateToken(encodedToken, ignoreAudience)`: the token exchange ignores the audience
/// (`validateToken(subjectToken, true)`).
pub(super) fn validate_token_with(
    realm: &Realm,
    idp: &IdentityProvider,
    encoded: Option<&str>,
    ignore_audience: bool,
) -> Result<Value, Failure> {
    let Some(encoded) = encoded else {
        return Err(exception("No token from server."));
    };
    let content = parse_token_input(realm, idp, encoded, true)?;
    let token: Value = serde_json::from_slice(&content).map_err(|_| exception("Invalid token"))?;
    let now = crate::clock::current_time();
    let skew = idp.allowed_clock_skew();
    let exp = token.get("exp").and_then(Value::as_i64).unwrap_or(0);
    let nbf = token.get("nbf").and_then(Value::as_i64);
    if (exp != 0 && now > exp + skew) || nbf.is_some_and(|n| now < n - skew) {
        return Err(exception("Token is no longer valid"));
    }
    let client_id = idp.config("clientId").unwrap_or_default();
    let audience = match token.get("aud") {
        Some(Value::String(a)) => a == client_id,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !ignore_audience && !audience {
        return Err(exception("Wrong audience from token."));
    }
    if !ignore_audience
        && let Some(azp) = token.get("azp").and_then(Value::as_str)
        && azp != client_id
    {
        return Err(exception("Token issued for does not match client id"));
    }
    if let Some(trusted) = idp.issuer().filter(|i| !i.is_empty()) {
        let iss = token.get("iss").and_then(Value::as_str);
        if !trusted.split(',').any(|t| iss == Some(t.trim())) {
            return Err(exception(format!(
                "Wrong issuer from token. Got: {} expected: {trusted}",
                iss.unwrap_or("null")
            )));
        }
    }
    Ok(token)
}

/// `OIDCIdentityProvider.extractIdentity`: the ID token's claims, replaced by the user info endpoint's when it is
/// configured and not disabled.
///
/// `token_response` is null and `access_token` none for the token exchange's identity (no user info call without an
/// access token, no token response data).
pub(super) fn extract_identity(
    realm: &Realm,
    idp: &IdentityProvider,
    token_response: &Value,
    access_token: Option<&str>,
    id_token: &Value,
) -> Result<Identity, Failure> {
    let claim = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    // `getJsonProperty`: text of any non-null value, empty as null.
    let property = |v: &Value, k: &str| match v.get(k) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(other) => Some(other.to_string()),
    };
    let mut id = claim(id_token, "sub").unwrap_or_default();
    let mut name = claim(id_token, "name");
    let mut given = claim(id_token, "given_name");
    let mut family = claim(id_token, "family_name");
    let mut username = claim(id_token, "preferred_username");
    let mut email = claim(id_token, "email");
    let mut user_info_node = None;
    let user_info_url = idp.config("userInfoUrl").filter(|u| !u.is_empty());
    if !config_true(idp, "disableUserInfo")
        && let Some(url) = user_info_url
        && let Some(access_token) = access_token
    {
        let auth = format!("Bearer {access_token}");
        let answer =
            crate::outgoing::blocking(|| crate::outgoing::get(url, &[("Authorization", &auth)]))
                .map_err(Failure::Exception)?;
        if answer.status != 200 {
            let body = String::from_utf8_lossy(&answer.body).into_owned();
            return Err(exception(format!("Failed to invoke url [{url}]: {body}")));
        }
        let content_type = answer
            .header("content-type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let media = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let info: Value = if media == "application/json" {
            serde_json::from_slice(&answer.body).map_err(|e| Failure::Exception(e.to_string()))?
        } else if media == "application/jwt" {
            let text = String::from_utf8_lossy(&answer.body).into_owned();
            let content = parse_token_input(realm, idp, &text, false)?;
            serde_json::from_slice(&content).map_err(|e| Failure::Exception(e.to_string()))?
        } else {
            return Err(Failure::Exception(format!(
                "java.lang.RuntimeException: Unsupported content-type [{content_type}] in response from [{url}]."
            )));
        };
        id = property(&info, "sub").unwrap_or_default();
        name = property(&info, "name");
        given = property(&info, "given_name");
        family = property(&info, "family_name");
        username = property(&info, "preferred_username");
        email = property(&info, "email");
        user_info_node = Some(info);
    }
    let alias = idp.alias.clone().unwrap_or_default();
    let username = username
        .or_else(|| email.clone())
        .unwrap_or_else(|| id.clone());
    let (given, family) = if given.is_none() && family.is_none() {
        split_name(name.as_deref())
    } else {
        (given, family)
    };
    Ok(Identity {
        broker_user_id: format!("{alias}.{id}"),
        broker_session_id: claim(token_response, "session_state").map(|s| format!("{alias}.{s}")),
        name: None,
        first_name: given,
        last_name: family,
        email,
        username,
        id,
        token_response: Value::Null,
        token: None,
        id_token: id_token.clone(),
        saml: None,
        model_username: None,
        attributes: Vec::new(),
        user_info: user_info_node,
        // `processAccessTokenResponse`: a JWT access token's claims (`isAccessTokenJWT`).
        // `KeycloakOIDCIdentityProvider` forces it (`config.setAccessTokenJwt(true)`).
        access_token: if !token_response.is_null()
            && (crate::realm::idps::is_keycloak_oidc(&idp.provider_id)
                || config_true(idp, "isAccessTokenJWT"))
        {
            access_token
                .and_then(|t| Jws::parse(t).ok())
                .and_then(|jws| serde_json::from_slice(&jws.content).ok())
        } else {
            None
        },
        oauth2_access_token: None,
    })
}

/// `BrokeredIdentityContext.setName`: the text before the last space is the first name and the text after it the last
/// name; without a space it is all first name.
fn split_name(name: Option<&str>) -> (Option<String>, Option<String>) {
    match name {
        None => (None, None),
        Some(n) => match n.rfind(' ') {
            Some(i) => (Some(n[..i].to_owned()), Some(n[i + 1..].to_owned())),
            None => (Some(n.to_owned()), None),
        },
    }
}

/// `AbstractOAuth2IdentityProvider.extractTokenFromResponse`: the JSON answer's text property (blank is none), or the
/// first `name=value` of a form-encoded one.
fn extract_token(response: &str, name: &str) -> Result<Option<String>, Failure> {
    if response.starts_with('{') {
        let node: Value = serde_json::from_str(response).map_err(|e| {
            exception(format!(
                "Could not extract token [{name}] from response [{response}] due: {e}"
            ))
        })?;
        return Ok(node
            .get(name)
            .and_then(Value::as_str)
            .filter(|t| !t.trim().is_empty())
            .map(str::to_owned));
    }
    let needle = format!("{name}=");
    Ok(response.find(&needle).and_then(|at| {
        let rest = &response[at + needle.len()..];
        let value = rest.split('&').next().unwrap_or_default();
        (!value.is_empty()).then(|| value.to_owned())
    }))
}

/// `AbstractOAuth2IdentityProvider.getFederatedIdentity` of `OAuth2IdentityProvider`: the access token of the token
/// endpoint's answer, then the identity from the user info endpoint's claims (`userIDClaim`, `userNameClaim`,
/// `emailClaim` and the name claims, each with the config class's default). There is no ID token.
fn oauth2_identity(idp: &IdentityProvider, response: &str) -> Result<Identity, Failure> {
    let Some(access_token) = extract_token(response, "access_token")? else {
        return Err(exception(format!(
            "No access token available in OAuth server response: {response}"
        )));
    };
    let user_info_url = idp.config("userInfoUrl").unwrap_or_default();
    let auth = format!("Bearer {access_token}");
    let profile = |why: String| exception(format!("Error while fetching user profile: {why}"));
    let answer = crate::outgoing::blocking(|| {
        crate::outgoing::get(
            user_info_url,
            &[("Authorization", &auth), ("Accept", "application/json")],
        )
    })
    .map_err(profile)?;
    if !(200..300).contains(&answer.status) {
        return Err(profile(
            "Unexpected response from user profile endpoint".to_owned(),
        ));
    }
    let content_type = answer.header("content-type").unwrap_or_default().to_owned();
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media != "application/json" {
        return Err(profile(format!(
            "Unsupported content-type [{content_type}] in response from [{user_info_url}]."
        )));
    }
    let info: Value = serde_json::from_slice(&answer.body).map_err(|e| profile(e.to_string()))?;
    // `getJsonProperty`: text of any non-null value, empty as null.
    let property = |claim: &str, default: &str| {
        let key = idp.config(claim).unwrap_or(default);
        match info.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
            Some(other) => Some(other.to_string()),
        }
    };
    let id = property("userIDClaim", "sub");
    let given = property("givenNameClaim", "given_name");
    let family = property("familyNameClaim", "family_name");
    let (given, family) = if given.is_none() && family.is_none() {
        split_name(property("fullNameClaim", "name").as_deref())
    } else {
        (given, family)
    };
    let email = property("emailClaim", "email");
    let username = property("userNameClaim", "preferred_username")
        .or_else(|| email.clone())
        .or_else(|| id.clone());
    let alias = idp.alias.clone().unwrap_or_default();
    Ok(Identity {
        broker_user_id: format!("{alias}.{}", id.as_deref().unwrap_or("null")),
        id: id.unwrap_or_default(),
        username: username.unwrap_or_default(),
        email,
        first_name: given,
        last_name: family,
        user_info: Some(info),
        oauth2_access_token: Some(access_token),
        ..Identity::default()
    })
}

/// `TestKeycloakOidcIdentityProviderFactory`'s `getFederatedIdentity`: the `preferred-username` setting replaces the
/// brokered username, and with `use-single-refresh-token` only a username's first login keeps its refresh token (the
/// usernames seen live in a `static` set of the Java class: the server's lifetime, every provider).
fn test_keycloak_oidc_identity(idp: &IdentityProvider, identity: &mut Identity) {
    static USERNAMES: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
        std::sync::Mutex::new(None);
    if let Some(preferred) = idp.config("preferred-username") {
        identity.username = preferred.to_owned();
    }
    if config_true(idp, "use-single-refresh-token") {
        let first = USERNAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(Default::default)
            .insert(identity.username.clone());
        if !first && let Some(response) = identity.token_response.as_object_mut() {
            response.remove("refresh_token");
            identity.token = identity
                .token
                .as_deref()
                .map(super::broker_token::without_refresh_token);
        }
    }
}

/// `LegacyIdIdentityProvider.LEGACY_ID`.
const LEGACY_ID: &str = "3.14159265359";

/// `UserProvider.getUserByFederatedIdentity(realm, {alias, userId})`.
pub(super) async fn user_by_federated_identity(
    realm: &Realm,
    alias: &str,
    user_id: &str,
) -> Result<Option<User>, String> {
    let rows = crate::store::backend()
        .select(
            "federated_identity",
            &[
                ("realm_id", json!(realm.id)),
                ("identity_provider", json!(alias)),
                ("federated_user_id", json!(user_id)),
            ],
        )
        .await?;
    if let Some(row) = rows.first() {
        return crate::stack::debug_boxed(|| crate::users::by_id(row.str("user_id"))).await;
    }
    // `UserStorageManager.getUserByFederatedIdentity` then asks the federated storage: `broker_link`.
    let links = crate::store::backend()
        .select(
            "broker_link",
            &[
                ("realm_id", json!(realm.id)),
                ("identity_provider", json!(alias)),
                ("broker_user_id", json!(user_id)),
            ],
        )
        .await?;
    match links.first() {
        None => Ok(None),
        Some(row) => crate::stack::debug_boxed(|| crate::users::by_id(row.str("user_id"))).await,
    }
}

/// `validateUser`'s refusal: a disabled user, or one the brute force protector disabled temporarily.
pub(super) fn user_disabled_error(realm: &Realm, user: &User) -> Option<&'static str> {
    if !user.enabled {
        Some("user_disabled")
    } else if crate::admin::attack_detection::brute_force_protected(realm)
        && crate::admin::attack_detection::temporarily_disabled(realm, &user.id)
    {
        Some("user_temporarily_disabled")
    } else {
        None
    }
}

/// `IdentityBrokerService.authenticated`: a user linked to the identity logs in (`validateUser`, then
/// `finishBrokerAuthentication`); an unknown identity starts first broker login.
#[allow(clippy::too_many_arguments)]
async fn authenticated(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    identity: Identity,
    cookies: Option<super::cookies::Cookies<'_>>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let mut identity = identity;
    // `preprocessFederatedIdentity` of the provider's mappers.
    super::broker_mappers::preprocess(
        realm,
        idp.alias.as_deref().unwrap_or_default(),
        &mut identity,
    );
    // `BrokeredIdentityContext.getUsername`: lower case unless the provider keeps the original case.
    if !idp
        .config("caseSensitiveOriginalUsername")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        identity.username = identity.username.to_lowercase();
    }
    let alias = idp.alias.clone().unwrap_or_default();
    event
        .event(IDENTITY_PROVIDER_LOGIN)
        .detail("redirect_uri", Some(&tab.redirect_uri))
        .detail("identity_provider", Some(&alias))
        .detail("identity_provider_identity", Some(&identity.username))
        .detail(
            "identity_provider_broker_session_id",
            identity.broker_session_id.as_deref(),
        );
    let mut found =
        crate::stack::debug_boxed(|| user_by_federated_identity(realm, &alias, &identity.id))
            .await?;
    // `context.getLegacyId()`: the old suite's `legacy-id-idp` gives its users' former identity id.
    let mut via_legacy = false;
    if found.is_none() && idp.provider_id == crate::realm::idps::LEGACY_ID_IDP {
        found = crate::stack::debug_boxed(|| user_by_federated_identity(realm, &alias, LEGACY_ID))
            .await?;
        via_legacy = found.is_some();
    }
    // `isDoingAccountLinking`: a `kc_action=idp_link` or a client-initiated link asked for this login.
    match super::broker_link::doing_account_linking(&root, &tab, client, &alias) {
        super::broker_link::Linking::No => {}
        super::broker_link::Linking::Expired => {
            save_untouched(&mut root, tab);
            return Ok(super::broker_link::session_expired(request, realm));
        }
        super::broker_link::Linking::Yes => {
            return boxed(|| {
                super::broker_link::perform_account_linking(
                    request, realm, idp, client, root, tab, identity, found, cookies, event,
                )
            })
            .await;
        }
    }
    let Some(user) = found else {
        // Another provider's first broker login is in progress: this one is nested in it (`ctx0 != null`).
        let state = required_actions::state(&root.id, &tab.tab_id);
        if state.note(BROKERED_CONTEXT_NOTE).is_some() {
            return Ok(nested_first_broker_login(
                request, realm, &mut root, tab, state, &identity, idp, cookies,
            ));
        }
        return Ok(first_broker_login(
            request, realm, &mut root, tab, &identity, idp, cookies,
        ));
    };
    tab.attempted_username = Some(user.username.clone());
    // `validateUser`: a disabled user, or one the brute force protector disabled temporarily.
    if let Some(error) = user_disabled_error(realm, &user) {
        event.error(error);
        // `ErrorPage.error` generates no code, so the root session's timestamp stays (scenario
        // `broker_user_disabled_timestamp`).
        save_untouched(&mut root, tab.clone());
        // `ErrorPage.error(session, authSession, …)` (`IdentityBrokerService.java:682`): the page carries the tab's
        // restart link and `checkAuthSession`.
        return Ok(crate::stack::debug_boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                Headers::default(),
                false,
                400,
                "accountDisabledMessage",
                &[],
            )
        })
        .await);
    }
    // `updateFederatedIdentity`: the sync mode's updates of the user.
    let mut mapper_notes: Vec<(String, String)>;
    let user = {
        let context = brokered_context(realm, &identity, idp);
        // The mappers' user session notes: `preprocessFederatedIdentity`'s, then `updateBrokeredUser`'s.
        mapper_notes = super::broker_mappers::session_notes(
            realm,
            &alias,
            &context,
            super::broker_mappers::NoteStep::Preprocess,
        );
        mapper_notes.extend(super::broker_mappers::session_notes(
            realm,
            &alias,
            &context,
            super::broker_mappers::NoteStep::Update(idp),
        ));
        let current = crate::store::backend()
            .select(
                "federated_identity",
                &[
                    ("identity_provider", json!(alias)),
                    ("user_id", json!(user.id)),
                ],
            )
            .await?;
        let federated = current.first().and_then(|r| r.opt("federated_username"));
        let stored_token = current
            .first()
            .and_then(|r| r.opt("token"))
            .map(str::to_owned);
        let mut writes = crate::stack::debug_boxed(|| {
            super::broker_mappers::update_brokered_user(
                realm,
                idp,
                &context,
                &user,
                federated.as_deref(),
            )
        })
        .await
        .map_err(|e| match e {
            super::broker_mappers::Failure::Store(e)
            | super::broker_mappers::Failure::Mapper(e) => e,
        })?;
        // `updateToken`: a new token replaces the stored one, which only lends its refresh token to a new one that
        // has none.
        if idp.store_token == Some(true) && identity.token != stored_token {
            let token = match (&stored_token, &identity.token) {
                (Some(previous), Some(new)) => {
                    Some(super::broker_token::merge_on_login(previous, new))
                }
                (_, new) => new.clone(),
            };
            writes.push(crate::store::Write::Update {
                table: "federated_identity",
                key: vec![
                    ("identity_provider", json!(alias)),
                    ("user_id", json!(user.id)),
                ],
                set: vec![("token", token.map_or(Value::Null, Value::String))],
            });
        }
        if writes.is_empty() {
            user
        } else {
            // The mappers' role grants and revocations, group joins and leaves reach the workflows' event listener.
            let workflow_events = match crate::stack::debug_boxed(|| {
                crate::workflows::engine::prepare(realm, &writes, Vec::new())
            })
            .await
            {
                Ok(events) => events,
                Err(response) => return Ok(response),
            };
            crate::stack::debug_boxed(|| crate::store::backend().execute(&writes)).await?;
            if let Err(response) =
                crate::workflows::engine::submit_or_timeout(&realm.id, workflow_events).await
            {
                return Ok(response);
            }
            crate::stack::debug_boxed(|| crate::users::by_id(&user.id))
                .await?
                .unwrap_or(user)
        }
    };
    // `migrateFederatedIdentityId`: the link found by the legacy id gets the new one (the id is part of its key, so
    // upstream recreates it; the token is kept).
    if via_legacy {
        crate::store::backend()
            .execute(&[crate::store::Write::Update {
                table: "federated_identity",
                key: vec![
                    ("identity_provider", json!(alias)),
                    ("user_id", json!(user.id)),
                ],
                set: vec![("federated_user_id", json!(identity.id))],
            }])
            .await?;
    }
    // `finishOrRedirectToPostBrokerLogin(authSession, context, false)`: the provider's post broker login flow first
    if idp.post_broker_login_flow_id.is_some() {
        let mut state = required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        apply_session_notes(&mut state, &mapper_notes);
        let context = brokered_context(realm, &identity, idp);
        return Ok(super::first_broker_login::post_broker::redirect(
            request, realm, &mut root, tab, state, &context, false, cookies,
        ));
    }
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    state.user_id = Some(user.id.clone());
    apply_session_notes(&mut state, &mapper_notes);
    // `afterPostBrokerLoginFlowSuccess` with another provider's first broker login in progress: the account linking
    // goes on with `afterFirstBrokerLogin`.
    if state.note(BROKERED_CONTEXT_NOTE).is_some() {
        required_actions::put_state(&root.id, &tab.tab_id, state.clone());
        return crate::stack::debug_boxed(|| {
            super::first_broker_login::resume_after_nested(
                request,
                realm,
                event,
                root,
                tab,
                client.clone(),
                state,
                false,
            )
        })
        .await;
    }
    // `finishBrokerAuthentication`: the broker session and user ids, the federated tokens, and the provider in the
    // user session's notes.
    if let Some(sid) = &identity.broker_session_id {
        state.set_note("BROKER_SESSION_ID", sid);
    }
    state.set_note("BROKER_USER_ID", &identity.broker_user_id);
    match &identity.saml {
        Some(saml) => {
            finish_saml_broker_authentication(&mut state, &alias, &identity.username, saml)
        }
        None => match &identity.oauth2_access_token {
            Some(token) => {
                finish_oauth2_broker_authentication(&mut state, &alias, &identity.username, token)
            }
            None => finish_broker_authentication(
                &mut state,
                &alias,
                &identity.username,
                &identity.token_response,
            ),
        },
    }
    required_actions::put_state(&root.id, &tab.tab_id, state);
    event
        .event("LOGIN")
        .detail("identity_provider", Some(&alias))
        .detail("identity_provider_identity", Some(&identity.username));
    save(&mut root, tab.clone());
    let cookies = cookies.unwrap_or_else(|| super::cookies::Cookies::new(request, realm));
    // The redirect is `IdentityBrokerService`'s own: the generic security headers, not the login forms'.
    crate::stack::debug_boxed(|| {
        super::login_actions::authenticated_with(
            request,
            realm,
            client,
            root,
            tab,
            user,
            Vec::new(),
            cookies,
            Headers::default(),
            event,
            super::login_actions::Ending::BROKER,
        )
    })
    .await
}

/// `AbstractIdpAuthenticator.NESTED_FIRST_BROKER_CONTEXT`: the identity of a provider that was logged in with while
/// another provider's first broker login was waiting for the user to link an account.
pub(super) const NESTED_FIRST_BROKER_CONTEXT: &str = "NESTED_FIRST_BROKER_CONTEXT";

/// `IdentityBrokerService.authenticated` with a first broker login in progress and no user linked to this identity:
/// the identity is kept as the nested context and the flow resumes at its last execution, whose login form says this
/// identity is not linked to any known user.
#[allow(clippy::too_many_arguments)]
fn nested_first_broker_login(
    request: &Request,
    realm: &Realm,
    root: &mut RootSession,
    mut tab: AuthSession,
    mut state: required_actions::TabState,
    identity: &Identity,
    idp: &IdentityProvider,
    cookies: Option<super::cookies::Cookies<'_>>,
) -> Response {
    tab.attempted_username = Some(identity.username.clone());
    let first = state
        .note(BROKERED_CONTEXT_NOTE)
        .and_then(|c| serde_json::from_str::<Value>(c).ok())
        .and_then(|c| {
            c.get("identityProviderId")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    state.set_note(
        NESTED_FIRST_BROKER_CONTEXT,
        &brokered_context(realm, identity, idp).to_string(),
    );
    warn(
        "org.keycloak.services.resources.IdentityBrokerService",
        &format!(
            "Nested first broker flow detected: {} -> {}",
            first.as_deref().unwrap_or("null"),
            idp.alias.as_deref().unwrap_or("null")
        ),
    );
    let path = session_checks::flow_path(&state, &tab);
    let location = session_checks::flow_url(request, realm, &tab, &path, tab.execution.as_deref());
    required_actions::put_state(&root.id, &tab.tab_id, state);
    save(root, tab);
    let mut headers = Headers::default();
    if let Some(cookies) = cookies {
        headers.cookies(cookies);
    }
    headers.redirect(realm, &location, false)
}

/// The first broker login redirect of `authenticated`: the flow reset to `first-broker-login`, the brokered identity
/// saved with the tab, and a `302` to `login-actions/first-broker-login`.
fn first_broker_login(
    request: &Request,
    realm: &Realm,
    root: &mut RootSession,
    mut tab: AuthSession,
    identity: &Identity,
    idp: &IdentityProvider,
    cookies: Option<super::cookies::Cookies<'_>>,
) -> Response {
    tab.attempted_username = Some(identity.username.clone());
    session_checks::reset_flow(root, &mut tab, FIRST_BROKER_LOGIN_PATH);
    let mut state = required_actions::state(&root.id, &tab.tab_id);
    let context = brokered_context(realm, identity, idp);
    state.set_note(BROKERED_CONTEXT_NOTE, &context.to_string());
    // `preprocessFederatedIdentity` of the hardcoded session attribute mapper.
    apply_session_notes(
        &mut state,
        &super::broker_mappers::session_notes(
            realm,
            idp.alias.as_deref().unwrap_or_default(),
            &context,
            super::broker_mappers::NoteStep::Preprocess,
        ),
    );
    required_actions::put_state(&root.id, &tab.tab_id, state);
    let location = session_checks::flow_url(request, realm, &tab, FIRST_BROKER_LOGIN_PATH, None);
    save(root, tab);
    let mut headers = Headers::default();
    if let Some(cookies) = cookies {
        headers.cookies(cookies);
    }
    headers.redirect(realm, &location, false)
}

/// `SerializedBrokeredIdentityContext.serialize(context)` of the brokered identity, as the tab's notes keep it.
pub(super) fn brokered_context(
    realm: &Realm,
    identity: &Identity,
    idp: &IdentityProvider,
) -> Value {
    // `context.getModelUsername()` is unset: the email for an email-as-username realm, else the provider's username.
    let model_username = if let Some(m) = &identity.model_username {
        // A username template mapper with the `LOCAL` target (`context.setModelUsername`).
        m.clone()
    } else if realm.column_bool("registration_email_as_username")
        && identity
            .email
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty())
    {
        identity.email.clone().unwrap_or_default()
    } else {
        identity.username.clone()
    };
    let mut context = json!({
        "id": identity.id,
        "brokerUsername": identity.username,
        "modelUsername": model_username.trim(),
        "email": identity.email,
        "firstName": identity.first_name,
        "lastName": identity.last_name,
        "brokerSessionId": identity.broker_session_id,
        "brokerUserId": identity.broker_user_id,
        "identityProviderId": idp.alias,
        "token": identity.token,
        // `SerializedBrokeredIdentityContext.contextData`: what `authenticationFinished` reads after the flow.
        "contextData": identity.context()["contextData"],
    });
    if !identity.attributes.is_empty() {
        // `BrokeredIdentityContext.setUserAttribute`: the mappers' attributes (`user.attributes.` context data upstream).
        context["attributes"] = json!(
            identity
                .attributes
                .iter()
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect::<std::collections::BTreeMap<_, _>>()
        );
    }
    if let Some(saml) = &identity.saml {
        context["contextData"][SAML_CONTEXT] = saml.clone();
    }
    context
}

// ---------------------------------------------------------------------------------------------------------------
// The federated tokens in the user session and the broker backchannel logout
// ---------------------------------------------------------------------------------------------------------------

/// `Details.IDENTITY_PROVIDER` / `Details.IDENTITY_PROVIDER_USERNAME`: the user session notes naming the broker.
pub const IDENTITY_PROVIDER_NOTE: &str = "identity_provider";
pub const IDENTITY_PROVIDER_USERNAME_NOTE: &str = "identity_provider_identity";
/// `OIDCIdentityProvider.FEDERATED_ID_TOKEN`, `AbstractOAuth2IdentityProvider.FEDERATED_ACCESS_TOKEN`,
/// `FEDERATED_REFRESH_TOKEN` and `FEDERATED_TOKEN_EXPIRATION` (user session notes).
const FEDERATED_ID_TOKEN: &str = "FEDERATED_ID_TOKEN";
pub(super) const FEDERATED_ACCESS_TOKEN: &str = "FEDERATED_ACCESS_TOKEN";
const FEDERATED_REFRESH_TOKEN: &str = "FEDERATED_REFRESH_TOKEN";
const FEDERATED_TOKEN_EXPIRATION: &str = "FEDERATED_TOKEN_EXPIRATION";
/// `OIDCIdentityProvider.FEDERATED_ACCESS_TOKEN_RESPONSE`: the token response in the brokered context's data.
pub const FEDERATED_ACCESS_TOKEN_RESPONSE: &str = "FEDERATED_ACCESS_TOKEN_RESPONSE";
/// The tab state keeps `AuthenticationSessionModel.setUserSessionNote` entries beside its auth notes under this
/// prefix (no auth note name starts with a NUL).
const USER_SESSION_NOTE_PREFIX: &str = "\u{0}user-session-note:";

/// `AuthenticationSessionModel.setUserSessionNote`: a null value removes the note.
pub(super) fn set_user_session_note(
    state: &mut required_actions::TabState,
    name: &str,
    value: Option<&str>,
) {
    let key = format!("{USER_SESSION_NOTE_PREFIX}{name}");
    match value {
        Some(v) => state.set_note(&key, v),
        None => state.remove_note(&key),
    }
}

/// The notes the identity provider mappers set (`BrokeredIdentityContext.setSessionNote`) go to the tab.
pub(super) fn apply_session_notes(
    state: &mut required_actions::TabState,
    notes: &[(String, String)],
) {
    for (name, value) in notes {
        set_user_session_note(state, name, Some(value));
    }
}

/// `AuthenticationSessionModel.getUserSessionNotes` of a tab: what `TokenManager.attachAuthenticationSession` copies
/// into the user session (`transferredUserSessionNotes`).
pub fn user_session_notes(root_id: &str, tab_id: &str) -> Vec<(String, String)> {
    required_actions::state(root_id, tab_id)
        .notes
        .into_iter()
        .filter_map(|(k, v)| {
            k.strip_prefix(USER_SESSION_NOTE_PREFIX)
                .map(|name| (name.to_owned(), v))
        })
        .collect()
}

/// The user session notes of `IdentityBrokerService.finishBrokerAuthentication`: `OIDCIdentityProvider
/// .authenticationFinished` (the token expiry, `expires_in` past now or `0`, and the refresh, access and ID tokens of
/// the provider's token response), then the provider's alias and the brokered username.
pub(super) fn finish_broker_authentication(
    state: &mut required_actions::TabState,
    alias: &str,
    username: &str,
    token_response: &Value,
) {
    let token = |name: &str| token_response.get(name).and_then(Value::as_str);
    // `AccessTokenResponse.getExpiresIn`: a `long`, `0` when absent.
    let expires_in = token_response
        .get("expires_in")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let expiration = if expires_in > 0 {
        expires_in + crate::clock::current_time()
    } else {
        0
    };
    set_user_session_note(
        state,
        FEDERATED_TOKEN_EXPIRATION,
        Some(&expiration.to_string()),
    );
    set_user_session_note(state, FEDERATED_REFRESH_TOKEN, token("refresh_token"));
    set_user_session_note(state, FEDERATED_ACCESS_TOKEN, token("access_token"));
    set_user_session_note(state, FEDERATED_ID_TOKEN, token("id_token"));
    set_user_session_note(state, IDENTITY_PROVIDER_NOTE, Some(alias));
    set_user_session_note(state, IDENTITY_PROVIDER_USERNAME_NOTE, Some(username));
}

/// `AbstractOAuth2IdentityProvider.authenticationFinished`: only the access token reaches the user session's notes
/// (no expiry, refresh or ID token), then the provider's alias and the brokered username.
pub(super) fn finish_oauth2_broker_authentication(
    state: &mut required_actions::TabState,
    alias: &str,
    username: &str,
    access_token: &str,
) {
    set_user_session_note(state, FEDERATED_ACCESS_TOKEN, Some(access_token));
    set_user_session_note(state, IDENTITY_PROVIDER_NOTE, Some(alias));
    set_user_session_note(state, IDENTITY_PROVIDER_USERNAME_NOTE, Some(username));
}

/// The brokered context's entry holding a SAML provider's [`Identity::saml`].
pub const SAML_CONTEXT: &str = "SAML_FEDERATED";

/// `finishBrokerAuthentication` of a SAML provider: `SAMLIdentityProvider.authenticationFinished`'s user session notes,
/// then the provider's alias and the brokered username.
pub(super) fn finish_saml_broker_authentication(
    state: &mut required_actions::TabState,
    alias: &str,
    username: &str,
    saml: &Value,
) {
    for (name, value) in crate::saml::broker_endpoint::finished_notes(saml) {
        set_user_session_note(state, name, Some(&value));
    }
    set_user_session_note(state, IDENTITY_PROVIDER_NOTE, Some(alias));
    set_user_session_note(state, IDENTITY_PROVIDER_USERNAME_NOTE, Some(username));
}

// ---------------------------------------------------------------------------------------------------------------
// The callbacks `SAMLEndpoint` makes into `IdentityBrokerService`
// ---------------------------------------------------------------------------------------------------------------

/// What `getAndVerifyAuthenticationSession` ends with.
pub(crate) enum SamlSession {
    Found(RootSession, AuthSession, Client),
    Answer(Response),
}

/// `IdentityBrokerService.getAndVerifyAuthenticationSession(relayState)`: the state decoded, then `parseSessionCode`;
/// its `WebApplicationException`s are the answer (no cache header: the endpoint's methods are not `@NoCache`).
pub(crate) async fn saml_auth_session(
    request: &Request,
    realm: &Realm,
    relay_state: &str,
    event: &mut EventBuilder,
) -> Result<SamlSession, String> {
    let params = decode_state(realm, relay_state)?;
    let (root, tab) =
        match crate::stack::debug_boxed(|| parse_session_code(request, realm, &params, event))
            .await?
        {
            Parsed::Found(root, tab) => (root, tab),
            Parsed::Answer(r) => return Ok(SamlSession::Answer(cache_control(r, None))),
        };
    let client = realm
        .any_client_by_id(&tab.client_uuid)
        .cloned()
        .ok_or("the authentication session's client is gone")?;
    Ok(SamlSession::Found(root, tab, client))
}

/// `IdentityBrokerService.error(idpConfig, message)`: the browser flow again with the message.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn saml_error(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    message: &str,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.detail("identity_provider", idp.alias.as_deref());
    crate::stack::debug_boxed(|| {
        browser_authentication(
            request,
            realm,
            client,
            root,
            tab,
            message,
            Vec::new(),
            event,
        )
    })
    .await
}

/// `IdentityBrokerService.retryLogin`: the provider's login again for the tab (`AUTHENTICATE`), the event a success
/// with `login_retry`.
pub(crate) async fn saml_retry_login(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    mut root: RootSession,
    mut tab: AuthSession,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    tab.action = "AUTHENTICATE".to_owned();
    // `JaxrsSAML2BindingBuilder`'s redirect: `no-cache, no-store` (the endpoint's methods add no `@NoCache`).
    let mut headers = Headers::default();
    headers.push("Cache-Control", "no-cache, no-store");
    let answer = crate::stack::debug_boxed(|| {
        saml_perform_login(request, realm, idp, &mut root, tab, headers)
    })
    .await?;
    event
        .detail("identity_provider", idp.alias.as_deref())
        .detail("login_retry", Some("true"));
    event.success();
    Ok(answer)
}

/// `IdentityBrokerService.authenticated` for a SAML provider's identity.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn saml_authenticated(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    client: &Client,
    root: RootSession,
    tab: AuthSession,
    identity: Identity,
    cookies: Option<super::cookies::Cookies<'_>>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    boxed(|| {
        authenticated(
            request, realm, idp, client, root, tab, identity, cookies, event,
        )
    })
    .await
}

fn note<'a>(session: &'a super::session::StoredSession, name: &str) -> Option<&'a str> {
    session.notes.get(name).and_then(Value::as_str)
}

fn warn(category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// The identity providers whose `backchannelLogout` and `keycloakInitiatedBrowserLogout` are
/// `OIDCIdentityProvider`'s (the ones this module brokers).
fn is_oidc(idp: &IdentityProvider) -> bool {
    crate::realm::idps::is_oidc_broker(&idp.provider_id)
}

/// `OIDCIdentityProviderConfig.getLogoutUrl`, unless blank.
fn logout_url(idp: &IdentityProvider) -> Option<&str> {
    idp.config("logoutUrl").filter(|u| !u.trim().is_empty())
}

/// `OIDCIdentityProviderConfig.isBackchannelSupported`: `Boolean.parseBoolean`.
fn backchannel_supported(idp: &IdentityProvider) -> bool {
    idp.config("backchannelSupported")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `OIDCIdentityProvider.backchannelLogout(userSession, idToken)`: a `GET` of the provider's logout URL with the
/// user session id as `state`, the federated ID token as `id_token_hint` (`sendIdTokenOnLogout`, default true) and
/// the broker's `client_id` (`sendClientIdOnLogout`, default false) on `SimpleHttp`; a status outside 200..399 or an
/// I/O failure is a WARN line and nothing else.
fn send_backchannel_logout(
    idp: &IdentityProvider,
    url: &str,
    session_id: &str,
    id_token: Option<&str>,
) {
    let flag = |key: &str, default: bool| {
        idp.config(key)
            .map_or(default, |v| v.eq_ignore_ascii_case("true"))
    };
    let mut target = super::logout::browser::with_query_param(url, "state", session_id);
    if flag("sendIdTokenOnLogout", true)
        && let Some(token) = id_token
    {
        target = super::logout::browser::with_query_param(&target, "id_token_hint", token);
    }
    if flag("sendClientIdOnLogout", false) {
        target = super::logout::browser::with_query_param(
            &target,
            "client_id",
            idp.config("clientId").unwrap_or(""),
        );
    }
    const CATEGORY: &str = "org.keycloak.broker.oidc.OIDCIdentityProvider";
    match crate::outgoing::blocking(|| crate::outgoing::get(&target, &[])) {
        Ok(answer) if (200..400).contains(&answer.status) => {}
        Ok(_) => warn(
            CATEGORY,
            &format!("Failed backchannel broker logout to: {target}"),
        ),
        Err(e) => warn(
            CATEGORY,
            &format!("Failed backchannel broker logout to: {target}: {e}"),
        ),
    }
}

/// `AuthenticationManager.backchannelLogoutAll` with `logoutBroker`: the provider the session's
/// `identity_provider` note names (`IdentityBrokerService.getIdentityProvider`; an unknown alias is a WARN line),
/// then its `backchannelLogout`. `OIDCIdentityProvider.backchannelLogout` calls the provider only with a logout URL,
/// `backchannelSupported` and a federated ID token in the session.
pub fn backchannel_logout(
    request: &Request,
    realm: &Realm,
    session: &super::session::StoredSession,
) {
    let Some(alias) = note(session, IDENTITY_PROVIDER_NOTE) else {
        return;
    };
    let Some(idp) = realm.identity_provider(alias) else {
        warn(
            "org.keycloak.services.managers.AuthenticationManager",
            &format!("Skipping backchannel logout for broker {alias} - not found"),
        );
        return;
    };
    if idp.provider_id == "saml" {
        crate::saml::broker_logout::backchannel_logout(request, realm, idp, session);
        return;
    }
    if !is_oidc(idp) || !backchannel_supported(idp) {
        return;
    }
    let Some(url) = logout_url(idp) else {
        return;
    };
    let Some(id_token) = note(session, FEDERATED_ID_TOKEN) else {
        return;
    };
    send_backchannel_logout(idp, url, &session.id, Some(id_token));
}

/// What `AuthenticationManager.browserLogout`'s broker step (`keycloakInitiatedBrowserLogout` of the provider that
/// brokered the session) answers.
pub enum BrowserLogout {
    /// No answer: the logout goes on to `finishBrowserLogout`.
    Finish,
    /// `OIDCIdentityProvider.keycloakInitiatedBrowserLogout`'s `302` to the provider's logout URL, which returns to
    /// `broker/{alias}/endpoint/logout_response`.
    Redirect(String),
    /// `SAMLIdentityProvider.keycloakInitiatedBrowserLogout`'s answer carrying the `LogoutRequest`, built once the
    /// logout session is saved; the provider's `LogoutResponse` returns to `broker/{alias}/endpoint`.
    Saml(crate::saml::broker_logout::Pending),
    /// The provider's `RuntimeException` (the request could not be built or signed): a 500.
    Failed(String),
    /// Not ported: a provider that is neither OIDC nor SAML, an unknown alias.
    NotPorted,
}

/// `AuthenticationManager.browserLogout`'s broker step for a session brokered by another provider than the logout's
/// `initiating_idp`: no logout URL finishes the logout; `backchannelSupported` calls the provider first and
/// finishes; otherwise the redirect to the provider's logout URL with the user session id as `state`, the federated
/// ID token as `id_token_hint` (`sendIdTokenOnLogout`, default true), the broker's `client_id`
/// (`sendClientIdOnLogout`, default false) and `logout_response` as `post_logout_redirect_uri`. A SAML provider's step is
/// [`crate::saml::broker_logout::browser_logout`].
pub fn browser_logout(
    request: &Request,
    realm: &Realm,
    session: &super::session::StoredSession,
    initiating_idp: Option<&str>,
) -> BrowserLogout {
    let Some(alias) = note(session, IDENTITY_PROVIDER_NOTE) else {
        return BrowserLogout::Finish;
    };
    if initiating_idp == Some(alias) {
        return BrowserLogout::Finish;
    }
    if let Some(idp) = realm
        .identity_provider(alias)
        .filter(|idp| idp.provider_id == "saml")
    {
        return match crate::saml::broker_logout::browser_logout(request, realm, idp, session) {
            Ok(crate::saml::broker_logout::Logout::Finish) => BrowserLogout::Finish,
            Ok(crate::saml::broker_logout::Logout::Browser(pending)) => {
                BrowserLogout::Saml(pending)
            }
            Err(e) => BrowserLogout::Failed(e),
        };
    }
    let Some(idp) = realm.identity_provider(alias).filter(|idp| is_oidc(idp)) else {
        return BrowserLogout::NotPorted;
    };
    let Some(url) = logout_url(idp) else {
        return BrowserLogout::Finish;
    };
    let id_token = note(session, FEDERATED_ID_TOKEN);
    if backchannel_supported(idp) {
        send_backchannel_logout(idp, url, &session.id, id_token);
        return BrowserLogout::Finish;
    }
    let flag = |key: &str, default: bool| {
        idp.config(key)
            .map_or(default, |v| v.eq_ignore_ascii_case("true"))
    };
    let mut target = super::logout::browser::with_query_param(url, "state", &session.id);
    if flag("sendIdTokenOnLogout", true)
        && let Some(token) = id_token
    {
        target = super::logout::browser::with_query_param(&target, "id_token_hint", token);
    }
    if flag("sendClientIdOnLogout", false) {
        target = super::logout::browser::with_query_param(
            &target,
            "client_id",
            idp.config("clientId").unwrap_or(""),
        );
    }
    let back = format!("{}/logout_response", endpoint_url(request, realm, alias));
    BrowserLogout::Redirect(super::logout::browser::with_query_param(
        &target,
        "post_logout_redirect_uri",
        &back,
    ))
}

/// The user sessions whose state is `LOGGING_OUT` (`UserSessionModel.setState`): set by a browser logout that went
/// to the brokering provider, read by `logout_response`. Kept beside the session store, as upstream keeps the state
/// in the session's cache entry.
fn logging_out() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(Default::default)
}

/// `userSession.setState(LOGGING_OUT)`.
pub fn set_logging_out(session_id: &str) {
    logging_out()
        .lock()
        .expect("logging out")
        .insert(session_id.to_owned());
}

/// `userSession.getState() == LOGGING_OUT`.
pub fn is_logging_out(session_id: &str) -> bool {
    logging_out()
        .lock()
        .expect("logging out")
        .contains(session_id)
}

/// The user session is gone: its state with it.
pub fn forget_logging_out(session_id: &str) {
    logging_out()
        .lock()
        .expect("logging out")
        .remove(session_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(client_uuid: &str) -> AuthSession {
        AuthSession {
            tab_id: "TAB".into(),
            client_uuid: client_uuid.into(),
            client_id: "broker-app".into(),
            redirect_uri: String::new(),
            action: "AUTHENTICATE".into(),
            client_notes: Vec::new(),
            active_code: None,
            execution: None,
            attempted_username: None,
            client_data: "CD".into(),
        }
    }

    #[test]
    fn state_encodes_the_client_uuid_bytes() {
        // `IdentityBrokerState.decoded`: the UUID's 16 bytes, base64url without padding.
        let t = tab("2c65e1b0-c32e-4b2c-a4bc-ffc8a1f2cdc2");
        assert_eq!(
            encoded_state("CODE", &t),
            "CODE.TAB.LGXhsMMuSyykvP_IofLNwg.CD"
        );
        // A client id that is not a UUID: its UTF-8 bytes.
        let t = tab("not-a-uuid");
        assert_eq!(encoded_state("CODE", &t), "CODE.TAB.YnJva2VyLWFwcA.CD");
    }

    #[test]
    fn oidc_default_scope_starts_with_openid() {
        let mut idp = IdentityProvider::default();
        assert_eq!(default_scope(&idp), "openid");
        idp.config
            .push(("defaultScope".into(), "email profile".into()));
        assert_eq!(default_scope(&idp), "openid email profile");
        idp.config[0].1 = "profile openid".into();
        assert_eq!(default_scope(&idp), "profile openid");
    }
}
