//! The OAuth 2.0 Device Authorization Grant (RFC 8628): the device authorization endpoint
//! (`POST /realms/{realm}/protocol/openid-connect/auth/device`, `DeviceEndpoint.handleDeviceRequest`), the verification
//! pages of the user (`/realms/{realm}/device`: the user code form, `verifyUserCode`, and `device/status`), and the
//! `urn:ietf:params:oauth:grant-type:device_code` token grant (`DeviceGrantType`).
//!
//! The device and user codes live in process memory for `expiresIn + interval + 10` seconds
//! (`SingleUseObjectProvider`). The verification starts the browser flow with a client note naming the user code
//! (`OAUTH2_DEVICE_VERIFIED_USER_CODE`); the end of that flow approves or denies the code ([`approve`], [`deny`]).
//!
//! Not ported (docs/divergences.md): the client policy events of the device grant (`DeviceAuthorizationRequestContext`,
//! `DeviceTokenRequestContext`, `DeviceTokenResponseContext`), the `request` and `request_uri` parameters of the
//! device authorization request, and custom `OAuth2DeviceUserCodeProvider`s.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{self, Headers, NO_BACK_BUTTON};
use super::cookies::Cookies;
use super::event::{EventBuilder, details};
use super::verify::UserAccess;
use super::{Answer, CorsMode, Params, client_auth, reply};
use crate::crypto;
use crate::http1::{Request, Response};
use crate::json::ObjectWriter;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::realm::{Realm, features};
use crate::theme::login_forms::{AttributeValue, MessageType, Page};
use crate::theme::resources::{DetachedPage, detached_page, error_page};

/// `DeviceGrantTypeFactory.GRANT_TYPE`.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// `DeviceGrantType.OAUTH2_DEVICE_VERIFIED_USER_CODE`: the client note of the verification flow's tab.
pub const VERIFIED_USER_CODE: &str = "OAUTH2_DEVICE_VERIFIED_USER_CODE";

/// `Profile.Feature.DEVICE_FLOW`.
pub fn supported() -> bool {
    features::enabled("device-flow")
}

/// `OAuth2DeviceConfig.isOAuth2DeviceAuthorizationGrantEnabled`.
fn grant_enabled(client: &Client) -> bool {
    client.attribute("oauth2.device.authorization.grant.enabled") == Some("true")
}

/// A number the way `OAuth2DeviceConfig` reads it: the client's attribute, else the realm's, else the default.
fn config_number(
    realm: &Realm,
    client: &Client,
    client_attr: &str,
    realm_attr: &str,
    default: i64,
) -> i64 {
    [client.attribute(client_attr), realm.attribute(realm_attr)]
        .into_iter()
        .flatten()
        .find(|v| !v.trim().is_empty())
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// `OAuth2DeviceCodeModel`.
#[derive(Clone)]
struct Device {
    realm_id: String,
    client_id: String,
    scope: Option<String>,
    nonce: Option<String>,
    /// `getExpiration()`: epoch seconds.
    expiration: i64,
    interval: i64,
    user_session_id: Option<String>,
    denied: bool,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    user_code: String,
    /// The single-use store entry's end of life, epoch seconds.
    purge_at: i64,
    /// The polling key's end of life (`putIfAbsent(…polling, interval)`), epoch milliseconds.
    poll_until: i64,
}

impl Device {
    fn is_pending(&self) -> bool {
        self.user_session_id.is_none()
    }

    fn is_expired(&self) -> bool {
        self.expiration - now_seconds() < 0
    }
}

#[derive(Default)]
struct Store {
    /// `dc.<deviceCode>`.
    devices: HashMap<String, Device>,
    /// `OAuth2DeviceUserCodeModel`: `(realm id, user code)` to the device code.
    user_codes: HashMap<(String, String), String>,
}

fn store() -> MutexGuard<'static, Store> {
    static STORE: OnceLock<Mutex<Store>> = OnceLock::new();
    let mut store = STORE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = now_seconds();
    let gone: Vec<String> = store
        .devices
        .iter()
        .filter(|(_, d)| d.purge_at < now)
        .map(|(k, _)| k.clone())
        .collect();
    for code in gone {
        if let Some(d) = store.devices.remove(&code) {
            store.user_codes.remove(&(d.realm_id, d.user_code));
        }
    }
    store
}

fn now_seconds() -> i64 {
    crate::clock::seconds(super::password::now_millis())
}

/// `DeviceEndpoint.getDeviceByUserCode`.
fn device_by_user_code(realm: &Realm, user_code: &str) -> Option<(String, Device)> {
    let store = store();
    let code = store
        .user_codes
        .get(&(realm.id.clone(), user_code.to_owned()))?;
    store
        .devices
        .get(code)
        .filter(|d| d.realm_id == realm.id)
        .map(|d| (code.clone(), d.clone()))
}

/// `DeviceGrantType.removeDeviceByUserCode`.
fn remove_user_code(realm: &Realm, user_code: &str) {
    store()
        .user_codes
        .remove(&(realm.id.clone(), user_code.to_owned()));
}

/// `DefaultOAuth2DeviceUserCodeProvider.generate`: eight uppercase letters.
fn generate_user_code() -> String {
    let mut out = String::with_capacity(8);
    while out.len() < 8 {
        for b in crypto::random_bytes(16) {
            // 234 is the largest multiple of 26 below 256: no modulo bias.
            if b < 234 && out.len() < 8 {
                out.push(char::from(b'A' + b % 26));
            }
        }
    }
    out
}

/// `DefaultOAuth2DeviceUserCodeProvider.display`: a dash after the fourth letter.
fn display_user_code(code: &str) -> String {
    format!("{}-{}", &code[..4], &code[4..])
}

/// `DefaultOAuth2DeviceUserCodeProvider.format`: the dashes removed, uppercase.
fn format_user_code(code: &str) -> String {
    code.split('-').collect::<String>().to_uppercase()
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

/// The answer for the device endpoints, or `None` for any other path.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let tail = tail.trim_end_matches('/');
    #[derive(PartialEq)]
    enum Route {
        Authorize,
        Verify,
        Status,
    }
    let route = match tail {
        "protocol/openid-connect/auth/device" => Route::Authorize,
        "device" => Route::Verify,
        "device/status" => Route::Status,
        _ => return None,
    };
    if !supported() {
        return None;
    }
    let Some(realm) = crate::realm::realm(&percent_decode(name)) else {
        return Some(crate::realm::http::json(
            None,
            404,
            r#"{"error":"Realm does not exist"}"#,
        ));
    };
    let realm = &*realm;
    let method = request.method.as_str();
    if route == Route::Authorize && method == "OPTIONS" {
        return Some(reply::preflight(request, Some(realm), "POST, OPTIONS"));
    }
    if let Some(e) = super::uri_failure(request, realm) {
        super::log_uncaught(&e);
        return Some(crate::theme::resources::server_error(
            realm,
            "unknown_error",
        ));
    }
    let mut event = EventBuilder::new(realm, request);
    let answer = match (&route, method) {
        (Route::Authorize | Route::Verify, "POST") if !prefers_verification(request) => {
            event.event("OAUTH2_DEVICE_AUTH");
            device_request(request, realm, &mut event).await
        }
        (Route::Authorize | Route::Verify, "GET") => {
            event.event("OAUTH2_DEVICE_VERIFY_USER_CODE");
            let user_code = query(request).first("user_code").map(str::to_owned);
            verify_user_code(request, realm, &mut event, user_code).await
        }
        (Route::Authorize | Route::Verify, "POST") => {
            event.event("OAUTH2_DEVICE_VERIFY_USER_CODE");
            let user_code = Params(super::form(request))
                .first("device_user_code")
                .map(str::to_owned);
            verify_user_code(request, realm, &mut event, user_code).await
        }
        (Route::Status, "GET") => status(request, realm),
        _ => Ok(crate::realm::http::json(
            Some(realm),
            405,
            r#"{"error":"HTTP 405 Method Not Allowed"}"#,
        )),
    };
    let response = answer.unwrap_or_else(|e| {
        super::log_uncaught(&e);
        event.uncaught();
        crate::theme::resources::server_error(realm, "unknown_error")
    });
    event.flush().await;
    Some(response)
}

/// Which of the two `POST` methods of `DeviceEndpoint` that share the empty path RESTEasy picks: `handleDeviceRequest`
/// (`@Produces(application/json)`) or `verifyUserCode` (no `@Produces`). A request that prefers a type other than JSON
/// (`Accept: text/html, */*;q=0.8` of a browser) gets the latter; one with no `Accept`, or no preference, the former.
fn prefers_verification(request: &Request) -> bool {
    let Some(accept) = request.header("Accept") else {
        return false;
    };
    let (mut json, mut any) = (0.0_f32, 0.0_f32);
    for range in accept.split(',') {
        let mut parts = range.split(';');
        let kind = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = parts
            .filter_map(|p| p.trim().strip_prefix("q="))
            .find_map(|q| q.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        any = any.max(q);
        if matches!(kind.as_str(), "application/json" | "application/*" | "*/*") {
            json = json.max(q);
        }
    }
    any > json
}

/// An `ErrorResponseException`: the OAuth2 error, no CORS.
fn refuse(
    request: &Request,
    realm: &Realm,
    status: u16,
    error: &str,
    description: &str,
) -> Response {
    reply::json_error(
        request,
        realm,
        status,
        error,
        description,
        CorsMode::None,
        &[],
    )
}

/// `DeviceEndpoint.handleDeviceRequest`.
async fn device_request(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    // `checkSsl`, `checkRealm`: the error page.
    if super::ssl_required(realm, request) {
        event.error("ssl_required");
        return Ok(error_page(realm, request, 400, "httpsRequired"));
    }
    if !realm.column_bool("enabled") {
        event.error("realm_disabled");
        return Ok(error_page(realm, request, 400, "realmNotEnabled"));
    }
    let params = Params(super::form(request));
    // `authenticateClient`: `AuthorizeClientUtil.authorizeClient`, then `checkClient`.
    let client = match client_auth::authenticate_client(request, realm, &params, event) {
        Ok(client) => client,
        Err(answer) => {
            let body: serde_json::Value = serde_json::from_str(&answer.body).unwrap_or_default();
            return Ok(reply::json_error(
                request,
                realm,
                answer.status,
                body["error"].as_str().unwrap_or("invalid_client"),
                body["error_description"].as_str().unwrap_or_default(),
                CorsMode::All,
                &[],
            ));
        }
    };
    event.client(Some(&client.client_id));
    if !grant_enabled(client) {
        let message = "Client is not allowed to initiate OAuth 2.0 Device Authorization Grant. The flow is disabled for the client.";
        event.detail(details::REASON, Some(message));
        event.error("not_allowed");
        return Ok(refuse(request, realm, 400, "unauthorized_client", message));
    }
    if client.bearer_only {
        let message = "Bearer-only applications are not allowed to initiate browser login.";
        event.detail(details::REASON, Some(message));
        event.error("not_allowed");
        return Ok(refuse(request, realm, 403, "unauthorized_client", message));
    }
    // `AuthorizationEndpointRequestParserProcessor.parseRequest`: a parameter sent twice.
    const READ: [&str; 5] = [
        "scope",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "client_id",
    ];
    if READ
        .iter()
        .any(|name| params.0.iter().filter(|(k, _)| k == name).count() > 1)
    {
        let message = "duplicated parameter";
        event.detail(details::REASON, Some(message));
        event.error("invalid_request");
        return Ok(refuse(request, realm, 400, "invalid_grant", message));
    }
    let scope = params.first("scope").map(str::to_owned);
    let challenge = params.first("code_challenge");
    let method = params.first("code_challenge_method");
    // `checkPKCEParams`.
    if let Some(description) = super::authorize::pkce_refusal(client, &[], challenge, method) {
        event.detail(details::REASON, Some(description));
        event.error("invalid_request");
        // `CacheControlUtil.noBackButtonCacheControlHeader` ran before the check.
        let mut answer = refuse(request, realm, 400, "invalid_request", description);
        answer
            .headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        return Ok(answer);
    }
    // `triggerOnEvent(new DeviceAuthorizationRequestContext(request, formParams))`.
    {
        use crate::realm::client_policies as cp;
        let facts = cp::ClientFacts::of(realm, client);
        let mut trigger = cp::Trigger::new(cp::Event::DeviceAuthorizationRequest);
        trigger.client = Some(&facts);
        match cp::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(cp::Refusal::Runtime(message)) => return Err(message),
            Err(cp::Refusal::Policy { error, detail }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&error);
                // `CacheControlUtil.noBackButtonCacheControlHeader` ran before the check.
                let mut answer = refuse(request, realm, 400, &error, &detail);
                answer
                    .headers
                    .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
                return Ok(answer);
            }
        }
    }
    let expires_in = config_number(
        realm,
        client,
        "oauth2.device.code.lifespan",
        "oauth2DeviceCodeLifespan",
        600,
    );
    let interval = config_number(
        realm,
        client,
        "oauth2.device.polling.interval",
        "oauth2DevicePollingInterval",
        5,
    );
    let device_code = crypto::secure_id_b64(20);
    let user_code = generate_user_code();
    let now = now_seconds();
    // "To inform `expired_token` to the client, the lifespan of the cache provider is longer than device code".
    let lifespan = expires_in + interval + 10;
    {
        let mut store = store();
        store
            .user_codes
            .insert((realm.id.clone(), user_code.clone()), device_code.clone());
        store.devices.insert(
            device_code.clone(),
            Device {
                realm_id: realm.id.clone(),
                client_id: client.client_id.clone(),
                scope,
                nonce: params.first("nonce").map(str::to_owned),
                expiration: now + expires_in,
                interval,
                user_session_id: None,
                denied: false,
                code_challenge: challenge.map(str::to_owned),
                code_challenge_method: method.map(str::to_owned),
                user_code: user_code.clone(),
                purge_at: now + lifespan,
                poll_until: 0,
            },
        );
    }
    let uri = match realm
        .attribute("shortVerificationUri")
        .filter(|u| !u.is_empty())
    {
        Some(short) => short.to_owned(),
        None => super::verify::realm_base(request, realm).join("/device"),
    };
    let shown = display_user_code(&user_code);
    let body = ObjectWriter::new()
        .str("device_code", Some(&device_code))
        .str("user_code", Some(&shown))
        .str("verification_uri", Some(&uri))
        .str(
            "verification_uri_complete",
            Some(&format!("{uri}?user_code={shown}")),
        )
        .raw("expires_in", &expires_in.to_string())
        .raw("interval", &interval.to_string())
        .finish();
    event.rollback();
    let mut answer = reply::json(
        request,
        realm,
        200,
        body,
        CorsMode::Client(client),
        &["Access-Control-Allow-Methods"],
        &[],
    );
    answer
        .headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    Ok(answer)
}

/// `DeviceEndpoint.verifyUserCode`.
async fn verify_user_code(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    user_code: Option<String>,
) -> Result<Response, String> {
    if super::ssl_required(realm, request) {
        event.error("ssl_required");
        return Ok(error_page(realm, request, 400, "httpsRequired"));
    }
    if !realm.column_bool("enabled") {
        event.error("realm_disabled");
        return Ok(error_page(realm, request, 400, "realmNotEnabled"));
    }
    let Some(user_code) = user_code.filter(|c| !c.is_empty()) else {
        return Ok(verification_page(request, realm, None));
    };
    let formatted = format_user_code(&user_code);
    let invalid = |event: &mut EventBuilder, message: &str, reason: &str| {
        event.detail(details::REASON, Some(reason));
        event.error("invalid_oauth2_user_code");
        verification_page(request, realm, Some(message))
    };
    let Some((_, device)) = device_by_user_code(realm, &formatted) else {
        return Ok(invalid(
            event,
            "oauth2DeviceInvalidUserCodeMessage",
            "device code not found (it may already have been used)",
        ));
    };
    if !device.is_pending() {
        event.detail(
            "device_code_user_session_id",
            device.user_session_id.as_deref(),
        );
        return Ok(invalid(
            event,
            "oauth2DeviceInvalidUserCodeMessage",
            "device code already used and not yet deleted",
        ));
    }
    if device.denied {
        return Ok(invalid(
            event,
            "oauth2DeviceInvalidUserCodeMessage",
            "device code denied",
        ));
    }
    if device.is_expired() {
        return Ok(invalid(
            event,
            "oauth2DeviceExpiredUserCodeMessage",
            "device code expired",
        ));
    }
    process_verification(request, realm, event, &device, &formatted).await
}

/// `createOAuth2DeviceVerifyUserCodePage`: the user code form, with `message` as its error.
fn verification_page(request: &Request, realm: &Realm, message: Option<&str>) -> Response {
    let page = DetachedPage {
        page: Page::LoginOAuth2DeviceVerifyUserCode,
        message_type: MessageType::Error,
        status: None,
        message: message.unwrap_or_default().to_owned(),
        no_message: message.is_none(),
        execution: Some("USER_CODE_VERIFICATION".to_owned()),
        ..DetachedPage::error(400, "", Vec::new())
    };
    let mut cookies = Cookies::new(request, realm);
    let mut response = detached_page(realm, request, &mut cookies, &page);
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        response.headers.insert(i, ("Set-Cookie", c));
    }
    response
        .headers
        .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
    response
}

/// `DeviceEndpoint.processVerification`: an authentication session for the client that started the flow, and the
/// redirect to the browser flow.
async fn process_verification(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    device: &Device,
    user_code: &str,
) -> Result<Response, String> {
    let Some(client) = realm.client_by_client_id(&device.client_id) else {
        return Err(format!(
            "the device code's client {} is gone",
            device.client_id
        ));
    };
    let mut cookies = Cookies::new(request, realm);
    // `createAuthenticationSession`.
    let mut root: RootSession = match super::authorize::current_root(request, realm).await? {
        Some(root) => root,
        None => {
            let root = match super::authorize::user_session_from_identity_cookie(
                request,
                realm,
                &mut cookies,
            )
            .await?
            {
                Some(id) if auth_session::root(realm, &id).is_some() => {
                    auth_session::root(realm, &id).expect("checked")
                }
                Some(id) => {
                    let root = RootSession {
                        id,
                        realm_id: realm.id.clone(),
                        timestamp: crate::clock::current_time(),
                        tabs: Vec::new(),
                    };
                    auth_session::store(root.clone());
                    root
                }
                None => auth_session::create_root(realm),
            };
            let value = auth_session::signed_cookie_value(realm, &root.id).await?;
            cookies.set("AUTH_SESSION_ID", &value);
            cookies.set_with(
                "KC_AUTH_SESSION_HASH",
                &auth_session::id_hash(&root.id),
                Some(60),
                super::cookies::Scope::FederationJs,
            );
            root
        }
    };
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: String::new(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: auth_session::client_data(None, None, None, None),
    };
    auth_session::set_context(&root, &tab);
    tab.set_note("iss", &super::verify::realm_url(request, realm));
    if let Some(scope) = &device.scope {
        tab.set_note("scope", scope);
    }
    tab.set_note(VERIFIED_USER_CODE, user_code);
    // "Verification OK": the event of the verification.
    event
        .client(Some(&device.client_id))
        .detail(details::SCOPE, device.scope.as_deref());
    event.success();
    event.detail("code_id", Some(&root.id));
    // `handleBrowserAuthenticationRequest` with `redirectToAuthentication`: the restart cookie, then `redirectToFlow`.
    let restart = auth_session::restart_cookie(realm, &tab).await?;
    cookies.set(super::cookies::AUTH_RESTART, &restart);
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    headers.cookies(cookies);
    let location = browser::action_url(request, realm, &tab, None, browser::AUTHENTICATE_PATH);
    root.tabs.push(tab);
    auth_session::store(root);
    Ok(headers.redirect(realm, &location, super::authorize::form_request(request)))
}

/// `DeviceEndpoint.status`: the page after the verification flow.
fn status(request: &Request, realm: &Realm) -> Result<Response, String> {
    let error = query(request).first("error").map(str::to_owned);
    let restart = super::verify::realm_base(request, realm).join("/device");
    let page = match error.as_deref().filter(|e| !e.is_empty()) {
        Some(error) => DetachedPage {
            page: Page::Info,
            message_type: MessageType::Error,
            status: None,
            message: match error {
                "access_denied" => "oauth2DeviceConsentDeniedMessage",
                "expired_token" => "oauth2DeviceExpiredUserCodeMessage",
                _ => "oauth2DeviceVerificationFailedMessage",
            }
            .to_owned(),
            header: Some("oauth2DeviceVerificationFailedHeader".to_owned()),
            attributes: vec![("actionUri".to_owned(), AttributeValue::Str(restart))],
            ..DetachedPage::error(400, "", Vec::new())
        },
        None => DetachedPage {
            page: Page::Info,
            message_type: MessageType::Success,
            status: None,
            message: "oauth2DeviceVerificationCompleteMessage".to_owned(),
            header: Some("oauth2DeviceVerificationCompleteHeader".to_owned()),
            skip_link: true,
            ..DetachedPage::error(400, "", Vec::new())
        },
    };
    let mut cookies = Cookies::new(request, realm);
    let mut response = detached_page(realm, request, &mut cookies, &page);
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        response.headers.insert(i, ("Set-Cookie", c));
    }
    Ok(response)
}

/// `DeviceGrantType.isOAuth2DeviceVerificationFlow`.
pub fn is_verification_flow(tab: &AuthSession) -> bool {
    tab.note(VERIFIED_USER_CODE).is_some()
}

/// `DeviceGrantType.oauth2DeviceVerificationCompletedUrl`.
fn completed_url(request: &Request, realm: &Realm, error: Option<&str>) -> String {
    let base = super::verify::realm_base(request, realm).join("/device/status");
    match error {
        Some(e) => format!("{base}?error={e}"),
        None => base,
    }
}

/// `DeviceGrantType.approveOAuth2DeviceAuthorization`: the verified user code gets the user session; the answer is
/// the redirect to the status page (the expired token error when the code is gone).
pub fn approve(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    user_session_id: &str,
    headers: Headers,
) -> Response {
    let user_code = tab.note(VERIFIED_USER_CODE).unwrap_or_default().to_owned();
    let approved = {
        let mut store = store();
        let code = store
            .user_codes
            .get(&(realm.id.clone(), user_code.clone()))
            .cloned();
        match code.and_then(|c| store.devices.get_mut(&c)) {
            Some(device) => {
                device.user_session_id = Some(user_session_id.to_owned());
                true
            }
            None => false,
        }
    };
    if !approved {
        return headers.redirect(
            realm,
            &completed_url(request, realm, Some("expired_token")),
            true,
        );
    }
    remove_user_code(realm, &user_code);
    headers.redirect(realm, &completed_url(request, realm, None), true)
}

/// `DeviceGrantType.denyOAuth2DeviceAuthorization` for `CONSENT_DENIED` (and `server_error` for any other error).
pub fn deny(
    request: &Request,
    realm: &Realm,
    tab: &AuthSession,
    consent_denied: bool,
    headers: Headers,
) -> Response {
    let user_code = tab.note(VERIFIED_USER_CODE).unwrap_or_default().to_owned();
    let mut error = "server_error";
    if consent_denied {
        let denied = {
            let mut store = store();
            let code = store
                .user_codes
                .get(&(realm.id.clone(), user_code.clone()))
                .cloned();
            match code.and_then(|c| store.devices.get_mut(&c)) {
                Some(device) => {
                    device.denied = true;
                    device.user_session_id = None;
                    true
                }
                None => false,
            }
        };
        error = if denied {
            "access_denied"
        } else {
            "expired_token"
        };
    }
    headers.redirect(realm, &completed_url(request, realm, Some(error)), true)
}

/// `DeviceGrantType.isDeviceCodeDeniedForDeviceVerificationFlow`.
pub fn is_denied(realm: &Realm, tab: &AuthSession) -> bool {
    tab.note(VERIFIED_USER_CODE)
        .and_then(|code| device_by_user_code(realm, code))
        .is_some_and(|(_, d)| d.denied)
}

/// `DeviceGrantType.isPollingAllowed`: `putIfAbsent` of the polling key with the interval as its lifespan.
fn polling_allowed(device_code: &str) -> bool {
    let now = super::password::now_millis();
    let mut store = store();
    let Some(device) = store.devices.get_mut(device_code) else {
        return true;
    };
    if now >= device.poll_until {
        device.poll_until = now + device.interval * 1000;
        true
    } else {
        false
    }
}

/// `PkceUtils.verifyCodeVerifier`: the refusal's reason, `None` for a match.
fn verify_code_verifier(
    verifier: &str,
    challenge: &str,
    method: Option<&str>,
) -> Option<&'static str> {
    let n = verifier.encode_utf16().count();
    if !(43..=128).contains(&n)
        || !verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '~' | '_'))
    {
        return Some("Invalid code verifier");
    }
    let encoded = if method == Some("S256") {
        crypto::b64url(&crypto::sha256(verifier.as_bytes()))
    } else {
        verifier.to_owned()
    };
    (encoded != challenge).then_some("Code mismatch")
}

/// `DeviceGrantType.process`.
pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match process(request, realm, client, params, event).await {
        Ok(answer) => answer,
        Err(e) => {
            super::log_uncaught(&e);
            Answer::error(
                500,
                "unknown_error",
                "For more on this error consult the server log.",
                CorsMode::None,
            )
        }
    }
}

async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    if !grant_enabled(client) {
        let message = "Client not allowed OAuth 2.0 Device Authorization Grant";
        event.detail(details::REASON, Some(message));
        event.error("not_allowed");
        return Ok(Answer::error(400, "invalid_grant", message, cors));
    }
    let Some(device_code) = params.first("device_code") else {
        let message = "Missing parameter: device_code";
        event.detail(details::REASON, Some(message));
        event.error("invalid_oauth2_device_code");
        return Ok(Answer::error(400, "invalid_request", message, cors));
    };
    // `getDeviceByDeviceCode`.
    let device = store()
        .devices
        .get(device_code)
        .filter(|d| d.realm_id == realm.id)
        .cloned();
    if let Some(d) = &device
        && d.client_id != client.client_id
    {
        let message = "unauthorized client";
        event.detail(details::REASON, Some(message));
        event.error("invalid_oauth2_device_code");
        return Ok(Answer::error(400, "invalid_grant", message, CorsMode::None));
    }
    let Some(device) = device else {
        event.error("invalid_oauth2_device_code");
        return Ok(Answer::error(
            400,
            "invalid_grant",
            "Device code not valid",
            cors,
        ));
    };
    if device.is_expired() {
        event.error("expired_oauth2_device_code");
        return Ok(Answer::error(
            400,
            "expired_token",
            "Device code is expired",
            cors,
        ));
    }
    if !polling_allowed(device_code) {
        event.error("slow_down");
        return Ok(Answer::error(400, "slow_down", "Slow down", cors));
    }
    if device.denied {
        let message = "The end user denied the authorization request";
        event.detail(details::REASON, Some(message));
        event.error("access_denied");
        return Ok(Answer::error(400, "access_denied", message, cors));
    }
    if device.is_pending() {
        return Ok(Answer::error(
            400,
            "authorization_pending",
            "The authorization request is still pending",
            cors,
        ));
    }
    // `PkceUtils`: a request with a method enforces the verifier, else a challenge needs one and a verifier a challenge.
    let verifier = params.first("code_verifier");
    let challenge = device.code_challenge.as_deref();
    let enforced = device
        .code_challenge_method
        .as_deref()
        .is_some_and(|m| !m.is_empty());
    let pkce = |event: &mut EventBuilder, error: &str, reason: &str, message: &str| {
        event.detail(details::REASON, Some(reason));
        event.error(error);
        Ok(Answer::error(400, "invalid_grant", message, cors))
    };
    if enforced && verifier.is_none() || challenge.is_some() && verifier.is_none() {
        let message = "PKCE code verifier not specified";
        return pkce(event, "code_verifier_missing", message, message);
    }
    if !enforced && challenge.is_none() && verifier.is_some() {
        let message = "PKCE code verifier specified but challenge not present in authorization";
        return pkce(event, "invalid_code_verifier", message, message);
    }
    if let (Some(verifier), Some(challenge)) = (verifier, challenge)
        && let Some(reason) =
            verify_code_verifier(verifier, challenge, device.code_challenge_method.as_deref())
    {
        let error = if reason == "Invalid code verifier" {
            "invalid_code_verifier"
        } else {
            "pkce_verification_failed"
        };
        return pkce(
            event,
            error,
            reason,
            &format!("PKCE verification failed: {reason}"),
        );
    }
    // Approved.
    let Some(session_id) = device.user_session_id.clone() else {
        return Err("an approved device code without a user session".into());
    };
    event.detail("code_id", Some(&session_id));
    event.session(Some(&session_id));
    let stored = super::session::load(&session_id, false, &client.id).await?;
    let Some(stored) = stored else {
        return Ok(Answer::error(
            400,
            "authorization_pending",
            "The authorization request is verified but can not lookup the user session yet",
            cors,
        ));
    };
    store().devices.remove(device_code);
    let Some(user) = crate::users::by_id(&stored.user_id).await? else {
        event.error("user_not_found");
        return Ok(Answer::error(400, "invalid_grant", "User not found", cors));
    };
    event.user(Some(&user.id));
    let refusal = match super::verify::user_access(realm, &user).await? {
        UserAccess::Allowed => None,
        UserAccess::Disabled => Some(("user_disabled", "User disabled")),
        UserAccess::LockedOut(error) => Some((error, "Invalid user credentials")),
    };
    if let Some((error, message)) = refusal {
        event.error(error);
        return Ok(Answer::error(400, "invalid_grant", message, cors));
    }
    if stored.client.is_none() {
        return Err("the device code's user session has no client session for the client".into());
    }
    if !super::verify::is_session_valid(realm, &stored, super::password::now_millis()) {
        let message = "Session not active";
        event.detail(details::REASON, Some(message));
        event.error("user_session_not_found");
        return Ok(Answer::error(400, "invalid_grant", message, cors));
    }
    // `triggerOnEvent(new DeviceTokenRequestContext(deviceCodeModel, formParams))`.
    let policy_lightweight = {
        use crate::realm::client_policies as cp;
        let facts = cp::ClientFacts::of(realm, client);
        let mut trigger = cp::Trigger::new(cp::Event::DeviceTokenRequest);
        trigger.client = Some(&facts);
        match cp::run(realm, &mut trigger) {
            Ok(outcome) => outcome.lightweight,
            Err(cp::Refusal::Runtime(message)) => return Err(message),
            Err(cp::Refusal::Policy { error, detail }) => {
                super::password::client_policy_error(event, &error, &detail, cors);
                return Ok(Answer::error(400, "invalid_grant", &detail, cors));
            }
        }
    };
    super::code_grant::issue_for_session(
        request,
        realm,
        client,
        params,
        event,
        stored,
        user,
        device.scope.as_deref(),
        device.nonce.as_deref(),
        policy_lightweight,
        "dg",
        crate::realm::client_policies::Event::DeviceTokenResponse,
        false,
    )
    .await
}
