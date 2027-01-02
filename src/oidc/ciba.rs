//! CIBA (OpenID Connect Client-Initiated Backchannel Authentication): the backchannel authentication endpoint,
//! `POST /realms/{realm}/protocol/openid-connect/ext/ciba/auth` (`BackchannelAuthenticationEndpoint`) and the refusals
//! of the `urn:openid:params:grant-type:ciba` token grant (`CibaGrantType`).
//!
//! Ported: client authentication and the per-client enablement (every failure there is a 401 `ErrorResponseException`),
//! the request parameters (`BackchannelAuthenticationEndpointRequestBodyParser`), the user hint through the default
//! `CIBALoginUserResolver`, the scope, binding message, notification token and user code checks, and the answer when no
//! authentication channel is configured (503 `server_error`).
//!
//! Also ported (slice B): the authentication channel (`HttpAuthenticationChannelProvider`, its URI the server option
//! `spi-ciba-auth-channel--ciba-http-auth-channel--http-authentication-channel-uri`), the `auth_req_id`
//! (`CIBAAuthenticationRequest`: an HS512 JWS inside a direct JWE under the realm's AES key), the device-code store
//! (`OAuth2DeviceCodeModel`, in memory, a lifespan of `expiresIn + interval + 10`), the callback endpoint
//! (`BackchannelAuthenticationCallbackEndpoint`) and the grant's polling answers.
//!
//! Also ported: the signed `request` object and `request_uri` (`BackchannelAuthenticationEndpointSignedRequestParser`).
//!
//! Not ported (patch-queue.md): client policy events other than `BACKCHANNEL_TOKEN_REQUEST`; custom login user resolvers.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use serde_json::Value;

use super::event::{EventBuilder, details};
use super::jose;
use super::verify::UserAccess;
use super::{Answer, CorsMode, Params, client_auth, reply};
use crate::crypto;
use crate::http1::{Request, Response};
use crate::json::ObjectWriter;
use crate::realm::http::{json, percent_decode, security_headers};
use crate::realm::model::Client;
use crate::realm::{Material, Realm};

/// `CibaGrantType` grant type, `CibaGrantTypeFactory.GRANT_TYPE`.
pub const GRANT_TYPE: &str = "urn:openid:params:grant-type:ciba";

/// `CibaRootEndpoint.isSupported`: the `ciba` feature.
pub fn supported() -> bool {
    crate::realm::features::enabled("ciba")
}

/// `CibaConfig.isOIDCCIBAGrantEnabled`.
fn grant_enabled(client: &Client) -> bool {
    client.attribute("oidc.ciba.grant.enabled") == Some("true")
}

/// What `OAuth2DeviceCodeModel` holds of one authentication request.
#[derive(Clone, PartialEq)]
enum Status {
    /// No user session yet (`isPending`): also what a denied request is.
    Pending,
    Denied,
    Approved,
}

/// Fields the token response will read (patch-queue.md).
#[derive(Clone)]
#[allow(dead_code)]
struct Device {
    realm_id: String,
    client_id: String,
    scope: String,
    /// `getExpiration()`: epoch seconds.
    expiration: i64,
    interval: i64,
    notification_token: Option<String>,
    auth_req_id: Option<String>,
    auth_result_id: String,
    status: Status,
    /// `approve(userSessionId, additionalParams)`.
    additional: Vec<(String, String)>,
    /// The single-use store entry's end of life, epoch seconds.
    purge_at: i64,
    /// The polling key's end of life (`putIfAbsent(…polling, interval)`), epoch milliseconds.
    poll_until: i64,
}

#[derive(Default)]
struct Store {
    /// `dc.<deviceCode>`: the request's `jti`.
    devices: HashMap<String, Device>,
    /// The user code (`OAuth2DeviceUserCodeModel`): `(realm id, auth_result_id)` to the device code.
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
            store.user_codes.remove(&(d.realm_id, d.auth_result_id));
        }
    }
    store
}

fn now_seconds() -> i64 {
    crate::clock::seconds(super::password::now_millis())
}

/// `DeviceGrantType.removeDeviceByDeviceCode` and `removeDeviceByUserCode`.
fn remove_device(device_code: &str) {
    let mut store = store();
    if let Some(d) = store.devices.remove(device_code) {
        store.user_codes.remove(&(d.realm_id, d.auth_result_id));
    }
}

/// `DeviceEndpoint.getDeviceByUserCode`: the device behind a user code, with its device code.
fn device_by_user_code(realm: &Realm, auth_result_id: &str) -> Option<(String, Device)> {
    let store = store();
    let code = store
        .user_codes
        .get(&(realm.id.clone(), auth_result_id.to_owned()))?;
    store.devices.get(code).map(|d| (code.clone(), d.clone()))
}

/// The realm's `CibaConfig`: `cibaExpiresIn` (120) and `cibaInterval` (5).
fn policy_number(realm: &Realm, name: &str, default: i64) -> i64 {
    realm
        .attribute(name)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn expires_in(realm: &Realm) -> i64 {
    policy_number(realm, "cibaExpiresIn", 120)
}

fn polling_interval(realm: &Realm) -> i64 {
    policy_number(realm, "cibaInterval", 5)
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

/// A `CIBAAuthenticationRequest`: the claims of the `auth_req_id`.
#[allow(dead_code)]
struct AuthRequest {
    id: String,
    iat: i64,
    exp: i64,
    issuer: String,
    subject: String,
    issued_for: String,
    scope: String,
    auth_result_id: String,
    binding_message: Option<String>,
    acr_values: Option<String>,
    other: Vec<(String, String)>,
}

fn secret(key: &crate::realm::Key) -> Option<&[u8]> {
    match &key.material {
        Material::Secret(s) => Some(s),
        _ => None,
    }
}

impl AuthRequest {
    /// The claims the server writes. A request's additional parameters are written beside them, so none has such a
    /// name ([`READ`], [`RESERVED`]).
    const CLAIMS: &[&str] = &[
        "jti",
        "exp",
        "iat",
        "iss",
        "aud",
        "sub",
        "azp",
        "scope",
        "auth_result_id",
        "binding_message",
        "acr_values",
    ];

    /// `serialize`: `Constants.INTERNAL_SIGNATURE_ALGORITHM` (`HS512`) JWS, then `TokenUtil.jweDirectEncode` with the
    /// realm's active `AES` key and `HS512` key.
    async fn serialize(&self, realm: &Realm) -> Result<String, String> {
        let mut w = ObjectWriter::new();
        w.str("jti", Some(&self.id))
            .num("exp", Some(self.exp))
            .num("iat", Some(self.iat))
            .str("iss", Some(&self.issuer))
            .str("aud", Some(&self.issuer))
            .str("sub", Some(&self.subject))
            .str("azp", Some(&self.issued_for))
            .str("scope", Some(&self.scope))
            .str("auth_result_id", Some(&self.auth_result_id))
            .str("binding_message", self.binding_message.as_deref())
            .str("acr_values", self.acr_values.as_deref());
        for (k, v) in &self.other {
            w.str(k, Some(v));
        }
        let payload = w.finish();
        let sign_key = crate::realm::keys::active_or_fallback(realm, "SIG", "HS512").await?;
        let jws =
            jose::sign(&sign_key, "HS512", "JWT", &payload).ok_or("cannot sign auth_req_id")?;
        let enc_key = crate::realm::keys::active_or_fallback(realm, "ENC", "AES").await?;
        let aes = secret(&enc_key).ok_or("the AES key has no secret")?;
        let hmac = secret(&sign_key).ok_or("the HS512 key has no secret")?;
        super::auth_session::jwe_direct_encode(aes, hmac, jws.as_bytes(), &crypto::random_bytes(16))
    }

    /// `deserialize`: the JWE decoded and the JWS verified; `Err` carries `e.getMessage()` of what failed.
    async fn deserialize(realm: &Realm, jwe: &str) -> Result<AuthRequest, String> {
        let sign_key = crate::realm::keys::active_or_fallback(realm, "SIG", "HS512").await?;
        let enc_key = crate::realm::keys::active_or_fallback(realm, "ENC", "AES").await?;
        let (Some(aes), Some(hmac)) = (secret(&enc_key), secret(&sign_key)) else {
            return Err("Error decoding auth_req_id.".into());
        };
        let jws = super::auth_session::jwe_direct_decode(aes, hmac, jwe)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or("Error decoding auth_req_id.")?;
        let token = super::verify::decode(realm, &jws).ok_or("Error decoding auth_req_id.")?;
        let text = |n: &str| token.text(n).map(str::to_owned);
        let other = token
            .claims
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !Self::CLAIMS.contains(&k.as_str()))
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect();
        Ok(AuthRequest {
            id: text("jti").unwrap_or_default(),
            iat: token.iat(),
            exp: token.num("exp").unwrap_or(0),
            issuer: text("iss").unwrap_or_default(),
            subject: text("sub").unwrap_or_default(),
            issued_for: text("azp").unwrap_or_default(),
            scope: text("scope").unwrap_or_default(),
            auth_result_id: text("auth_result_id").unwrap_or_default(),
            binding_message: text("binding_message"),
            acr_values: text("acr_values"),
            other,
        })
    }
}

/// `CibaGrantType.process`: the grant's refusals, its polling answers and, for a request the authentication device
/// approved, the user session and the token response.
pub async fn grant<'a>(
    http: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    let cors = CorsMode::Client(client);
    // CIBA Core 1.0 is for clients that authenticate; Keycloak checks it from 26.8.3 on.
    if client.public_client {
        let message = "Public client not allowed to use OIDC CIBA Grant";
        event.detail(details::REASON, Some(message));
        event.error("invalid_client");
        return Answer::error(401, "unauthorized_client", message, cors);
    }
    if !grant_enabled(client) {
        let message = "Client not allowed OIDC CIBA Grant";
        event.detail(details::REASON, Some(message));
        event.error("not_allowed");
        return Answer::error(400, "invalid_grant", message, cors);
    }
    let Some(jwe) = params.first("auth_req_id") else {
        let message = "Missing parameter: auth_req_id";
        event.detail(details::REASON, Some(message));
        event.error("invalid_code");
        return Answer::error(400, "invalid_request", message, cors);
    };
    let request = match AuthRequest::deserialize(realm, jwe).await {
        Ok(request) => request,
        Err(message) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.protocol.oidc.grants.ciba.CibaGrantType",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!("illegal format of auth_req_id : e.getMessage() = {message}"),
            });
            return Answer::error(400, "invalid_grant", "Invalid Auth Req ID", cors);
        }
    };
    // `triggerOnEvent(new BackchannelTokenRequestContext(request, formParams))`: after the `auth_req_id` decodes.
    {
        use crate::realm::client_policies as cp;
        let facts = cp::ClientFacts::of(realm, client);
        let mut trigger = cp::Trigger::new(cp::Event::BackchannelTokenRequest);
        trigger.client = Some(&facts);
        trigger.request = Some(http);
        trigger.realm = Some(realm);
        trigger.ciba = Some(cp::CibaFacts {
            scope: &request.scope,
            binding_message: request.binding_message.as_deref(),
            params: &params.0,
            signed: None,
            issuer: &request.issuer,
        });
        match cp::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(cp::Refusal::Runtime(message)) => return server_error(&message),
            Err(cp::Refusal::Policy { error, detail }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&error);
                return Answer::error(400, "invalid_grant", &detail, cors);
            }
        }
    }
    // `DeviceGrantType.getDeviceByDeviceCode`.
    let device = store().devices.get(&request.id).cloned();
    if let Some(d) = &device
        && d.client_id != client.client_id
    {
        let message = "unauthorized client";
        event.detail(details::REASON, Some(message));
        event.error("invalid_oauth2_device_code");
        return Answer::error(400, "invalid_grant", message, CorsMode::None);
    }
    let Some(device) = device.filter(|d| d.realm_id == realm.id) else {
        return Answer::error(400, "invalid_grant", "Invalid auth_req_id", cors);
    };
    if device.expiration - now_seconds() < 0 {
        return Answer::error(400, "expired_token", "authentication timed out", cors);
    }
    if !polling_allowed(&request.id) {
        return Answer::error(400, "slow_down", "too early to access", cors);
    }
    if device.status == Status::Denied {
        return Answer::error(400, "access_denied", "not authorized", cors);
    }
    if device.status == Status::Pending {
        return Answer::error(
            400,
            "authorization_pending",
            "The authorization request is still pending as the end-user hasn't yet been authenticated.",
            cors,
        );
    }
    // `createUserSession`.
    let user = match crate::users::by_id_in(&realm.id, &request.subject).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            event.error("username_missing");
            return Answer::error(
                400,
                "invalid_grant",
                "Could not identify user",
                CorsMode::None,
            );
        }
        Err(message) => return server_error(&message),
    };
    let refusal = match super::verify::user_access(realm, &user).await {
        Ok(UserAccess::Allowed) => None,
        Ok(UserAccess::Disabled) => Some("user_disabled"),
        Ok(UserAccess::LockedOut(error)) => Some(error),
        Err(message) => return server_error(&message),
    };
    if let Some(error) = refusal {
        event.error(error);
        return Answer::error(400, "invalid_grant", "User disabled", cors);
    }
    if !user.required_actions.is_empty() {
        let message = "Account is not fully set up";
        event.detail(details::REASON, Some(message));
        event.error("resolve_required_actions");
        return Answer::error(400, "invalid_grant", message, CorsMode::None);
    }
    // `createUserSession`'s authorization (consent): the user's consent to the client, kept up to date with the
    // requested scopes shown on the consent screen.
    if let Err(message) = store_consent(realm, client, &user.id, &device.scope).await {
        return server_error(&message);
    }
    // `DeviceGrantType.removeDeviceByDeviceCode`: the user code stays until its lifespan ends.
    store().devices.remove(&request.id);
    event
        .detail("consent", Some("consent_granted"))
        .user(Some(&user.id));
    // `createRootAuthenticationSession`: its id is the user session's, and the tab goes once the session is attached.
    let mut root = super::auth_session::create_root(realm);
    let tab = super::auth_session::create_tab(&mut root, &client.id, &client.client_id);
    let session_id = root.id.clone();
    let auth_time = now_seconds().to_string();
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        match crate::users::group_role_ids_with_parents(g).await {
            Ok(ids) => role_ids.extend(ids),
            Err(message) => return server_error(&message),
        }
    }
    let user_grant = super::password::Grant {
        user: &user,
        role_ids: &role_ids,
        scope: Some(&device.scope),
        shortcut: "ci",
        use_refresh: client.attribute("use.refresh.tokens") != Some("false"),
        transient: false,
        transient_sid: false,
        auth_method: "openid-connect",
        state: Some("LOGGED_IN"),
        user_notes: Box::new(move |_| {
            let mut notes = crate::json::JMap::new();
            notes.insert("AUTH_TIME".to_owned(), crate::json::JValue::str(auth_time));
            notes
        }),
        client_notes: Vec::new(),
        access_exp_limit: None,
        restricted_scopes: None,
        lightweight: false,
        response_event: Some(crate::realm::client_policies::Event::BackchannelTokenResponse),
        authorization_details: None,
        untracked: false,
    };
    let issued = super::password::issue(http, realm, client, user_grant, event, &session_id).await;
    super::auth_session::remove_tab(&root.id, &tab.tab_id);
    match issued {
        Ok(answer) => answer,
        Err(message) => server_error(&message),
    }
}

/// `CibaGrantType.createUserSession`'s consent: `UserConsentManager.getConsentByClient`, `addConsent` of a
/// `UserConsentModel(client)` when absent, then `updateConsent` with each session scope shown on the consent screen and
/// not yet granted (what `LoginActionsService.processConsent` stores for the browser flow).
async fn store_consent(
    realm: &Realm,
    client: &Client,
    user_id: &str,
    scope: &str,
) -> Result<(), String> {
    use crate::store::{self, Write};
    use serde_json::json;
    let backend = store::backend();
    let now = crate::clock::current_time_millis();
    let (table, scope_table) = crate::users::consent_tables(user_id);
    let rows = backend
        .select(
            table,
            &[("user_id", json!(user_id)), ("client_id", json!(client.id))],
        )
        .await?;
    let mut writes = Vec::new();
    let (id, granted): (String, Vec<String>) = match rows.iter().next() {
        Some(row) => {
            let id = row.str("id").to_owned();
            let granted = backend
                .select(scope_table, &[("user_consent_id", json!(id))])
                .await?
                .iter()
                .map(|r| r.str("scope_id").to_owned())
                .collect();
            (id, granted)
        }
        None => {
            let id = crypto::uuid_v4();
            writes.extend(
                crate::users::consent_insert(&realm.id, user_id, &id, &client.id, now).await?,
            );
            (id, Vec::new())
        }
    };
    let mut updated = false;
    for requested in super::tokens::requested_client_scopes(realm, client, Some(scope)) {
        let (id_of, display) = match requested {
            super::tokens::Scope::Scope(cs) | super::tokens::Scope::Dynamic(cs, _) => (
                cs.id.clone(),
                cs.attributes
                    .get("display.on.consent.screen")
                    .is_none_or(|v| v.eq_ignore_ascii_case("true")),
            ),
            super::tokens::Scope::Client(c) => {
                (c.id.clone(), c.attribute_true("display.on.consent.screen"))
            }
        };
        if display && !granted.contains(&id_of) {
            writes.push(Write::Insert {
                table: scope_table,
                values: vec![("user_consent_id", json!(id)), ("scope_id", json!(id_of))],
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
    }
    backend.execute(&writes).await
}

/// An uncaught exception: the server log and the generic 500.
fn server_error<'a>(message: &str) -> Answer<'a> {
    super::log_uncaught(message);
    Answer::error(
        500,
        "unknown_error",
        "For more on this error consult the server log.",
        CorsMode::None,
    )
}

/// The answer for the backchannel authentication endpoint, or `None` for any other path.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let callback = matches!(
        tail,
        "protocol/openid-connect/ext/ciba/auth/callback"
            | "protocol/openid-connect/ext/ciba/auth/callback/"
    );
    if !(callback
        || matches!(
            tail,
            "protocol/openid-connect/ext/ciba/auth" | "protocol/openid-connect/ext/ciba/auth/"
        ))
        || !supported()
    {
        return None;
    }
    let Some(realm) = crate::realm::realm(&percent_decode(name)) else {
        return Some(json(None, 404, r#"{"error":"Realm does not exist"}"#));
    };
    let realm = &*realm;
    match request.method.as_str() {
        "POST" => {}
        // No `@OPTIONS` resource: RESTEasy's automatic answer.
        "OPTIONS" => {
            return Some(
                security_headers(
                    Response::new(200).header("Allow", "HEAD, POST, OPTIONS"),
                    Some(realm),
                    false,
                )
                .header("content-length", "0"),
            );
        }
        _ => {
            return Some(json(
                Some(realm),
                405,
                r#"{"error":"HTTP 405 Method Not Allowed"}"#,
            ));
        }
    }
    if let Some(e) = super::uri_failure(request, realm) {
        super::log_uncaught(&e);
        return Some(json(
            Some(realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    let mut event = EventBuilder::new(realm, request);
    // `BackchannelAuthenticationEndpoint`'s constructor: `event.event(EventType.LOGIN)`.
    event.event("LOGIN");
    if callback {
        let answer = authentication_result(request, realm, &mut event).await;
        event.flush().await;
        return Some(answer);
    }
    // `None`: a request object or `request_uri` fetch that is not ported (answered as an unserved path).
    let answer = authenticate(request, realm, &mut event).await;
    event.flush().await;
    answer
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

/// `TestHttpAuthenticationChannelProviderFactory.TEST_HTTP_AUTH_CHANNEL`: [`testsuite_server_root`], then
/// `/realms/master/app/oidc-client-endpoints/request-authentication-channel`.
fn testsuite_channel_uri(options: &crate::config::Config) -> String {
    format!(
        "{}/realms/master/app/oidc-client-endpoints/request-authentication-channel",
        testsuite_server_root(options)
    )
}

/// `OAuthClient.AUTH_SERVER_ROOT`: `ServerURLs`' scheme, host and port, then `/auth`. `ServerURLs` reads JVM properties
/// (`auth.server.ssl.required`, default true: `https` and `auth.server.https.port`; else `http` and
/// `auth.server.http.port`; `auth.server.host`, default `localhost`) that the old suite passes in `JAVA_OPTS`; the
/// port is the server's own listener's (a JVM property naming another port is not a keycloak-rs setting).
pub(crate) fn testsuite_server_root(options: &crate::config::Config) -> String {
    let property = |name: &str| {
        let flag = format!("-D{name}=");
        ["JAVA_OPTS", "JAVA_OPTS_APPEND"]
            .iter()
            .rev()
            .find_map(|var| {
                std::env::var(var).ok().and_then(|v| {
                    v.split_whitespace()
                        .rev()
                        .find_map(|w| w.strip_prefix(flag.as_str()).map(str::to_owned))
                })
            })
    };
    let ssl = property("auth.server.ssl.required").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let host = property("auth.server.host").unwrap_or_else(|| "localhost".into());
    let (scheme, key, default) = if ssl {
        ("https", "https-port", 8443)
    } else {
        ("http", "http-port", 8080)
    };
    let configured = options
        .value(key)
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(default);
    let port = crate::config::bound_port(if ssl { "https" } else { "http" }).unwrap_or(configured);
    format!("{scheme}://{host}:{port}/auth")
}

/// `BackchannelAuthenticationEndpoint.processGrantRequest` as far as keyclaw takes it.
async fn authenticate(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Option<Response> {
    let params = Params(super::form(request));
    let client = match client_of(request, realm, &params, event) {
        Ok(client) => client,
        // `authorizeClient` turns every `WebApplicationException` into a 401 with the same error.
        Err((error, description)) => {
            return Some(refuse(request, realm, 401, &error, &description));
        }
    };
    let bad = |event: &mut EventBuilder, error: &str, description: &str| {
        let _ = event;
        Some(refuse(request, realm, 400, error, description))
    };
    // `BackchannelAuthenticationEndpointRequestParserProcessor.parseRequest`.
    let mut parsed = match parse(&params) {
        Ok(parsed) => parsed,
        Err(message) => return bad(event, "invalid_request", &message),
    };
    let mut signed_claims: Option<serde_json::Map<String, Value>> = None;
    if !parsed.duplicated {
        let request_param = params.first("request");
        let request_uri = params.first("request_uri");
        // Every exception below is an `ErrorResponseException` `invalid_request` with the exception's message.
        let object = match (request_param, request_uri) {
            (Some(_), Some(_)) => Err(
                "Illegal to use both 'request' and 'request_uri' parameters together".to_owned(),
            ),
            (Some(object), None) => Ok(Some(object.to_owned())),
            (None, Some(uri)) => fetch_request_uri(request, realm, client, uri).map(Some),
            (None, None) => Ok(None),
        };
        let applied = object.and_then(|object| match object {
            Some(object) => signed_request(realm, client, &object).and_then(|claims| {
                apply_claims(&mut parsed, &claims)?;
                signed_claims = Some(claims);
                Ok(())
            }),
            None => Ok(()),
        });
        if let Err(message) = applied {
            return bad(event, "invalid_request", &message);
        }
    }
    // `resolveUser`: the realm's `cibaAuthRequestedUserHint` names the hint parameter.
    let hint_kind = realm
        .attribute("cibaAuthRequestedUserHint")
        .unwrap_or("login_hint");
    let (hint, resolvable) = match hint_kind {
        "login_hint" => (parsed.login_hint.as_deref(), true),
        "id_token_hint" => (parsed.id_token_hint.as_deref(), false),
        "login_hint_token" => (parsed.login_hint_token.as_deref(), false),
        _ => return bad(event, "invalid_request", "invalid user hint"),
    };
    let Some(hint) = hint else {
        return bad(
            event,
            "invalid_request",
            &format!("missing parameter : {hint_kind}"),
        );
    };
    // The default `CIBALoginUserResolver` resolves `login_hint` only; its other methods answer `null`.
    let user = if resolvable {
        match super::password::find_user(realm, hint).await {
            Ok(Ok(user)) => user,
            // `KeycloakErrorHandler`: an `ldap` import's `ModelDuplicateException` that `resolveUser` does not catch is
            // the generic 409 `conflict` with the exception's message (recorded: `ldap_duplicate_other_flows`).
            Err(crate::users::UserError::Duplicate(d)) => {
                let body = serde_json::json!({"error": "conflict", "error_description": d.message});
                let body = body.to_string();
                let answer = crate::http1::Response::new(409)
                    .header("content-length", body.len().to_string())
                    .header("Content-Type", "application/json");
                return Some(security_headers(answer, Some(realm), true).body(body));
            }
            Ok(Err(())) | Err(_) => {
                super::log_uncaught("org.keycloak.models.ModelDuplicateException: Duplicate user");
                return Some(json(
                    Some(realm),
                    500,
                    r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
                ));
            }
        }
    } else {
        None
    };
    // A user who may not log in is answered as an unknown one.
    let access = match &user {
        Some(user) => super::verify::user_access(realm, user).await,
        None => Ok(UserAccess::Disabled),
    };
    let user = match (user, access) {
        (Some(user), Ok(UserAccess::Allowed)) => user,
        (_, Ok(_)) => return bad(event, "invalid_request", "invalid_user"),
        (_, Err(message)) => {
            super::log_uncaught(&message);
            return Some(json(
                Some(realm),
                500,
                r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
            ));
        }
    };
    let Some(scope) = parsed.scope.as_deref() else {
        return bad(event, "invalid_request", "missing parameter : scope");
    };
    if !super::tokens::is_valid_scope(realm, client, Some(scope)) {
        return bad(event, "invalid_scope", &format!("Invalid scopes: {scope}"));
    }
    if let Some(message) = parsed.binding_message.as_deref()
        && !valid_binding_message(message)
    {
        return bad(
            event,
            "invalid_binding_message",
            "the binding_message value has to be max 50 characters in length and must contain only basic plain-text characters without spaces",
        );
    }
    let ping = delivery_mode(realm, client) == "ping";
    match parsed.client_notification_token.as_deref() {
        Some(token) => {
            if !ping {
                return bad(
                    event,
                    "invalid_request",
                    "Client Notification token supported only for the ping mode",
                );
            }
            if token.chars().map(char::len_utf16).sum::<usize>() > 1024 {
                return bad(
                    event,
                    "invalid_request",
                    "Client Notification token length is limited to 1024 characters",
                );
            }
        }
        None if ping => {
            return bad(
                event,
                "invalid_request",
                "Client Notification token needs to be provided with the ping mode",
            );
        }
        None => {}
    }
    if parsed.user_code.is_some() {
        return bad(event, "invalid_request", "User code not supported");
    }
    let policy_expiry = expires_in(realm);
    let interval = polling_interval(realm);
    let issuer = crate::hostname::realm_issuer(request, realm);
    let iat = now_seconds();
    let mut auth = AuthRequest {
        id: crypto::uuid_v4(),
        iat,
        exp: iat + i64::from(parsed.requested_expiry.map_or(policy_expiry, i64::from)),
        issuer,
        subject: user.id.clone(),
        issued_for: client.client_id.clone(),
        scope: scope.to_owned(),
        auth_result_id: crypto::uuid_v4(),
        binding_message: parsed.binding_message.clone(),
        acr_values: parsed.acr_values.clone(),
        // `setOtherClaims` fills a `HashMap`: the channel request and the `auth_req_id` carry them in its order.
        other: crate::storage::model_upgrade::java_hash_order(parsed.additional.clone(), |p| {
            p.0.as_str()
        }),
    };
    // The client's default scopes shown on the consent screen follow the requested ones.
    let mut shown = String::from(scope);
    for s in super::tokens::client_scopes(realm, client, true).into_values() {
        if s.attributes
            .get("display.on.consent.screen")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
        {
            shown.push(' ');
            shown.push_str(&s.name);
        }
    }
    auth.scope = shown;
    // `triggerOnEvent(new BackchannelAuthenticationRequestContext(endpointRequest, request, params))`.
    {
        use crate::realm::client_policies as cp;
        let facts = cp::ClientFacts::of(realm, client);
        let ciba = cp::CibaFacts {
            scope: &auth.scope,
            binding_message: parsed.binding_message.as_deref(),
            params: &params.0,
            signed: signed_claims.as_ref(),
            issuer: &auth.issuer,
        };
        let mut trigger = cp::Trigger::new(cp::Event::BackchannelAuthenticationRequest);
        trigger.client = Some(&facts);
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.ciba = Some(ciba);
        match cp::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(cp::Refusal::Runtime(message)) => {
                super::log_uncaught(&message);
                return Some(json(
                    Some(realm),
                    500,
                    r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
                ));
            }
            Err(cp::Refusal::Policy { error, detail }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&error);
                return Some(refuse(request, realm, 400, &error, &detail));
            }
        }
    }
    // `provider.requestAuthentication`: `HttpAuthenticationChannelProvider`.
    let failure = |request: &Request| {
        Some(refuse(
            request,
            realm,
            503,
            "server_error",
            "Failed to send authentication request",
        ))
    };
    let options = crate::providers::server_options::get();
    // The old suite's testsuite providers JAR deploys `TestHttpAuthenticationChannelProviderFactory` (id
    // `test-http-auth-channel`, `order()` 100, always supported): with no `--spi-ciba-auth-channel--provider` naming
    // another one it outranks the built-in `ciba-http-auth-channel`, and it posts to the test app's
    // `request-authentication-channel` on `ServerURLs` (`localhost`, the server's own port, `/auth`).
    let uri = if options.value("spi-ciba-auth-channel--provider").is_none()
        && crate::realm::client_policies::testsuite_jar()
    {
        Some(testsuite_channel_uri(options))
    } else {
        options
            .value("spi-ciba-auth-channel--ciba-http-auth-channel--http-authentication-channel-uri")
    };
    let warn = |message: &str| {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.protocol.oidc.grants.ciba.endpoints.BackchannelAuthenticationEndpoint",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: &format!(
                "Unexpected failure when processing CIBA authentication request: {message}"
            ),
        });
    };
    let Some(uri) = uri.filter(|u| u.starts_with("http://") || u.starts_with("https://")) else {
        warn("java.lang.RuntimeException: Authentication Channel Request URI not set properly.");
        return failure(request);
    };
    let Ok(auth_req_id) = auth.serialize(realm).await else {
        warn("java.lang.RuntimeException: Error encoding auth_req_id.");
        return failure(request);
    };
    // The bearer token of the channel request (`createBearerToken`): the realm's default signature algorithm.
    let mut w = ObjectWriter::new();
    w.num("exp", Some(auth.exp))
        .num("iat", Some(auth.iat))
        .str("jti", Some(&auth.auth_result_id))
        .str("iss", Some(&auth.issuer))
        .str("aud", Some(&auth.issuer))
        .str("sub", Some(&auth.subject))
        .str("typ", Some("Bearer"))
        .str("azp", Some(&client.client_id));
    let alg = realm
        .attribute("defaultSignatureAlgorithm")
        .unwrap_or("RS256");
    let Ok(bearer) = super::password::sign(realm, alg, "JWT", &w.finish()) else {
        warn("java.lang.RuntimeException: cannot sign the bearer token");
        return failure(request);
    };
    let mut body = ObjectWriter::new();
    body.str("scope", Some(&auth.scope))
        .str("binding_message", auth.binding_message.as_deref())
        .str("login_hint", Some(&user.username))
        .raw(
            "is_consent_required",
            if client.consent_required {
                "true"
            } else {
                "false"
            },
        )
        .str("acr_values", auth.acr_values.as_deref());
    for (k, v) in &auth.other {
        body.str(k, Some(v));
    }
    let body = body.finish();
    let sent =
        crate::outgoing::blocking(|| crate::outgoing::post_json_bearer(&uri, &body, &bearer));
    match sent {
        Ok(answer) if answer.status == 201 => {}
        Ok(_) => {
            return Some(refuse(
                request,
                realm,
                503,
                "server_error",
                "Unexpected response from authentication device",
            ));
        }
        Err(_) => {
            warn("java.lang.RuntimeException: Authentication Channel Access failed.");
            return failure(request);
        }
    }
    // `storeAuthenticationRequest`: the device code under the request id, the user code under `auth_result_id`; the
    // `auth_req_id` itself only for the ping mode.
    {
        let mut store = store();
        store.devices.insert(
            auth.id.clone(),
            Device {
                realm_id: realm.id.clone(),
                client_id: client.client_id.clone(),
                scope: auth.scope.clone(),
                expiration: iat + policy_expiry,
                interval,
                notification_token: parsed.client_notification_token.clone(),
                auth_req_id: ping.then(|| auth_req_id.clone()),
                auth_result_id: auth.auth_result_id.clone(),
                status: Status::Pending,
                additional: Vec::new(),
                purge_at: iat + policy_expiry + interval + 10,
                poll_until: 0,
            },
        );
        store.user_codes.insert(
            (realm.id.clone(), auth.auth_result_id.clone()),
            auth.id.clone(),
        );
    }
    let mut answer = ObjectWriter::new();
    answer
        .str("auth_req_id", Some(&auth_req_id))
        .num("expires_in", Some(policy_expiry));
    if interval > 0 {
        answer.num("interval", Some(interval));
    }
    Some(ok_json(request, realm, &answer.finish()))
}

/// `request_uri`: `RedirectUtils.verifyRedirectUri` against the client's `request.uris`, then
/// `HttpClientProvider.getString`. `Err` is the exception's message.
fn fetch_request_uri(
    request: &Request,
    realm: &Realm,
    client: &Client,
    uri: &str,
) -> Result<String, String> {
    let mut with_request_uris = client.clone();
    with_request_uris.redirect_uris = client
        .attribute("request.uris")
        .filter(|v| !v.is_empty())
        .map(|v| v.split("##").map(str::to_owned).collect())
        .unwrap_or_default();
    let Some(request_uri) =
        crate::admin::redirect_uri::verify(request, realm, &with_request_uris, uri)
    else {
        return Err("Specified 'request_uri' not allowed for this client.".into());
    };
    crate::outgoing::blocking(|| crate::outgoing::get_string(&request_uri))
        .map_err(|e| message_of(&e))
}

/// `Throwable.getMessage()` of a `toString()`: the text after the class name.
fn message_of(trace: &str) -> String {
    let trace = trace.split("\nCaused by:").next().unwrap_or(trace);
    match trace.split_once(": ") {
        Some((class, message)) if !class.contains(' ') => message.to_owned(),
        _ => trace.to_owned(),
    }
}

/// `BackchannelAuthenticationEndpointSignedRequestParser`'s constructor: the object's claims when it is a JWS signed
/// with the algorithm the client registered (`ciba.backchannel.auth.request.signing.alg`, an asymmetric one) and the
/// signature verifies against the client's keys. `Err` is the exception's message.
fn signed_request(
    realm: &Realm,
    client: &Client,
    object: &str,
) -> Result<serde_json::Map<String, Value>, String> {
    // `JOSEParser.parse`: `split("\\.")` drops trailing empty strings.
    let mut parts: Vec<&str> = object.split('.').collect();
    while parts.len() > 1 && parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    if parts == [""] && object.contains('.') {
        return Err("Could not infer header from JWT".into());
    }
    let header: Value = super::client_jws::java_b64url_decode(parts[0])
        .map_err(|e| message_of(&e))
        .and_then(|h| {
            serde_json::from_slice(&h).map_err(|_| "Failed to parse JWT header".to_owned())
        })?;
    if header.get("enc").is_some() {
        // `new JWE(jwt)`: five parts, the last three Base64Url-decoded.
        if parts.len() != 5 {
            return Err("Not a JWE String".into());
        }
        for part in &parts[2..] {
            super::client_jws::java_b64url_decode(part).map_err(|e| message_of(&e))?;
        }
        return Err("Encrypted request object is not allowed".into());
    }
    let jws = super::client_jws::Jws::parse(object).map_err(|_| "Failed to build JWS")?;
    let Some(alg) = jws.alg.as_deref() else {
        return Err("Signed algorithm not specified".into());
    };
    if alg == "none" {
        return Err("None signed algorithm is not allowed".into());
    }
    let kind = super::client_jws::verifier_kind(alg);
    let Some(asymmetric) = kind else {
        return Err(format!("Not found provider for the algorithm {alg}"));
    };
    if !asymmetric {
        return Err("Signed algorithm is not allowed".into());
    }
    // `CibaConfig.getBackchannelAuthRequestSigningAlg`: `Enum.valueOf` of the attribute.
    let requested = match client.attribute("ciba.backchannel.auth.request.signing.alg") {
        None => None,
        Some(a) if super::client_jws::verifier_kind(a).is_some() || a == "none" => Some(a),
        Some(a) => {
            return Err(format!(
                "No enum constant org.keycloak.jose.jws.Algorithm.{a}"
            ));
        }
    };
    if requested != Some(alg) {
        return Err("Client requested algorithm not registered in advance or request signed with different algorithm other than client requested algorithm".into());
    }
    // `decodeClientJWT`: the client's key for the `kid`.
    let verified =
        super::client_jws::client_public_key(&realm.id, client, jws.kid.as_deref(), Some(alg))
            .ok()
            .flatten()
            .is_some_and(|key| super::client_jws::verify_asymmetric(&key, alg, &jws));
    match verified
        .then(|| serde_json::from_slice::<Value>(&jws.content).ok())
        .flatten()
    {
        Some(Value::Object(claims)) => Ok(claims),
        _ => Err("Failed to verify signature".into()),
    }
}

/// `getParameter` of the signed parser: a value node's text, any other node's JSON.
fn claim_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `BackchannelAuthenticationEndpointRequestParser.parseRequest` over the request object's claims: each present
/// claim replaces the body's value (`replaceIfNotNull`), then the unknown claims join the additional parameters.
fn apply_claims(
    parsed: &mut Parsed,
    claims: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    let text = |name: &str| claims.get(name).map(claim_text);
    let int = |name: &str| -> Result<Option<i32>, String> {
        match text(name) {
            None => Ok(None),
            Some(v) if java_int(&v) => Ok(v.parse().ok()),
            Some(v) => Err(format!("For input string: \"{v}\"")),
        }
    };
    let replace = |slot: &mut Option<String>, value: Option<String>| {
        if value.is_some() {
            *slot = value;
        }
    };
    replace(&mut parsed.scope, text("scope"));
    replace(
        &mut parsed.client_notification_token,
        text("client_notification_token"),
    );
    replace(&mut parsed.acr_values, text("acr_values"));
    replace(&mut parsed.login_hint_token, text("login_hint_token"));
    replace(&mut parsed.id_token_hint, text("id_token_hint"));
    replace(&mut parsed.login_hint, text("login_hint"));
    replace(&mut parsed.binding_message, text("binding_message"));
    replace(&mut parsed.user_code, text("user_code"));
    if let Some(v) = int("requested_expiry")? {
        parsed.requested_expiry = Some(v);
    }
    int("max_age")?;
    // `keySet()` is a `HashSet` of the claim names, so the five that fit in the additional parameters are the first
    // five in its iteration order. The request object's own `jti`, `iat`, `exp`, `aud` and the like are not among them.
    let names =
        crate::storage::model_upgrade::java_hash_order(claims.keys().collect(), |k| k.as_str());
    for name in names {
        let value = &claims[name];
        if READ.contains(&name.as_str())
            || RESERVED.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "request" | "request_uri" | "client_id" | "client_secret"
            )
        {
            continue;
        }
        let value = claim_text(value);
        if value.trim().is_empty() || value.chars().map(char::len_utf16).sum::<usize>() > 200 {
            continue;
        }
        if parsed.additional.len() >= 5 {
            break;
        }
        match parsed.additional.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = value,
            None => parsed.additional.push((name.clone(), value)),
        }
    }
    Ok(())
}

/// A 200 JSON entity of a `@NoCache` method.
fn ok_json(request: &Request, realm: &Realm, body: &str) -> Response {
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::admin::security_headers_by_media_type(r, request, Some(realm))
        .body(body.as_bytes().to_vec())
}

/// `BackchannelAuthenticationCallbackEndpoint.processAuthenticationChannelResult`: the authentication device's answer
/// for a request, as the bearer token of its channel request names it.
async fn authentication_result(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Response {
    if request.method != "POST" {
        return json(
            Some(realm),
            405,
            r#"{"error":"HTTP 405 Method Not Allowed"}"#,
        );
    }
    let is_json = request.header("content-type").is_some_and(|t| {
        t.trim()
            .to_ascii_lowercase()
            .starts_with("application/json")
    });
    if !is_json {
        return json(
            Some(realm),
            415,
            r#"{"error":"The content-type header value did not match the value in @Consumes"}"#,
        )
        .reason("Unsupported Media Type");
    }
    // The entity: `{"status": SUCCEED|UNAUTHORIZED|CANCELLED, …additional string parameters}`.
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return refuse(
            request,
            realm,
            400,
            "invalid_request",
            "Cannot parse the JSON",
        );
    };
    let mut status = None;
    let mut additional: Vec<(String, String)> = Vec::new();
    match &body {
        Value::Object(members) => {
            for (k, v) in members {
                if k == "status" {
                    match v {
                        Value::Null => {}
                        Value::String(s)
                            if matches!(s.as_str(), "SUCCEED" | "UNAUTHORIZED" | "CANCELLED") =>
                        {
                            status = Some(s.clone());
                        }
                        _ => {
                            return refuse(
                                request,
                                realm,
                                400,
                                "unknown_error",
                                "Cannot parse the JSON",
                            );
                        }
                    }
                } else {
                    match v {
                        Value::String(s) => additional.push((k.clone(), s.clone())),
                        Value::Number(n) => additional.push((k.clone(), n.to_string())),
                        Value::Bool(b) => additional.push((k.clone(), b.to_string())),
                        Value::Null => {}
                        _ => {
                            return refuse(
                                request,
                                realm,
                                400,
                                "unknown_error",
                                "Cannot parse the JSON",
                            );
                        }
                    }
                }
            }
        }
        _ => {
            return refuse(
                request,
                realm,
                400,
                "unknown_error",
                "Cannot parse the JSON",
            );
        }
    }
    // `getRawBearerToken`: `AppAuthManager.extractAuthorizationHeaderTokenOrReturnNull`.
    let raw = request.header("authorization").and_then(|h| {
        let (scheme, token) = h.split_once(' ')?;
        (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty())
            .then(|| token.trim().to_owned())
    });
    let Some(raw) = raw else {
        return refuse(request, realm, 401, "invalid_token", "Invalid token");
    };
    // `verifyAuthenticationRequest`.
    let issuer = crate::hostname::realm_issuer(request, realm);
    let token = super::verify::decode(realm, &raw).filter(|t| {
        t.is_active(now_seconds())
            && t.text("iss") == Some(issuer.as_str())
            && match t.claims.get("aud") {
                Some(Value::String(a)) => *a == issuer,
                Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(issuer.as_str())),
                _ => false,
            }
    });
    let Some(token) = token else {
        event.error("invalid_token");
        return refuse(request, realm, 403, "invalid_token", "Invalid token");
    };
    let auth_result_id = token.jti().unwrap_or_default().to_owned();
    let Some((device_code, device)) = device_by_user_code(realm, &auth_result_id) else {
        return refuse(request, realm, 403, "invalid_token", "Invalid token");
    };
    if device.status == Status::Approved {
        remove_device(&device_code);
        return refuse(request, realm, 403, "invalid_token", "Invalid token");
    }
    let Some(issued_for) = realm
        .client_by_client_id(token.text("azp").unwrap_or_default())
        .filter(|c| c.enabled)
    else {
        return refuse(
            request,
            realm,
            400,
            "invalid_request",
            "Invalid token recipient",
        );
    };
    if device.client_id != issued_for.client_id {
        return refuse(
            request,
            realm,
            400,
            "invalid_request",
            "Token recipient mismatch",
        );
    }
    // `session.getContext().setClient(issuedFor)` (`BackchannelAuthenticationCallbackEndpoint.java:152`).
    crate::logging::mdc_request_put("clientId", Some(&issued_for.client_id));
    event.client(Some(&issued_for.client_id));
    let Some(status) = status else {
        event.error("invalid_request");
        return refuse(
            request,
            realm,
            400,
            "invalid_request",
            "Invalid authentication status",
        );
    };
    let denied = status != "SUCCEED";
    {
        let mut store = store();
        if let Some(d) = store.devices.get_mut(&device_code) {
            if denied {
                d.status = Status::Denied;
            } else {
                d.status = Status::Approved;
                for (k, v) in additional {
                    d.additional.retain(|(n, _)| *n != k);
                    d.additional.push((k, v));
                }
            }
        }
    }
    if denied {
        event.error(if status == "CANCELLED" {
            "not_allowed"
        } else {
            "consent_denied"
        });
    }
    if delivery_mode(realm, issued_for) == "ping"
        && let Some(refusal) = notify_client(request, realm, issued_for, &device, event)
    {
        return refusal;
    }
    ok_json(
        request,
        realm,
        r#"{"type":"application","subtype":"json","parameters":{},"wildcardSubtype":false,"wildcardType":false}"#,
    )
}

/// `sendClientNotificationRequest`: the ping to the client's notification endpoint; the refusal when it fails.
fn notify_client(
    request: &Request,
    realm: &Realm,
    client: &Client,
    device: &Device,
    event: &mut EventBuilder,
) -> Option<Response> {
    let endpoint = client
        .attribute("ciba.backchannel.client.notification.endpoint")
        .filter(|e| !e.is_empty());
    let Some(endpoint) = endpoint else {
        event.error("invalid_request");
        return Some(refuse(
            request,
            realm,
            400,
            "invalid_request",
            "Client notification endpoint not set for the client with the ping mode",
        ));
    };
    let mut body = ObjectWriter::new();
    body.str("auth_req_id", device.auth_req_id.as_deref());
    let body = body.finish();
    let token = device.notification_token.as_deref().unwrap_or_default();
    let sent =
        crate::outgoing::blocking(|| crate::outgoing::post_json_bearer(endpoint, &body, token));
    match sent {
        Ok(answer) if answer.status == 200 || answer.status == 204 => None,
        _ => {
            event.error("invalid_request");
            Some(refuse(
                request,
                realm,
                400,
                "invalid_request",
                "Failed to send request to client notification endpoint",
            ))
        }
    }
}

/// `AbstractCibaEndpoint.authenticateClient`; the error and its description of whichever check failed.
fn client_of<'a>(
    request: &Request,
    realm: &'a Realm,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<&'a Client, (String, String)> {
    let fail = |error: &str, description: &str| Err((error.to_owned(), description.to_owned()));
    if super::ssl_required(realm, request) {
        return fail("invalid_request", "HTTPS required");
    }
    if !realm.column_bool("enabled") {
        return fail("access_denied", "Realm not enabled");
    }
    let client = match client_auth::authenticate_client(request, realm, params, event) {
        Ok(client) => client,
        Err(answer) => {
            let body: serde_json::Value = serde_json::from_str(&answer.body).unwrap_or_default();
            return Err((
                body["error"]
                    .as_str()
                    .unwrap_or("invalid_client")
                    .to_owned(),
                body["error_description"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            ));
        }
    };
    if client.bearer_only {
        return fail("invalid_client", "Bearer-only not allowed");
    }
    if client.public_client {
        event.error("invalid_client");
        return fail("invalid_client", "Public client not allowed");
    }
    if !grant_enabled(client) {
        event.error("not_allowed");
        return fail("invalid_grant", "Client not allowed OIDC CIBA Grant");
    }
    event.client(Some(&client.client_id));
    Ok(client)
}

/// The parameters `BackchannelAuthenticationEndpointRequestParser.parseRequest` reads.
#[derive(Default)]
struct Parsed {
    scope: Option<String>,
    client_notification_token: Option<String>,
    login_hint_token: Option<String>,
    id_token_hint: Option<String>,
    login_hint: Option<String>,
    binding_message: Option<String>,
    user_code: Option<String>,
    acr_values: Option<String>,
    requested_expiry: Option<i32>,
    /// Unknown parameters (at most five, each at most 200 characters), `extractAdditionalReqParams`.
    additional: Vec<(String, String)>,
    /// A parameter sent more than once: `invalidRequestMessage` is set and the request object steps are skipped.
    duplicated: bool,
}

/// The names `parseRequest` reads, in its order.
const READ: &[&str] = &[
    "scope",
    "client_notification_token",
    "acr_values",
    "login_hint_token",
    "id_token_hint",
    "login_hint",
    "binding_message",
    "user_code",
    "requested_expiry",
    "prompt",
    "nonce",
    "max_age",
    "ui_locales",
    "claims",
];

/// The names of claims only the server sets in an `auth_req_id` (`DISABLED_REQ_PARAMS` of Keycloak 26.8.2): the form
/// carries no parameter of such a name, and a request object's claim of such a name is no additional parameter.
const RESERVED: &[&str] = &[
    "sub",
    "aud",
    "azp",
    "iss",
    "jti",
    "exp",
    "iat",
    "nbf",
    "typ",
    "auth_result_id",
];

/// `BackchannelAuthenticationEndpointRequestBodyParser`: the first value of each parameter; a failing integer
/// parameter stops the parse with `Integer.valueOf`'s message, and then a [`RESERVED`] one with its own.
fn parse(params: &Params) -> Result<Parsed, String> {
    let mut parsed = Parsed::default();
    for name in READ {
        let count = params.0.iter().filter(|(k, _)| k == name).count();
        if count > 1 {
            parsed.duplicated = true;
        }
        let value = params.first(name).map(str::to_owned);
        if matches!(*name, "requested_expiry" | "max_age")
            && let Some(v) = &value
            && !java_int(v)
        {
            return Err(format!("For input string: \"{v}\""));
        }
        match *name {
            "scope" => parsed.scope = value,
            "client_notification_token" => parsed.client_notification_token = value,
            "login_hint_token" => parsed.login_hint_token = value,
            "id_token_hint" => parsed.id_token_hint = value,
            "login_hint" => parsed.login_hint = value,
            "binding_message" => parsed.binding_message = value,
            "user_code" => parsed.user_code = value,
            "acr_values" => parsed.acr_values = value,
            "requested_expiry" => parsed.requested_expiry = value.and_then(|v| v.parse().ok()),
            _ => {}
        }
    }
    if let Some((name, _)) = params
        .0
        .iter()
        .find(|(name, _)| RESERVED.contains(&name.as_str()))
    {
        let message =
            format!("Reserved protocol claim '{name}' is not allowed as a CIBA request parameter.");
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.protocol.oidc.grants.ciba.endpoints.request.BackchannelAuthenticationEndpointRequestBodyParser",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: &message,
        });
        return Err(message);
    }
    for (name, _) in &params.0 {
        if READ.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "request" | "request_uri" | "client_id" | "client_secret"
            )
            || parsed.additional.iter().any(|(n, _)| n == name)
        {
            continue;
        }
        let value = params.first(name).unwrap_or_default();
        if value.trim().is_empty() || value.chars().map(char::len_utf16).sum::<usize>() > 200 {
            continue;
        }
        if parsed.additional.len() >= 5 {
            break;
        }
        parsed.additional.push((name.clone(), value.to_owned()));
    }
    Ok(parsed)
}

/// Whether `Integer.valueOf(s)` accepts `s`: an optional sign, decimal digits, within 32 bits.
fn java_int(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i32>().is_ok()
}

/// `^[a-zA-Z0-9-._+/!?#]{1,50}$`.
fn valid_binding_message(s: &str) -> bool {
    (1..=50).contains(&s.chars().count())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._+/!?#".contains(c))
}

/// `CibaConfig.getBackchannelTokenDeliveryMode(client)`: the client's attribute unless blank, else the realm's
/// (`poll` by default).
fn delivery_mode(realm: &Realm, client: &Client) -> String {
    match client.attribute("ciba.backchannel.token.delivery.mode") {
        Some(mode) if !mode.trim().is_empty() => mode.to_owned(),
        _ => realm
            .attribute("cibaBackchannelTokenDeliveryMode")
            .unwrap_or("poll")
            .to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_follow_integer_value_of() {
        assert!(java_int("30") && java_int("-5") && java_int("+7"));
        assert!(!java_int("") && !java_int("abc") && !java_int("1.5") && !java_int("99999999999"));
        assert!(!java_int(" 1") && !java_int("-"));
    }

    #[test]
    fn no_additional_parameter_is_named_as_a_claim_of_the_server() {
        for claim in AuthRequest::CLAIMS {
            assert!(READ.contains(claim) != RESERVED.contains(claim), "{claim}");
        }
    }

    #[test]
    fn binding_message_pattern() {
        assert!(valid_binding_message("ok-msg_1") && valid_binding_message("a#b?c!"));
        assert!(!valid_binding_message("bad msg") && !valid_binding_message(""));
        assert!(!valid_binding_message(&"a".repeat(51)) && valid_binding_message(&"a".repeat(50)));
    }
}
