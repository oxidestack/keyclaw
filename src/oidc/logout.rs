//! `POST /realms/{realm}/protocol/openid-connect/logout` with a `refresh_token` form parameter
//! (`LogoutEndpoint.logoutToken`): the client is authenticated, the refresh token verified without its expiry, and the
//! whole user session (online, or offline for an offline token) is logged out; 204 even when the session is gone.
//!
//! The browser logout (GET, or a POST without `refresh_token`, with `id_token_hint`) is [`browser`].

pub mod browser;
pub mod incoming;

use super::event::{EventBuilder, details};
use super::password::{self, now_millis};
use super::tokens::{self, Claims, Context, Target};
use super::{CorsMode, Params, client_auth, refresh, reply, session};
use crate::admin::management;
use crate::http1::{Request, Response};
use crate::json::ObjectWriter;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::{store, users};

const EXPOSED: &[&str] = &["Access-Control-Allow-Methods"];

/// `LogoutEndpoint.logout`: a POST whose form has the key `refresh_token`.
pub fn is_token_logout(request: &Request) -> bool {
    request.method == "OPTIONS"
        || (request.method == "POST"
            && super::form(request)
                .iter()
                .any(|(k, _)| k == "refresh_token"))
}

pub async fn handle(request: &Request, realm: &Realm) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    let answer = logout_token(request, realm, &mut event).await;
    event.flush().await;
    answer
}

/// `LogoutEndpoint.logoutToken`.
async fn logout_token(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let params = Params(super::form(request));
    let error = |status: u16, error: &str, description: &str, mode: CorsMode<'_>| {
        reply::json_error(request, realm, status, error, description, mode, EXPOSED)
    };
    if super::ssl_required(realm, request) {
        return Ok(error(
            403,
            "invalid_request",
            "HTTPS required",
            CorsMode::All,
        ));
    }
    event.event("LOGOUT");
    let client = match client_auth::authenticate_client(request, realm, &params, event) {
        Ok(c) => c,
        Err(a) => {
            return Ok(reply::json(
                request,
                realm,
                a.status,
                a.body,
                a.cors,
                EXPOSED,
                &[],
            ));
        }
    };
    let cors = CorsMode::Client(client);
    if client.bearer_only {
        return Ok(error(
            400,
            "invalid_client",
            "Bearer-only not allowed",
            cors,
        ));
    }
    // `OAuthErrorException`: the description as the reason, `invalid_token`.
    let invalid_grant = |event: &mut EventBuilder, description: &str| {
        event.detail(details::REASON, Some(description));
        event.error("invalid_token");
        error(400, "invalid_grant", description, cors)
    };
    let Some(encoded) = params.first("refresh_token") else {
        event.error("invalid_token");
        return Ok(error(400, "invalid_request", "No refresh token", cors));
    };
    // `triggerOnEvent(new LogoutRequestContext(form))`.
    {
        use crate::realm::client_policies::{ClientFacts, Event, Refusal, Trigger};
        let facts = ClientFacts::of(realm, client);
        let mut trigger = Trigger::new(Event::LogoutRequest);
        trigger.client = Some(&facts);
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.presented_token = Some(encoded);
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(Refusal::Runtime(m)) => return Err(m),
            Err(Refusal::Policy {
                error: code,
                detail,
            }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&code))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&code);
                return Ok(error(
                    super::mtls::policy_status(&code, &detail),
                    &code,
                    &detail,
                    cors,
                ));
            }
        }
    }
    let now_ms = now_millis();
    let token = match refresh::verify_refresh_token(
        request,
        realm,
        client,
        encoded,
        false,
        crate::clock::seconds(now_ms),
    ) {
        Ok(t) => t,
        // KEYCLOAK-6771 Certificate Bound Token: 401 `unauthorized_client`, event error `not_allowed`.
        Err(description) if description == super::mtls::CERT_VERIFY_ERROR_DESC => {
            event.detail(details::REASON, Some(&description));
            event.error("not_allowed");
            return Ok(error(401, "unauthorized_client", &description, cors));
        }
        Err(description) => return Ok(invalid_grant(event, &description)),
    };
    let offline = token.typ.as_deref() == Some("Offline");
    let sid = token.sid.clone().unwrap_or_default();
    if let Some(stored) = session::load(&sid, offline, &client.id).await? {
        if token.iat + 1 < stored.started {
            return Ok(invalid_grant(
                event,
                "Toked issued before the user session started",
            ));
        }
        // `createOrJoinLogoutSession`: the logout authentication session (a root of the user session's id, a new
        // `LOGGING_OUT` tab, removed again when the logout ends) becomes the context's (`AuthenticationManager.java:430`).
        // keyclaw does not store that transient tab; the request trace gets its ids.
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::AUTH_SESSION_ID,
            &stored.id,
        );
        crate::tracing_provider::trace_attribute(
            crate::tracing_provider::attributes::AUTH_TAB_ID,
            &super::auth_session::new_tab_id(),
        );
        // `AuthenticationManager.backchannelLogout`: `backchannelLogoutAll` (one logout request per client session
        // whose client has a backchannel logout URL, the requesting client included, sent one after the other
        // before the answer), then the session and its client sessions go. The oracle answers 204 whatever the
        // clients answer, so the endpoint's answer does not depend on them.
        for logout in
            backchannel_logout_requests(request, realm, &stored, crate::clock::seconds(now_ms))
                .await?
        {
            logout.send();
        }
        // `logoutBroker = true`: the brokered session at its identity provider.
        super::broker::backchannel_logout(request, realm, &stored);
        // The `finally` of `backchannelLogout`: the logout root session, which is the login's root when it still exists.
        super::auth_session::remove_root(&stored.id);
        store::backend()
            .execute(&session::remove_user_session_writes(&stored.id, offline))
            .await?;
        event.user(Some(&stored.user_id)).session(Some(&stored.id));
        event.success();
    }
    let r = reply::cors(Response::new(204), request, cors, EXPOSED);
    let mut headers = vec![("Cache-Control", "no-cache".to_owned())];
    headers
        .extend(crate::realm::http::html_security_headers(Response::new(204), Some(realm)).headers);
    Ok(reply::sorted(r, headers))
}

/// One logout request to a client: a back-channel logout (`ResourceAdminManager.sendBackChannelLogoutRequestToClientUri`,
/// a form POST of `logout_token`) or, for an OIDC client without a backchannel logout URL, the adapter logout to its
/// management URL (`ResourceAdminManager.sendLogoutRequest`, a `LogoutAction` JWS POSTed as text to `{url}/k_logout`).
pub struct BackchannelLogoutRequest {
    /// The receiving client's `clientId`, for the failure log line.
    pub client_id: String,
    pub url: String,
    pub body: LogoutBody,
}

pub enum LogoutBody {
    /// The `logout_token` form parameter.
    LogoutToken(String),
    /// The signed `LogoutAction`, the whole `text/plain` body.
    AdminAction(String),
    /// A SAML client's `LogoutRequest` in a SOAP envelope (`SamlProtocol.backchannelLogout`, SOAP binding).
    SamlSoap(String),
    /// A SAML client's base64 `LogoutRequest` as the form `SAMLRequest` (the legacy POST path).
    SamlPost(String),
}

impl BackchannelLogoutRequest {
    /// `sendBackChannelLogoutRequestToClientUri` (`services/.../managers/ResourceAdminManager.java:194-238`): POSTs
    /// `logout_token` on the shared client and returns the client's status. Any status is accepted (only a DEBUG
    /// line tells 200/204 from others upstream, `:220-223`); an I/O failure (unknown host, refused connection, the
    /// 5 s socket timeout) is logged as `KC-SERVICES0057` (WARN, `ServicesLogger.logoutFailed`, `:229-231`) and
    /// the logout goes on (`AuthenticationManager.backchannelLogoutAll` keeps only the status, `:441-458`).
    /// `sendLogoutRequest` (`:294-309`) posts the `LogoutAction` with `postText`, with the same failure line.
    pub fn send(&self) -> Option<u16> {
        let answer = match &self.body {
            LogoutBody::LogoutToken(token) => {
                let form = [("logout_token", token.as_str())];
                crate::outgoing::blocking(|| crate::outgoing::post_form(&self.url, &form))
                    .map(|a| a.status)
            }
            LogoutBody::AdminAction(token) => {
                crate::outgoing::blocking(|| crate::outgoing::post_text(&self.url, token))
            }
            LogoutBody::SamlSoap(envelope) => crate::outgoing::blocking(|| {
                crate::outgoing::post_soap(
                    &self.url,
                    "http://www.oasis-open.org/committees/security",
                    envelope,
                )
            })
            .map(|a| a.status),
            LogoutBody::SamlPost(request) => crate::outgoing::blocking(|| {
                // `SamlProtocol.backchannelLogout`: a 302 to the URL with a trailing slash is followed once.
                let mut url = self.url.clone();
                let mut answer = None;
                for _ in 0..2 {
                    let form = [
                        ("SAMLRequest", request.as_str()),
                        ("BACK_CHANNEL_LOGOUT", "BACK_CHANNEL_LOGOUT"),
                    ];
                    let a = crate::outgoing::post_form(&url, &form)?;
                    let status = a.status;
                    let location = a.header("Location").map(str::to_owned);
                    answer = Some(status);
                    let with_slash = format!("{url}/");
                    if status == 302
                        && !url.ends_with('/')
                        && location.as_deref() == Some(&with_slash)
                    {
                        url = with_slash;
                        continue;
                    }
                    break;
                }
                Ok(answer.unwrap_or(0))
            }),
        };
        match answer {
            Ok(status) => Some(status),
            Err(e) => {
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Warn,
                    category: "org.keycloak.services",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "executor-thread-1",
                    thread_id: 0,
                    message: &format!(
                        "KC-SERVICES0057: Logout for client '{}' failed: {e}",
                        self.client_id
                    ),
                });
                None
            }
        }
    }
}

/// `AuthenticationManager.backchannelLogout(.., logoutBroker = true)`'s calls out, before the caller removes the
/// session: the [`backchannel_logout_requests`] of its client sessions sent one after the other, then the brokered
/// session at its identity provider. Used by the callers without their own handling of a failed request: the account
/// console's session deletes, impersonation, `AuthenticatorUtil.logoutOtherSessions` and the session limits
/// authenticator.
pub async fn backchannel_logout_all(
    request: &Request,
    realm: &Realm,
    stored: &session::StoredSession,
    now: i64,
) -> Result<(), String> {
    for out in backchannel_logout_requests(request, realm, stored, now).await? {
        out.send();
    }
    super::broker::backchannel_logout(request, realm, stored);
    super::auth_session::remove_root(&stored.id);
    Ok(())
}

/// `backchannelLogoutAll` for OIDC clients (`OIDCLoginProtocol.backchannelLogout`): a logout token for each client
/// session whose client has a backchannel logout URL, else the `LogoutAction` of
/// `ResourceAdminManager.logoutClientSession` to the client's management URL. Client sessions of other protocols and
/// of clients that are gone send nothing here. `request` resolves a relative management URL (`getManagementUrl`).
pub async fn backchannel_logout_requests(
    request: &Request,
    realm: &Realm,
    stored: &session::StoredSession,
    now: i64,
) -> Result<Vec<BackchannelLogoutRequest>, String> {
    // `AuthenticationManager.backchannelLogout`'s `createOrJoinLogoutSession`: `session.authenticationSessions()`.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthSessions);
    let mut requests = Vec::new();
    let client_sessions = session::client_sessions(&stored.id, stored.offline).await?;
    if client_sessions.is_empty() {
        return Ok(requests);
    }
    let Some(user) = users::by_id(&stored.user_id).await? else {
        return Ok(requests);
    };
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(users::group_role_ids_with_parents(g).await?);
    }
    for client_session in &client_sessions {
        let Some(client) = realm.any_client_by_id(&client_session.client_id) else {
            continue;
        };
        let saml = client.protocol.as_deref() == Some("saml");
        if client
            .protocol
            .as_deref()
            .is_some_and(|p| p != "openid-connect" && p != "saml")
        {
            continue;
        }
        // `AuthenticationManager.backchannelLogoutClientSession` (`AuthenticationManager.java:538-552`): clients
        // with front-channel logout are left to the browser, disabled clients get nothing.
        // A client session already `LOGGED_OUT` is skipped too.
        let frontchannel = client
            .columns
            .get("frontchannel_logout")
            .and_then(serde_json::Value::as_bool);
        if frontchannel == Some(true)
            || client_session.action.as_deref() == Some("LOGGED_OUT")
            || !client.enabled
        {
            continue;
        }
        if saml {
            requests.extend(
                crate::saml::backchannel::request_for(
                    request,
                    realm,
                    client,
                    &stored.id,
                    client_session,
                )
                .await?,
            );
            continue;
        }
        // `OIDCLoginProtocol.backchannelLogout`: the backchannel logout URL when the client has one, else the
        // `LogoutAction` to its management URL.
        let Some(url) = client
            .attribute("backchannel.logout.url")
            .filter(|u| !u.is_empty())
        else {
            requests.extend(
                admin_url_logout_requests(request, realm, client, &stored.id, client_session)
                    .await?,
            );
            continue;
        };
        // `backchannelLogoutClientSession`'s `catch (Exception)`: a URL that cannot be built (a `getUri` failure, a
        // `${application.session.host}` without the host note) is `KC-SERVICES0051` and the logout goes on without
        // that client (scenario `backchannel_logout_refresh_expired`).
        let url = match backchannel_logout_url(request, realm, client, url, client_session) {
            Ok(url) => url,
            Err(e) => {
                failed_to_logout_client(&e);
                continue;
            }
        };
        // `DefaultClientSessionContext.fromClientSessionScopeParameter`.
        let mut ctx = Context::new(
            realm,
            client,
            &user,
            &role_ids,
            client_session.note("scope"),
            "rt",
        );
        ctx.user_session_notes = stored.note_strings();
        let token = init_logout_token(
            &ctx,
            client_session.note("iss"),
            &stored.id,
            &crate::crypto::secure_uuid(),
            now,
        )
        .map_err(|_| "mapper failure".to_owned())?;
        // `session.getContext().setClient(resource)`: the ID token algorithm of the receiving client.
        let alg = password::signature_algorithm(realm, client, "id.token.signed.response.alg");
        let logout_token = password::sign(realm, &alg, "logout+jwt", &token.to_json())?;
        requests.push(BackchannelLogoutRequest {
            client_id: client.client_id.clone(),
            url,
            body: LogoutBody::LogoutToken(logout_token),
        });
    }
    Ok(requests)
}

/// `ResourceAdminManager.CLIENT_SESSION_HOST_PROPERTY`.
const CLIENT_SESSION_HOST_PROPERTY: &str = "${application.session.host}";

/// `ResourceAdminManager.logoutClientSessions` for one client session: nothing without a management URL or without
/// the adapter's session id (`client_session_state` note, saved by the token endpoint); otherwise one `LogoutAction`
/// (`adapterSessionIds` the adapter session id, `notBefore` 0, `keycloakSessionIds` the user session id) to
/// `{managementUrl}/k_logout`, the `${application.session.host}` in the URL replaced by the `client_session_host`
/// note. Checked against the oracle.
async fn admin_url_logout_requests(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user_session_id: &str,
    client_session: &session::StoredClientSession,
) -> Result<Vec<BackchannelLogoutRequest>, String> {
    let Some(base) =
        management::try_management_url(request, realm, client).map_err(|e| e.exception())?
    else {
        return Ok(Vec::new());
    };
    let Some(adapter_session_id) = client_session.note(refresh::CLIENT_SESSION_STATE) else {
        return Ok(Vec::new());
    };
    let url = if base.contains(CLIENT_SESSION_HOST_PROPERTY) {
        // `String.replace` with the `MultivaluedHashMap` key: a missing host note is the text `null`.
        let host = client_session
            .note(refresh::CLIENT_SESSION_HOST)
            .unwrap_or("null");
        base.replace(CLIENT_SESSION_HOST_PROPERTY, host)
    } else {
        base
    };
    let payload = management::logout_action_payload(
        &client.client_id,
        Some(&[adapter_session_id.to_owned()]),
        0,
        Some(&[user_session_id.to_owned()]),
    );
    let token = management::encode(realm, &payload).await?;
    Ok(vec![BackchannelLogoutRequest {
        client_id: client.client_id.clone(),
        url: management::action_url(&url, "k_logout"),
        body: LogoutBody::AdminAction(token),
    }])
}

/// `ResourceAdminManager.logoutClientSessionWithBackchannelLogoutUrl`'s target: `getBackchannelLogoutUrl` (the
/// `backchannel.logout.url` attribute through `ResolveRelative.resolveRelativeUri`: after the root URL, `${authBaseUrl}`
/// and `${authAdminUrl}` the frontend and admin base URLs, on the frontend URL's origin without a root URL, then
/// `StringPropertyReplacer`), with `${application.session.host}` replaced by the client session's
/// `client_session_host` note. A `getUri` failure is the request's exception.
fn backchannel_logout_url(
    request: &Request,
    realm: &Realm,
    client: &Client,
    url: &str,
    client_session: &session::StoredClientSession,
) -> Result<String, String> {
    let url =
        management::try_resolve_relative(request, realm, client, url).map_err(|e| e.exception())?;
    if !url.contains(CLIENT_SESSION_HOST_PROPERTY) {
        return Ok(url);
    }
    // `String.replace(target, host)` with a null host note throws.
    let Some(host) = client_session.note(refresh::CLIENT_SESSION_HOST) else {
        return Err(HOST_NOTE_MISSING.to_owned());
    };
    Ok(url.replace(CLIENT_SESSION_HOST_PROPERTY, host))
}

/// What `String.replace` throws for the null replacement of a missing `client_session_host` note.
const HOST_NOTE_MISSING: &str = "java.lang.NullPointerException";

/// `ServicesLogger.failedToLogoutClient` (WARN, `KC-SERVICES0051`), the exception as its cause.
fn failed_to_logout_client(cause: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("KC-SERVICES0051: Failed to logout client, continuing: {cause}"),
    });
}

/// `LogoutToken` (`JsonWebToken` properties in Jackson's order, then `sid` and `events`).
pub struct LogoutToken {
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub iss: Option<String>,
    pub aud: String,
    pub sub: Option<String>,
    pub sid: Option<String>,
    pub revoke_offline_access: bool,
}

impl LogoutToken {
    pub fn to_json(&self) -> String {
        let mut events = ObjectWriter::new();
        events.raw("http://schemas.openid.net/event/backchannel-logout", "{}");
        if self.revoke_offline_access {
            events.raw("revoke_offline_access", "true");
        }
        let mut w = ObjectWriter::new();
        w.num("exp", Some(self.exp))
            .num("iat", Some(self.iat))
            .str("jti", Some(&self.jti))
            .str("iss", self.iss.as_deref())
            .raw("aud", &crate::json::json_string(&self.aud))
            .str("sub", self.sub.as_deref())
            .str("typ", Some("Logout"))
            .str("sid", self.sid.as_deref())
            .raw("events", &events.finish());
        w.finish()
    }
}

/// `DefaultTokenManager.initLogoutToken`: expiry two minutes ahead, the client session's issuer, the receiving client
/// as audience, `sid` when the client requires it, the offline-revocation event when the client asks for it, and the
/// user id as subject unless a logout token mapper (the pairwise subject mapper) replaces it.
pub fn init_logout_token(
    ctx: &Context<'_>,
    issuer: Option<&str>,
    user_session_id: &str,
    jti: &str,
    now: i64,
) -> Result<LogoutToken, tokens::MapperFailure> {
    // `Boolean.parseBoolean`.
    let flag = |name: &str| {
        ctx.client
            .attribute(name)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    };
    let mut claims = Claims {
        sub: Some(ctx.user.id.clone()),
        ..Claims::default()
    };
    tokens::apply_mappers(ctx, &mut claims, Target::Logout)?;
    Ok(LogoutToken {
        exp: now + 120,
        iat: now,
        jti: jti.to_owned(),
        iss: issuer.map(str::to_owned),
        aud: ctx.client.client_id.clone(),
        sub: claims.sub,
        sid: flag("backchannel.logout.session.required").then(|| user_session_id.to_owned()),
        revoke_offline_access: flag("backchannel.logout.revoke.offline.tokens"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Payloads the oracle POSTed.
    #[test]
    fn logout_tokens_serialise_as_the_oracle_sends_them() {
        let iss = "http://127.0.0.1:33204/realms/t";
        let plain = LogoutToken {
            exp: 1791122174,
            iat: 1791122054,
            jti: "8e4d0d5a-4a53-b41b-dc07-6d922366bf3a".into(),
            iss: Some(iss.into()),
            aud: "plain".into(),
            sub: Some("241cbd68-565a-4b94-a6ed-721d661b04b1".into()),
            sid: None,
            revoke_offline_access: false,
        };
        assert_eq!(
            plain.to_json(),
            r#"{"exp":1791122174,"iat":1791122054,"jti":"8e4d0d5a-4a53-b41b-dc07-6d922366bf3a","iss":"http://127.0.0.1:33204/realms/t","aud":"plain","sub":"241cbd68-565a-4b94-a6ed-721d661b04b1","typ":"Logout","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}"#
        );
        let sid = LogoutToken {
            exp: 1791122198,
            iat: 1791122078,
            jti: "e1edd936-6d30-0565-d0c8-e711a207048e".into(),
            iss: Some(iss.into()),
            aud: "sid".into(),
            sub: Some(super::super::pairwise::generate_sub(
                "rp.example",
                "241cbd68-565a-4b94-a6ed-721d661b04b1",
                "salt1",
            )),
            sid: Some("k2PgF9In6Rn6p8reXWoxxBAn".into()),
            revoke_offline_access: true,
        };
        assert_eq!(
            sid.to_json(),
            r#"{"exp":1791122198,"iat":1791122078,"jti":"e1edd936-6d30-0565-d0c8-e711a207048e","iss":"http://127.0.0.1:33204/realms/t","aud":"sid","sub":"4afeea75-2a80-3e4b-b03d-b47f9e6de116","typ":"Logout","sid":"k2PgF9In6Rn6p8reXWoxxBAn","events":{"http://schemas.openid.net/event/backchannel-logout":{},"revoke_offline_access":true}}"#
        );
    }
}
