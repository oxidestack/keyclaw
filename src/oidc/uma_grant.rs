//! `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket` (`PermissionGrantType.process`,
//! `AuthorizationTokenService.authorize`) for a request without a permission ticket: the identity from the bearer
//! token, an `id_token` claim token, a `subject_token` or a client-credentials token of the authenticated client; the
//! requested permissions evaluated over the audience's policies ([`crate::authz::entitlement`]); then the decision,
//! the granted permissions or an RPT (an access token of the user session for the audience with the `authorization`
//! claim, and its refresh token). The token endpoint authenticates no client for this grant
//! (`TokenEndpoint.processGrantRequest`).
//!
//! Not ported: requests with a `ticket` and the `uma` policies of owner-managed resources (1505).

use serde_json::Value;

use super::event::{EventBuilder, details};
use super::tokens::{Claims, Context};
use super::{Answer, CorsMode, Params, password, session, verify};
use crate::authz::entitlement::{self, Failure, Granted, Identity, Request as Entitlement, Server};
use crate::http1::Request;
use crate::json::ObjectWriter;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::{crypto, users};

pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
pub const CLAIM_TOKEN_FORMAT_ID_TOKEN: &str =
    "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
pub const CLAIM_TOKEN_FORMAT_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// A verified access token (`Tokens.getAccessToken`) with its user session and user.
pub(crate) struct Verified {
    pub token: verify::Token,
    pub session: session::StoredSession,
    pub user: users::User,
    /// The token is of a transient client session (`nt`, `ft`).
    pub transient_client: bool,
}

/// `Tokens.getAccessToken(String, session)`: signature, issuer, type, activity, revocation, client, user session and
/// user. `None` when any check fails.
pub(crate) async fn verified_access_token(
    request: &Request,
    realm: &Realm,
    encoded: &str,
    dpop_scheme: bool,
) -> Result<Option<Verified>, String> {
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    // `verifyIdentityToken`'s `SignatureProvider.verifier(kid)`: no key for a token without `kid` (scenario
    // `oidc_token_without_kid_grants`, bearer and `subject_token`).
    let Some(token) = verify::decode_by_kid(realm, encoded) else {
        return Ok(None);
    };
    let typ_ok = token
        .typ()
        .is_some_and(|t| t.eq_ignore_ascii_case("Bearer") || t.eq_ignore_ascii_case("DPoP"));
    if token.text("iss") != Some(verify::realm_url(request, realm).as_str())
        || !typ_ok
        || !token.is_active(now)
        || verify::is_revoked(token.jti(), now)
    {
        return Ok(None);
    }
    match super::dpop::check_scheme(request, realm, dpop_scheme, encoded, &token.claims) {
        Ok(()) => {}
        Err(super::dpop::Refusal::Invalid(_)) => return Ok(None),
        Err(super::dpop::Refusal::Uncaught(e)) => return Err(e),
    }
    let Some(client) = token
        .text("azp")
        .and_then(|azp| realm.client_by_client_id(azp))
        .filter(|c| c.enabled)
    else {
        return Ok(None);
    };
    if token.iat() < verify::client_not_before(realm, client) {
        return Ok(None);
    }
    let lookup = verify::access_lookup(&token);
    let Ok(session) = crate::stack::debug_boxed(|| {
        verify::find_valid_session(realm, &token, client, lookup, now_ms)
    })
    .await?
    else {
        return Ok(None);
    };
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&session.user_id)).await? else {
        return Ok(None);
    };
    if !crate::stack::debug_boxed(|| verify::user_enabled(realm, &user)).await?
        || token.iat() < user.not_before
    {
        return Ok(None);
    }
    // `verifyIdentityToken`'s `context.setClient(client)` for a bearer token: the MDC's `clientId`.
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    Ok(Some(Verified {
        token,
        session,
        user,
        transient_client: lookup.transient_client,
    }))
}

/// The bearer token of the `Authorization` header (`AppAuthManager.extractAuthorizationHeaderToken`).
fn bearer(request: &Request) -> Option<&str> {
    let h = request.header("Authorization")?;
    if !h.to_ascii_lowercase().starts_with("bearer") {
        return None;
    }
    let mut parts = h.split_whitespace();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(token), None) => Some(token),
        _ => None,
    }
}

fn error_answer<'a>(failure: &Failure, cors: CorsMode<'a>, event: &mut EventBuilder) -> Answer<'a> {
    // `fireErrorEvent`.
    if !failure.event_error.is_empty() {
        event.detail(details::REASON, Some(&failure.description));
        event.error(failure.event_error);
    }
    Answer::error(failure.status, failure.error, &failure.description, cors)
}

fn fail(status: u16, error: &'static str, description: &str, event_error: &'static str) -> Failure {
    Failure {
        status,
        error,
        description: description.to_owned(),
        event_error,
    }
}

/// `PermissionGrantType.process` from `checkGrantType` on.
pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match crate::stack::debug_boxed(|| process(request, realm, params, event)).await {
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
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, String> {
    event.detail(details::AUTH_METHOD, Some("oauth_credentials"));
    let mut context_client: Option<&'a Client> = None;
    let mut subject: Option<String> = bearer(request).map(str::to_owned);
    if let Some(encoded) = &subject {
        match crate::stack::debug_boxed(|| verified_access_token(request, realm, encoded, false))
            .await?
        {
            Some(v) => {
                let client = v
                    .token
                    .text("azp")
                    .and_then(|azp| realm.client_by_client_id(azp));
                event.client(client.map(|c| c.client_id.as_str()));
                context_client = client;
            }
            None => {
                // The client of an invalid token anyway, for the CORS headers.
                let invalid = encoded
                    .split('.')
                    .nth(1)
                    .and_then(crypto::b64url_decode)
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
                let client = invalid
                    .as_ref()
                    .and_then(|t| t["azp"].as_str())
                    .and_then(|azp| realm.client_by_client_id(azp));
                if let Some(c) = client {
                    event.client(Some(&c.client_id));
                }
                event.error("invalid_token");
                let cors = client.map_or(CorsMode::None, CorsMode::Client);
                return Ok(Answer::error(
                    401,
                    "invalid_grant",
                    "Invalid bearer token",
                    cors,
                ));
            }
        }
    }
    let claim_token = params.first("claim_token").map(str::to_owned);
    let mut claim_token_format = params.first("claim_token_format").map(str::to_owned);
    if claim_token.is_some() && claim_token_format.is_none() {
        claim_token_format = Some(CLAIM_TOKEN_FORMAT_ID_TOKEN.to_owned());
    }
    let subject_token = params.first("subject_token");
    if subject.is_none() {
        // `checkClient`.
        let client = match super::client_auth::authenticate_client(request, realm, params, event) {
            Ok(c) => c,
            Err(answer) => return Ok(answer),
        };
        context_client = Some(client);
        if claim_token_format
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(CLAIM_TOKEN_FORMAT_ID_TOKEN))
        {
            subject = claim_token.clone();
        } else if let Some(t) = subject_token {
            subject = Some(t.to_owned());
        } else {
            // A temporary client-credentials token for a client obtaining permissions on its own behalf.
            let answer = crate::stack::debug_boxed(|| {
                super::client_credentials::grant(request, realm, client, params, event)
            })
            .await;
            if answer.status != 200 {
                return Ok(answer);
            }
            let body: Value = serde_json::from_str(&answer.body).unwrap_or(Value::Null);
            subject = body["access_token"].as_str().map(str::to_owned);
        }
    }
    let Some(client) = context_client else {
        return Err("no client in context".into());
    };
    let cors = CorsMode::Client(client);
    // `rpt`.
    let now = crate::clock::current_time();
    let rpt = match params.first("rpt") {
        Some(encoded) => match verify::decode(realm, encoded) {
            Some(t) => Some(t),
            None => {
                let f = fail(
                    403,
                    "invalid_rpt",
                    "RPT signature is invalid",
                    "invalid_request",
                );
                return Ok(error_answer(&f, cors, event));
            }
        },
        None => None,
    };
    let audience = params.first("audience").map(str::to_owned);
    event.detail("audience", audience.as_deref());
    let permissions: Vec<String> = params
        .0
        .iter()
        .filter(|(k, _)| k == "permission")
        .map(|(_, v)| v.clone())
        .collect();
    let limit_param = params.first("response_permissions_limit");
    let limit = match limit_param.map(|l| l.parse::<i32>()) {
        None => None,
        Some(Ok(l)) => Some(i64::from(l)),
        Some(Err(_)) => {
            return Err(format!(
                "java.lang.NumberFormatException: For input string: \"{}\"",
                limit_param.unwrap_or_default()
            ));
        }
    };
    // `addPermissions` (by URI against the audience's resource server, when it has one).
    let early_target = audience
        .as_deref()
        .and_then(|a| realm.client_by_client_id(a));
    let early_server = match early_target {
        Some(t)
            if !permissions.is_empty()
                && crate::stack::debug_boxed(|| {
                    crate::authz::stored::has_resource_server(&t.id)
                })
                .await? =>
        {
            Some(crate::stack::debug_boxed(|| Server::load(realm, &t.id)).await?)
        }
        _ => None,
    };
    let requested = if permissions.is_empty() {
        Vec::new()
    } else {
        event.detail("permission", Some(&permissions.join("|")));
        let matching = params
            .first("permission_resource_matching_uri")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let format = params.first("permission_resource_format");
        match &early_server {
            Some(server) => match server.requested(&permissions, format, matching, limit) {
                Ok(r) => r,
                Err(f) => return Ok(error_answer(&f, cors, event)),
            },
            None if format == Some("uri") => {
                return Err("java.lang.NullPointerException: resourceServer".into());
            }
            None => entitlement::requested_by_id(&permissions),
        }
    };
    // `isPublicClientRequestingEntitlementWithClaims`.
    let ticket_param = params.first("ticket");
    if claim_token.is_some() && client.public_client && ticket_param.is_none() {
        let f = fail(
            403,
            "invalid_grant",
            "Public clients are not allowed to send claims",
            "invalid_request",
        );
        return Ok(error_answer(&f, cors, event));
    }
    // `getPermissionTicket`: the verified ticket, else the request's permissions for the audience.
    let mut ticket: Option<Ticket> = None;
    if let Some(encoded) = ticket_param {
        let invalid = |description: &str| {
            fail(
                403,
                "invalid_ticket",
                description,
                "invalid_permission_ticket",
            )
        };
        let Some(t) = verify::decode(realm, encoded) else {
            return Ok(error_answer(
                &invalid("Ticket verification failed"),
                cors,
                event,
            ));
        };
        if !t.is_active(now) {
            return Ok(error_answer(
                &invalid("Invalid permission ticket."),
                cors,
                event,
            ));
        }
        ticket = Some(Ticket {
            permissions: t.claims["permissions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| entitlement::Requested {
                    resource: p["rsid"]
                        .as_str()
                        .filter(|r| !r.trim().is_empty())
                        .map(str::to_owned),
                    scopes: p["scopes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect(),
                })
                .collect(),
            claims: t.claims["claims"].as_object().cloned(),
            issued_for: t.text("azp").map(str::to_owned),
        });
    }
    let format = claim_token_format
        .clone()
        .unwrap_or_else(|| CLAIM_TOKEN_FORMAT_JWT.to_owned());
    let mut claims: Option<serde_json::Map<String, Value>> =
        ticket.as_ref().and_then(|t| t.claims.clone());
    let identity_token = match format.as_str() {
        CLAIM_TOKEN_FORMAT_JWT => {
            if let Some(ct) = &claim_token {
                match crypto::b64url_decode(ct)
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v.as_object().cloned())
                {
                    Some(m) => claims = Some(m),
                    None => {
                        let f = fail(400, "invalid_request", "Invalid claims", "");
                        return Ok(error_answer(&f, cors, event));
                    }
                }
            }
            let verified = match &subject {
                Some(s) => {
                    crate::stack::debug_boxed(|| verified_access_token(request, realm, s, false))
                        .await?
                }
                None => None,
            };
            match verified {
                Some(v) => IdentityToken::Access(v),
                None => {
                    let f = fail(
                        400,
                        "unauthorized_client",
                        "Invalid identity",
                        "invalid_token",
                    );
                    return Ok(error_answer(&f, cors, event));
                }
            }
        }
        CLAIM_TOKEN_FORMAT_ID_TOKEN => {
            let Some(s) = &subject else {
                let f = fail(
                    400,
                    "invalid_request",
                    "Subject token can not be null and must be a valid ID or Access Token",
                    "",
                );
                return Ok(error_answer(&f, cors, event));
            };
            let Some(token) = verify::decode(realm, s) else {
                let f = fail(
                    400,
                    "unauthorized_client",
                    "Invalid signature",
                    "invalid_signature",
                );
                return Ok(error_answer(&f, cors, event));
            };
            match crate::stack::debug_boxed(|| id_token_identity(request, realm, token)).await? {
                Some(v) => v,
                None => {
                    let f = fail(
                        400,
                        "unauthorized_client",
                        "Invalid identity",
                        "invalid_token",
                    );
                    return Ok(error_answer(&f, cors, event));
                }
            }
        }
        other => {
            let f = fail(
                400,
                "invalid_request",
                &format!("Claim token format [{other}] not supported"),
                "invalid_request",
            );
            return Ok(error_answer(&f, cors, event));
        }
    };
    let (claims_json, verified) = match &identity_token {
        IdentityToken::Access(v) => (v.token.claims.clone(), v),
        IdentityToken::Id(v, access) => (access.clone(), v),
    };
    event.user(Some(&verified.user.id));
    // `getResourceServer`: the ticket's `azp`, else the audience.
    let issued_for = match &ticket {
        Some(t) => t.issued_for.clone(),
        None => audience,
    };
    let Some(audience) = issued_for else {
        let f = fail(
            400,
            "invalid_request",
            "You must provide the issuedFor",
            "invalid_request",
        );
        return Ok(error_answer(&f, cors, event));
    };
    let Some(target) = realm.client_by_client_id(&audience) else {
        let f = fail(
            400,
            "invalid_request",
            &format!("Unknown resource server id: [{audience}]"),
            "invalid_request",
        );
        return Ok(error_answer(&f, cors, event));
    };
    if !crate::stack::debug_boxed(|| crate::authz::stored::has_resource_server(&target.id)).await? {
        let f = fail(
            400,
            "invalid_request",
            "Client does not support permissions",
            "invalid_request",
        );
        return Ok(error_answer(&f, cors, event));
    }
    let server = match early_server {
        Some(s) if s.snapshot.server == target.id => s,
        _ => crate::stack::debug_boxed(|| Server::load(realm, &target.id)).await?,
    };
    let mut identity: Identity = crate::stack::debug_boxed(|| {
        entitlement::identity(realm, &claims_json, &verified.user, Some(target))
    })
    .await?;
    identity.script.remote_addr = request.peer.map(crate::java::ip::java_ip);
    identity.script.remote_host = request.remote_host();
    identity.script.user_agent = request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone())
        .collect();
    let include_resource_name = params
        .first("response_include_resource_name")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let rpt_permissions = rpt.as_ref().map(|t| {
        (
            t.is_active(now),
            entitlement::token_permissions(&t.claims["authorization"]),
        )
    });
    let ticket_mode = ticket.is_some();
    let mut ent = Entitlement {
        requested: match &ticket {
            Some(t) => t.permissions.clone(),
            None => requested,
        },
        ticket: ticket_mode,
        scope: params.first("scope").map(str::to_owned),
        limit,
        include_resource_name,
        claims,
        rpt: rpt_permissions.clone(),
    };
    let granted = match entitlement::authorize(&server, realm, &identity, &mut ent) {
        Ok(g) => g,
        Err(f) => return Ok(error_answer(&f, cors, event)),
    };
    // `isSubmitRequest`: only with a ticket.
    let submit = ticket.is_some()
        && params
            .first("submit_request")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    if let Some(t) = &ticket
        && submit
    {
        let left = entitlement::remaining_after(&t.permissions, &granted);
        let writes = entitlement::submit_requests(server, &identity.id, &left);
        if !writes.is_empty() {
            crate::stack::debug_boxed(|| crate::store::backend().execute(&writes)).await?;
        }
    }
    if granted.is_empty() {
        let description = if submit {
            "request_submitted"
        } else {
            "not_authorized"
        };
        let f = fail(403, "access_denied", description, "access_denied");
        return Ok(error_answer(&f, cors, event));
    }
    let body = match params.first("response_mode") {
        Some("decision") => r#"{"result":true}"#.to_owned(),
        Some("permissions") => {
            let items: Vec<String> = granted.iter().map(Granted::to_json).collect();
            format!("[{}]", items.join(","))
        }
        Some(_) => {
            let f = fail(
                400,
                "invalid_request",
                "Invalid response_mode",
                "invalid_request",
            );
            return Ok(error_answer(&f, cors, event));
        }
        None => {
            let upgraded = rpt_permissions.as_ref().is_some_and(|(_, previous)| {
                previous.iter().all(|p| {
                    granted.iter().any(|g| {
                        Granted::java_equals(
                            (&p.resource_id, &p.scopes),
                            (&g.resource_id, &g.scopes),
                        )
                    })
                })
            });
            crate::stack::debug_boxed(|| {
                rpt_response(
                    request,
                    realm,
                    &claims_json,
                    verified,
                    target,
                    &granted,
                    upgraded,
                    event,
                )
            })
            .await?
        }
    };
    event.success();
    Ok(Answer {
        status: 200,
        body,
        cors,
        cookies: Vec::new(),
        page: None,
    })
}

/// A verified permission ticket (`PermissionTicketToken`).
struct Ticket {
    permissions: Vec<entitlement::Requested>,
    claims: Option<serde_json::Map<String, Value>>,
    issued_for: Option<String>,
}

/// The token the identity comes from: an access token, or an ID token with the access token
/// `KeycloakIdentity(IDToken)` builds for its client session.
enum IdentityToken {
    Access(Verified),
    Id(Verified, Value),
}

/// `KeycloakIdentity(session, idToken)`: the ID token's user session (online, else offline) and the access token of
/// its client's session.
async fn id_token_identity(
    request: &Request,
    realm: &Realm,
    token: verify::Token,
) -> Result<Option<IdentityToken>, String> {
    let Some(client) = token
        .text("azp")
        .and_then(|azp| realm.client_by_client_id(azp))
    else {
        return Ok(None);
    };
    let Some(sid) = token.text("sid").map(str::to_owned) else {
        return Ok(None);
    };
    let mut stored = crate::stack::debug_boxed(|| session::load(&sid, false, &client.id)).await?;
    if stored.is_none() {
        stored = crate::stack::debug_boxed(|| session::load(&sid, true, &client.id)).await?;
    }
    let Some(stored) = stored else {
        return Ok(None);
    };
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&stored.user_id)).await? else {
        return Ok(None);
    };
    let scope = stored
        .client
        .as_ref()
        .and_then(|c| c.note("scope"))
        .map(str::to_owned);
    let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user)).await?;
    let mut ctx = Context::new(realm, client, &user, &role_ids, scope.as_deref(), "na");
    ctx.user_session_notes = stored.note_strings();
    if let Some(c) = &stored.client {
        ctx.client_session_notes = c.note_strings();
    }
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let now = crate::clock::current_time();
    let issuer = verify::realm_url(request, realm);
    let (access, _, _) =
        password::access_token(&ctx, &issuer, &stored.id, now, now + 60, stored.offline)?;
    let claims: Value = serde_json::from_str(&access.to_json()).unwrap_or(Value::Null);
    Ok(Some(IdentityToken::Id(
        Verified {
            token,
            session: stored,
            user,
            transient_client: false,
        },
        claims,
    )))
}

/// Inserts `"authorization":…` where Jackson writes it in an `AccessToken`/`RefreshToken`: after the roles, before
/// `cnf` and `scope`.
fn with_authorization(token_json: &str, authorization: &str) -> String {
    let member = format!(r#""authorization":{authorization}"#);
    for key in [r#","cnf":"#, r#","scope":"#] {
        if let Some(at) = token_json.find(key) {
            let mut out = token_json.to_owned();
            out.insert_str(at + 1, &format!("{member},"));
            return out;
        }
    }
    let mut out = token_json.trim_end_matches('}').to_owned();
    out.push_str(&format!(",{member}}}"));
    out
}

/// `createAuthorizationResponse`: the RPT of the identity's user session (a transient one for a token without a
/// session) for the audience, issued for the identity token's client, with the granted permissions; a refresh token
/// when the session is not transient and that client uses refresh tokens.
#[allow(clippy::too_many_arguments)]
async fn rpt_response(
    request: &Request,
    realm: &Realm,
    subject_claims: &Value,
    verified: &Verified,
    target: &Client,
    granted: &[Granted],
    upgraded: bool,
    event: &mut EventBuilder,
) -> Result<String, String> {
    let now_ms = password::now_millis();
    let now = crate::clock::seconds(now_ms);
    let issuer = verify::realm_url(request, realm);
    let transient = subject_claims["sid"].as_str().is_none();
    // A token of a transient client session (`nt`, `ft`) is verified into a transient copy of the user session:
    // it has no client sessions, and is not offline even when the session it copies is.
    let transient_client = verified.transient_client;
    let stored = &verified.session;
    let offline = stored.offline && !transient_client;
    let user = &verified.user;
    let Some(client) = subject_claims["azp"]
        .as_str()
        .and_then(|azp| realm.client_by_client_id(azp))
    else {
        return Err("java.lang.NullPointerException: client".into());
    };
    // The audience's client session, else a transient one on the user session.
    let existing = if transient || transient_client {
        None
    } else {
        crate::stack::debug_boxed(|| session::load(&stored.id, offline, &target.id))
            .await?
            .and_then(|s| s.client)
    };
    let session_type = match (transient, existing.is_some(), offline) {
        (true, _, _) => "tr",
        (false, true, false) => "on",
        (false, true, true) => "of",
        (false, false, false) => "nt",
        (false, false, true) => "ft",
    };
    let scope_param = existing
        .as_ref()
        .and_then(|c| c.note("scope"))
        .map(str::to_owned);
    let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(user)).await?;
    let mut ctx = Context::new(realm, target, user, &role_ids, scope_param.as_deref(), "na");
    ctx.user_session_notes = stored.note_strings();
    let mut client_notes: std::collections::HashMap<String, String> = existing
        .as_ref()
        .map(|c| c.note_strings())
        .unwrap_or_default();
    client_notes
        .entry("iss".to_owned())
        .or_insert_with(|| issuer.clone());
    ctx.client_session_notes = client_notes;
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let client_started = existing.as_ref().map_or(now, |c| c.started());
    let exp = password::access_expiration(
        realm,
        client,
        now_ms,
        client_started,
        if transient { now } else { stored.started },
        offline,
        stored.remember_me,
    );
    let sid = if transient {
        String::new()
    } else {
        stored.id.clone()
    };
    let (mut access, _, token_type) =
        password::access_token(&ctx, &issuer, &sid, now, exp, offline)?;
    access.jti = access.jti.as_deref().map(|j| {
        let rest = j.get(2..).unwrap_or_default();
        format!("{session_type}{rest}")
    });
    access.azp = Some(client.client_id.clone());
    if transient {
        access.sid = None;
        access.sub = Some(user.id.clone());
    }
    if !access.aud.iter().any(|a| *a == target.client_id) {
        access.aud.push(target.client_id.clone());
    }
    let authorization = entitlement::authorization_json(granted);
    let alg = password::signature_algorithm(realm, client, "access.token.signed.response.alg");
    let header_typ = if client.attribute_true("access.token.header.type.rfc9068") {
        "at+jwt"
    } else {
        "JWT"
    };
    let access_token = password::sign(
        realm,
        &alg,
        header_typ,
        &with_authorization(&access.to_json(), &authorization),
    )?;
    let mut refresh_token = None;
    let mut refresh_exp = None;
    let mut refresh_jti = None;
    let mut refresh_typ = None;
    if !transient && client.attribute("use.refresh.tokens") != Some("false") {
        let offline_token = offline || ctx.offline_requested();
        let mut refresh = Claims {
            iss: access.iss.clone(),
            sub: access.sub.clone(),
            azp: Some(client.client_id.clone()),
            sid: access.sid.clone(),
            aud: vec![issuer.clone()],
            jti: Some(crypto::secure_uuid()),
            iat: Some(now),
            typ: Some(if offline_token { "Offline" } else { "Refresh" }.into()),
            cnf_jkt: password::refresh_confirmation(client, &access),
            scope: Some(ctx.scope_string(true)),
            ..Claims::default()
        };
        if !offline_token || realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
            refresh.exp = Some(password::refresh_expiration(
                realm,
                client,
                now,
                client_started,
                stored.started,
                offline_token,
                stored.remember_me,
            ));
        }
        if realm.column_bool("revoke_refresh_token") {
            refresh.other.insert(
                "reuse_id".into(),
                crate::json::JValue::str(crypto::uuid_v4()),
            );
        }
        refresh_exp = refresh.exp;
        refresh_jti = refresh.jti.clone();
        refresh_typ = refresh.typ.clone();
        refresh_token = Some(password::sign(
            realm,
            "HS512",
            "JWT",
            &with_authorization(&refresh.to_json(), &authorization),
        )?);
    }
    // `AuthorizationTokenService.authorize` never sets the event's session (only the refresh grant does).
    password::token_details(
        event,
        &access,
        refresh_jti.as_deref(),
        refresh_typ.as_deref(),
    );
    let not_before = realm.not_before.max(client.not_before).max(user.not_before);
    // `AuthorizationResponse(AccessTokenResponse, upgraded)`: `upgraded`, then the copied properties.
    let mut w = ObjectWriter::new();
    w.raw("upgraded", if upgraded { "true" } else { "false" })
        .str("access_token", Some(&access_token))
        .num("expires_in", Some(access.exp.map_or(0, |e| e - now)))
        .num(
            "refresh_expires_in",
            Some(refresh_exp.filter(|e| *e > 0).map_or(0, |e| e - now)),
        )
        .str("refresh_token", refresh_token.as_deref())
        .str("token_type", Some(token_type))
        .num("not-before-policy", Some(not_before));
    Ok(w.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_authorization_claim_goes_before_cnf_and_scope() {
        assert_eq!(
            with_authorization(
                r#"{"a":1,"realm_access":{"roles":[]},"scope":"x","o":2}"#,
                r#"{"permissions":[]}"#
            ),
            r#"{"a":1,"realm_access":{"roles":[]},"authorization":{"permissions":[]},"scope":"x","o":2}"#
        );
        assert_eq!(
            with_authorization(r#"{"a":1,"cnf":{"jkt":"k"},"scope":"x"}"#, "{}"),
            r#"{"a":1,"authorization":{},"cnf":{"jkt":"k"},"scope":"x"}"#
        );
        assert_eq!(
            with_authorization(r#"{"a":1}"#, "{}"),
            r#"{"a":1,"authorization":{}}"#
        );
    }
}
