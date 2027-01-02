//! `grant_type=refresh_token` (`RefreshTokenGrantType` with `TokenManager.refreshAccessToken`), as far as a swap needs
//! it: a refresh token issued by either implementation is verified (`verifyRefreshToken`), its persisted user and client
//! session are checked (`validateToken`), and new tokens are minted from them with the session rows touched as Keycloak
//! touches them.
//!
//! Rotation (`revokeRefreshToken`, `refreshTokenMaxReuse`) counts uses in the client session's notes; expired sessions
//! and client sessions are removed as Keycloak removes them.
//!
//! Not implemented yet: consent re-checks (no consent-requiring clients can be created yet), offline token migration
//! (`migrateOldOfflineToken`, tokens of Keycloak before 4.x), backchannel logout
//! requests to other clients, client policies, DPoP and mTLS binding, organization scopes, events.

use serde_json::{Value, json};

use super::event::{EventBuilder, details};
use super::jose;
use super::password::{self, now_millis};
use super::session::{self, StoredSession};
use super::tokens::{self, Claims, Context};
use super::verify;
use super::{Answer, CorsMode, Params};
use crate::crypto;
use crate::http1::Request;
use crate::json::JValue;
use crate::realm::model::Client;
use crate::realm::{Key, Realm};
use crate::store;
use crate::users;

const INVALID_REFRESH_TOKEN: &str = "Invalid refresh token";

/// A refresh token's claims, as `RefreshToken` reads them.
#[derive(Debug, Clone, Default)]
pub struct RefreshClaims {
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub iat: i64,
    pub iss: Option<String>,
    pub typ: Option<String>,
    pub azp: Option<String>,
    pub sid: Option<String>,
    pub nonce: Option<String>,
    pub scope: Option<String>,
    pub reuse_id: Option<Value>,
    pub jti: Option<String>,
    pub sub: Option<String>,
    /// `cnf.jkt`: the DPoP key the token is bound to.
    pub cnf_jkt: Option<String>,
    /// `cnf.x5t#S256`: the client certificate the token is bound to.
    pub cnf_x5t: Option<String>,
    /// The token has a `cnf` at all (`getConfirmation() != null`).
    pub has_cnf: bool,
    /// `authorization` (`getAuthorization()`): the RPT's permissions.
    pub authorization: Option<Value>,
    /// `req-aud`: the audience a token exchange asked for, by client id.
    pub requested_audience: Option<Vec<String>>,
}

/// `DefaultTokenManager.decode`: the signature algorithm from the header, the key by `kid` (the realm's active key of
/// that algorithm when the header has none), `None` for anything that does not verify or parse.
pub fn decode(realm: &Realm, encoded: &str) -> Option<RefreshClaims> {
    let header: Value =
        serde_json::from_slice(&crypto::b64url_decode(encoded.split('.').next()?)?).ok()?;
    let alg = header.get("alg")?.as_str()?;
    let key: &Key = match header.get("kid").and_then(Value::as_str) {
        Some(kid) => realm.keys.iter().find(|k| {
            k.kid == kid && k.key_use == "SIG" && k.status().enabled() && k.algorithm == alg
        })?,
        None => realm.active_key("SIG", alg)?,
    };
    let (_, payload) = jose::verify(encoded, key)?;
    let text = |name: &str| payload.get(name).and_then(Value::as_str).map(str::to_owned);
    let num = |name: &str| payload.get(name).and_then(Value::as_i64);
    Some(RefreshClaims {
        exp: num("exp"),
        nbf: num("nbf"),
        iat: num("iat").unwrap_or(0),
        iss: text("iss"),
        typ: text("typ"),
        azp: text("azp"),
        // `RefreshToken.getSessionId`: offline tokens of Keycloak 14 and earlier carry `session_state` and no `sid`.
        sid: text("sid").or_else(|| text("session_state")),
        nonce: text("nonce"),
        scope: text("scope"),
        reuse_id: payload.get("reuse_id").cloned(),
        jti: text("jti"),
        sub: text("sub"),
        cnf_jkt: super::dpop::confirmation_of(&payload),
        cnf_x5t: super::mtls::confirmation_of(&payload),
        has_cnf: payload.get("cnf").is_some_and(|c| !c.is_null()),
        authorization: payload
            .get("authorization")
            .filter(|a| !a.is_null())
            .cloned(),
        requested_audience: payload.get("req-aud").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        }),
    })
}

/// `JsonWebToken.isActive`: not expired (`exp` 0 or absent never expires) and past `nbf`.
fn is_active(t: &RefreshClaims, now: i64) -> bool {
    let expired = t.exp.is_some_and(|e| e != 0 && now > e);
    let not_before = t.nbf.is_none_or(|n| now >= n);
    !expired && not_before
}

/// `JsonWebToken.isIssuedBeforeSessionStart`.
fn issued_before(t: &RefreshClaims, started: i64) -> bool {
    t.iat + 1 < started
}

/// The refresh token's scope narrowed to the `scope` parameter (`refreshAccessToken`, without organization scopes).
pub fn narrowed_scope(old: &str, param: Option<&str>) -> String {
    match param.filter(|p| !p.is_empty()) {
        None => old.to_owned(),
        Some(p) => {
            let wanted: Vec<&str> = p.split(' ').collect();
            old.split(' ')
                .filter(|s| wanted.contains(s))
                .collect::<Vec<_>>()
                .join(" ")
        }
    }
}

/// `TokenManager.verifyRefreshToken`: the description of the `invalid_grant` it throws, or the token. Without
/// `check_expiration` (logout) the realm not-before and activity are not checked.
pub fn verify_refresh_token(
    request: &Request,
    realm: &Realm,
    client: &Client,
    encoded: &str,
    check_expiration: bool,
    now: i64,
) -> Result<RefreshClaims, String> {
    let Some(token) = decode(realm, encoded) else {
        return Err(INVALID_REFRESH_TOKEN.into());
    };
    if !matches!(token.typ.as_deref(), Some("Refresh") | Some("Offline")) {
        return Err(INVALID_REFRESH_TOKEN.into());
    }
    let realm_url = verify::realm_url(request, realm);
    if token.iss.as_deref() != Some(realm_url.as_str()) {
        return Err(format!("Invalid token issuer. Expected '{realm_url}'"));
    }
    if check_expiration {
        if token.iat < realm.not_before {
            return Err("Stale token".into());
        }
        if !is_active(&token, now) {
            return Err("Token is not active".into());
        }
    }
    if token.azp.as_deref() != Some(client.client_id.as_str()) {
        return Err("Invalid refresh token. Token client and authorized client don't match".into());
    }
    // KEYCLOAK-6771 Certificate Bound Token.
    if super::mtls::bound_client(client)
        && !super::mtls::verify_binding(token.cnf_x5t.as_deref(), token.has_cnf)
    {
        return Err(super::mtls::CERT_VERIFY_ERROR_DESC.into());
    }
    // `DPoPUtil.isDPoPToken`: a bound refresh token needs the request's proof of its key (none at the logout
    // endpoint, which handles no `DPoP` header).
    if crate::realm::features::default_enabled("dpop") {
        if let Some(jkt) = &token.cnf_jkt {
            let Some(proof) = super::dpop::current_proof() else {
                return Err("DPoP proof is missing".into());
            };
            super::dpop::validate_binding(Some(jkt), &proof)?;
        }
    }
    Ok(token)
}

pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match crate::stack::debug_boxed(|| process(request, realm, client, params, event)).await {
        Ok(answer) => answer,
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.services.error.KeycloakErrorHandler",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!("Uncaught server error: {e}"),
            });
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
    // `OAuthErrorException` out of `refreshAccessToken`: the description as the reason, `invalid_token`.
    let invalid_grant = |event: &mut EventBuilder, description: &str| {
        event.detail(details::REASON, Some(description));
        event.error("invalid_token");
        Ok(Answer::error(400, "invalid_grant", description, cors))
    };
    let Some(encoded) = params.first("refresh_token") else {
        return Ok(Answer::error(
            400,
            "invalid_request",
            "No refresh token",
            cors,
        ));
    };
    let scope_param = params.first("scope");
    // `getRequestedScopes`: the dynamic-scope parser runs before the validation and may throw (a 500).
    if let Some(m) = tokens::scope_regexp_failure(realm, client, scope_param) {
        return Err(format!("java.util.regex.PatternSyntaxException: {m}"));
    }
    // `triggerOnEvent(new TokenRefreshContext(...))`, before the token is verified.
    let policy_lightweight;
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::TokenRefresh,
        );
        trigger.client = Some(&facts);
        trigger.realm = Some(realm);
        trigger.presented_token = Some(encoded);
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(outcome) => {
                policy_lightweight = outcome.lightweight;
                if outcome.bind_only_refresh {
                    super::dpop::set_bind_only_refresh();
                }
            }
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                return Ok(super::password::client_policy_error(
                    event, &error, &detail, cors,
                ));
            }
        }
    }
    if !crate::stack::debug_boxed(|| {
        super::organization::is_valid_scope(realm, client, scope_param)
    })
    .await?
    {
        let description = format!("Invalid scopes: {}", scope_param.unwrap_or_default());
        event.detail(details::REASON, Some(&description));
        event.error("invalid_request");
        return Ok(Answer::error(400, "invalid_scope", &description, cors));
    }

    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    let token = match verify_refresh_token(request, realm, client, encoded, true, now) {
        Ok(t) => t,
        // `RefreshTokenGrantType`: the certificate refusal is `unauthorized_client` as a 401, event `not_allowed`.
        Err(description) if description == super::mtls::CERT_VERIFY_ERROR_DESC => {
            event.detail(details::REASON, Some(&description));
            event.error("not_allowed");
            return Ok(Answer::error(
                401,
                "unauthorized_client",
                &description,
                cors,
            ));
        }
        Err(description) => return invalid_grant(event, &description),
    };
    event
        .session(token.sid.as_deref())
        .detail(details::REFRESH_TOKEN_ID, token.jti.as_deref())
        .detail(details::REFRESH_TOKEN_TYPE, token.typ.as_deref())
        .detail(details::REFRESH_TOKEN_SUB, token.sub.as_deref());
    let offline = token.typ.as_deref() == Some("Offline");
    let old_scope = token.scope.clone();
    let mut context_scope =
        old_scope
            .as_deref()
            .map(|s| match scope_param.filter(|p| !p.is_empty()) {
                // `transformScopes`, with the organization scopes' name resolver.
                Some(p) => super::organization::transform_refresh_scope(realm, client, s, p),
                None => narrowed_scope(s, None),
            });

    // `validateToken`.
    // A token with neither `sid` nor `session_state` hands the session lookup a null id (`getUserSession(realm, null)`,
    // `findOfflineUserSession(realm, null)`): the oracle answers 500 `unknown_error`, not `Session not active`
    let Some(sid) = token.sid.clone() else {
        return Err("Session id is null".into());
    };
    let stored = crate::stack::debug_boxed(|| session::load(&sid, offline, &client.id)).await?;
    // `UserSessionProvider.getUserSession` / `getOfflineUserSession` read through the sessions cache: a miss loads the
    // row into it. The row itself is what the rest of the grant works on; a session past its timeouts
    // is not imported and falls to the expiry handling below.
    if stored.is_some() {
        let _ = super::session_cache::get(realm, &sid, offline, stored.clone());
    }
    let Some(stored) = stored else {
        return invalid_grant(
            event,
            if offline {
                "Offline user session not found"
            } else {
                "Session not active"
            },
        );
    };
    // The session loader resolves the user (`PersistentUserSessionProvider.wrap`): a user that can no longer be
    // loaded (removed, or dropped by its storage's validation) removes the session, which then reads as absent.
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&stored.user_id)).await? else {
        store::backend()
            .execute(&session::remove_user_session_writes(&stored.id, offline))
            .await?;
        return invalid_grant(
            event,
            if offline {
                "Offline user session not found"
            } else {
                "Session not active"
            },
        );
    };
    if !verify::is_session_valid(realm, &stored, now_ms) {
        // `revokeOfflineUserSession` / `backchannelLogout`: the expired session goes. No client is told: the oracle's
        // session provider already answers null for a session past its timeouts, so `TokenManager.validateToken`'s
        // `backchannelLogout` returns at once (scenario `backchannel_logout_refresh_expired`).
        store::backend()
            .execute(&session::remove_user_session_writes(&stored.id, offline))
            .await?;
        return invalid_grant(
            event,
            if offline {
                "Offline session not active"
            } else {
                "Session not active"
            },
        );
    }
    if !crate::stack::debug_boxed(|| verify::user_enabled(realm, &user)).await? {
        return invalid_grant(event, "User disabled");
    }
    if issued_before(&token, stored.started) {
        return invalid_grant(
            event,
            "Refresh token issued before the user session started",
        );
    }
    let Some(client_session) = stored.client.clone() else {
        return invalid_grant(event, "Session doesn't have required client");
    };
    if !client_session_valid(realm, client, &stored, now_ms) {
        // `removeAuthenticatedClientSessions`.
        store::backend()
            .execute(&session::detach_writes(&stored, &client.id).await?)
            .await?;
        return invalid_grant(event, "Client session not active");
    }
    if issued_before(&token, client_session.started()) {
        return invalid_grant(
            event,
            "refresh token issued before the client session started",
        );
    }
    if token.iat < verify::client_not_before(realm, client) || token.iat < user.not_before {
        return invalid_grant(event, "Stale token");
    }
    let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user)).await?;
    if stored.offline && !verify::offline_access_granted(realm, client, &user, &role_ids) {
        return invalid_grant(
            event,
            "Offline session invalid because offline access not granted anymore",
        );
    }
    if context_scope.is_none() && offline {
        // `MigrationUtils.migrateOldOfflineToken` is not ported; the scope it settles on is.
        context_scope = Some("offline_access".to_owned());
    }
    // `DefaultClientSessionContext.fromClientSessionAndScopeParameter(clientSession, oldTokenScope)`
    // (`TokenManager.java:240`): with dynamic scopes on it parses the old token's scope, which may throw.
    let old_token_scope = if old_scope.is_none() && offline {
        Some("offline_access")
    } else {
        old_scope.as_deref()
    };
    if let Some(m) = tokens::scope_regexp_failure(realm, client, old_token_scope) {
        return Err(format!("java.util.regex.PatternSyntaxException: {m}"));
    }
    // The client session context of the old token's scope (`createClientAccessToken` builds the new tokens from it).
    let mut ctx = Context::new(
        realm,
        client,
        &user,
        &role_ids,
        context_scope.as_deref(),
        "rt",
    );
    ctx.lightweight |= policy_lightweight;
    // "Check user didn't revoke granted consent" (`TokenManager.java:242`), still inside `validateToken`: the event
    // has no user yet.
    if !crate::stack::debug_boxed(|| {
        super::login_actions::consent::still_available(client, &user, &ctx.allowed)
    })
    .await?
    {
        let description = "Client no longer has requested consent from user";
        event.detail(details::REASON, Some(description));
        event.error("invalid_token");
        return Ok(Answer::error(400, "invalid_scope", description, cors));
    }
    // `refreshAccessToken`: the validated user session becomes the context's (`TokenManager.java:323`).
    stored.set_context();
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::SESSION_ID,
        &stored.id,
    );
    // `validateTokenReuseForRefresh`: with rotation on, the client session's notes count the uses of the token
    // family; a failure detaches the client session.
    let mut notes = None;
    if realm.column_bool("revoke_refresh_token") {
        let key = reuse_key(token.reuse_id.as_ref());
        let jti = token.jti.clone().unwrap_or_default();
        let mut n = client_session.notes.clone();
        if let Err(description) = validate_token_reuse(realm, &key, &jti, token.iat, &mut n, true) {
            store::backend()
                .execute(&session::detach_writes(&stored, &client.id).await?)
                .await?;
            return invalid_grant(event, description);
        }
        let count = use_count(&n, &key);
        n.insert(
            format!("{REFRESH_TOKEN_USE_PREFIX}{key}"),
            Value::String((count + 1).to_string()),
        );
        n.insert(
            format!("{REFRESH_TOKEN_LAST_REFRESH_PREFIX}{key}"),
            Value::String(now.to_string()),
        );
        notes = Some(n);
    }
    // `event.user(...)` comes after the reuse check, so a refused reuse leaves the event without a user.
    event.user(Some(&user.id));

    // `createClientAccessToken` from the client session context of the old token's scope.
    ctx.user_session_notes = stored.note_strings();
    ctx.client_session_notes = client_session.note_strings();
    // `req-aud` (Keycloak 26.8.0): the audience a token exchange asked for keeps restricting what is refreshed, without
    // the clients that are gone or disabled by now. The client scopes stay as the consent check read them.
    if let Some(requested) = &token.requested_audience {
        let clients: Vec<&Client> = requested
            .iter()
            .filter_map(|id| realm.any_client_by_client_id(id))
            .filter(|c| c.enabled)
            .collect();
        ctx.restrict_token_audience(&clients);
    }
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let offline_requested = ctx.offline_requested();
    let issuer = client_session.note("iss").unwrap_or_default().to_owned();
    let client_started = client_session.started();
    let exp = password::access_expiration(
        realm,
        client,
        now_ms,
        client_started,
        stored.started,
        stored.offline || offline_requested,
        stored.remember_me,
    );
    let mtls_bound = super::mtls::bound_client(client);
    let mtls_x5t = if mtls_bound {
        super::mtls::thumbprint()
    } else {
        None
    };
    let (access, mut access_token, token_type) = password::access_token_mtls(
        &ctx,
        &issuer,
        &stored.id,
        now,
        exp,
        offline_requested,
        mtls_x5t.as_deref(),
    )?;

    // `refreshAccessToken`: the old refresh token's `authorization` (an RPT's permissions) goes into the new access
    // token, which is signed again with it, and below into the new refresh token.
    // Written as the grant writes it (`Authorization`'s Jackson member order).
    let authorization = token.authorization.as_ref().map(|a| {
        crate::authz::entitlement::authorization_json(
            &crate::authz::entitlement::token_permissions(a),
        )
    });
    if let Some(authorization) = authorization.as_deref() {
        let alg = password::signature_algorithm(realm, client, "access.token.signed.response.alg");
        let header_typ = if client.attribute_true("access.token.header.type.rfc9068") {
            "at+jwt"
        } else {
            "JWT"
        };
        access_token = password::sign(
            realm,
            &alg,
            header_typ,
            &with_authorization(&access.to_json(), authorization),
        )?;
    }

    // `generateRefreshToken(oldRefreshToken, clientSession)`.
    let mut refresh_token = None;
    let mut refresh_exp = None;
    let mut refresh_jti = None;
    let mut refresh_typ = None;
    // The context of the old token's whole scope an offline refresh token is generated from; the ID token and the
    // response's `scope` come from it afterwards (`responseBuilder.clientSessionCtx` is replaced).
    let mut offline_ctx: Option<Context<'_>> = None;
    if client.attribute("use.refresh.tokens") != Some("false") {
        let scope = old_scope.clone().unwrap_or_default();
        let offline_token = scope.split(' ').any(|s| s == "offline_access");
        let mut refresh = Claims {
            iss: access.iss.clone(),
            sub: access.sub.clone(),
            azp: access.azp.clone(),
            sid: access.sid.clone(),
            nonce: access.nonce.clone(),
            aud: access.iss.iter().cloned().collect(),
            jti: Some(crypto::secure_uuid()),
            iat: Some(now),
            typ: Some(if offline_token { "Offline" } else { "Refresh" }.into()),
            cnf_jkt: password::refresh_confirmation(client, &access),
            scope: old_scope.clone(),
            ..Claims::default()
        };
        super::mtls::bind_refresh(&mut refresh, &access);
        if let Some(audience) = &ctx.requested_audience {
            refresh
                .other
                .insert("req-aud".into(), JValue::Json(json!(audience)));
        }
        if offline_token {
            // `generateRefreshToken(oldRefreshToken, clientSession)` rebuilds the client session context from the old
            // token's whole scope before `createOrUpdateOfflineSession` checks the roles, so a refresh that asks for
            // a narrower scope (and, without full scope, loses the `offline_access` role) is still allowed.
            let mut whole = Context::new(realm, client, &user, &role_ids, Some(&scope), "rt");
            whole.lightweight = ctx.lightweight;
            whole.user_session_notes = ctx.user_session_notes.clone();
            whole.client_session_notes = ctx.client_session_notes.clone();
            crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut whole)).await?;
            let whole = offline_ctx.insert(whole);
            if !whole
                .roles
                .iter()
                .any(|r| r.client.is_none() && r.name == "offline_access")
            {
                // `createOrUpdateOfflineSession`.
                let description = "Offline tokens not allowed for the user or client";
                event.detail(details::REASON, Some(description));
                event.error("not_allowed");
                return Ok(Answer::error(
                    400,
                    "not_allowed",
                    description,
                    CorsMode::None,
                ));
            }
            if realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
                refresh.exp = Some(password::refresh_expiration(
                    realm,
                    client,
                    now.max(client_session.timestamp),
                    client_started,
                    stored.started,
                    true,
                    stored.remember_me,
                ));
            }
        } else {
            refresh.exp = Some(password::refresh_expiration(
                realm,
                client,
                now.max(client_session.timestamp),
                client_started,
                stored.started,
                false,
                stored.remember_me,
            ));
        }
        if let Some(reuse) = token
            .reuse_id
            .as_ref()
            .filter(|_| realm.column_bool("revoke_refresh_token"))
        {
            refresh
                .other
                .insert("reuse_id".into(), JValue::Json(reuse.clone()));
        }
        refresh_exp = refresh.exp;
        refresh_jti = refresh.jti.clone();
        refresh_typ = refresh.typ.clone();
        let refresh_json = match authorization.as_deref() {
            Some(authorization) => with_authorization(&refresh.to_json(), authorization),
            None => refresh.to_json(),
        };
        refresh_token = Some(password::sign(realm, "HS512", "JWT", &refresh_json)?);
    }

    // ID token when the client session's `scope` note asks for OIDC.
    let id_token = if tokens::is_oidc_request(client_session.note("scope")) {
        Some(password::id_token(
            offline_ctx.as_ref().unwrap_or(&ctx),
            &access,
            &access_token,
            now,
            token.nonce.as_deref(),
        )?)
    } else {
        None
    };

    // `triggerOnEvent(new TokenRefreshResponseContext(formParams, responseBuilder))`.
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::TokenRefreshResponse,
        );
        trigger.client = Some(&facts);
        trigger.realm = Some(realm);
        match crate::realm::client_policies::run(realm, &mut trigger) {
            // `SuppressRefreshTokenRotationExecutor`: `builder.refreshToken(null)`.
            Ok(outcome) if outcome.suppress_refresh_token => refresh_token = None,
            Ok(_) => {}
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                return Ok(super::password::client_policy_error(
                    event, &error, &detail, cors,
                ));
            }
        }
    }

    // `RefreshTokenGrantType`: `updateClientSession` for an online token only.
    if !stored.offline {
        let mut n = notes.take().unwrap_or_else(|| client_session.notes.clone());
        let changed = update_client_session(params, &mut n);
        notes = (changed || realm.column_bool("revoke_refresh_token")).then_some(n);
    }
    store::backend()
        .execute(&stored.refresh_writes(now, notes.as_ref()))
        .await?;

    // `storeRefreshTimingInformation`, then `build` and `success()`.
    let iat = access.iat.unwrap_or(now);
    event
        .detail(
            details::ACCESS_TOKEN_EXPIRATION_TIME,
            Some(&(access.exp.unwrap_or(0) - iat).to_string()),
        )
        .detail(
            details::AGE_OF_REFRESH_TOKEN,
            Some(&(iat - token.iat).to_string()),
        );
    password::token_details(
        event,
        &access,
        refresh_jti.as_deref(),
        refresh_typ.as_deref(),
    );
    event.success();

    // `build`: the response's `scope` is `clientSessionCtx.getScopeString()`, the replaced context's for an offline
    // refresh token.
    let mut access = access;
    if let Some(whole) = &offline_ctx {
        access.scope = Some(whole.scope_string(false));
    }
    Ok(Answer {
        status: 200,
        body: password::token_response(
            offline_ctx.as_ref().unwrap_or(&ctx),
            &access,
            &access_token,
            token_type,
            refresh_token.as_deref(),
            refresh_exp,
            id_token.as_deref(),
            now,
        )?,
        cors,
        cookies: Vec::new(),
        page: None,
    })
}

/// Inserts `"authorization":…` where Jackson writes it in an `AccessToken`/`RefreshToken`: after the roles, before
/// `cnf` and `scope` (the same placement as the UMA grant's RPT).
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

const REFRESH_TOKEN_PREFIX: &str = "refreshTokenPrefix";
const REFRESH_TOKEN_USE_PREFIX: &str = "refreshTokenUsePrefix";
const REFRESH_TOKEN_LAST_REFRESH_PREFIX: &str = "refreshTokenLastRefreshPrefix";

/// `TokenManager.getReuseIdKey`: the `reuse_id` claim as a string, empty without one.
pub fn reuse_key(reuse_id: Option<&Value>) -> String {
    match reuse_id {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// `AdapterConstants.CLIENT_SESSION_STATE` / `CLIENT_SESSION_HOST`: the adapter's session id and host, kept in the
/// client session for the admin-URL logout (`ResourceAdminManager.logoutClientSessions`).
pub const CLIENT_SESSION_STATE: &str = "client_session_state";
pub const CLIENT_SESSION_HOST: &str = "client_session_host";

/// `OAuth2GrantTypeBase.updateClientSession`: with a `client_session_state` form parameter, it and
/// `client_session_host` (removed when absent) become client session notes. True when a note changed.
pub(super) fn update_client_session(
    params: &Params,
    notes: &mut serde_json::Map<String, Value>,
) -> bool {
    let Some(state) = params.first(CLIENT_SESSION_STATE) else {
        return false;
    };
    let mut changed = false;
    if notes.get(CLIENT_SESSION_STATE).and_then(Value::as_str) != Some(state) {
        notes.insert(CLIENT_SESSION_STATE.into(), Value::String(state.to_owned()));
        changed = true;
    }
    let host = params.first(CLIENT_SESSION_HOST);
    if notes.get(CLIENT_SESSION_HOST).and_then(Value::as_str) != host {
        match host {
            Some(h) => notes.insert(CLIENT_SESSION_HOST.into(), Value::String(h.to_owned())),
            None => notes.remove(CLIENT_SESSION_HOST),
        };
        changed = true;
    }
    changed
}

fn note_int(notes: &serde_json::Map<String, Value>, name: &str) -> i64 {
    notes
        .get(name)
        .and_then(Value::as_str)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn use_count(notes: &serde_json::Map<String, Value>, key: &str) -> i64 {
    note_int(notes, &format!("{REFRESH_TOKEN_USE_PREFIX}{key}"))
}

/// `TokenManager.validateTokenReuse` over a client session's notes; with `refresh`, a token newer than the recorded
/// one becomes the recorded one with a use count of 0.
pub fn validate_token_reuse(
    realm: &Realm,
    key: &str,
    jti: &str,
    iat: i64,
    notes: &mut serde_json::Map<String, Value>,
    refresh: bool,
) -> Result<(), &'static str> {
    let id_note = format!("{REFRESH_TOKEN_PREFIX}{key}");
    let recorded = notes
        .get(&id_note)
        .and_then(Value::as_str)
        .map(str::to_owned);
    let last_refresh = note_int(notes, &format!("{REFRESH_TOKEN_LAST_REFRESH_PREFIX}{key}"));
    if recorded.as_deref().is_some_and(|r| r != jti)
        && iat < last_refresh
        && verify::startup_time() <= last_refresh
    {
        return Err("Stale token");
    }
    if recorded.as_deref() != Some(jti) {
        if !refresh {
            return Ok(());
        }
        notes.insert(id_note, Value::String(jti.to_owned()));
        notes.insert(
            format!("{REFRESH_TOKEN_USE_PREFIX}{key}"),
            Value::String("0".into()),
        );
    }
    if use_count(notes, key) > realm.column_i64("refresh_token_max_reuse") {
        return Err("Maximum allowed refresh token reuse exceeded");
    }
    Ok(())
}

/// `AuthenticationManager.isClientSessionValid` with persistent user sessions: the client session is within its idle
/// timeout and its maximum lifespan. Shared by the refresh grant and the browser login (`attachAuthenticationSession`).
pub(crate) fn client_session_valid(
    realm: &Realm,
    client: &Client,
    s: &StoredSession,
    now_ms: i64,
) -> bool {
    let Some(c) = &s.client else {
        return false;
    };
    let lifespan = password::client_session_max_lifespan(
        realm,
        client,
        c.started() * 1000,
        s.started * 1000,
        s.offline,
        s.remember_me,
    );
    let idle =
        password::client_session_idle(realm, client, c.timestamp * 1000, s.offline, s.remember_me);
    idle > now_ms && (lifespan == -1 || lifespan > now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parameter_narrows_the_old_scope() {
        let old = "openid web-origins acr roles profile basic email";
        assert_eq!(narrowed_scope(old, None), old);
        assert_eq!(narrowed_scope(old, Some("")), old);
        assert_eq!(narrowed_scope(old, Some("email profile")), "profile email");
        assert_eq!(narrowed_scope(old, Some("phone")), "");
    }

    #[test]
    fn activity_and_session_start_follow_json_web_token() {
        let t = RefreshClaims {
            exp: Some(100),
            iat: 50,
            ..RefreshClaims::default()
        };
        assert!(is_active(&t, 100));
        assert!(!is_active(&t, 101));
        assert!(is_active(
            &RefreshClaims {
                exp: Some(0),
                ..t.clone()
            },
            1_000
        ));
        assert!(is_active(
            &RefreshClaims {
                exp: None,
                ..t.clone()
            },
            1_000
        ));
        assert!(!is_active(
            &RefreshClaims {
                nbf: Some(60),
                ..t.clone()
            },
            59
        ));
        assert!(!issued_before(&t, 51));
        assert!(issued_before(&t, 52));
    }
}
