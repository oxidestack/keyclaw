//! `grant_type=authorization_code` (`AuthorizationCodeGrantType`) and the codes the browser login hands out
//! (`OAuth2CodeParser.persistCode`/`parseCode`): `<code id>.<user session id>.<client uuid>`, the code's data kept
//! single-use for the realm's `accessCodeLifespan` (Keycloak's `SingleUseObjectProvider`, process memory here).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::event::{EventBuilder, details};
use super::password::{self, now_millis};
use super::session;
use super::tokens::{self, Claims, Context};
use super::{Answer, CorsMode, Params, verify};
use crate::crypto;
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store;
use crate::users;

/// `OAuth2Code`.
#[derive(Clone, Debug)]
pub struct CodeData {
    pub user_session_id: String,
    pub client_uuid: String,
    /// The `redirect_uri` parameter of the authorization request, if it had one.
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// The authorization request's `dpop_jkt` (`OAuth2Code.getDpopJkt`).
    pub dpop_jkt: Option<String>,
    /// Epoch seconds.
    pub expiration: i64,
}

fn codes() -> &'static Mutex<HashMap<String, CodeData>> {
    static CODES: OnceLock<Mutex<HashMap<String, CodeData>>> = OnceLock::new();
    CODES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `persistCode`: a new code id (`generateSecureUUID`) holding `data`; the code as the client receives it.
pub fn persist(data: CodeData) -> String {
    let id = crypto::secure_uuid();
    let code = format!("{id}.{}.{}", data.user_session_id, data.client_uuid);
    let now = crate::clock::current_time();
    let mut all = codes().lock().expect("codes");
    all.retain(|_, d| d.expiration >= now);
    all.insert(id, data);
    code
}

/// `SingleUseObjectProvider.remove`: the code's data, once.
fn take(id: &str) -> Option<CodeData> {
    codes().lock().expect("codes").remove(id)
}

/// `AuthorizationCodeGrantType.process`.
pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    proof: Option<&super::dpop::Proof>,
) -> Answer<'a> {
    match crate::stack::debug_boxed(|| process(request, realm, client, params, event, proof)).await
    {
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
    proof: Option<&super::dpop::Proof>,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    let fail = |event: &mut EventBuilder, error: &str, description: &str| {
        event.error(error);
        Ok(Answer::error(400, "invalid_grant", description, cors))
    };
    let Some(code) = params.first("code") else {
        let description = "Missing parameter: code";
        event.detail(details::REASON, Some(description));
        event.error("invalid_code");
        return Ok(Answer::error(400, "invalid_request", description, cors));
    };
    // `OAuth2CodeParser.parseCode`.
    let parts: Vec<&str> = code.split('.').collect();
    let [code_id, sid, client_uuid] = parts.as_slice() else {
        return fail(event, "invalid_code", "Code not valid");
    };
    event.detail("code_id", Some(sid));
    event.session(Some(sid));
    let stored = crate::stack::debug_boxed(|| session::load(sid, false, client_uuid)).await?;
    // `parseCode`: a code of a user session that is gone is illegal before the code store is asked.
    if stored.is_none() {
        return fail(event, "invalid_code", "Code not valid");
    }
    // The code store drops an entry at its lifespan, so an expired code is gone as a used one is (`illegalCode`).
    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    // A code is good for the user session and the client it was issued for and for no others (Keycloak 26.8.0).
    let Some(data) = take(code_id).filter(|d| {
        d.expiration >= now && d.user_session_id == *sid && d.client_uuid == *client_uuid
    }) else {
        // An illegal code detaches the client session it names, when that is the calling client's (Keycloak 26.8.3).
        if *client_uuid == client.id && stored.as_ref().is_some_and(|s| s.client.is_some()) {
            store::backend()
                .execute(&session::detach_client_session_writes(
                    sid,
                    false,
                    client_uuid,
                ))
                .await?;
        }
        return fail(event, "invalid_code", "Code not valid");
    };
    let Some(stored) = stored.filter(|s| s.client.is_some()) else {
        return fail(event, "user_session_not_found", "User session not found");
    };
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&stored.user_id)).await? else {
        return fail(event, "user_not_found", "User not found");
    };
    event.user(Some(&user.id));
    if !crate::stack::debug_boxed(|| verify::user_enabled(realm, &user)).await? {
        return fail(event, "user_disabled", "User disabled");
    }
    if let Some(saved) = &data.redirect_uri
        && params.first("redirect_uri") != Some(saved.as_str())
    {
        let reason = format!(
            "Parameter 'redirect_uri' did not match originally saved redirect URI used in initial OIDC request. Saved redirectUri: {saved}, redirectUri parameter: {}",
            params.first("redirect_uri").unwrap_or("null")
        );
        event.detail(details::REASON, Some(&reason));
        return fail(event, "invalid_redirect_uri", "Incorrect redirect_uri");
    }
    if *client_uuid != client.id {
        let description = "Auth error: Found different client_id in clientSession";
        event.detail(details::REASON, Some(description));
        return fail(event, "invalid_client", description);
    }
    if !client
        .columns
        .get("standard_flow_enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
    {
        let description = "Client not allowed to exchange code";
        event.detail(details::REASON, Some(description));
        return fail(event, "not_allowed", description);
    }
    if !verify::is_session_valid(realm, &stored, now_ms) {
        let description = "Session not active";
        event.detail(details::REASON, Some(description));
        return fail(event, "user_session_not_found", description);
    }
    // `PkceUtils.checkPKCEParams` (Keycloak 26.8.4): the authorization request's checks of the client's PKCE setting,
    // over what was stored with the code. A code may come from a login that had no authorization request.
    if let Some(description) = super::authorize::pkce_refusal(
        client,
        &["code"],
        data.code_challenge.as_deref(),
        data.code_challenge_method.as_deref(),
    ) {
        event.detail(details::REASON, Some(description));
        return fail(event, "pkce_verification_failed", description);
    }
    // `PkceUtils.checkParamsForPkceEnforcedClient` / `checkParamsForPkceNotEnforcedClient`.
    {
        let verifier = params.first("code_verifier");
        let method = data.code_challenge_method.as_deref();
        let enforced = method.is_some_and(|m| !m.is_empty());
        let pkce_error =
            |event: &mut EventBuilder, error: &str, reason: &str, description: &str| {
                event.detail(details::REASON, Some(reason));
                event.error(error);
                Ok::<_, String>(Answer::error(400, "invalid_grant", description, cors))
            };
        if (enforced || data.code_challenge.is_some()) && verifier.is_none() {
            let description = "PKCE code verifier not specified";
            return pkce_error(event, "code_verifier_missing", description, description);
        }
        match (&data.code_challenge, verifier) {
            (None, Some(_)) => {
                let description =
                    "PKCE code verifier specified but challenge not present in authorization";
                return pkce_error(event, "invalid_code_verifier", description, description);
            }
            (Some(challenge), Some(verifier)) => {
                // `isValidPkceCodeVerifier`: 43 to 128 characters of `[0-9a-zA-Z\-.~_]`.
                let n = verifier.encode_utf16().count();
                if !(43..=128).contains(&n)
                    || !verifier
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '~' | '_'))
                {
                    return pkce_error(
                        event,
                        "invalid_code_verifier",
                        "Invalid code verifier",
                        "PKCE verification failed: Invalid code verifier",
                    );
                }
                let computed = if method == Some("S256") {
                    crypto::b64url(&crypto::sha256(verifier.as_bytes()))
                } else {
                    verifier.to_owned()
                };
                if &computed != challenge {
                    return pkce_error(
                        event,
                        "pkce_verification_failed",
                        "Code mismatch",
                        "PKCE verification failed: Code mismatch",
                    );
                }
            }
            _ => {}
        }
    }
    // `DPoPUtil.validateDPoPJkt` (RFC 9449 section 10).
    if let Some(description) = super::dpop::check_jkt(data.dpop_jkt.as_deref(), proof, event) {
        return Ok(Answer::error(400, "invalid_request", description, cors));
    }
    // `triggerOnEvent(new TokenRequestContext(...))`: every refusal answers `invalid_grant` with the detail.
    let policy_lightweight;
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::TokenRequest,
        );
        trigger.client = Some(&facts);
        trigger.scope_param = stored.client.as_ref().and_then(|c| c.note("scope"));
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
        trigger.token = Some(crate::realm::client_policies::TokenFacts {
            code_verifier: params.first("code_verifier"),
            code_challenge: data.code_challenge.as_deref(),
            code_challenge_method: data.code_challenge_method.as_deref(),
        });
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(outcome) => {
                policy_lightweight = outcome.lightweight;
                if outcome.bind_only_refresh {
                    super::dpop::set_bind_only_refresh();
                }
            }
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                super::password::client_policy_error(event, &error, &detail, cors);
                return Ok(Answer::error(400, "invalid_grant", &detail, cors));
            }
        }
    }
    crate::stack::debug_boxed(|| {
        issue_for_session(
            request,
            realm,
            client,
            params,
            event,
            stored,
            user,
            data.scope.as_deref(),
            data.nonce.as_deref(),
            policy_lightweight,
            "ac",
            crate::realm::client_policies::Event::TokenResponse,
            super::pre_authorized::supported(),
        )
    })
    .await
}

/// The tokens of an existing user session for `client` (the end of `AuthorizationCodeGrantType.process` and of
/// `DeviceGrantType.process`: `createTokenResponse`); `shortcut` is the grant's `ClientSessionContext` shortcut.
#[allow(clippy::too_many_arguments)]
pub(super) async fn issue_for_session<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    stored: session::StoredSession,
    user: users::User,
    scope: Option<&str>,
    nonce: Option<&str>,
    policy_lightweight: bool,
    shortcut: &'static str,
    response_event: crate::realm::client_policies::Event,
    authorization_details: bool,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    let fail = |event: &mut EventBuilder, error: &str, description: &str| {
        event.error(error);
        Ok(Answer::error(400, "invalid_grant", description, cors))
    };
    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    let Some(mut client_session) = stored.client.clone() else {
        return fail(event, "user_session_not_found", "User session not found");
    };
    // `updateClientSession`: the adapter's session id and host as client session notes.
    let notes_changed = super::refresh::update_client_session(params, &mut client_session.notes);

    // `createClientAccessToken` from the client session and the code's scope.
    let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user)).await?;
    let mut ctx = Context::new(realm, client, &user, &role_ids, scope, shortcut);
    ctx.lightweight |= policy_lightweight;
    // "Check if user still has them granted" (`AuthorizationCodeGrantType.java:205`): `getRequestedClientScopes` of the
    // code's scope (not the context's scopes: a dynamic `dyn:5` resolves to nothing there) must still be consented.
    let requested = tokens::requested_client_scopes(realm, client, scope);
    if !crate::stack::debug_boxed(|| {
        super::login_actions::consent::still_available(client, &user, &requested)
    })
    .await?
    {
        let description = "Client no longer has requested consent from user";
        event.detail(details::REASON, Some(description));
        event.error("not_allowed");
        return Ok(Answer::error(400, "invalid_scope", description, cors));
    }
    // `AuthorizationCodeGrantType.java:218-248`: the `authorization_details` processors, with `oid4vc-vci`.
    let mut details_writes = Vec::new();
    if authorization_details {
        match crate::stack::debug_boxed(|| {
            super::code_details::process(
                request,
                realm,
                client,
                params,
                event,
                &stored,
                &client_session,
                &user,
            )
        })
        .await?
        {
            Ok(done) => {
                ctx.response_authorization_details = done.response;
                details_writes = done.writes;
            }
            Err(answer) => return Ok(answer),
        }
    }
    ctx.user_session_notes = stored.note_strings();
    ctx.client_session_notes = client_session.note_strings();
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let offline = ctx.offline_requested();
    let issuer = client_session
        .note("iss")
        .map(str::to_owned)
        .unwrap_or_else(|| verify::realm_url(request, realm));
    let client_started = client_session.started();
    let exp = password::access_expiration(
        realm,
        client,
        now_ms,
        client_started,
        stored.started,
        offline,
        stored.remember_me,
    );
    let mtls_bound = super::mtls::bound_client(client);
    let mtls_x5t = if mtls_bound {
        super::mtls::thumbprint()
    } else {
        None
    };
    let (mut access, mut access_token, token_type) = password::access_token_mtls(
        &ctx,
        &issuer,
        &stored.id,
        now,
        exp,
        offline,
        mtls_x5t.as_deref(),
    )?;

    let mut refresh_token = None;
    let mut refresh_exp = None;
    let mut refresh_jti = None;
    let mut refresh_typ = None;
    let mut offline_writes = Vec::new();
    if client.attribute("use.refresh.tokens") != Some("false") {
        if offline
            && !ctx
                .roles
                .iter()
                .any(|r| r.client.is_none() && r.name == "offline_access")
        {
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
        let mut refresh = Claims {
            iss: access.iss.clone(),
            sub: access.sub.clone(),
            azp: access.azp.clone(),
            sid: access.sid.clone(),
            nonce: access.nonce.clone(),
            aud: vec![issuer.clone()],
            jti: Some(crypto::secure_uuid()),
            iat: Some(now),
            typ: Some(if offline { "Offline" } else { "Refresh" }.into()),
            cnf_jkt: password::refresh_confirmation(client, &access),
            scope: Some(ctx.scope_string(true)),
            ..Claims::default()
        };
        super::mtls::bind_refresh(&mut refresh, &access);
        if offline {
            // `generateRefreshToken(true)`: an offline token expires only with `offlineSessionMaxLifespanEnabled`,
            // then `createOrUpdateOfflineSession`.
            if realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
                refresh.exp = Some(password::refresh_expiration(
                    realm,
                    client,
                    now,
                    now,
                    now,
                    true,
                    stored.remember_me,
                ));
            }
            offline_writes =
                crate::stack::debug_boxed(|| offline_session_writes(&stored, &client_session, now))
                    .await?;
            // `OAuth2GrantTypeBase.createTokenResponseBuilder`: an online session created for this first offline
            // access (`AuthenticationProcessor.attachSession` sets the note) is removed.
            if client_session.note("first.offline.access").is_some() {
                offline_writes.extend(session::remove_user_session_writes(&stored.id, false));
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
        // `generateRefreshToken()`: with rotation on, the token carries the id its refreshes share.
        if realm.column_bool("revoke_refresh_token") {
            refresh.other.insert(
                "reuse_id".into(),
                crate::json::JValue::str(crypto::uuid_v4()),
            );
        }
        refresh_exp = refresh.exp;
        refresh_jti = refresh.jti.clone();
        refresh_typ = refresh.typ.clone();
        refresh_token = Some(password::sign(realm, "HS512", "JWT", &refresh.to_json())?);
    }
    if mtls_bound && mtls_x5t.is_none() {
        return Ok(password::mtls_missing(event, cors));
    }
    let mut id_token = if tokens::is_oidc_request(scope) {
        match password::id_token(&ctx, &access, &access_token, now, nonce) {
            Ok(t) => Some(t),
            // `createTokenResponse(.., code = true)`: the missing encryption key is a 400.
            Err(e) if e == super::authorize::response_jwe::KEK_MISSING => {
                return Ok(password::kek_missing(event, cors));
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    // `triggerOnEvent(new TokenResponseContext(formParams, parseResult, responseBuilder))`.
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(response_event);
        trigger.client = Some(&facts);
        trigger.scope_param = stored.client.as_ref().and_then(|c| c.note("scope"));
        match crate::realm::client_policies::run(realm, &mut trigger) {
            // `TestEnhancedPluggableTokenManagerExecutor`: `getAccessToken().subject(null)`, then the builder encodes
            // the token (the refresh and id tokens were generated before and keep their `sub`; `at_hash` follows the
            // encoded access token).
            Ok(outcome) if outcome.drop_subject => {
                access.sub = None;
                access_token = password::sign_access(realm, client, &access)?;
                if id_token.is_some() {
                    id_token = Some(password::id_token(
                        &ctx,
                        &access,
                        &access_token,
                        now,
                        nonce,
                    )?);
                }
            }
            Ok(_) => {}
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                return Ok(super::password::client_policy_error(
                    event, &error, &detail, cors,
                ));
            }
        }
    }
    let mut writes = stored.refresh_writes(now, notes_changed.then_some(&client_session.notes));
    writes.extend(offline_writes);
    writes.extend(details_writes);
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;

    password::token_details(
        event,
        &access,
        refresh_jti.as_deref(),
        refresh_typ.as_deref(),
    );
    event.success();
    Ok(Answer {
        status: 200,
        body: password::token_response(
            &ctx,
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

/// `UserSessionManager.createOrUpdateOfflineSession` on persistent sessions: the offline copy of the user session (same
/// id, `createOfflineUserSession`: started and last refresh now) unless one exists (then only its last refresh moves),
/// and the offline copy of the client session (`createOfflineClientSession`: timestamp, `startedAt` and
/// `userSessionStartedAt` now, without `first.offline.access`) unless the offline user session has one for this client.
pub(super) async fn offline_session_writes(
    online: &session::StoredSession,
    client_session: &session::StoredClientSession,
    now: i64,
) -> Result<Vec<store::Write>, String> {
    use serde_json::{Value, json};
    let existing =
        crate::stack::debug_boxed(|| session::load(&online.id, true, &client_session.client_id))
            .await?;
    let mut writes = Vec::new();
    let offline_started = match &existing {
        Some(offline) => {
            if now > offline.last_session_refresh {
                writes.push(store::Write::Update {
                    table: "offline_user_session",
                    key: vec![
                        ("user_session_id", json!(offline.id)),
                        ("offline_flag", json!("1")),
                    ],
                    set: vec![
                        ("last_session_refresh", json!(now)),
                        ("version", json!(offline.version + 1)),
                    ],
                });
            }
            offline.started
        }
        None => {
            let rows = store::backend()
                .select(
                    "offline_user_session",
                    &[
                        ("user_session_id", json!(online.id)),
                        ("offline_flag", json!("0")),
                    ],
                )
                .await?;
            let Some(row) = rows.first() else {
                return Err(format!("user session {} not found", online.id));
            };
            // `UserSessionEntity.createFromModel`: authMethod, ipAddress, notes, rememberMe, state and the broker
            // session copied; the `DATA` JSON is the online row's.
            writes.push(store::Write::Insert {
                table: "offline_user_session",
                values: vec![
                    ("user_session_id", json!(online.id)),
                    ("user_id", json!(online.user_id)),
                    ("realm_id", json!(online.realm_id)),
                    ("created_on", json!(now)),
                    ("offline_flag", json!("1")),
                    ("data", row.value("data").clone()),
                    ("last_session_refresh", json!(now)),
                    ("broker_session_id", row.value("broker_session_id").clone()),
                    ("version", json!(0)),
                    ("remember_me", json!(online.remember_me)),
                ],
            });
            now
        }
    };
    if existing.as_ref().is_none_or(|s| s.client.is_none()) {
        let mut notes = client_session.notes.clone();
        notes.insert("startedAt".into(), Value::String(now.to_string()));
        notes.insert(
            "userSessionStartedAt".into(),
            Value::String(offline_started.to_string()),
        );
        notes.remove("first.offline.access");
        let mut written = String::new();
        crate::json::write_map(
            &notes
                .into_iter()
                .map(|(k, v)| (k, crate::json::JValue::Json(v)))
                .collect(),
            &mut written,
        );
        let data = crate::json::ObjectWriter::new()
            .str("authMethod", Some("openid-connect"))
            .raw("notes", &written)
            .finish();
        writes.push(store::Write::Insert {
            table: "offline_client_session",
            values: vec![
                ("user_session_id", json!(online.id)),
                ("client_id", json!(client_session.client_id)),
                ("offline_flag", json!("1")),
                ("timestamp", json!(now)),
                ("data", json!(data)),
                ("client_storage_provider", json!("local")),
                ("external_client_id", json!("local")),
                ("version", json!(0)),
            ],
        });
    }
    Ok(writes)
}
