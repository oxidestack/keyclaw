//! `StandardTokenExchangeProvider` (RFC 8693, `token-exchange-standard`): an access token of the realm exchanged for
//! an access, ID or refresh token issued to the requesting client.
//!
//! Who may exchange what: the requester authenticates as a confidential client with
//! `standard.token.exchange.enabled`; the subject token passes `verifyIdentityToken`; the requester is its holder
//! (`azp`) or in its `aud`; every requested audience client exists and is enabled, and ends up in the issued token's
//! `aud` (which only the user's roles and the requester's mappers put there); the scope is one of the requester's; a
//! requester that requires consent holds it; no refresh token comes with `offline_access` or without a persistent
//! online session.

use serde_json::json;

use super::{
    ACCESS_TOKEN_TYPE, Exchanged, REFRESH_TOKEN_TYPE, SAML2_TOKEN_TYPE, Stop, audience_clients,
    has_audience, refuse, server_error, verify_identity_token,
};
use crate::http1::Request;
use crate::json::{JValue, ObjectWriter};
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::tokens::{self, Claims, Context};
use crate::oidc::{Answer, CorsMode, Params, password, refresh, session, verify};
use crate::realm::Realm;
use crate::realm::client_policies::Outcome;
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::{crypto, users};

const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
/// `Constants.TOKEN_EXCHANGE_SUBJECT_CLIENT`: the client session note, followed by the subject token's client id, that
/// revoking that client's tokens looks for.
pub const SUBJECT_CLIENT_NOTE: &str = "token_exchange_subject_client";
/// `OIDCConfigAttributes.STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT`.
const ALLOW_EXPIRATION_AFTER_SUBJECT: &str =
    "standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration";
/// `TokenExchangeGrantTypeFactory.getShortcut`.
const SHORTCUT: &str = "te";

/// `StandardTokenExchangeProvider.supports` for a client whose `standard.token.exchange.enabled` attribute is
/// `enabled`: `Err` carries `context.getUnsupportedReason()`.
pub fn supports(enabled: Option<&str>, params: &Params) -> Result<(), &'static str> {
    if params.first("requested_subject").is_some() {
        return Err("Parameter 'requested_subject' is not supported for standard token exchange");
    }
    if params.first("requested_issuer").is_some() {
        return Err("Parameter 'requested_issuer' is not supported for standard token exchange");
    }
    if params.first("subject_issuer").is_some() {
        return Err("Parameter 'subject_issuer' is not supported for standard token exchange");
    }
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        return Err("Standard token exchange is not enabled for the requested client");
    }
    if params.first("subject_token").is_none() {
        return Err("Parameter 'subject_token' required for standard token exchange");
    }
    match params.first("subject_token_type") {
        None => Err("Parameter 'subject_token_type' required for standard token exchange"),
        Some(t) if t != ACCESS_TOKEN_TYPE => {
            Err("Parameter 'subject_token' supports access tokens only")
        }
        Some(_) => Ok(()),
    }
}

/// `StandardTokenExchangeProvider.tokenExchange` and `exchangeClientToClient`. `policies` is what the
/// `TOKEN_EXCHANGE_REQUEST` executors left.
pub(super) async fn exchange<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    policies: &Outcome,
) -> Result<Answer<'a>, Stop<'a>> {
    event.detail("requested_token_type", params.first("requested_token_type"));
    let subject_token = params.first("subject_token").unwrap_or_default();
    let Some(subject) =
        crate::stack::debug_boxed(|| verify_identity_token(request, realm, subject_token))
            .await
            .map_err(|e| server_error(&e))?
    else {
        return Err(refuse(
            event,
            Some("subject_token validation failure"),
            "invalid_token",
            400,
            "invalid_request",
            "Invalid token",
            client,
        )
        .into());
    };
    // `checkMtlsHoKToken` (Keycloak 26.8.1): a requester with certificate-bound tokens presents its certificate.
    if crate::oidc::mtls::bound_client(client) && crate::oidc::mtls::thumbprint().is_none() {
        let reason = crate::oidc::mtls::BIND_MISSING_DESC;
        return Err(refuse(
            event,
            Some(reason),
            "invalid_request",
            400,
            "invalid_request",
            reason,
            client,
        )
        .into());
    }
    event.user(Some(&subject.user.id));
    event.detail(details::USERNAME, Some(&subject.user.username));
    if subject.claims.get("sid").is_some() {
        event.session(Some(&subject.session.id));
    }
    event.detail("subject_token_client_id", subject.claims["azp"].as_str());

    // `getRequestedTokenType`.
    let requested_token_type = match params.first("requested_token_type") {
        None => ACCESS_TOKEN_TYPE,
        Some(t @ (ACCESS_TOKEN_TYPE | ID_TOKEN_TYPE | SAML2_TOKEN_TYPE)) => t,
        // `isUseRefreshToken` and `standard.token.exchange.enableRefreshRequestedTokenType` other than `NO`.
        Some(REFRESH_TOKEN_TYPE)
            if client.attribute("use.refresh.tokens") != Some("false")
                && client.attribute("standard.token.exchange.enableRefreshRequestedTokenType")
                    == Some("SAME_SESSION") =>
        {
            REFRESH_TOKEN_TYPE
        }
        Some(_) => return Err(unsupported_type(event, client).into()),
    };
    event.detail("requested_token_type", Some(requested_token_type));

    // `getTargetAudienceClients`, `validateAudience`.
    let audiences = audience_clients(realm, client, params, event)?;
    if client.public_client {
        return Err(refuse(
            event,
            Some("Public client is not allowed to exchange token"),
            "invalid_client",
            400,
            "invalid_client",
            "Public client is not allowed to exchange token",
            client,
        )
        .into());
    }
    for target in &audiences {
        if !target.enabled {
            event
                .detail(details::REASON, Some("audience client disabled"))
                .detail("audience", Some(&target.client_id));
            event.error("client_disabled");
            return Err(Answer::error(
                400,
                "invalid_client",
                "Client disabled",
                CorsMode::Client(client),
            )
            .into());
        }
    }
    let holder = subject.claims["azp"]
        .as_str()
        .and_then(|azp| realm.any_client_by_client_id(azp));
    if !holder.is_some_and(|h| h.id == client.id)
        && !has_audience(&subject.claims, &client.client_id)
    {
        return Err(refuse(
            event,
            Some("client is not within the token audience"),
            "not_allowed",
            403,
            "access_denied",
            "Client is not within the token audience",
            client,
        )
        .into());
    }

    // `getRequestedScope`: the `scope` parameter as is.
    let scope = params.first("scope");
    if !crate::stack::debug_boxed(|| {
        crate::oidc::organization::is_valid_scope(realm, client, scope)
    })
    .await
    .map_err(|e| server_error(&e))?
    {
        let description = format!("Invalid scopes: {}", scope.unwrap_or_default());
        return Err(refuse(
            event,
            Some(&description),
            "invalid_request",
            400,
            "invalid_scope",
            &description,
            client,
        )
        .into());
    }
    // `exchangeClientToSAML2Client`.
    if requested_token_type == SAML2_TOKEN_TYPE {
        return Err(unsupported_type(event, client).into());
    }

    let issue = Issue {
        request,
        realm,
        client,
        params,
        requested_token_type,
        scope,
        policies,
        // Without an `audience` parameter nothing is restricted.
        audiences: params.first("audience").map(|_| audiences),
    };
    crate::stack::debug_boxed(|| issue.run(subject, event)).await
}

/// `requested_token_type unsupported` of the standard provider.
fn unsupported_type<'a>(event: &mut EventBuilder, client: &'a Client) -> Answer<'a> {
    refuse(
        event,
        Some("requested_token_type unsupported"),
        "invalid_request",
        400,
        "invalid_request",
        "requested_token_type unsupported",
        client,
    )
}

/// A request that may be exchanged, as `exchangeClientToOIDCClient` takes it.
struct Issue<'a, 'p> {
    request: &'p Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &'p Params,
    requested_token_type: &'p str,
    scope: Option<&'p str>,
    policies: &'p Outcome,
    audiences: Option<Vec<&'a Client>>,
}

impl<'a> Issue<'a, '_> {
    /// `exchangeClientToOIDCClient`: the requester's client session on the subject's user session (kept only when it
    /// exists already or a refresh token is asked for, else it lives for this request), the consent check, the tokens.
    async fn run(
        self,
        subject: Exchanged,
        event: &mut EventBuilder,
    ) -> Result<Answer<'a>, Stop<'a>> {
        let Issue {
            request,
            realm,
            client,
            params,
            requested_token_type,
            scope,
            policies,
            audiences,
        } = self;
        let Exchanged {
            user,
            session: stored,
            claims,
            transient_client,
            ..
        } = subject;
        let refresh_requested = requested_token_type == REFRESH_TOKEN_TYPE;
        // A subject token without a session (client credentials) has a transient user session.
        let transient_user = claims.get("sid").is_none();
        let offline = stored.offline;
        if refresh_requested && (transient_user || transient_client || offline) {
            let reason = "Refresh token not valid as requested_token_type because creating a new session is needed";
            return Err(refuse(
                event,
                Some(reason),
                "invalid_request",
                400,
                "invalid_request",
                reason,
                client,
            )
            .into());
        }
        let now_ms = password::now_millis();
        let now = crate::clock::seconds(now_ms);
        let issuer = verify::realm_url(request, realm);

        // `attachAuthenticationSession`. A copy of an offline or transient session has no client sessions.
        let existing = if transient_user || transient_client || offline {
            None
        } else {
            crate::stack::debug_boxed(|| session::load(&stored.id, false, &client.id))
                .await
                .map_err(|e| server_error(&e))?
                .filter(|s| s.client.is_some())
        };
        // `restartClientSession` for one past its timeouts: nothing of it is kept.
        let valid = existing
            .as_ref()
            .filter(|s| refresh::client_session_valid(realm, client, s, now_ms))
            .and_then(|s| s.client.as_ref());
        let existing = existing.as_ref().and_then(|s| s.client.as_ref());
        let persisted = existing.is_some() || refresh_requested;
        let mut notes = crate::json::JMap::new();
        if let Some(c) = valid {
            for (k, v) in &c.notes {
                if let Some(v) = v.as_str() {
                    notes.insert(k.clone(), JValue::str(v));
                }
            }
        }
        notes.extend(session::client_notes(&client.id, &issuer, scope, now));
        notes.insert(
            "userSessionStartedAt".to_owned(),
            JValue::str(stored.started.to_string()),
        );
        // A valid client session keeps its `startedAt`, so tokens issued in it stay valid.
        let started = valid.and_then(|c| c.note("startedAt"));
        if let Some(started) = started {
            notes.insert("startedAt".to_owned(), JValue::str(started));
        }
        let client_started = valid.map_or(now, session::StoredClientSession::started);

        let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user))
            .await
            .map_err(|e| server_error(&e))?;
        let mut ctx = Context::restricted(
            realm,
            client,
            &user,
            &role_ids,
            scope,
            SHORTCUT,
            policies.restricted_scopes.as_deref(),
        );
        ctx.lightweight |= policies.lightweight;
        let offline_requested = ctx.offline_requested();
        if refresh_requested && offline_requested {
            let reason = "Scope offline_access not allowed for token exchange";
            return Err(refuse(
                event,
                Some(reason),
                "invalid_request",
                400,
                "invalid_request",
                reason,
                client,
            )
            .into());
        }
        if let Some(audiences) = &audiences {
            // Asking for a refresh token reads the client scopes (the `offline_access` check) before upstream sets the
            // requested audience, and they stay as read: only the token's audience is restricted then.
            if refresh_requested {
                ctx.restrict_token_audience(audiences);
            } else {
                ctx.restrict_audience(audiences);
            }
        }
        // `validateConsents`.
        if !crate::stack::debug_boxed(|| {
            crate::oidc::login_actions::consent::still_available(client, &user, &ctx.allowed)
        })
        .await
        .map_err(|e| server_error(&e))?
        {
            let reason = format!(
                "Missing consents for Token Exchange in client {}",
                client.client_id
            );
            return Err(refuse(
                event,
                Some(&reason),
                "consent_denied",
                400,
                "invalid_scope",
                &reason,
                client,
            )
            .into());
        }

        // The subject clients so far, when the subject token was itself exchanged, and this one.
        let subject_client = claims["azp"].as_str().unwrap_or_default();
        let subject_jti = claims["jti"].as_str().unwrap_or_default();
        let exchanged_before = subject_jti
            .split_once(':')
            .is_some_and(|(context, _)| context.ends_with(SHORTCUT));
        if persisted
            && exchanged_before
            && !offline
            && !transient_user
            && let Some(holder) = realm.any_client_by_client_id(subject_client)
            && let Some(c) =
                crate::stack::debug_boxed(|| session::load(&stored.id, false, &holder.id))
                    .await
                    .map_err(|e| server_error(&e))?
                    .and_then(|s| s.client)
        {
            for (k, v) in &c.notes {
                if k.starts_with(SUBJECT_CLIENT_NOTE)
                    && let Some(v) = v.as_str()
                {
                    notes.insert(k.clone(), JValue::str(v));
                }
            }
        }
        notes.insert(
            format!("{SUBJECT_CLIENT_NOTE}{subject_client}"),
            JValue::str(subject_jti),
        );

        ctx.user_session_notes = stored.note_strings();
        ctx.client_session_notes = notes
            .iter()
            .filter_map(|(k, v)| match v {
                JValue::Json(serde_json::Value::String(s)) => Some((k.clone(), s.clone())),
                _ => None,
            })
            .collect();
        crate::stack::debug_boxed(|| tokens::load_mapper_inputs(&mut ctx))
            .await
            .map_err(|e| server_error(&e))?;

        // `AccessTokenContext.SessionType`.
        let session_type = if persisted {
            if offline_requested { "of" } else { "on" }
        } else if transient_user {
            "tr"
        } else if offline {
            "ft"
        } else {
            "nt"
        };
        let mut exp = password::access_expiration(
            realm,
            client,
            now_ms,
            client_started,
            stored.started,
            offline || offline_requested,
            stored.remember_me,
        );
        // `capExpirationBySubjectToken` (Keycloak 27.0): the access token, and the ID token with it, expire no later
        // than the subject token unless the client allows it. A refresh token keeps its own lifetime.
        if !client
            .attribute(ALLOW_EXPIRATION_AFTER_SUBJECT)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            && let Some(subject_exp) = claims["exp"].as_i64().filter(|e| *e > 0)
        {
            exp = exp.min(subject_exp);
        }
        let mtls_x5t = if crate::oidc::mtls::bound_client(client) {
            crate::oidc::mtls::thumbprint()
        } else {
            None
        };
        let (mut access, mut access_token, token_type) = password::access_token_of(
            &ctx,
            &issuer,
            &stored.id,
            now,
            exp,
            session_type,
            mtls_x5t.as_deref(),
        )
        .map_err(|e| server_error(&e))?;
        if transient_user {
            access.sid = None;
            access_token =
                password::sign_access(realm, client, &access).map_err(|e| server_error(&e))?;
            event.session(None);
        }

        // `checkRequestedAudiences` (`TokenUtils`).
        let requested: Vec<&str> = params
            .0
            .iter()
            .filter(|(name, _)| name == "audience")
            .map(|(_, a)| a.as_str())
            .collect();
        if access.aud.len() < requested.len() {
            let mut missing: Vec<&str> = Vec::new();
            for a in &requested {
                if !access.aud.iter().any(|x| x == a) && !missing.contains(a) {
                    missing.push(a);
                }
            }
            if !missing.is_empty() {
                let reason = format!("Requested audience not available: {}", missing.join(", "));
                return Err(refuse(
                    event,
                    Some(&reason),
                    "invalid_request",
                    400,
                    "invalid_request",
                    &reason,
                    client,
                )
                .into());
            }
        }

        let mut refresh_token = None;
        let mut refresh_exp = None;
        let mut refresh_jti = None;
        let mut refresh_typ = None;
        if refresh_requested {
            let mut claims = Claims {
                iss: access.iss.clone(),
                sub: access.sub.clone(),
                azp: access.azp.clone(),
                sid: access.sid.clone(),
                nonce: access.nonce.clone(),
                aud: vec![issuer.clone()],
                jti: Some(crypto::secure_uuid()),
                iat: Some(now),
                typ: Some("Refresh".into()),
                cnf_jkt: password::refresh_confirmation(client, &access),
                scope: Some(ctx.scope_string(true)),
                ..Claims::default()
            };
            crate::oidc::mtls::bind_refresh(&mut claims, &access);
            claims.exp = Some(password::refresh_expiration(
                realm,
                client,
                now,
                client_started,
                stored.started,
                false,
                stored.remember_me,
            ));
            if realm.column_bool("revoke_refresh_token") {
                claims
                    .other
                    .insert("reuse_id".into(), JValue::str(crypto::uuid_v4()));
            }
            if let Some(audience) = &ctx.requested_audience {
                claims
                    .other
                    .insert("req-aud".into(), JValue::Json(json!(audience)));
            }
            refresh_exp = claims.exp;
            refresh_jti = claims.jti.clone();
            refresh_typ = claims.typ.clone();
            refresh_token = Some(
                password::sign(realm, "HS512", "JWT", &claims.to_json())
                    .map_err(|e| server_error(&e))?,
            );
        }

        let as_id_token = requested_token_type == ID_TOKEN_TYPE;
        let id_token = if as_id_token || tokens::is_oidc_request(scope) {
            let hashed = (!as_id_token).then_some(access_token.as_str());
            Some(
                password::id_token_of(&ctx, &access, hashed, now, None)
                    .map_err(|e| server_error(&e))?,
            )
        } else {
            None
        };

        if persisted {
            let write = client_session_write(
                &stored.id,
                &client.id,
                existing.map(|c| c.version),
                stored.last_session_refresh,
                &notes,
            );
            crate::stack::debug_boxed(|| store::backend().execute(std::slice::from_ref(&write)))
                .await
                .map_err(|e| server_error(&e))?;
        }

        password::token_details(
            event,
            &access,
            refresh_jti.as_deref(),
            refresh_typ.as_deref(),
        );
        if !access.aud.is_empty() {
            event.detail("audience", Some(&access.aud.join(" ")));
        }
        event.success();

        // The ID token goes where the access token does, with no type (RFC 8693 §2.2.1).
        let (returned, token_type, id_token) = match id_token {
            Some(id) if as_id_token => (id, "N_A", None),
            other => (access_token, token_type, other),
        };
        let mut body = password::token_response(
            &ctx,
            &access,
            &returned,
            token_type,
            refresh_token.as_deref(),
            refresh_exp,
            id_token.as_deref(),
            now,
        )
        .map_err(|e| server_error(&e))?;
        super::add_issued_token_type(&mut body, requested_token_type);
        Ok(Answer {
            status: 200,
            body,
            cors: CorsMode::Client(client),
            cookies: Vec::new(),
            page: None,
        })
    }
}

/// The client session row of a persistent online session: written over `version`, or new.
fn client_session_write(
    session_id: &str,
    client_id: &str,
    version: Option<i64>,
    timestamp: i64,
    notes: &crate::json::JMap,
) -> Write {
    let mut text = String::new();
    crate::json::write_map(notes, &mut text);
    let data = ObjectWriter::new()
        .str("authMethod", Some("openid-connect"))
        .raw("notes", &text)
        .finish();
    match version {
        Some(version) => Write::Update {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(session_id)),
                ("client_id", json!(client_id)),
                ("offline_flag", json!("0")),
            ],
            set: vec![
                ("timestamp", json!(timestamp)),
                ("data", json!(data)),
                ("version", json!(version + 1)),
            ],
        },
        None => Write::Insert {
            table: "offline_client_session",
            values: vec![
                ("user_session_id", json!(session_id)),
                ("client_id", json!(client_id)),
                ("offline_flag", json!("0")),
                ("timestamp", json!(timestamp)),
                ("data", json!(data)),
                ("client_storage_provider", json!("local")),
                ("external_client_id", json!("local")),
                ("version", json!(0)),
            ],
        },
    }
}

/// `TokenRevocationEndpoint.revokeTokenExchangeSession`: the client sessions of the online session that hold tokens
/// exchanged from `subject_client`'s are removed, and named on the event.
pub async fn revoke_exchanged(
    realm: &Realm,
    session_id: &str,
    subject_client: &str,
    event: &mut EventBuilder,
) -> Result<(), String> {
    let note = format!("{SUBJECT_CLIENT_NOTE}{subject_client}");
    let sessions = session::client_sessions(session_id, false).await?;
    let mut revoked = Vec::new();
    for c in sessions.iter().filter(|c| c.notes.contains_key(&note)) {
        session::detach_client_session(session_id, false, &c.client_id).await?;
        revoked.extend(
            realm
                .client_by_id(&c.client_id)
                .map(|client| client.client_id.as_str()),
        );
    }
    if !revoked.is_empty() {
        event.detail("token_exchange_revoked_clients", Some(&revoked.join(",")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> Params {
        Params(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn standard_provider_refusal_reasons_follow_its_check_order() {
        let p = params(&[("requested_issuer", "x"), ("requested_subject", "u")]);
        assert_eq!(
            supports(None, &p),
            Err("Parameter 'requested_subject' is not supported for standard token exchange")
        );
        assert_eq!(
            supports(Some("false"), &params(&[("subject_token", "t")])),
            Err("Standard token exchange is not enabled for the requested client")
        );
        let on = Some("true");
        assert_eq!(
            supports(on, &params(&[])),
            Err("Parameter 'subject_token' required for standard token exchange")
        );
        assert_eq!(
            supports(on, &params(&[("subject_token", "t")])),
            Err("Parameter 'subject_token_type' required for standard token exchange")
        );
        assert_eq!(
            supports(
                on,
                &params(&[
                    ("subject_token", "t"),
                    ("subject_token_type", REFRESH_TOKEN_TYPE)
                ])
            ),
            Err("Parameter 'subject_token' supports access tokens only")
        );
        assert_eq!(
            supports(
                on,
                &params(&[
                    ("subject_token", "t"),
                    ("subject_token_type", ACCESS_TOKEN_TYPE)
                ])
            ),
            Ok(())
        );
    }
}
