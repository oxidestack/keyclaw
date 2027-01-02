//! `POST /realms/{realm}/protocol/openid-connect/revoke` (`TokenRevocationEndpoint`, RFC 7009): a refresh or offline
//! token detaches its client session (removing the user session left without clients), an access token goes to the
//! revoked-token store.

use super::event::{EventBuilder, details};
use super::password::now_millis;
use super::verify;
use super::{CorsMode, Params, client_auth, reply, session};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::users;

const EXPOSED: &[&str] = &["Access-Control-Allow-Methods"];

/// `revokeTokenExchangeSession` of the revoking client's tokens.
async fn exchanged(
    realm: &Realm,
    sid: &str,
    client_id: &str,
    event: &mut EventBuilder,
) -> Result<(), String> {
    crate::stack::debug_boxed(|| {
        super::token_exchange::standard::revoke_exchanged(realm, sid, client_id, event)
    })
    .await
}

pub async fn handle(request: &Request, realm: &Realm) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    event.event("REVOKE_GRANT");
    let answer = revoke(request, realm, &mut event).await;
    event.flush().await;
    answer
}

/// `TokenRevocationEndpoint.revoke`.
async fn revoke(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let error = |status: u16, error: &str, description: &str, mode: CorsMode<'_>| {
        reply::json_error(request, realm, status, error, description, mode, EXPOSED)
    };
    let params = Params(super::form(request));
    if super::ssl_required(realm, request) {
        return Ok(error(
            403,
            "invalid_request",
            "HTTPS required",
            CorsMode::All,
        ));
    }
    if !realm.column_bool("enabled") {
        return Ok(error(
            403,
            "access_denied",
            "Realm not enabled",
            CorsMode::All,
        ));
    }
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
    event.client(Some(&client.client_id));
    let cors = CorsMode::Client(client);
    if client.bearer_only {
        return Ok(error(
            400,
            "invalid_client",
            "Bearer-only not allowed",
            cors,
        ));
    }
    if params.duplicated() {
        return Ok(error(400, "invalid_request", "duplicated parameter", cors));
    }
    // A refused token: the reason (when there is one) and the error on the event, then the answer.
    let refuse = |event: &mut EventBuilder, reason: Option<&str>, code: &str| {
        event.detail(details::REASON, reason);
        event.error(code);
    };
    // `triggerOnEvent(new TokenRevokeContext(formParams))`.
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::TokenRevoke,
        );
        trigger.client = Some(&facts);
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.revoke_token = params.first("token");
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy {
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
    let invalid_token = || error(200, "invalid_token", "Invalid token", cors);
    let Some(encoded) = params.first("token") else {
        refuse(event, Some("Token not provided"), "invalid_request");
        return Ok(error(400, "invalid_request", "Token not provided", cors));
    };
    let Some(token) = verify::decode(realm, encoded) else {
        refuse(event, None, "invalid_token");
        return Ok(invalid_token());
    };
    let typ = token.typ().unwrap_or("").to_owned();
    if !matches!(typ.as_str(), "Refresh" | "Offline" | "Bearer" | "DPoP") {
        refuse(event, Some("Unsupported token type"), "invalid_token_type");
        return Ok(error(
            400,
            "unsupported_token_type",
            "Unsupported token type",
            cors,
        ));
    }
    let Some(azp) = token.text("azp") else {
        refuse(event, Some("Issued for not set"), "invalid_token");
        return Ok(invalid_token());
    };
    if azp != client.client_id {
        refuse(event, Some("Unmatching clients"), "invalid_request");
        return Ok(error(400, "invalid_request", "Unmatching clients", cors));
    }
    let now_ms = now_millis();
    let lookup = verify::access_lookup(&token);
    let stored = match verify::find_valid_session(realm, &token, client, lookup, now_ms).await? {
        Ok(s) => s,
        Err(code) => {
            refuse(event, None, code);
            return Ok(invalid_token());
        }
    };
    let Some(user) = users::by_id(&stored.user_id).await? else {
        refuse(event, None, "user_not_found");
        return Ok(invalid_token());
    };
    event.user(Some(&user.id));
    let sid = token.text("sid").unwrap_or_default().to_owned();
    if typ == "Refresh" || typ == "Offline" {
        if typ == "Offline" {
            session::detach_client_session(&sid, true, &client.id).await?;
        }
        // The online session too, so that its access tokens stop working.
        if session::detach_client_session(&sid, false, &client.id).await? {
            exchanged(realm, &sid, &client.client_id, event).await?;
        }
        event
            .detail(details::REVOKED_CLIENT, Some(&client.client_id))
            .session(token.text("sid"))
            .detail(details::REFRESH_TOKEN_ID, token.jti())
            .detail(details::REFRESH_TOKEN_TYPE, Some(&typ));
    } else {
        let now = crate::clock::seconds(now_ms);
        let exp = token.num("exp").unwrap_or(0);
        verify::revoke_and_persist(token.jti().unwrap_or(""), now, (exp - now + 1).max(10)).await?;
        event.detail(details::TOKEN_ID, token.jti());
        if !sid.is_empty() {
            exchanged(realm, &sid, &client.client_id, event).await?;
        }
    }
    event.success();
    Ok(reply::empty(request, realm, 200, cors, EXPOSED, &[]))
}
