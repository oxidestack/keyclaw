//! The OID4VCI pre-authorized code grant (`urn:ietf:params:oauth:grant-type:pre-authorized_code`,
//! `PreAuthorizedCodeGrantType`, registered with the `oid4vc-vci` feature): the code of a credential offer
//! ([`crate::oid4vc::offer`]) for an access token of the offer's user and client, with the `authorization_details` of
//! the credentials the offer names.
//!
//! The token endpoint authenticates no client for this grant (`TokenEndpoint.processGrantRequest`) and never checks
//! the client's `enabled` flag; the code is not consumed, so it can be redeemed again until the offer expires. The
//! user session it creates is persistent, has no remote address and no refresh token, and its event names neither the
//! client, the user nor the session.
//!
//! Not ported: the DPoP proof of the request (`handleDPoPHeader` runs with no client upstream) and the offer state's
//! `authorization_details` (`replaceOfferState`), which only the credential endpoint reads.

use super::event::{EventBuilder, details};
use super::password::{self, Grant};
use super::{Answer, CorsMode, Params};
use crate::crypto;
use crate::http1::Request;
use crate::json::JMap;
use crate::oid4vc::{authorization_details as ad, offer};
use crate::realm::Realm;

/// `PreAuthorizedCodeGrantTypeFactory.GRANT_TYPE`.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// `Profile.Feature.OID4VC_VCI`.
pub fn supported() -> bool {
    crate::realm::features::enabled("oid4vc-vci")
}

/// `PreAuthorizedCodeGrantType.process`.
pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match process(request, realm, params, event).await {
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

/// `CorsErrorResponseException(cors, invalid_request, reason, 400)` with the event's `invalid_code` error.
fn refused<'a>(event: &mut EventBuilder, reason: &str) -> Result<Answer<'a>, String> {
    event.detail(details::REASON, Some(reason));
    event.error("invalid_code");
    Ok(Answer::error(
        400,
        "invalid_request",
        reason,
        CorsMode::None,
    ))
}

async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, String> {
    let Some(code) = params.first("pre-authorized_code") else {
        return refused(event, "Missing parameter: pre-authorized_code");
    };
    let Some(state) = offer::find_by_code(code) else {
        return refused(
            event,
            &format!("No credential offer state for code: {code}"),
        );
    };
    if state.is_expired() {
        event.error("expired_code");
        return Ok(Answer::error(
            400,
            "invalid_grant",
            "Code is expired",
            CorsMode::None,
        ));
    }
    let user_id = state.user_id.as_deref();
    let user = match user_id {
        Some(id) => crate::users::by_id_in(&realm.id, id).await?,
        None => None,
    };
    let Some(user) = user else {
        let id = user_id.unwrap_or("null");
        return refused(event, &format!("No user with ID: {id}"));
    };
    if !super::verify::user_enabled(realm, &user).await? {
        return refused(event, &format!("User '{}' disabled", user.username));
    }
    let client = state
        .client_id
        .as_deref()
        .and_then(|id| realm.any_client_by_client_id(id));
    let Some(client) = client else {
        let id = state.client_id.as_deref().unwrap_or("null");
        return refused(event, &format!("No client model for: {id}"));
    };

    // `processAuthorizationDetails`, then the offer's own when the request names none.
    let issuer = super::verify::realm_url(request, realm);
    let mut details_out = Vec::new();
    if let Some(parameter) = params.first("authorization_details") {
        match ad::process(realm, &issuer, parameter) {
            Ok(d) => details_out = d,
            Err(ad::Failure::Uncaught(e)) => return Err(e),
            Err(ad::Failure::Refused(_)) => {
                event.error("invalid_request");
                return Ok(Answer::error(
                    400,
                    "invalid_request",
                    "Error when processing authorization_details",
                    CorsMode::None,
                ));
            }
        }
    }
    if details_out.is_empty() {
        details_out = ad::from_offer(realm, &state.credential_configuration_ids);
    }
    if details_out.len() != 1 {
        let reason = if details_out.is_empty() {
            "No authorization details"
        } else {
            "Multiple authorization details"
        };
        return refused(event, reason);
    }

    // `offerState.setAuthorizationDetails`, `replaceOfferState`.
    let mut state = state;
    state.authorization_details = details_out.first().cloned();
    offer::put(state.clone());

    let role_ids = super::verify::user_role_ids(&user).await?;
    let session_id = crypto::secure_id_b64(18);
    let grant = Grant {
        user: &user,
        role_ids: &role_ids,
        scope: None,
        shortcut: "pc",
        use_refresh: false,
        transient: false,
        transient_sid: false,
        auth_method: "pre-authorized-code",
        state: None,
        user_notes: Box::new(|_| JMap::new()),
        client_notes: vec![
            (
                "CREDENTIAL_CONFIGURATION_IDS".to_owned(),
                ad::ids_note(&state.credential_configuration_ids),
            ),
            ("iss".to_owned(), state.issuer.clone()),
            ("VC-Issuance-Flow".to_owned(), GRANT_TYPE.to_owned()),
        ],
        access_exp_limit: None,
        restricted_scopes: None,
        lightweight: false,
        response_event: None,
        authorization_details: Some(ad::to_json(&details_out)),
        untracked: true,
    };
    let mut answer = password::issue_tokens(
        request,
        realm,
        client,
        grant,
        Vec::new(),
        Vec::new(),
        event,
        &session_id,
    )
    .await?;
    // `cors.allowAllOrigins().add(..)`.
    answer.cors = CorsMode::All;
    Ok(answer)
}
