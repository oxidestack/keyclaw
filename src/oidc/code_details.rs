//! `authorization_details` at the authorization code grant (`AuthorizationCodeGrantType.process`, 26.5.3, with the
//! `oid4vc-vci` feature): the request's parameter first (`OAuth2GrantTypeBase.processAuthorizationDetails`), else the one
//! the authorization or PAR request stored as the client session note `authorization_details`
//! (`processStoredAuthorizationDetails`), else the details of the credential offer the session was started for
//! (`handleMissingAuthorizationDetails`). The answer carries them as the `authorization_details` member; unlike the
//! pre-authorized grant the access token does not.
//!
//! Processing request or stored details also keeps what the credential endpoint needs
//! (`OID4VCAuthorizationDetailsProcessor.buildAuthorizationDetailResponse` and `createOfferStateForAuthorizationCodeFlow`):
//! the claims of a detail as the user session note `AUTHORIZATION_DETAILS_CLAIMS_<configuration id>`, and an offer
//! state per credential identifier unless a pre-authorized grant made the session.

use super::event::EventBuilder;
use super::session::{StoredClientSession, StoredSession};
use super::{Answer, CorsMode, Params};
use crate::http1::Request;
use crate::oid4vc::{authorization_details as ad, offer};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::Write;
use crate::users::User;

/// `AuthorizationEndpoint`'s client note, `OAuth2Constants.AUTHORIZATION_DETAILS`.
const NOTE: &str = "authorization_details";
/// `OID4VCIssuerEndpoint.AUTHORIZATION_DETAILS_CLAIMS_PREFIX`.
pub const CLAIMS_PREFIX: &str = "AUTHORIZATION_DETAILS_CLAIMS_";
/// `OID4VCIssuerEndpoint.CREDENTIAL_CONFIGURATION_IDS_NOTE`.
const CONFIGURATION_IDS_NOTE: &str = "CREDENTIAL_CONFIGURATION_IDS";
/// `PreAuthorizedCodeGrantType.VC_ISSUANCE_FLOW`.
const VC_ISSUANCE_FLOW: &str = "VC-Issuance-Flow";
/// The lifespan of an authorization code flow's offer state: "a reasonable expiration time (e.g., 1 hour)".
const OFFER_STATE_LIFESPAN: i64 = 3600;

/// What the grant adds to its answer.
pub(super) struct Processed {
    /// The JSON array of the `authorization_details` response member, when there is one.
    pub response: Option<String>,
    /// The user session notes to write.
    pub writes: Vec<Write>,
}

/// The `Exception.getMessage()` of an uncaught failure, without the class name the log line has.
fn message_of(exception: &str) -> &str {
    exception
        .strip_prefix("java.lang.NullPointerException: ")
        .unwrap_or(exception)
}

/// `AuthorizationCodeGrantType.process`' handling of `authorization_details`: the answer when it refuses the request.
#[allow(clippy::too_many_arguments)]
pub(super) async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    stored: &StoredSession,
    client_session: &StoredClientSession,
    user: &User,
) -> Result<Result<Processed, Answer<'a>>, String> {
    let cors = CorsMode::Client(client);
    let issuer = super::verify::realm_url(request, realm);
    let mut details = Vec::new();
    if let Some(parameter) = params.first("authorization_details") {
        match ad::process(realm, &issuer, parameter) {
            Ok(d) => details = d,
            Err(ad::Failure::Uncaught(e)) => return Err(e),
            Err(ad::Failure::Refused(_)) => {
                event.error("invalid_request");
                return Ok(Err(Answer::error(
                    400,
                    "invalid_request",
                    "Error when processing authorization_details",
                    cors,
                )));
            }
        }
    }
    let mut processed = !details.is_empty();
    if details.is_empty()
        && let Some(note) = client_session.note(NOTE)
    {
        match ad::process(realm, &issuer, note) {
            Ok(d) => {
                details = d;
                processed = true;
            }
            Err(failure) => {
                let why = match failure {
                    ad::Failure::Refused(reason) => {
                        format!("Invalid authorization_details: {reason}")
                    }
                    ad::Failure::Uncaught(e) => message_of(&e).to_owned(),
                };
                return Ok(Err(Answer::error(
                    400,
                    "invalid_request",
                    &format!(
                        "authorization_details was used in authorization request but cannot be processed for token response: {why}"
                    ),
                    cors,
                )));
            }
        }
    }
    if details.is_empty() {
        // `handleMissingAuthorizationDetails`: the offer's configuration ids from the client session note.
        let ids: Vec<String> = client_session
            .note(CONFIGURATION_IDS_NOTE)
            .and_then(|n| serde_json::from_str(n).ok())
            .unwrap_or_default();
        details = ad::from_offer(realm, &ids);
    }
    if details.is_empty() {
        return Ok(Ok(Processed {
            response: None,
            writes: Vec::new(),
        }));
    }
    let mut writes = Vec::new();
    if processed {
        // `userSession.setNote(AUTHORIZATION_DETAILS_CLAIMS_<id>, claims)`.
        let notes: Vec<(String, String)> = details
            .iter()
            .filter_map(|d| {
                d.claims.as_ref().map(|c| {
                    (
                        format!("{CLAIMS_PREFIX}{}", d.configuration_id),
                        c.to_text(),
                    )
                })
            })
            .collect();
        if !notes.is_empty() {
            let set: Vec<(&str, &str)> = notes
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            writes.extend(
                super::browser::user_note_writes_flag(
                    &stored.id,
                    if stored.offline { "1" } else { "0" },
                    &set,
                )
                .await?,
            );
        }
        offer_states(realm, client, user, client_session, &issuer, &details);
    }
    Ok(Ok(Processed {
        response: Some(ad::to_json(&details)),
        writes,
    }))
}

/// `createOfferStateForAuthorizationCodeFlow`: for each credential identifier of the details an offer state of the
/// client and user, or the one a grant already made for it with the detail replaced.
fn offer_states(
    realm: &Realm,
    client: &Client,
    user: &User,
    client_session: &StoredClientSession,
    issuer: &str,
    details: &[ad::Detail],
) {
    if client_session.note(VC_ISSUANCE_FLOW) == Some(super::pre_authorized::GRANT_TYPE) {
        return;
    }
    let expiration = crate::clock::current_time() + OFFER_STATE_LIFESPAN;
    for detail in details {
        for id in &detail.identifiers {
            let state = match offer::find_by_credential_id(id) {
                Some(mut existing) => {
                    existing.authorization_details = Some(detail.clone());
                    existing
                }
                None => offer::OfferState {
                    realm_id: realm.id.clone(),
                    nonce: crate::crypto::b64url(&crate::crypto::random_bytes(64)),
                    issuer: issuer.to_owned(),
                    credential_configuration_ids: vec![detail.configuration_id.clone()],
                    pre_authorized_code: None,
                    client_id: Some(client.client_id.clone()),
                    user_id: Some(user.id.clone()),
                    expiration,
                    authorization_details: Some(detail.clone()),
                },
            };
            offer::put(state);
        }
    }
}
