//! `SamlProtocol.backchannelLogout` (`SamlProtocol.java:822-904`): the logout request a SAML client gets when its
//! session is logged out without the browser (`AuthenticationManager.backchannelLogoutClientSession`).
//!
//! A client with a SOAP single logout service URL (`saml_single_logout_service_url_soap`, never the management URL)
//! gets a `LogoutRequest` in a SOAP message with the `SOAPAction` header, signed inside the document when the client
//! requires the realm's signature. Without one the legacy path posts the `LogoutRequest` of the POST binding as the
//! form `SAMLRequest` plus `BACK_CHANNEL_LOGOUT` to the POST (else management) logout URL; a client with neither gets
//! a WARN and no request.
//!
//! Boundary: the SOAP answer is not validated (`validateLogoutResponse`: issuer, `InResponseTo`, signature); upstream
//! only turns a failed validation into a 500 `Response` that `backchannelLogoutAll` ignores.

use super::idp_logout::{self, Signing};
use super::logout;
use crate::http1::Request;
use crate::oidc::logout::{BackchannelLogoutRequest, LogoutBody};
use crate::oidc::session::StoredClientSession;
use crate::realm::Realm;
use crate::realm::model::Client;

/// `SamlProtocol.SAML_SINGLE_LOGOUT_SERVICE_URL_SOAP_ATTRIBUTE`.
const SLO_SOAP: &str = "saml_single_logout_service_url_soap";

fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.saml.SamlProtocol",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// The request `backchannelLogout` sends for one client session, none when the client has no logout URL.
pub async fn request_for(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user_session_id: &str,
    client_session: &StoredClientSession,
) -> Result<Option<BackchannelLogoutRequest>, String> {
    let soap_url = client
        .attribute(SLO_SOAP)
        .filter(|u| !u.trim().is_empty())
        .map(str::to_owned);
    let (url, soap) = match soap_url {
        Some(url) => (url, true),
        None => {
            warn(&format!(
                "Can't do SOAP backchannel logout. No SingleLogoutService SOAP Binding registered for client {}; fallback on legacy backchannel logout",
                client.client_id
            ));
            match logout::post_logout_url(request, realm, client) {
                Some(url) => (url, false),
                None => {
                    warn(&format!(
                        "Can't do backchannel logout. No SingleLogoutService POST Binding registered for client: {}",
                        client.client_id
                    ));
                    return Ok(None);
                }
            }
        }
    };
    let mut document = logout::logout_request(
        &format!("ID_{}", crate::crypto::uuid_v4()),
        crate::clock::current_time_millis(),
        &url,
        &crate::oidc::verify::realm_url(request, realm),
        client_session.note(super::login::SAML_NAME_ID),
        client_session.note(super::login::SAML_NAME_ID_FORMAT),
        &format!("{user_session_id}::{}", client.id),
        None,
    );
    // `createBindingBuilder(samlClient, false)`: the client's algorithm and key name, no key-info extension (the
    // POST binding's key is in `KeyInfo/KeyName`, the SOAP one's request carries no `Extensions`).
    if let Some(signing) = Signing::of_error_response(client) {
        document = idp_logout::sign_enveloped(realm, document, &signing)?;
    }
    let body = if soap {
        LogoutBody::SamlSoap(super::soap::request_text(&document))
    } else {
        use base64::Engine;
        let text = super::xml::to_string(&document);
        LogoutBody::SamlPost(base64::engine::general_purpose::STANDARD.encode(text))
    };
    Ok(Some(BackchannelLogoutRequest {
        client_id: client.client_id.clone(),
        url,
        body,
    }))
}
