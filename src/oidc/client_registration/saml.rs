//! The `saml2-entity-descriptor` registration provider (`EntityDescriptorClientRegistrationProvider`): a SAML service
//! provider's entity descriptor in (`EntityDescriptorDescriptionConverter.convertToInternal`:
//! [`saml_metadata::parse_sp_description`] and [`saml_metadata::sp_client_representation`]), Keycloak's own
//! `ClientRepresentation` out, without `Cors`.

use super::{Cx, Fail};
use crate::http1::Response;
use crate::realm::saml_metadata::{self, SpDescriptionError};

/// The oracle's matching under the provider: `POST` on the root creates; `OPTIONS` anywhere is RESTEasy's automatic
/// answer; a `POST` below the root is 404 and every other method anywhere 405 (deeper paths seen for `GET` only).
pub(super) async fn route(
    cx: &mut Cx<'_>,
    segments: &[String],
    method: &str,
) -> Result<Response, Fail> {
    match (segments, method) {
        // No `@OPTIONS` method: RESTEasy's automatic answer.
        (_, "OPTIONS") => Ok(crate::admin::automatic_options(
            cx.request,
            Some(cx.realm),
            "HEAD, POST, OPTIONS",
        )),
        ([], "POST") => create(cx).await,
        ([_, ..], "POST") => Ok(super::not_found(cx.realm)),
        _ => Ok(super::not_allowed(cx.realm)),
    }
}

/// `POST`: `createSaml`. The descriptor is converted before anything else (no event yet), then the shared `create`
/// (which validates the staged client, `validateClient(client, true)`), answered as the `default` provider answers.
async fn create(cx: &mut Cx<'_>) -> Result<Response, Fail> {
    // `@Consumes(APPLICATION_XML)`; a request without a media type matches.
    if let Some(media) = cx.request.header("Content-Type") {
        let media = media
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media != "application/xml" {
            let refused = plain(
                415,
                "The content-type header value did not match the value in @Consumes",
            );
            return Ok(refused.response(cx.realm).reason("Unsupported Media Type"));
        }
    }
    let description = String::from_utf8_lossy(&cx.request.body).into_owned();
    // `convertToInternal`: `loadEntityDescriptors` without `isSupported`.
    let sp = match saml_metadata::parse_sp_description(&description) {
        Ok(sp) => sp,
        // `BadRequestException(e)`: the default message.
        Err(SpDescriptionError::Parse(_)) => return Err(plain(400, "HTTP 400 Bad Request")),
        // `BadRequestException(message)`.
        Err(SpDescriptionError::Refused(message)) => return Err(plain(400, message)),
        // A parser loop that never advances: the oracle never answers; park the connection.
        Err(SpDescriptionError::Stalled) => return Ok(Response::park()),
        // A runtime exception: `KeycloakErrorHandler` logs it and answers 500.
        Err(SpDescriptionError::Server(exception)) => return Err(Fail::Server(exception)),
    };
    let mut rep = saml_metadata::sp_client_representation(&sp);
    let registered = super::create(cx, &mut rep, None, None).await?;
    super::commit(registered.writes).await?;
    cx.event.client(Some(&registered.client_id)).success();
    let (realm, client) = super::reloaded(cx.realm, &registered.client_id)?;
    let body = super::default::representation(
        &realm,
        &client,
        Some(&registered.registration_access_token),
        None,
    )
    .await?;
    let location = format!(
        "{}{}/{}",
        crate::realm::http::base_url(cx.request),
        cx.request.path().trim_end_matches('/'),
        path(&client.client_id)
    );
    Ok(super::json_answer(
        cx.realm,
        201,
        None,
        body,
        &[("Location", location)],
    ))
}

/// A `WebApplicationException` with a message, as `KeycloakErrorHandler` answers it: `{"error": message}`.
fn plain(status: u16, message: &str) -> Fail {
    Fail::Plain {
        status,
        message: message.to_owned(),
    }
}

/// `UriBuilder.path(clientId)`: the client id as a path, its `/` kept, its other bytes encoded as in a path segment
/// ([`crate::realm::http::path_segment`]) and an existing `%XX` escape left as it is.
fn path(client_id: &str) -> String {
    let bytes = client_id.as_bytes();
    let mut out = String::new();
    for (i, &c) in bytes.iter().enumerate() {
        let escape = c == b'%'
            && bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
        if c == b'/' || escape || c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn location_keeps_the_client_id_slashes() {
        assert_eq!(
            super::path("http://localhost:8080/sales-post-enc/"),
            "http://localhost:8080/sales-post-enc/"
        );
        assert_eq!(super::path("a b%2Fc%zz\u{e9}"), "a%20b%2Fc%25zz%C3%A9");
    }
}
