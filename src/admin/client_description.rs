//! `POST /admin/realms/{realm}/client-description-converter` (`RealmAdminResource.convertClientDescription`): a
//! client description turned into a `ClientRepresentation` by the first `ClientDescriptionConverterFactory` whose
//! `isSupported` accepts it, in registration order (`META-INF/services`): `KeycloakClientDescriptionConverter`
//! (Keycloak's own JSON), `OIDCClientDescriptionConverterFactory` (OpenID Connect registration metadata) and
//! `EntityDescriptorDescriptionConverter` (a SAML service provider's entity descriptor).

use serde_json::Value;

use super::auth::AdminAuth;
use super::clients::{CLIENT_REP, serialize};
use super::{NOT_FOUND, SERVER_ERROR, entity_with, error};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Json, Shape};
use crate::realm::Realm;
use crate::realm::saml_metadata::{self, SpDescriptionError};

/// RESTEasy Reactive's answer when the request's media type is not one of the method's `@Consumes`.
const UNSUPPORTED_MEDIA_TYPE: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

/// Why a converter fails: the status and body of the error answer, or [`PARK`] to hold the connection open.
type Fail = (u16, String);

/// A sentinel [`Fail`] status meaning "never answer": a SAML 1.1 message whose upstream parser loops forever, which the
/// oracle holds open (burning CPU and memory until it OOMs) and keyclaw parks cheaply. No real HTTP
/// answer uses status 0.
const PARK: u16 = 0;

fn refused(message: &str) -> Fail {
    (
        400,
        format!(r#"{{"error":{}}}"#, crate::json::json_string(message)),
    )
}

/// Everything under `client-description-converter`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() || request.method != "POST" {
        return error(Some(target), 404, NOT_FOUND);
    }
    // `@Consumes({APPLICATION_JSON, APPLICATION_XML, TEXT_PLAIN})`; a request without a media type matches.
    if let Some(media) = request.header("Content-Type") {
        let media = media
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            media.as_str(),
            "application/json" | "application/xml" | "text/plain"
        ) {
            return error(Some(target), 415, UNSUPPORTED_MEDIA_TYPE)
                .reason("Unsupported Media Type");
        }
    }
    // `auth.clients().requireManage()`.
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    let description = String::from_utf8_lossy(&request.body);
    match convert(&description) {
        Ok(rep) => entity_with(Some(target), rep, false),
        Err((PARK, _)) => Response::park(),
        Err((status, body)) => error(Some(target), status, body),
    }
}

/// The first converter whose `isSupported` (each on the `String.trim()`med description: its first and last
/// characters and a marker) accepts the description, else `BadRequestException("Unsupported format")`.
fn convert(description: &str) -> Result<String, Fail> {
    let trimmed = description.trim_matches(|c: char| c <= ' ');
    let json_object = trimmed.starts_with('{') && trimmed.ends_with('}');
    if json_object && trimmed.contains("\"clientId\"") {
        keycloak(description)
    } else if json_object && trimmed.contains("\"redirect_uris\"") {
        openid_connect(description)
    } else if trimmed.starts_with('<')
        && trimmed.ends_with('>')
        && trimmed.contains("EntityDescriptor")
    {
        saml(description)
    } else {
        Err(refused("Unsupported format"))
    }
}

/// `JsonSerialization.readValue` failing inside a converter: the `IOException` wrapped in a `RuntimeException`, which
/// `KeycloakErrorHandler` answers as a 500 that still names the Jackson failure.
fn unreadable(e: &BindError) -> Fail {
    let body = match e {
        BindError::Syntax => {
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#
        }
        _ => r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
    };
    (500, body.to_owned())
}

/// `ClientRepresentation` as the method's `@Produces(APPLICATION_JSON)` writes it.
fn write(rep: &Json) -> String {
    serialize(rep, Shape::Class(&CLIENT_REP), &|_, _, text| Some(text)).unwrap_or_default()
}

/// `KeycloakClientDescriptionConverter`: the description read as a `ClientRepresentation`.
fn keycloak(description: &str) -> Result<String, Fail> {
    let rep = json::bind(description.as_bytes(), &CLIENT_REP).map_err(|(e, _)| unreadable(&e))?;
    Ok(write(&rep))
}

/// `OIDCClientDescriptionConverter`: the description read as an `OIDCClientRepresentation`, then
/// `DescriptionConverter.toInternal` (its `ClientRegistrationException`s are server errors here).
fn openid_connect(description: &str) -> Result<String, Fail> {
    let oidc = json::bind(
        description.as_bytes(),
        &crate::oidc::client_registration::oidc::OIDC_REP,
    )
    .map_err(|(e, _)| unreadable(&e))?;
    let rep = crate::oidc::client_registration::oidc::to_internal(&oidc.value())
        .map_err(|_| (500, SERVER_ERROR.to_owned()))?;
    Ok(write(&json_of(&rep)))
}

fn json_of(v: &Value) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.to_string()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Object(members) => Json::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), json_of(v)))
                .collect(),
        ),
    }
}

/// `EntityDescriptorDescriptionConverter.loadEntityDescriptors`.
fn saml(description: &str) -> Result<String, Fail> {
    let sp = saml_metadata::parse_sp_description(description).map_err(|e| match e {
        // `BadRequestException(e)`: the default message.
        SpDescriptionError::Parse(_) => (400, r#"{"error":"HTTP 400 Bad Request"}"#.to_owned()),
        SpDescriptionError::Refused(message) => refused(message),
        // A parser loop that never advances: the oracle never answers; park the connection.
        SpDescriptionError::Stalled => (PARK, String::new()),
        // A runtime exception: `KeycloakErrorHandler` logs it and answers 500.
        SpDescriptionError::Server(exception) => {
            crate::oidc::log_uncaught(&exception);
            (500, SERVER_ERROR.to_owned())
        }
    })?;
    Ok(write(&json_of(&saml_metadata::sp_client_representation(
        &sp,
    ))))
}
