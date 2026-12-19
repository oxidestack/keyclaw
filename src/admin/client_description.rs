//! `POST /admin/realms/{realm}/client-description-converter` (`RealmAdminResource.convertClientDescription`): a
//! client description turned into a `ClientRepresentation` by the first `ClientDescriptionConverterFactory` whose
//! `isSupported` accepts it, in registration order (`META-INF/services`): `KeycloakClientDescriptionConverter`
//! (Keycloak's own JSON), `OIDCClientDescriptionConverterFactory` (OpenID Connect registration metadata) and
//! `EntityDescriptorDescriptionConverter` (a SAML service provider's entity descriptor).

use serde_json::Value;

use super::auth::AdminAuth;
use super::clients::{CLIENT_REP, serialize};
use crate::json::{self, BindError, Class, Json, Shape};
use super::{NOT_FOUND, SERVER_ERROR, entity_with, error};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::saml_metadata::{self, IndexedEndpoint, SpDescription, SpDescriptionError};

static STRINGS: Shape = Shape::List(&Shape::Str);

/// `OIDCClientRepresentation`, as `oidc::client_registration::oidc` binds it (a copy: that table is private there).
static OIDC_REP: Class = Class {
    name: "OIDCClientRepresentation",
    properties: &[
        ("redirect_uris", STRINGS),
        ("token_endpoint_auth_method", Shape::Str),
        ("token_endpoint_auth_signing_alg", Shape::Str),
        ("grant_types", STRINGS),
        ("response_types", STRINGS),
        ("application_type", Shape::Str),
        ("client_id", Shape::Str),
        ("client_secret", Shape::Str),
        ("client_name", Shape::Str),
        ("client_uri", Shape::Str),
        ("logo_uri", Shape::Str),
        ("scope", Shape::Str),
        ("contacts", STRINGS),
        ("tos_uri", Shape::Str),
        ("policy_uri", Shape::Str),
        ("jwks_uri", Shape::Str),
        ("jwks", Shape::Any),
        ("sector_identifier_uri", Shape::Str),
        ("subject_type", Shape::Str),
        ("id_token_signed_response_alg", Shape::Str),
        ("id_token_encrypted_response_alg", Shape::Str),
        ("id_token_encrypted_response_enc", Shape::Str),
        ("userinfo_signed_response_alg", Shape::Str),
        ("userinfo_encrypted_response_alg", Shape::Str),
        ("userinfo_encrypted_response_enc", Shape::Str),
        ("request_object_signing_alg", Shape::Str),
        ("request_object_encryption_alg", Shape::Str),
        ("request_object_encryption_enc", Shape::Str),
        ("default_max_age", Shape::Int),
        ("require_auth_time", Shape::Bool),
        ("default_acr_values", STRINGS),
        ("initiate_login_uri", Shape::Str),
        ("request_uris", STRINGS),
        ("tls_client_certificate_bound_access_tokens", Shape::Bool),
        ("tls_client_auth_subject_dn", Shape::Str),
        ("dpop_bound_access_tokens", Shape::Bool),
        ("post_logout_redirect_uris", STRINGS),
        ("software_id", Shape::Str),
        ("software_version", Shape::Str),
        ("client_id_issued_at", Shape::Int),
        ("client_secret_expires_at", Shape::Int),
        ("registration_client_uri", Shape::Str),
        ("registration_access_token", Shape::Str),
        ("backchannel_logout_uri", Shape::Str),
        ("backchannel_logout_session_required", Shape::Bool),
        ("backchannel_logout_revoke_offline_tokens", Shape::Bool),
        ("backchannel_token_delivery_mode", Shape::Str),
        ("backchannel_client_notification_endpoint", Shape::Str),
        ("backchannel_authentication_request_signing_alg", Shape::Str),
        ("authorization_signed_response_alg", Shape::Str),
        ("authorization_encrypted_response_alg", Shape::Str),
        ("authorization_encrypted_response_enc", Shape::Str),
        ("require_pushed_authorization_requests", Shape::Bool),
        ("frontchannel_logout_uri", Shape::Str),
        ("frontchannel_logout_session_required", Shape::Bool),
    ],
};

/// RESTEasy Reactive's answer when the request's media type is not one of the method's `@Consumes`.
const UNSUPPORTED_MEDIA_TYPE: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

/// `JBossSAMLURIConstants`.
const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const SOAP_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";
const PAOS_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS";
const HTTP_ARTIFACT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";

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
    let oidc = json::bind(description.as_bytes(), &OIDC_REP).map_err(|(e, _)| unreadable(&e))?;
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

fn string(s: &str) -> Json {
    Json::String(s.to_owned())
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
    Ok(write(&saml_client(&sp)))
}

/// `SamlClient.samlNameIDFormatToClientAttribute`.
fn name_id_format_attribute(format: &str) -> Option<&'static str> {
    match format {
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" => Some("email"),
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" => Some("persistent"),
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" => Some("transient"),
        "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" => Some("username"),
        _ => None,
    }
}

/// `getSAMLNameFormat`: the `AttributeStatementHelper` name of an attribute name format.
fn attribute_name_format(format: &str) -> Option<&'static str> {
    match format {
        "urn:oasis:names:tc:SAML:2.0:attrname-format:uri" => Some("URI Reference"),
        "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" => Some("Basic"),
        "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified" => Some("Unspecified"),
        _ => None,
    }
}

/// The default artifact resolution service, else the one with the lowest index (the first of equals).
fn artifact_resolution_service(endpoints: &[IndexedEndpoint]) -> Option<&IndexedEndpoint> {
    let mut first: Option<&IndexedEndpoint> = None;
    for e in endpoints {
        if e.is_default == Some(true) {
            return Some(e);
        }
        if first.is_none_or(|f| e.index < f.index) {
            first = Some(e);
        }
    }
    first
}

/// The client an SP descriptor describes. Attributes are a `HashMap` upstream (their order is not contract); a `null` value (a key descriptor without a certificate) is left out as the mapper writes the map.
fn saml_client(sp: &SpDescription) -> Json {
    let mut attributes: Vec<(String, Json)> = Vec::new();
    let mut put = |k: &str, v: Option<String>| {
        attributes.retain(|(key, _)| key != k);
        attributes.push((k.to_owned(), v.map_or(Json::Null, Json::String)));
    };
    put("saml.server.signature", Some("true".into()));
    put("saml.server.signature.keyinfo.ext", Some("false".into()));
    put("saml.signature.algorithm", Some("RSA_SHA256".into()));
    put("saml.authnstatement", Some("true".into()));
    if sp.want_assertions_signed {
        put("saml.assertion.signature", Some("true".into()));
    }
    // `getLogoutLocation`: the first endpoint of the binding.
    for (binding, attribute) in [
        (HTTP_POST_BINDING, "saml_single_logout_service_url_post"),
        (
            HTTP_REDIRECT_BINDING,
            "saml_single_logout_service_url_redirect",
        ),
        (SOAP_BINDING, "saml_single_logout_service_url_soap"),
    ] {
        if let Some((_, location)) = sp.single_logout.iter().find(|(b, _)| b == binding) {
            put(attribute, Some(location.clone()));
        }
    }
    // `getServiceURL`: the first assertion consumer of the binding.
    let mut redirect_uris = Vec::new();
    for (binding, attribute) in [
        (HTTP_POST_BINDING, Some("saml_assertion_consumer_url_post")),
        (
            HTTP_REDIRECT_BINDING,
            Some("saml_assertion_consumer_url_redirect"),
        ),
        (SOAP_BINDING, None),
        (PAOS_BINDING, None),
        (HTTP_ARTIFACT_BINDING, Some("saml_artifact_binding_url")),
    ] {
        if let Some(e) = sp.assertion_consumers.iter().find(|e| e.binding == binding) {
            if let Some(attribute) = attribute {
                put(attribute, Some(e.location.clone()));
            }
            redirect_uris.push(string(&e.location));
        }
    }
    if let Some(e) = artifact_resolution_service(&sp.artifact_resolution) {
        put(
            "saml_artifact_resolution_service_url",
            Some(e.location.clone()),
        );
    }
    if let Some(attribute) = sp
        .name_id_formats
        .iter()
        .find_map(|f| name_id_format_attribute(f))
    {
        put("saml_name_id_format", Some(attribute.into()));
    }
    if let Some(ui) = &sp.ui_info {
        if let Some(logo) = ui.logos.first() {
            put("logoUri", Some(logo.clone()));
        }
        if let Some(first) = ui.privacy_statements.first() {
            let chosen = ui
                .privacy_statements
                .iter()
                .find(|(lang, _)| lang.as_deref() == Some("en"))
                .unwrap_or(first);
            put("policyUri", Some(chosen.1.clone()));
        }
    }
    let mappers: Vec<Json> = sp
        .requested_attributes
        .iter()
        .map(|a| {
            let mut config = vec![("attribute.name".to_owned(), string(&a.name))];
            if let Some(f) = &a.friendly_name {
                config.push(("friendly.name".into(), string(f)));
            }
            if let Some(f) = &a.name_format {
                // A format `getSAMLNameFormat` does not know is put as null.
                let v = attribute_name_format(f).map_or(Json::Null, string);
                config.push(("attribute.nameformat".into(), v));
            }
            Json::Object(vec![
                ("name".into(), string(&a.name)),
                ("protocol".into(), string("saml")),
                (
                    "protocolMapper".into(),
                    string("saml-user-attribute-mapper"),
                ),
                ("config".into(), Json::Object(config)),
            ])
        })
        .collect();
    for key in &sp.keys {
        // `KeycloakModelUtils.getPemFromCertificate`: the DER in base64, no line breaks.
        let pem = key.certificate.as_deref().map(crate::crypto::b64);
        match key.usage {
            Some("signing") => {
                put("saml.client.signature", Some("true".into()));
                put("saml.signing.certificate", pem);
            }
            Some("encryption") => {
                put("saml.encrypt", Some("true".into()));
                put("saml.encryption.certificate", pem);
            }
            _ => {}
        }
    }
    Json::Object(vec![
        ("clientId".into(), string(&sp.entity_id)),
        ("redirectUris".into(), Json::Array(redirect_uris)),
        ("protocol".into(), string("saml")),
        ("attributes".into(), Json::Object(attributes)),
        ("fullScopeAllowed".into(), Json::Bool(true)),
        ("protocolMappers".into(), Json::Array(mappers)),
    ])
}
