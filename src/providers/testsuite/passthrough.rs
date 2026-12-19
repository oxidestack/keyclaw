//! `TestingResourceProvider.updateAuthenticator` (`POST /testing/update-pass-through-auth-state`): sets
//! the test providers' statics `PassThroughClientAuthenticator.clientId` (`testsuite-client-passthrough`,
//! [`crate::oidc::client_auth::passthrough_client_id`]) and `PassThroughAuthenticator.username`
//! (`testsuite-dummy-passthrough`, [`crate::oidc::password::passthrough_username`]); the authenticators own them, as
//! upstream (upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/src/
//! main/java/org/keycloak/testsuite/forms/PassThrough{,Client}Authenticator.java, rest/TestingResourceProvider.java:610).

use super::event_store::bind;
use super::{json_answer, uncaught};
use crate::http1::{Request, Response};
use crate::json::{Class, Json, Shape, json_string};
use crate::oidc::client_auth::{passthrough_client_id, set_passthrough_client_id};
use crate::oidc::password::{passthrough_username, set_passthrough_username};
use crate::realm::Realm;
use crate::realm::http::security_headers;

/// `AuthenticatorState`.
const AUTHENTICATOR_STATE: Class = Class {
    name: "AuthenticatorState",
    properties: &[("clientId", Shape::Str), ("username", Shape::Str)],
};

/// RESTEasy Reactive's answer when no `MessageBodyReader` reads the entity's content type.
const NO_MESSAGE_BODY_READER: &str = r#"{"error":"No supported MessageBodyReader found"}"#;

/// `updateAuthenticator(AuthenticatorState)`: each non-null member replaces its static; the answer is both statics
/// (an `AuthenticatorState`, in declaration order). The method has no `@Consumes`: only Jackson's reader takes the
/// body, so a content type other than JSON, or none (`application/octet-stream`), is 415 (oracle,
/// `tests/scenarios/direct_grant_passthrough.json`).
pub fn update(request: &Request, realm: &Realm) -> Response {
    let json = request.header("Content-Type").is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    });
    if !json {
        return json_answer(Some(realm), 415, NO_MESSAGE_BODY_READER)
            .reason("Unsupported Media Type");
    }
    let members = match bind(request, realm, &AUTHENTICATOR_STATE) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.testsuite.rest.representation.AuthenticatorState.getClientId()" because "state" is null"#,
            );
        }
        Err(r) => return r,
    };
    // Jackson sets each property in document order: the last occurrence wins.
    let value = |name: &str| {
        members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| match v {
                Json::String(s) | Json::Number(s) => Some(s.clone()),
                Json::Bool(b) => Some(b.to_string()),
                _ => None,
            })
    };
    if let Some(client_id) = value("clientId") {
        set_passthrough_client_id(client_id);
    }
    if let Some(username) = value("username") {
        set_passthrough_username(username);
    }
    let body = format!(
        r#"{{"clientId":{},"username":{}}}"#,
        json_string(&passthrough_client_id()),
        json_string(&passthrough_username())
    );
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}
