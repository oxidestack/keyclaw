//! The `install` registration provider (`AdapterInstallationClientRegistrationProvider`): `GET {clientId}` answers the
//! client's adapter configuration (`ClientManager.toInstallationRepresentation`), for a registration access token, a
//! bearer token with `view-clients`, or the client itself (`requireView(client, true)`).

use serde_json::{Value, json};

use super::{Cx, Fail};
use crate::http1::Response;
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::model::Client;

pub(super) async fn route(
    cx: &mut Cx<'_>,
    segments: &[String],
    method: &str,
) -> Result<Response, Fail> {
    match (segments, method) {
        // No `@OPTIONS` method: RESTEasy's automatic answer.
        ([_], "OPTIONS") => Ok(crate::admin::automatic_options(
            cx.request,
            Some(cx.realm),
            "HEAD, GET, OPTIONS",
        )),
        ([id], "GET") => get(cx, id).await,
        // A path with a resource but not for the method is 405; one without any resource is 404.
        ([_], _) => Ok(crate::admin::error(
            Some(cx.realm),
            405,
            crate::admin::METHOD_NOT_ALLOWED,
        )),
        _ => Ok(crate::admin::error(
            Some(cx.realm),
            404,
            crate::admin::NOT_FOUND,
        )),
    }
}

/// `GET {clientId}`.
async fn get(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    cx.event.event("CLIENT_INFO");
    let client = cx.realm.client_by_client_id(client_id).cloned();
    cx.require_view_with(client.as_ref(), true).await?;
    let Some(client) = client else {
        return Err(Fail::Server("client is null".into()));
    };
    // `getBaseUri().toString()` (route has answered 500 where it throws).
    let base = crate::hostname::try_base_uri(
        cx.request,
        Some(cx.realm),
        crate::hostname::UrlType::Frontend,
    )
    .map_err(|e| Fail::Server(e.exception()))?;
    let body = installation(cx.realm, &client, &base)?;
    cx.event.client(Some(&client.client_id)).success();
    Ok(super::json_answer(cx.realm, 200, None, body, &[]))
}

/// `ClientManager.toInstallationRepresentation`: an `InstallationAdapterConfig` in its `@JsonPropertyOrder`
/// (`realm`, `realm-public-key`, `bearer-only`, `auth-server-url`, `ssl-required`, `resource`, `public-client`,
/// `verify-token-audience`, `credentials`, `use-resource-role-mappings`, then `confidential-port`), nulls left out.
fn installation(realm: &Realm, client: &Client, base: &str) -> Result<String, Fail> {
    let ssl_required = realm
        .columns
        .get("ssl_required")
        .and_then(Value::as_str)
        .unwrap_or("external")
        .to_lowercase();
    let has_roles = realm
        .roles
        .values()
        .any(|r| r.client.as_deref() == Some(client.id.as_str()));
    let node_re_registration_timeout = client
        .columns
        .get("node_rereg_timeout")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    let show_credentials =
        !client.public_client && !(client.bearer_only && node_re_registration_timeout <= 0);
    let credentials = if show_credentials {
        Some(adapter_configuration(client)?)
    } else {
        None
    };
    let mut parts: Vec<String> = vec![format!(r#""realm":{}"#, json_string(&realm.name))];
    if client.bearer_only {
        parts.push(r#""bearer-only":true"#.into());
    }
    parts.push(format!(r#""auth-server-url":{}"#, json_string(base)));
    parts.push(format!(r#""ssl-required":{}"#, json_string(&ssl_required)));
    parts.push(format!(r#""resource":{}"#, json_string(&client.client_id)));
    if client.public_client && !client.bearer_only {
        parts.push(r#""public-client":true"#.into());
    }
    if let Some(c) = credentials {
        parts.push(format!(r#""credentials":{c}"#));
    }
    if has_roles {
        parts.push(r#""use-resource-role-mappings":true"#.into());
    }
    parts.push(r#""confidential-port":0"#.into());
    Ok(format!("{{{}}}", parts.join(",")))
}

/// `ClientAuthenticatorFactory.getAdapterConfiguration(client)` of the client's authenticator (a `HashMap`; its order
/// is not contract). An unknown authenticator is the factory lookup's `NullPointerException`.
fn adapter_configuration(client: &Client) -> Result<String, Fail> {
    let secret = client.secret.as_deref().map_or(Value::Null, |s| json!(s));
    let algorithm = client.attribute("token.endpoint.auth.signing.alg");
    let value = match client.client_authenticator_type.as_deref() {
        Some("client-secret") => json!({ "secret": secret }),
        Some("client-jwt") => {
            let mut props = json!({
                "client-keystore-file": "REPLACE WITH THE LOCATION OF YOUR KEYSTORE FILE",
                "client-keystore-type": "jks",
                "client-keystore-password": "REPLACE WITH THE KEYSTORE PASSWORD",
                "client-key-password": "REPLACE WITH THE KEY PASSWORD IN KEYSTORE",
                "client-key-alias": client.client_id,
                "token-timeout": 10,
            });
            if let Some(a) = algorithm {
                props["algorithm"] = json!(a);
            }
            json!({ "jwt": props })
        }
        Some("client-secret-jwt") => {
            let mut props = json!({ "secret": secret });
            if let Some(a) = algorithm {
                props["algorithm"] = json!(a);
            }
            json!({ "secret-jwt": props })
        }
        Some("client-x509" | "federated-jwt") => json!({}),
        other => {
            return Err(Fail::Server(format!(
                "Cannot invoke \"org.keycloak.authentication.ClientAuthenticatorFactory.getAdapterConfiguration(org.keycloak.models.ClientModel)\" because \"authenticator\" is null ({})",
                other.unwrap_or("null")
            )));
        }
    };
    Ok(value.to_string())
}
