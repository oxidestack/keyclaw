//! The UMA protection API, `/realms/{realm}/authz/protection/**` (`RealmsResource.getAuthorizationService` ->
//! `AuthorizationService` -> `ProtectionService`): the caller's identity from its bearer token (`KeycloakIdentity`),
//! the resource server named by the token's `azp`, then `resource_set` ([`resource`]); `permission`,
//! `permission/ticket` ([`ticket`]) and `uma-policy` ([`policy`]).

mod permission;
mod policy;
mod resource;
mod ticket;

use crate::admin::events::{AdminEventBuilder, Operation};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::oidc::verify;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::rows::Staging;

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;

/// `ErrorResponseException(error, description, status)`: `{"error":…,"error_description":…}`.
pub(crate) fn error_response(
    realm: &Realm,
    status: u16,
    error: &str,
    description: &str,
) -> Response {
    crate::admin::error(
        Some(realm),
        status,
        format!(
            r#"{{"error":{},"error_description":{}}}"#,
            json_string(error),
            json_string(description)
        ),
    )
}

/// `KeycloakIdentity`: the verified access token and the identity's id (the resource server's client id when the
/// token is its service account's, the user's id otherwise).
pub(crate) struct Identity {
    pub token: verify::Token,
    pub id: String,
    /// The identity is the resource server itself (its service account).
    pub resource_server: bool,
}

impl Identity {
    /// `KeycloakIdentity.hasClientRole(clientId, role)`.
    pub fn has_client_role(&self, client_id: &str, role: &str) -> bool {
        self.token.claims["resource_access"][client_id]["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some(role)))
    }
}

/// One protection API request: the realm, the resource server's client, the caller and the staged rows.
pub(crate) struct Protection<'a> {
    pub request: &'a Request,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub identity: Identity,
    pub st: Staging,
}

impl Protection<'_> {
    pub fn rs(&self) -> &str {
        &self.client.id
    }

    /// Writes the staged rows, then reloads the realm's read model where it reads them.
    pub async fn commit(self) -> Result<(), Response> {
        self.commit_with(None).await
    }

    /// [`Self::commit`] with the admin event the request sends (`ResourceSetService.audit`).
    pub async fn commit_with(
        self,
        event: Option<crate::admin::events::AdminEventBuilder>,
    ) -> Result<(), Response> {
        let (_, writes) = self.st.finish();
        crate::admin::clients::commit(self.realm, writes, event.as_ref()).await
    }
}

/// `ProtectionService.createAdminEventBuilder`: the event's auth is the resource server's client and its service
/// account in the event realm; the service then sets the resource type, the operation and the path.
fn event(
    px: &Protection<'_>,
    resource: &str,
    op: Operation,
    path: &str,
    rep: String,
) -> AdminEventBuilder {
    let account =
        crate::authz::resource_server::service_account(&px.st, px.rs()).unwrap_or_default();
    AdminEventBuilder::of(
        px.realm,
        (&px.realm.id, &px.realm.name),
        px.rs(),
        &account,
        px.request,
    )
    .resource(resource)
    .operation(op)
    .resource_path(&[path])
    .representation(rep)
}

/// `resourcePath(session.getContext().getUri())`: the request path below the realm.
fn relative_path(px: &Protection<'_>) -> String {
    let path = px.request.path();
    path.strip_prefix("/realms/")
        .and_then(|p| p.split_once('/'))
        .map_or(path, |(_, rest)| rest)
        .trim_end_matches('/')
        .to_owned()
}

/// `/realms/{realm}/authz/protection/...`; `None` for any other path.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let sub = tail.strip_prefix("authz/protection/")?;
    if !crate::authz::enabled() {
        return None;
    }
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(name)) else {
        return Some(crate::admin::error(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let segments: Vec<String> = sub
        .split('/')
        .filter(|s| !s.is_empty())
        .map(crate::realm::http::percent_decode)
        .collect();
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    let (service, rest): (&str, &[&str]) = match segments.as_slice() {
        ["resource_set", rest @ ..] => ("resource_set", rest),
        ["permission", "ticket", rest @ ..] => ("permission/ticket", rest),
        ["permission", rest @ ..] => ("permission", rest),
        ["uma-policy", rest @ ..] => ("uma-policy", rest),
        _ => return None,
    };
    Some(match serve(request, realm, service, rest).await {
        Ok(r) => r,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            crate::admin::error(Some(realm), 500, crate::admin::SERVER_ERROR)
        }
    })
}

async fn serve(
    request: &Request,
    realm: &Realm,
    service: &str,
    rest: &[&str],
) -> Result<Response, String> {
    let Some(token) = authenticated_token(request, realm).await? else {
        return Ok(error_response(
            realm,
            403,
            "invalid_bearer_token",
            "Could not obtain bearer access_token from request.",
        ));
    };
    // `getResourceServer`: the client the token was issued for, by client id, then by id.
    let azp = token.text("azp").unwrap_or_default().to_owned();
    let Some(client) = realm
        .client_by_client_id(&azp)
        .or_else(|| realm.client_by_id(&azp))
    else {
        return Ok(error_response(
            realm,
            400,
            "invalid_clientId",
            &format!(
                "Client application with id [{azp}] does not exist in realm [{}]",
                realm.name
            ),
        ));
    };
    let tables = crate::authz::stored::import_rows(&realm.id, &client.id).await?;
    let st = Staging::stored(tables);
    if !crate::authz::resource_server::exists(&st, &client.id) {
        return Ok(error_response(
            realm,
            403,
            "invalid_clientId",
            &format!(
                "Client application [{}] is not registered as a resource server.",
                client.client_id
            ),
        ));
    }
    let user = token.text("sub").unwrap_or_default().to_owned();
    let service_account = client
        .service_accounts_enabled
        .then(|| crate::authz::resource_server::service_account(&st, &client.id))
        .flatten();
    let resource_server = service_account.as_deref() == Some(user.as_str());
    let identity = Identity {
        id: if resource_server {
            client.id.clone()
        } else {
            user
        },
        resource_server,
        token,
    };
    // `createIdentity(checkProtectionScope)`: only `resource_set` requires `uma_protection`.
    if service == "resource_set" && !identity.has_client_role(&client.client_id, "uma_protection") {
        return Ok(error_response(
            realm,
            403,
            "invalid_scope",
            "Requires uma_protection scope.",
        ));
    }
    let px = Protection {
        request,
        realm,
        client,
        identity,
        st,
    };
    match service {
        "resource_set" => resource::handle(px, rest).await,
        "permission" => permission::handle(px, rest).await,
        "permission/ticket" => ticket::handle(px, rest).await,
        "uma-policy" => policy::handle(px, rest).await,
        _ => Ok(crate::admin::error(
            Some(realm),
            404,
            crate::admin::NOT_FOUND,
        )),
    }
}

/// `AppAuthManager.BearerTokenAuthenticator.authenticate` (`Tokens.getAccessToken`): signature, issuer, type,
/// activity, revocation, client, user session and user. `None` when any check fails.
pub(crate) async fn authenticated_token(
    request: &Request,
    realm: &Realm,
) -> Result<Option<verify::Token>, String> {
    let Some((dpop_scheme, encoded)) = request.header("Authorization").and_then(|h| {
        let mut parts = h.split_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(scheme), Some(token), None) if scheme.eq_ignore_ascii_case("bearer") => {
                Some((false, token))
            }
            (Some("DPoP"), Some(token), None) => Some((true, token)),
            _ => None,
        }
    }) else {
        return Ok(None);
    };
    verified_token(request, realm, encoded, dpop_scheme).await
}

/// [`authenticated_token`] of a token given as a string (`Tokens.getAccessToken(String, session)`).
pub(crate) async fn verified_token(
    request: &Request,
    realm: &Realm,
    encoded: &str,
    dpop_scheme: bool,
) -> Result<Option<verify::Token>, String> {
    Ok(
        crate::oidc::uma_grant::verified_access_token(request, realm, encoded, dpop_scheme)
            .await?
            .map(|v| v.token),
    )
}

/// A query parameter, percent-decoded (the last occurrence wins as `@QueryParam` takes the first; RESTEasy takes the
/// first).
pub(crate) fn query(request: &Request, name: &str) -> Option<String> {
    crate::admin::realms::query_param(request, name)
}
