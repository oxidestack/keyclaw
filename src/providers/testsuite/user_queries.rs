//! Two user lookups of `TestingResourceProvider` (upstream/keycloak/testsuite/integration-arquillian/servers/
//! auth-server/services/testsuite-providers/src/main/java/org/keycloak/testsuite/rest/TestingResourceProvider.java)
//! the old suite's `ExportImportTest` asks around its imports:
//!
//! - `valid-credentials` (`validCredentials` :628): `false` for a realm that does not exist
//!   (`getRealmByName(realmName)` null), else `getUserByUsername(realm, userName).credentialManager()
//!   .isValid(UserCredentialModel.password(password))`; an unknown user throws (an uncaught server error);
//! - `user-by-federated-identity` (`getUserByFederatedIdentity` :641): the user linked to `{identityProvider, userId}`
//!   in the realm as `ModelToRepresentation.toRepresentation(session, realm, user)`, none (204) when no user is linked;
//!   an unknown realm is `NotFoundException("Realm not found")`;
//! - `user-by-username-from-fed-factory` (`getUserByUsernameFromFedProviderFactory` :654): the user the `dummy`
//!   factory's map holds under the username (`DummyUserFederationProvider.getUserByUsername`), none (204) otherwise;
//! - `get-client-auth-flow` / `get-reset-cred-flow` (:666, :676): the realm's client authentication / reset credentials
//!   flow as `ModelToRepresentation.toRepresentation(session, realm, flow)` (the export's form), none when unset;
//! - `get-user-by-service-account-client` (:686): the service account user of the client with that `clientId`, none
//!   when it has none; an unknown client throws in `getServiceAccount(null)`.
//!
//! Every lookup but `valid-credentials` names the realm through `getRealmByName`: an unknown realm is
//! `NotFoundException("Realm not found")`.

use serde_json::json;

use super::{Params, json_answer, no_content, uncaught};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::security_headers;

const REALM_NOT_FOUND: &str = r#"{"error":"Realm not found"}"#;

/// `GET` (and `HEAD`) `/realms/{realm}/testing/valid-credentials?realmName=&userName=&password=`.
pub(super) async fn valid_credentials(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let Some(target) = params
        .one("realmName")
        .and_then(|n| crate::realm::realm(&n))
    else {
        return entity(realm, "false".into());
    };
    let Some(username) = params.one("userName") else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    let user = match crate::users::by_username(&target.id, &username).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.models.UserModel.credentialManager()" because "user" is null"#,
            );
        }
        Err(e) => return uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    };
    match is_valid(&target, &user, params.one("password").as_deref()).await {
        Ok(valid) => entity(realm, valid.to_string()),
        Err(e) => uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    }
}

/// `GET` (and `HEAD`) `/realms/{realm}/testing/user-by-federated-identity`, query `realmName`, `identityProvider`,
/// `userId`, `userName` (unused).
pub(super) async fn user_by_federated_identity(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_by_name(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    // `JpaUserProvider.getUserByFederatedIdentity`: the link of the realm by provider alias and federated user id.
    let rows = match crate::store::backend()
        .select(
            "federated_identity",
            &[
                ("realm_id", json!(target.id)),
                ("identity_provider", json!(params.one("identityProvider"))),
                ("federated_user_id", json!(params.one("userId"))),
            ],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => return uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    };
    let id = rows.first().map(|link| link.str("user_id").to_owned());
    user_entity(request, realm, &target, id.as_deref()).await
}

/// `getRealmByName(realmName)`: the realm, or `NotFoundException("Realm not found")`.
fn realm_by_name(realm: &Realm, params: &Params) -> Result<std::sync::Arc<Realm>, Response> {
    params
        .one("realmName")
        .and_then(|n| crate::realm::realm(&n))
        .ok_or_else(|| json_answer(Some(realm), 404, REALM_NOT_FOUND))
}

/// A user as `ModelToRepresentation.toRepresentation(session, realm, user)`, or none (204).
async fn user_entity(
    request: &Request,
    realm: &Realm,
    target: &Realm,
    id: Option<&str>,
) -> Response {
    let Some(id) = id else {
        return no_content(request, realm);
    };
    match crate::users::by_id(id).await {
        Ok(Some(user)) => entity(
            realm,
            crate::admin::users::basic_representation(target, &user),
        ),
        Ok(None) => no_content(request, realm),
        Err(e) => uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    }
}

/// `GET` (and `HEAD`) `/realms/{realm}/testing/user-by-username-from-fed-factory`, query `realmName`, `userName`.
pub(super) async fn user_from_dummy_factory(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_by_name(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let id = params
        .one("userName")
        .and_then(|u| crate::providers::custom_storage::dummy_get(&u));
    user_entity(request, realm, &target, id.as_deref()).await
}

/// `GET` (and `HEAD`) `/realms/{realm}/testing/get-client-auth-flow` (`reset == false`) or `get-reset-cred-flow`,
/// query `realmName`.
pub(super) async fn flow(request: &Request, realm: &Realm, reset: bool) -> Response {
    let params = Params::of(request);
    let target = match realm_by_name(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let column = if reset {
        "reset_credentials_flow"
    } else {
        "client_auth_flow"
    };
    let Some(id) = target.column_str(column).map(str::to_owned) else {
        return no_content(request, realm);
    };
    let members = match crate::admin::partial_export::internal_members(&target).await {
        Ok(m) => m,
        Err(e) => return uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    };
    let found = members
        .get("authenticationFlows")
        .and_then(serde_json::Value::as_array)
        .and_then(|flows| flows.iter().find(|f| f["id"].as_str() == Some(id.as_str())));
    match found {
        Some(f) => entity(realm, f.to_string()),
        None => no_content(request, realm),
    }
}

/// `GET` (and `HEAD`) `/realms/{realm}/testing/get-user-by-service-account-client`, query `realmName`, `clientId`.
pub(super) async fn service_account_user(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let target = match realm_by_name(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(client) = params
        .one("clientId")
        .and_then(|c| target.client_by_client_id(&c).map(|c| c.id.clone()))
    else {
        return uncaught(
            realm,
            r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.models.ClientModel.getId()" because "client" is null"#,
        );
    };
    match crate::users::service_account(&target.id, &client).await {
        Ok(user) => {
            user_entity(
                request,
                realm,
                &target,
                user.as_ref().map(|u| u.id.as_str()),
            )
            .await
        }
        Err(e) => uncaught(realm, &format!("java.lang.RuntimeException: {e}")),
    }
}

/// `UserCredentialManager.isValid` for a password, as the direct grant asks it: a service account never validates;
/// the user's storage provider first (a `user-password-map-arq` or `dummy` component, an `ldap` bind), then the
/// stored credential. Unlike a login it rehashes nothing (no policy change happens between an import and this call).
async fn is_valid(
    realm: &Realm,
    user: &crate::users::User,
    password: Option<&str>,
) -> Result<bool, String> {
    if user.service_account_client_link.is_some() {
        return Ok(false);
    }
    if crate::providers::custom_storage::map_validates(user, password).await? {
        return Ok(true);
    }
    if crate::ldap::valid_password(realm, user, password).await? == Some(true) {
        return Ok(true);
    }
    let (Some(password), Some(stored)) = (password, user.password()) else {
        return Ok(false);
    };
    Ok(
        crate::credential::StoredPassword::parse(&stored.secret_data, &stored.credential_data)
            .is_some_and(|p| crate::credential::verify(password, &p)),
    )
}

/// An entity of `@Produces(MediaType.APPLICATION_JSON)`.
fn entity(realm: &Realm, body: String) -> Response {
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}
