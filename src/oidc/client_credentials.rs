//! `grant_type=client_credentials` (`ClientCredentialsGrantType.process`): the service account of a confidential
//! client, a `TRANSIENT` user session unless the client asks for refresh tokens
//! (`client_credentials.use_refresh_token`), and the user session notes the `service_account` scope's mappers read.

use super::event::{EventBuilder, details};
use super::password::{self, Grant};
use super::{Answer, CorsMode, Params};
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::client_policies;
use crate::realm::model::Client;
use crate::users;

use crate::json::{JMap, JValue};

pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match process(request, realm, client, params, event).await {
        Ok(answer) => answer,
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.services.error.KeycloakErrorHandler",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!("Uncaught server error: {e}"),
            });
            Answer::error(
                500,
                "unknown_error",
                "For more on this error consult the server log.",
                CorsMode::None,
            )
        }
    }
}

async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    let mut unauthorized = |description: &str| {
        event.detail(details::REASON, Some(description));
        event.error("invalid_client");
        Ok(Answer::error(401, "unauthorized_client", description, cors))
    };
    if client.bearer_only {
        return unauthorized("Bearer-only client not allowed to retrieve service account");
    }
    if client.public_client {
        return unauthorized("Public client not allowed to retrieve service account");
    }
    if !client.service_accounts_enabled {
        return unauthorized("Client not enabled to retrieve service account");
    }
    let Some(user) = users::service_account(&realm.id, &client.id).await? else {
        let description = "The associated service account for the client does not exist";
        event.detail(details::REASON, Some(description));
        event.error("user_not_found");
        return Ok(Answer::error(401, "invalid_request", description, cors));
    };
    event
        .detail(details::USERNAME, Some(&user.username))
        .user(Some(&user.id));
    if !user.enabled {
        let description = format!("User '{}' disabled", user.username);
        event.detail(details::REASON, Some(&description));
        event.error("user_disabled");
        return Ok(Answer::error(401, "invalid_request", &description, cors));
    }
    let scope = params.first("scope");
    // `getRequestedScopes`: the dynamic-scope parser runs before the validation and may throw (a 500).
    if let Some(m) = super::tokens::scope_regexp_failure(realm, client, scope) {
        return Err(format!("java.util.regex.PatternSyntaxException: {m}"));
    }
    if !super::organization::is_valid_scope(realm, client, scope).await? {
        let description = format!("Invalid scopes: {}", scope.unwrap_or_default());
        event.detail(details::REASON, Some(&description));
        event.error("invalid_request");
        return Ok(Answer::error(400, "invalid_scope", &description, cors));
    }

    // `createAuthenticationSession(realm, false)` and its one tab (`ClientCredentialsGrantType.java:99-100`): the root
    // id becomes the user session's (`createUserSession(authSession.getParentSession().getId(), ...)`), and the
    // session is single-request scoped, so it is removed however the request ends (upstream through
    // `attachAuthenticationSession` on success). Nothing reads the tab's protocol and `iss`/`scope` notes here.
    let mut root = super::auth_session::create_root(realm);
    let tab = super::auth_session::create_tab(&mut root, &client.id, &client.client_id);
    let answer = issue(
        request, realm, client, params, event, &user, scope, &root.id,
    )
    .await;
    super::auth_session::remove_tab(&root.id, &tab.tab_id);
    answer
}

/// The rest of [`process`] once the authentication session exists: the client policies, the user session
/// `session_id` and the tokens.
#[allow(clippy::too_many_arguments)]
async fn issue<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    user: &users::User,
    scope: Option<&str>,
    session_id: &str,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    // `triggerOnEvent(new ServiceAccountTokenRequestContext(formParams, clientSession))`, once the (transient or
    // persistent) user session exists: a refusal names it on the event, and is always a 400.
    let facts = client_policies::ClientFacts::of(realm, client);
    let mut trigger =
        client_policies::Trigger::new(client_policies::Event::ServiceAccountTokenRequest);
    trigger.client = Some(&facts);
    trigger.scope_param = scope;
    trigger.client_assertion = params.first("client_assertion");
    let lightweight = match client_policies::run(realm, &mut trigger) {
        Ok(outcome) => outcome.lightweight,
        Err(client_policies::Refusal::Runtime(m)) => return Err(m),
        Err(client_policies::Refusal::Policy { error, detail }) => {
            event.session(Some(session_id));
            return Ok(password::client_policy_error(event, &error, &detail, cors));
        }
    };

    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(users::group_role_ids_with_parents(g).await?);
    }
    // `clientConnection.getRemoteHost()`: the forwarded text, else the peer's address.
    let host = request.remote_host().unwrap_or_default();
    let client_id = client.client_id.clone();
    let device = crate::oidc::cookies::device::note(request);
    let use_refresh = client.attribute("client_credentials.use_refresh_token") == Some("true");
    let grant = Grant {
        user,
        role_ids: &role_ids,
        scope,
        shortcut: "cc",
        use_refresh,
        transient: !use_refresh,
        transient_sid: false,
        auth_method: "client_auth",
        state: None,
        user_notes: Box::new(move |_| {
            let mut notes = JMap::new();
            for (name, value) in [
                ("clientId", &client_id),
                ("client_id", &client_id),
                ("clientHost", &host),
                ("clientAddress", &host),
            ] {
                notes.insert(name.to_owned(), JValue::str(value.clone()));
            }
            super::session::attach_device(&mut notes, device);
            notes
        }),
        // The grant always marks the client session for removal of an online session made for offline access.
        client_notes: vec![("first.offline.access".to_owned(), "true".to_owned())],
        access_exp_limit: None,
        restricted_scopes: None,
        lightweight,
        response_event: Some(client_policies::Event::ServiceAccountTokenResponse),
        authorization_details: None,
        untracked: false,
    };
    password::issue(request, realm, client, grant, event, session_id).await
}
