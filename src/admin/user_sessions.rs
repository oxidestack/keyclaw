//! The `UserResource` sub-resources over a user's sessions, consents and credentials types
//! (`UserResource.java:375-1263`): `impersonation`, `sessions`, `offline-sessions/{clientUuid}`, `consents`,
//! `consents/{client}`, `logout`, `disable-credential-types`, `configured-user-storage-credential-types` and
//! `unmanagedAttributes`.
//!
//! Sessions are the persistent ones (`OFFLINE_USER_SESSION` / `OFFLINE_CLIENT_SESSION`, `src/oidc/session.rs`). The
//! backchannel logout requests `AuthenticationManager.backchannelLogout` sends to clients are not sent from here
//! ; the sessions go as Keycloak removes them.

use serde_json::json;

use super::{commit, event, json_string, relative_path, server_error, string_list};
use crate::admin::auth::AdminAuth;
use crate::admin::events::Operation;
use crate::admin::{FORBIDDEN, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Shape};
use crate::oidc::event::EventBuilder;
use crate::oidc::session::{self, ListedSession};
use crate::oidc::verify;
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::user_profile::{self as up, Profile};
use crate::users::User;

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// The user's sessions of the given flag within their timeouts (`getUserSessionsStream` /
/// `getOfflineUserSessionsStream` skip expired ones).
async fn valid_sessions(
    target: &Realm,
    user: &User,
    offline: bool,
) -> Result<Vec<ListedSession>, String> {
    let now_ms = crate::clock::current_time_millis();
    Ok(session::user_sessions(&target.id, &user.id, offline)
        .await?
        .into_iter()
        .filter(|s| verify::session_alive(target, &s.session, now_ms))
        .collect())
}

/// `ModelToRepresentation.toRepresentation(UserSessionModel)`; `last_access` replaces `lastAccess` (the client
/// session's timestamp for `offline-sessions`).
fn session_json(
    target: &Realm,
    user: &User,
    s: &ListedSession,
    last_access: Option<i64>,
) -> String {
    let clients: Vec<String> = s
        .clients
        .iter()
        .filter_map(|c| {
            target.any_client_by_id(&c.client_id).map(|client| {
                format!(
                    "{}:{}",
                    json_string(&c.client_id),
                    json_string(&client.client_id)
                )
            })
        })
        .collect();
    format!(
        r#"{{"id":{},"username":{},"userId":{}{},"start":{},"lastAccess":{},"rememberMe":{},"clients":{{{}}},"transientUser":{}}}"#,
        json_string(&s.session.id),
        json_string(&user.username),
        json_string(&user.id),
        ip_member(&s.ip_address),
        s.session.started * 1000,
        last_access.unwrap_or(s.session.last_session_refresh) * 1000,
        s.session.remember_me,
        clients.join(","),
        crate::lightweight::is_id(&s.session.user_id),
    )
}

/// The `ipAddress` member of a session representation: absent for a session without a remote address (the
/// pre-authorized code grant's), which Jackson leaves out as a null.
pub(in crate::admin) fn ip_member(ip: &str) -> String {
    if ip.is_empty() {
        String::new()
    } else {
        format!(r#","ipAddress":{}"#, json_string(ip))
    }
}

/// `GET users/{id}/sessions`.
pub(super) async fn sessions(auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    let listed = match valid_sessions(target, user, false).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    let items: Vec<String> = listed
        .iter()
        .map(|s| session_json(target, user, s, None))
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET users/{id}/offline-sessions/{clientUuid}`: the offline sessions holding a client session of that client, with
/// the client session's timestamp as `lastAccess`.
pub(super) async fn offline_sessions(
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    client_uuid: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    if target.client_by_id(client_uuid).is_none() {
        return not_found(target, "Client not found");
    }
    let listed = match valid_sessions(target, user, true).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    let items: Vec<String> = listed
        .iter()
        .filter_map(|s| {
            let c = s.clients.iter().find(|c| c.client_id == client_uuid)?;
            Some(session_json(target, user, s, Some(c.timestamp)))
        })
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// A `USER_CONSENT` row with its granted client scopes.
struct Consent {
    id: String,
    client_internal_id: String,
    created: Option<i64>,
    updated: Option<i64>,
    scope_ids: Vec<String>,
}

/// The consent tables of a user: `JpaUserProvider`'s, or `JpaUserFederatedStorageProvider`'s for a federated user
/// (`f:` id).
fn consent_tables(user: &User) -> (&'static str, &'static str) {
    if crate::providers::custom_storage::storage_id(&user.id).is_some() {
        ("fed_user_consent", "fed_user_consent_cl_scope")
    } else {
        ("user_consent", "user_consent_client_scope")
    }
}

/// A consent row's client: its `client_id`, or the storage client `f:<client_storage_provider>:<external_client_id>`.
fn consent_client(row: &crate::realm::Row) -> String {
    match row.value("client_id").as_str() {
        Some(id) => id.to_owned(),
        None => crate::providers::custom_storage::keycloak_id(
            row.value("client_storage_provider")
                .as_str()
                .unwrap_or_default(),
            row.value("external_client_id").as_str().unwrap_or_default(),
        ),
    }
}

/// The clientId of a consent's or offline session's client: a local client, or a realm's storage client.
pub(in crate::admin) async fn client_id_of(
    target: &Realm,
    internal_id: &str,
) -> Result<Option<String>, String> {
    if let Some(c) = target.client_by_id(internal_id) {
        return Ok(Some(c.client_id.clone()));
    }
    if crate::providers::custom_storage::storage_id(internal_id).is_none() {
        return Ok(None);
    }
    Ok(
        crate::providers::custom_storage::hardcoded_by_id(&target.id, internal_id)
            .await?
            .and_then(|c| c.client_id),
    )
}

async fn consents_of(user: &User) -> Result<Vec<Consent>, String> {
    if crate::lightweight::is_id(&user.id) {
        // A transient user's consents are in its user session's note, a consent's id is its client's.
        return Ok(crate::lightweight::consents(&user.id)
            .await?
            .into_iter()
            .map(|c| Consent {
                id: c.client_id.clone(),
                client_internal_id: c.client_id,
                created: Some(c.created_date),
                updated: Some(c.last_updated_date),
                scope_ids: c.granted_client_scopes_ids,
            })
            .collect());
    }
    let backend = store::backend();
    let (consent_table, scope_table) = consent_tables(user);
    let rows = backend
        .select(consent_table, &[("user_id", json!(user.id))])
        .await?;
    let mut consents = Vec::new();
    for row in rows.iter() {
        let id = row.str("id").to_owned();
        let scope_ids = backend
            .select(scope_table, &[("user_consent_id", json!(id))])
            .await?
            .iter()
            .map(|r| r.str("scope_id").to_owned())
            .collect();
        let num = |name: &str| {
            let v = row.value(name);
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        consents.push(Consent {
            client_internal_id: consent_client(&row),
            created: num("created_date"),
            updated: num("last_updated_date"),
            scope_ids,
            id,
        });
    }
    Ok(consents)
}

/// The `additionalGrants` entry of a client with an offline token.
fn offline_grant(client_internal_id: &str) -> String {
    format!(
        r#"{{"client":{},"key":"Offline Token"}}"#,
        json_string(client_internal_id)
    )
}

/// `GET users/{id}/consents`: the explicit consents (with the offline-token grant of their client when there is
/// one), then the clients that only hold offline tokens. The maps are `HashMap`s upstream; Jackson leaves the null
/// dates out.
pub(super) async fn consents(auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    let offline = match valid_sessions(target, user, true).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    // `findClientsWithOfflineToken`: a set of clients.
    let mut offline_clients: Vec<String> = Vec::new();
    let mut client_ids: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for s in &offline {
        for c in &s.clients {
            if offline_clients.contains(&c.client_id) {
                continue;
            }
            match client_id_of(target, &c.client_id).await {
                Ok(Some(id)) => {
                    client_ids.insert(c.client_id.clone(), id);
                    offline_clients.push(c.client_id.clone());
                }
                Ok(None) => {}
                Err(e) => return server_error(&e),
            }
        }
    }
    let consents = match consents_of(user).await {
        Ok(c) => c,
        Err(e) => return server_error(&e),
    };
    let mut items = Vec::new();
    let mut with_consent: Vec<&str> = Vec::new();
    for consent in &consents {
        let client_id = match client_id_of(target, &consent.client_internal_id).await {
            Ok(Some(id)) => id,
            Ok(None) => continue,
            Err(e) => return server_error(&e),
        };
        with_consent.push(&consent.client_internal_id);
        let scopes: Vec<String> = consent
            .scope_ids
            .iter()
            // `findClientScopeById` then `ModelToRepresentation.toRepresentation(UserConsentModel)`: a client granted
            // as a scope is named by its clientId.
            .filter_map(|id| {
                target
                    .client_scope(id)
                    .map(|s| s.name.clone())
                    .or_else(|| target.client_by_id(id).map(|c| c.client_id.clone()))
            })
            .collect();
        let mut parts = vec![
            format!(r#""clientId":{}"#, json_string(&client_id)),
            format!(r#""grantedClientScopes":{}"#, string_list(&scopes)),
        ];
        if let Some(c) = consent.created {
            parts.push(format!(r#""createdDate":{c}"#));
        }
        if let Some(u) = consent.updated {
            parts.push(format!(r#""lastUpdatedDate":{u}"#));
        }
        let grants = if offline_clients.contains(&consent.client_internal_id) {
            offline_grant(&consent.client_internal_id)
        } else {
            String::new()
        };
        parts.push(format!(r#""additionalGrants":[{grants}]"#));
        items.push(format!("{{{}}}", parts.join(",")));
    }
    for client_internal_id in &offline_clients {
        if with_consent.contains(&client_internal_id.as_str()) {
            continue;
        }
        items.push(format!(
            r#"{{"clientId":{},"grantedClientScopes":[],"additionalGrants":[{}]}}"#,
            json_string(&client_ids[client_internal_id]),
            offline_grant(client_internal_id)
        ));
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `DELETE users/{id}/consents/{client}` (`UserConsentManager.revokeConsentToClient`): the consent goes, the client's
/// offline client sessions go (an offline user session left without client sessions too), and when there was a
/// consent the client's online client sessions are detached (`backchannelLogoutUserFromClient`).
pub(super) async fn revoke_consent(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    client_id: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    let Some(client) = target.client_by_client_id(client_id) else {
        return not_found(target, "Client not found");
    };
    let client_internal_id = client.id.clone();
    let consents = match consents_of(user).await {
        Ok(c) => c,
        Err(e) => return server_error(&e),
    };
    let revoked: Vec<&Consent> = consents
        .iter()
        .filter(|c| c.client_internal_id == client_internal_id)
        .collect();
    // `revokeOfflineToken`.
    let offline = match valid_sessions(target, user, true).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    // Something is revoked, so the event's `resourcePath(getUri())` runs: where the realm's base does not build it
    // throws (500) and the transaction is rolled back, so nothing may be written or detached before that is known.
    let revokes = !revoked.is_empty()
        || offline
            .iter()
            .any(|s| s.clients.iter().any(|c| c.client_id == client_internal_id));
    if revokes && let Err(r) = crate::admin::location::require_context_uri(request, target) {
        return r;
    }
    let mut writes = Vec::new();
    let (consent_table, scope_table) = consent_tables(user);
    if crate::lightweight::is_id(&user.id) {
        if !revoked.is_empty() {
            let kept = crate::lightweight::consents(&user.id).await.map(|all| {
                all.into_iter()
                    .filter(|c| c.client_id != client_internal_id)
                    .collect::<Vec<_>>()
            });
            match kept {
                Ok(kept) => match crate::lightweight::save_consents(&user.id, kept).await {
                    Ok(w) => writes.extend(w),
                    Err(e) => return server_error(&e),
                },
                Err(e) => return server_error(&e),
            }
        }
    } else {
        for consent in &revoked {
            writes.push(Write::Delete {
                table: scope_table,
                key: vec![("user_consent_id", json!(consent.id))],
            });
            writes.push(Write::Delete {
                table: consent_table,
                key: vec![("id", json!(consent.id))],
            });
        }
    }
    if let Err(r) = commit(&writes).await {
        return r;
    }
    let mut revoked_offline = false;
    for s in &offline {
        if s.clients.iter().any(|c| c.client_id == client_internal_id) {
            match session::detach_client_session(&s.session.id, true, &client_internal_id).await {
                Ok(true) => revoked_offline = true,
                Ok(false) => {}
                Err(e) => return server_error(&e),
            }
        }
    }
    if !revoked.is_empty() {
        let online = match valid_sessions(target, user, false).await {
            Ok(l) => l,
            Err(e) => return server_error(&e),
        };
        let mut writes = Vec::new();
        for s in &online {
            if s.clients.iter().any(|c| c.client_id == client_internal_id) {
                writes.extend(session::detach_client_session_writes(
                    &s.session.id,
                    false,
                    &client_internal_id,
                ));
            }
        }
        if let Err(r) = commit(&writes).await {
            return r;
        }
    }
    if revoked.is_empty() && !revoked_offline {
        return not_found(target, "Consent nor offline token not found");
    }
    action_event(request, auth, target).await;
    super::super::no_content_with(request, Some(target), true)
}

/// The `ACTION` admin event on the request path, written when the realm stores admin events.
async fn action_event(request: &Request, auth: &AdminAuth, target: &Realm) {
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER",
        Operation::Action,
        &relative_path(request, target),
    )
    .success(target.column_bool("admin_events_details_enabled"))
        && let Err(e) = store::backend().execute(&[w]).await
    {
        super::super::log_uncaught(&e);
    }
}

/// `POST users/{id}/logout`: the user's not-before becomes now and every online session goes
/// (`backchannelLogout` of each, its clients told first). Offline sessions stay.
pub(super) async fn logout(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    // `backchannelLogout(.., session.getContext().getUri(), ..)` and the event's `resourcePath(getUri())`: a realm
    // `frontendUrl` that does not build is a 500, the not-before rolled back (oracle, item 144).
    if let Err(r) = crate::admin::location::require_context_uri(request, target) {
        return r;
    }
    let now = crate::clock::current_time();
    let mut writes = vec![Write::Update {
        table: "user_entity",
        key: vec![("id", json!(user.id))],
        set: vec![("not_before", json!(now))],
    }];
    // `UserStorageManager.setNotBeforeForUser` of a user a storage provider keeps (`f:` id, an `ldap` user without
    // import, a property or map user): `JpaUserFederatedStorageProvider.setNotBeforeForUser`, the `fedNotBefore`
    // attribute and the index row.
    if user.id.starts_with("f:") {
        writes = match crate::ldap::not_before_writes(&target.id, &user.id, now).await {
            Ok(w) => w,
            Err(e) => return server_error(&e),
        };
    }
    let online = match valid_sessions(target, user, false).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    // `backchannelLogout`'s `createOrJoinLogoutSession` (`session.authenticationSessions()`, enlisting its provider):
    // the first session sets the context's `LOGGING_OUT` authentication session and client; the later ones find it on
    // the context and join it.
    if let Some(first) = online.first() {
        crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthSessions);
        crate::admin::realm_sessions::join_logout_session(auth, &first.session.id);
    }
    for s in &online {
        // `AuthenticationManager.backchannelLogout(.., logoutBroker = true)` of each session, one after the other:
        // the backchannel logout (or admin-URL `k_logout`) requests of its client sessions, then the brokered session
        // at its identity provider.
        match crate::oidc::logout::backchannel_logout_requests(request, target, &s.session, now)
            .await
        {
            Ok(requests) => {
                for r in requests {
                    r.send();
                }
            }
            Err(e) => return server_error(&e),
        }
        crate::oidc::broker::backchannel_logout(request, target, &s.session);
        // The `finally` of `backchannelLogout`: the logout root session, which is the login's root when it still exists.
        crate::oidc::auth_session::remove_root(&s.session.id);
        writes.extend(session::remove_user_session_writes(&s.session.id, false));
    }
    if let Err(r) = commit(&writes).await {
        return r;
    }
    action_event(request, auth, target).await;
    super::super::no_content(request, Some(target))
}

/// `PUT users/{id}/disable-credential-types`: a `List<String>` body. No local credential provider disables a type
/// (`PasswordCredentialProvider.disableCredentialType` is empty, OTP is not an updater), so nothing changes; a null
/// element fails in `supportsCredentialType`.
pub(super) async fn disable_credential_types(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    static STRINGS: Shape = Shape::Str;
    let types = match json::bind_shape(&request.body, Shape::List(&STRINGS), "ArrayList") {
        Ok(t) => Some(t),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    if let Some(json::Json::Array(items)) = &types
        && items.iter().any(|t| matches!(t, json::Json::Null))
    {
        // `supportsCredentialType`'s `credentialType.equals(...)` on the null element.
        return crate::admin::uncaught_null(None, "String.equals(Object)", "credentialType");
    }
    // `BackwardsCompatibilityUserStorage.disableCredentialType`: an OTP type drops the user's OTP credential.
    if let Some(json::Json::Array(items)) = &types
        && let Some(deletes) = crate::providers::custom_storage::backwards_disable(
            user,
            items.iter().filter_map(|t| match t {
                json::Json::String(s) => Some(s.as_str()),
                _ => None,
            }),
        )
        .await
        .map_err(|e| server_error(&e))
        .transpose()
    {
        let deletes = match deletes {
            Ok(d) => d,
            Err(r) => return r,
        };
        if let Err(e) = store::backend().execute(&deletes).await {
            return server_error(&e);
        }
    }
    super::super::no_content(request, Some(target))
}

/// `GET users/{id}/configured-user-storage-credential-types`: the credential types the user's linked storage
/// configures (`isConfiguredThroughUserStorage == CONFIGURED`), in the credential providers' order: `dummy`'s `otp`
/// and `password` for `test-user`, `password` for a user of `user-password-map-arq` or of an enabled
/// `ldap` component; empty for every other user keyclaw serves.
pub(super) fn configured_user_storage_credential_types(
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    use crate::providers::custom_storage::{DUMMY_CREDENTIAL_TYPES, storage_configured};
    let types: Vec<String> = DUMMY_CREDENTIAL_TYPES
        .iter()
        .filter(|t| storage_configured(target, user, t))
        .map(|t| format!("\"{t}\""))
        .collect();
    entity(Some(target), format!("[{}]", types.join(",")))
}

/// `GET users/{id}/unmanagedAttributes`: the user's attributes minus the managed readable ones (entry equality),
/// minus `username` and `email`, keeping those with a non-blank value.
pub(super) async fn unmanaged_attributes(
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    let own = up::user_attributes(user);
    let attrs: Vec<(String, Vec<Option<String>>)> = own
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().cloned().map(Some).collect()))
        .collect();
    let profile = match crate::admin::users::decorated_profile(target, user, attrs).await {
        Ok(profile) => profile,
        Err(e) => return server_error(&e),
    };
    let managed: Vec<(String, Vec<String>)> = profile
        .readable()
        .into_iter()
        .filter(|entry| !profile.unmanaged.contains(entry))
        .collect();
    let items: Vec<String> = up::hash_copy(own)
        .into_iter()
        .filter(|entry| !managed.contains(entry))
        .filter(|(name, _)| name != up::USERNAME && name != up::EMAIL)
        .filter(|(_, values)| values.iter().any(|v| !v.trim().is_empty()))
        .map(|(name, values)| format!("{}:{}", json_string(&name), string_list(&values)))
        .collect();
    entity(Some(target), format!("{{{}}}", items.join(",")))
}

/// `POST users/{id}/impersonation`: a new user session (`authMethod` `impersonate`, the impersonator in its notes, no
/// client session), the identity and session cookies of it, and the `IMPERSONATE` event. Impersonating within the
/// caller's own realm first logs the caller's session out, its clients told (backchannel logout requests).
pub(super) async fn impersonate(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    // `ProfileHelper.requireFeature(IMPERSONATION)` comes before the permission check.
    if !crate::realm::features::enabled("impersonation") {
        use crate::authz::admin_permissions_v1 as v1;
        crate::admin::log_uncaught(crate::admin::FEATURE_NOT_ENABLED_EXCEPTION);
        return error(Some(target), 501, v1::FEATURE_NOT_ENABLED).reason("Not Implemented");
    }
    let p = auth.on(target);
    if !p.can_impersonate_user(user) {
        return error(Some(target), 403, FORBIDDEN);
    }
    if !user.enabled {
        return error_message_in(Some(target), 400, "User is disabled");
    }
    if user.service_account_client_link.is_some() {
        return error_message_in(Some(target), 400, "Service accounts cannot be impersonated");
    }
    // `createLoginCookie` and the redirect read the realm's URI; where it throws nothing is kept.
    let realm_base = match crate::hostname::try_realm_issuer(request, target) {
        Ok(base) => base,
        Err(e) => return server_error(&e.exception()),
    };
    let mut writes = Vec::new();
    let caller_sid = auth.token["sid"].as_str().filter(|s| !s.is_empty());
    let same_realm = auth.realm.id == target.id && caller_sid.is_some();
    if same_realm && let Some(sid) = caller_sid {
        // `getUserSession(authenticatedRealm, sessionState)` then `backchannelLogout`, which returns at once for a
        // null session; an existing one sets the logout authentication session and client on the context.
        match session::load(sid, false, "").await {
            Ok(Some(own)) => {
                // `session.authenticationSessions()`, which enlists its provider's transactions.
                crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthSessions);
                crate::admin::realm_sessions::join_logout_session(auth, &own.id);
                // `backchannelLogout(.., logoutBroker = true)`: the requests to the session's clients, then its broker.
                let now = crate::clock::current_time();
                if let Err(e) =
                    crate::oidc::logout::backchannel_logout_all(request, target, &own, now).await
                {
                    return server_error(&e);
                }
            }
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
        writes.extend(session::remove_user_session_writes(sid, false));
    }
    // `new EventBuilder(realm, session, clientConnection)` (`UserResource.java:410`): the target realm's listeners
    // once more, besides `getRealmAdmin`'s `AdminEventBuilder`.
    crate::tracing_provider::trace_event_builder(&target.name);
    let now = crate::clock::current_time();
    let sid = crate::crypto::secure_id_b64(18);
    let mut notes = crate::json::JMap::new();
    notes.insert(
        // `IMPERSONATOR_ID.toString()`: the enum constant's name (`UserResource.java:417`).
        "IMPERSONATOR_ID".to_owned(),
        crate::json::JValue::str(&auth.user.id),
    );
    notes.insert(
        "IMPERSONATOR_USERNAME".to_owned(),
        crate::json::JValue::str(&auth.user.username),
    );
    session::attach_device(&mut notes, crate::oidc::cookies::device::note(request));
    let new_session = session::NewSession {
        broker_session_id: None,
        broker_user_id: None,
        id: sid.clone(),
        user_id: user.id.clone(),
        realm_id: target.id.clone(),
        started: now,
        ip_address: request.remote_host().unwrap_or_default(),
        auth_method: "impersonate",
        state: None,
        remember_me: false,
        user_notes: notes,
        client_internal_id: String::new(),
        client_notes: crate::json::JMap::new(),
    };
    // The user session row only: an impersonation session has no client session.
    writes.extend(new_session.writes("0").into_iter().take(1));

    // `createLoginCookie`: the identity token (HS512, internal category) and the session cookie.
    let issuer = realm_base.to_string();
    let max_lifespan = target.column_i64("sso_max_lifespan");
    let mut claims = String::new();
    if max_lifespan > 0 {
        claims.push_str(&format!(r#""exp":{},"#, now + max_lifespan));
    }
    let payload = format!(
        r#"{{{claims}"iat":{now},"jti":{},"iss":{},"sub":{},"typ":"Serialized-ID","sid":{},"state_checker":{}}}"#,
        json_string(&crate::crypto::secure_uuid()),
        json_string(&issuer),
        json_string(&user.id),
        json_string(&sid),
        json_string(&crate::crypto::secure_id_b64(32)),
    );
    let Some(identity) = target
        .active_key("SIG", "HS512")
        .and_then(|key| crate::oidc::jose::sign(key, "HS512", "JWT", &payload))
    else {
        return server_error("no active HS512 key to sign the identity cookie");
    };
    if let Err(r) = commit(&writes).await {
        return r;
    }

    let mut event = EventBuilder::new(target, request);
    event
        .event("IMPERSONATE")
        .session(Some(&sid))
        .user(Some(&user.id))
        .detail("impersonator_realm", Some(&auth.realm.name))
        .detail("impersonator", Some(&auth.user.username));
    event.success();
    event.flush().await;

    let session_cookie = crate::crypto::b64url(&crate::crypto::sha256(sid.as_bytes()));
    let redirect = realm_base.join("/account");
    let body = format!(
        r#"{{"redirect":{},"sameRealm":{same_realm}}}"#,
        json_string(&redirect)
    );
    let mut r = entity(Some(target), body);
    // `AuthenticationManager.createLoginCookie` through `DefaultCookieProvider` (`SecureContextResolver`).
    let mut cookies = crate::oidc::cookies::Cookies::new(request, target);
    cookies.set_with(
        "KEYCLOAK_IDENTITY",
        &identity,
        None,
        crate::oidc::cookies::Scope::Federation,
    );
    cookies.set_with(
        "KEYCLOAK_SESSION",
        &session_cookie,
        Some(max_lifespan),
        crate::oidc::cookies::Scope::FederationJs,
    );
    for (i, cookie) in cookies.into_headers().into_iter().enumerate() {
        r.headers.insert(i, ("Set-Cookie", cookie));
    }
    r
}
