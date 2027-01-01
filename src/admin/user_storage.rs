//! `UserStorageProviderResource` (`/admin/realms/{realm}/user-storage`,
//! `model/storage-services/.../resources/admin/UserStorageProviderResource.java`, 26.5.3) for any
//! `UserStorageProvider` component:
//!
//! - `GET {id}/name` (`requireQuery` on users): `{"id", "name"}` of the component, a `HashMap` as Jackson writes it.
//! - `POST {id}/remove-imported-users` (`requireManage`): `JpaUserProvider.removeImportedUsers`, the bulk deletes of
//!   the realm's users linked to the provider and of their role mappings, required actions, identity provider links,
//!   credentials, attributes, group memberships and consents ([`remove_imported_writes`]).
//! - `POST {id}/unlink-users` (`requireManage`): `JpaUserProvider.unlinkUsers`, the link cleared on those users.
//!
//! Both writes go through `UserCacheSession`, which empties the whole `users` cache. Neither method nor `name`
//! emits an admin event. An unknown id answers `NotFoundException("Could not find component")`, a component of
//! another type `NotFoundException("found, but not a UserStorageProvider")`, both after the permission check.
//! - `POST {id}/sync?action=` (`requireManage`): `triggerFullSync` (`UserStoragePrivateUtil.runFullSync`)
//!   or `triggerChangedUsersSync` (`runPeriodicSync`) through [`crate::user_storage_sync`], answering the
//!   `SynchronizationResult` and recording an `ACTION` admin event whose representation is `{"action", "result"}`; a
//!   missing or empty action is `BadRequestException("Missing action")`, any other `"Unknown action: <action>"`.
//!
//! - `POST {parentId}/mappers/{id}/sync?direction=` (`syncMapperData`, `requireManage`): the LDAP
//!   mapper's `syncDataFromFederationProviderToKeycloak` (`fedToKeycloak`) or `syncDataFromKeycloakToFederationProvider`
//!   (`keycloakToFed`) through [`crate::ldap::mappers`], answering its `SynchronizationResult` and recording an
//!   `ACTION` admin event (`{"action", "result"}`); a failure is `400` `{"errorMessage": getErrorCode}` (`ErrorResponse.error`),
//!   any other direction `BadRequestException("Unknown direction: <direction>")`; an unknown parent or mapper is
//!   `NotFoundException("Parent model not found")` / `("Mapper model not found")`.

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::commit;
use super::users::server_error;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, no_content_with};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Component;
use crate::store::Write;

const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";

/// `user-storage/<rest>` below a realm.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<&str> = rest.split('/').collect();
    let method = request.method.as_str();
    match (segments.as_slice(), method) {
        ([id, "name"], "GET" | "HEAD") if !id.is_empty() => {
            name(request, auth, target, &percent_decode(id))
        }
        ([id, "sync"], "POST") if !id.is_empty() => {
            sync(request, auth, target, &percent_decode(id)).await
        }
        ([id, action @ ("remove-imported-users" | "unlink-users")], "POST") if !id.is_empty() => {
            let remove = *action == "remove-imported-users";
            change(request, auth, target, &percent_decode(id), remove).await
        }
        (
            [
                id,
                "name" | "remove-imported-users" | "unlink-users" | "sync",
            ],
            m,
        ) if !id.is_empty() => mismatch(target, m),
        ([parent, "mappers", id, "sync"], "POST") if !parent.is_empty() && !id.is_empty() => {
            mapper_sync(
                request,
                auth,
                target,
                &percent_decode(parent),
                &percent_decode(id),
            )
            .await
        }
        ([parent, "mappers", id, "sync"], m) if !parent.is_empty() && !id.is_empty() => {
            mismatch(target, m)
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// A served path under another method: `GET` / `HEAD` / `POST` answer 404, any other method 405 (measured on
/// 26.5.3: `POST {id}/name` and `GET {id}/remove-imported-users` 404, `DELETE {id}/name` and `PUT
/// {id}/remove-imported-users` 405). `POST {parentId}/mappers/{id}/sync` lands here too: not served yet.
fn mismatch(target: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "HEAD" | "POST") {
        error(Some(target), 404, NOT_FOUND)
    } else {
        error(Some(target), 405, METHOD_NOT_ALLOWED)
    }
}

/// The realm's component `id` if it is a user storage provider, or the method's 404.
fn storage_provider<'a>(target: &'a Realm, id: &str) -> Result<&'a Component, Response> {
    let Some(c) = target.components.iter().find(|c| c.id == id) else {
        return Err(error(
            Some(target),
            404,
            r#"{"error":"Could not find component"}"#,
        ));
    };
    if c.provider_type.as_deref() != Some(USER_STORAGE) {
        return Err(error(
            Some(target),
            404,
            r#"{"error":"found, but not a UserStorageProvider"}"#,
        ));
    }
    Ok(c)
}

/// `getSimpleName`.
fn name(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_query_users()) {
        return r;
    }
    let c = match storage_provider(target, id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    // `HashMap<String, String>` with the keys "name" and "id": Jackson writes them in bucket order, "name" first.
    let name = c
        .name
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_string);
    let mut r = entity(
        Some(target),
        format!(r#"{{"name":{name},"id":{}}}"#, json_string(&c.id)),
    );
    if request.method == "HEAD" {
        // The entity is not written, so neither its length nor a chunked encoding is announced.
        r.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("content-length")
                && !n.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    r
}

/// `syncUsers(id, action)`.
async fn sync(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    use crate::user_storage_sync as sync;
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_users()) {
        return r;
    }
    let c = match storage_provider(target, id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let model = match sync::load(&target.id, &c.id).await {
        Ok(Some(m)) => m,
        Ok(None) => return error(Some(target), 404, r#"{"error":"Could not find component"}"#),
        Err(e) => return server_error(&e),
    };
    let action = super::realms::query_param(request, "action").unwrap_or_default();
    let result = match action.as_str() {
        "triggerFullSync" => sync::run_full_sync(&model).await,
        "triggerChangedUsersSync" => sync::run_periodic_sync(&model).await,
        "" => return error(Some(target), 400, r#"{"error":"Missing action"}"#),
        other => {
            return error(
                Some(target),
                400,
                format!(
                    r#"{{"error":{}}}"#,
                    json_string(&format!("Unknown action: {other}"))
                ),
            );
        }
    };
    let body = result_json(&result);
    // `HashMap<String, Object>` with "action" and "result": Jackson writes "result" first (bucket order).
    let rep = format!(r#"{{"result":{body},"action":{}}}"#, json_string(&action));
    let path = super::clients::relative_path(request, target);
    let ev = super::clients::event(
        request,
        auth,
        target,
        "REALM",
        super::events::Operation::Action,
        &path,
    )
    .representation(rep);
    // The sync wrote `lastSync_<MODE>` on the component: the request's realm model is stale.
    let target = crate::realm::realm_by_id(&target.id);
    let Some(target) = target.as_deref() else {
        return server_error("realm removed during sync");
    };
    if let Err(r) = commit(target, Vec::new(), Some(&ev)).await {
        return r;
    }
    entity(Some(target), body)
}

/// `syncMapperData(parentId, id, direction)`.
async fn mapper_sync(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    parent: &str,
    id: &str,
) -> Response {
    use crate::ldap::mappers;
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_users()) {
        return r;
    }
    let Some(parent_model) = target.components.iter().find(|c| c.id == parent) else {
        return error(Some(target), 404, r#"{"error":"Parent model not found"}"#);
    };
    let Some(mapper) = target.components.iter().find(|c| c.id == id) else {
        return error(Some(target), 404, r#"{"error":"Mapper model not found"}"#);
    };
    // `session.getProvider(UserStorageProvider.class, parent)` cast to `LDAPStorageProvider`, and the mapper's
    // provider: anything else fails with a `ClassCastException` / `NullPointerException`.
    let Some(ldap) = crate::ldap::provider_any(target, &parent_model.id) else {
        return server_error("component is not an LDAP storage provider");
    };
    if mapper.provider_type.as_deref()
        != Some("org.keycloak.storage.ldap.mappers.LDAPStorageMapper")
    {
        return server_error("component is not an LDAP storage mapper");
    }
    // An empty `direction` reads as Java `null` (the oracle answers "Unknown direction: null").
    let direction = super::realms::query_param(request, "direction").filter(|d| !d.is_empty());
    // `ServicesLogger.syncingDataForMapper`, before the direction is checked.
    crate::logging::info(
        "org.keycloak.services",
        "executor-thread-1",
        &format!(
            "KC-SERVICES0087: Syncing data for mapper '{}' of type '{}'. Direction: {}",
            mapper.name.as_deref().unwrap_or("null"),
            mapper.provider_id.as_deref().unwrap_or("null"),
            direction.as_deref().unwrap_or("null")
        ),
    );
    let run = match direction.as_deref() {
        Some("fedToKeycloak") => mappers::sync_from_federation(&ldap, mapper).await,
        Some("keycloakToFed") => mappers::sync_to_federation(&ldap, mapper).await,
        other => {
            let shown = other.unwrap_or("null");
            return error(
                Some(target),
                400,
                format!(
                    r#"{{"error":{}}}"#,
                    json_string(&format!("Unknown direction: {shown}"))
                ),
            );
        }
    };
    let done = match run {
        Ok(d) => d,
        Err(e) => {
            return error(
                Some(target),
                400,
                format!(r#"{{"errorMessage":{}}}"#, json_string(e.code)),
            );
        }
    };
    let body = result_json_with(&done.result, &done.status);
    let direction = direction.unwrap_or_default();
    let rep = format!(
        r#"{{"result":{body},"action":{}}}"#,
        json_string(&direction)
    );
    let path = super::clients::relative_path(request, target);
    let ev = super::clients::event(
        request,
        auth,
        target,
        "REALM",
        super::events::Operation::Action,
        &path,
    )
    .representation(rep);
    let target = crate::realm::realm_by_id(&target.id);
    let Some(target) = target.as_deref() else {
        return server_error("realm removed during sync");
    };
    if let Err(r) = commit(target, Vec::new(), Some(&ev)).await {
        return r;
    }
    entity(Some(target), body)
}

/// `SynchronizationResult` as Jackson writes it.
fn result_json(r: &crate::user_storage_sync::SyncResult) -> String {
    result_json_with(r, &r.status())
}

fn result_json_with(r: &crate::user_storage_sync::SyncResult, status: &str) -> String {
    format!(
        r#"{{"ignored":{},"added":{},"updated":{},"removed":{},"failed":{},"status":{}}}"#,
        r.ignored,
        r.added,
        r.updated,
        r.removed,
        r.failed,
        json_string(status)
    )
}

/// `removeImportedUsers` (`remove`) or `unlinkUsers`.
async fn change(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    id: &str,
    remove: bool,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_users()) {
        return r;
    }
    let c = match storage_provider(target, id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let writes = if remove {
        match remove_imported_writes(target, &c.id).await {
            Ok(w) => w,
            Err(e) => return server_error(&e),
        }
    } else {
        vec![Write::Update {
            table: "user_entity",
            key: vec![
                ("realm_id", json!(target.id)),
                ("federation_link", json!(c.id)),
            ],
            set: vec![("federation_link", Value::Null)],
        }]
    };
    if let Err(r) = commit(target, writes, None).await {
        return r;
    }
    // `UserCacheSession.removeImportedUsers` / `unlinkUsers`: `clear()`.
    super::cache_residency::clear_users();
    no_content_with(request, Some(target), true)
}

/// `JpaUserProvider.removeImportedUsers(realm, provider)`: the realm's users linked to `provider` and their role
/// mappings, required actions, identity provider links, credentials, attributes, group memberships and consents, as
/// bulk deletes (no `UserRemovedEvent`, so sessions and the rest stay).
pub(super) async fn remove_imported_writes(
    target: &Realm,
    provider: &str,
) -> Result<Vec<Write>, String> {
    let backend = crate::store::backend();
    let users: Vec<String> = backend
        .select(
            "user_entity",
            &[
                ("realm_id", json!(target.id)),
                ("federation_link", json!(provider)),
            ],
        )
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let mut consents = Vec::new();
    for user in &users {
        let rows = backend
            .select("user_consent", &[("user_id", json!(user))])
            .await?;
        consents.extend(rows.iter().map(|r| r.str("id").to_owned()));
    }
    let by_user = |table: &'static str| Write::DeleteIn {
        table,
        column: "user_id",
        values: users.clone(),
    };
    Ok(vec![
        by_user("user_role_mapping"),
        by_user("user_required_action"),
        by_user("federated_identity"),
        by_user("credential"),
        by_user("user_attribute"),
        by_user("user_group_membership"),
        Write::DeleteIn {
            table: "user_consent_client_scope",
            column: "user_consent_id",
            values: consents,
        },
        by_user("user_consent"),
        Write::DeleteIn {
            table: "user_entity",
            column: "id",
            values: users.clone(),
        },
    ])
}
