//! `RealmsAdminResource` (list, import) and the realm's own operations of `RealmAdminResource` (get, update, delete).

use super::auth::AdminAuth;
use super::events::{AdminEventBuilder, Operation};
use super::realm_input;
use super::{FORBIDDEN, entity, error, error_message, warn};
use crate::http1::{Request, Response};
use crate::realm::{self, Realm, rep};

/// A query parameter's first value, decoded.
pub fn query_param(request: &Request, name: &str) -> Option<String> {
    let query = request.target.split_once('?')?.1;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::realm::http::percent_decode(k) == name)
                .then(|| crate::realm::http::percent_decode(&v.replace('+', " ")))
        })
}

/// `GET /admin/realms`: every realm the caller may see, full or brief, `{"realm":name}` for realms it only
/// administers in part; 403 when none.
pub fn list(request: &Request, auth: &AdminAuth) -> Response {
    // `@DefaultValue("false") boolean`: `Boolean.valueOf`.
    let brief =
        query_param(request, "briefRepresentation").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let items: Vec<String> = realm::realms()
        .iter()
        .filter_map(|r| {
            if auth.can_view_realm(r) {
                Some(if brief { rep::brief(r) } else { rep::full(r) })
            } else if auth.is_admin_of(r) {
                Some(rep::name_only(r))
            } else {
                None
            }
        })
        .collect();
    if items.is_empty() {
        return error(None, 403, FORBIDDEN);
    }
    entity(None, format!("[{}]", items.join(",")))
}

/// `GET /admin/realms/{realm}`.
pub fn get(auth: &AdminAuth, target: &Realm) -> Response {
    if auth.can_view_realm(target) {
        return entity(Some(target), rep::full(target));
    }
    if !auth.is_admin() {
        return error(Some(target), 403, FORBIDDEN);
    }
    entity(
        Some(target),
        rep::name_list(target, auth.can_view_users(target)),
    )
}

/// `{"error":...}`: a `BadRequestException` through `KeycloakErrorHandler`.
fn bad_request(message: &str) -> Response {
    error(
        None,
        400,
        format!(r#"{{"error":{}}}"#, crate::json::json_string(message)),
    )
}

/// What a `{{...}}` reference of the new-realm template names in the realms the server holds.
fn resolve(reference: &str) -> Option<String> {
    let inner = reference.strip_prefix("{{")?.strip_suffix("}}")?;
    let mut parts = inner.splitn(3, ':');
    match (parts.next()?, parts.next()?, parts.next()) {
        ("realm", name, None) => realm::realm(name).map(|r| r.id.clone()),
        ("realm-role", name, Some(role)) => realm::realm(name)?
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == role)
            .map(|r| r.id.clone()),
        _ => None,
    }
}

/// `POST /admin/realms`: `RealmsAdminResource.importRealm` -> `RealmManager.importRealm`.
pub async fn create(request: &Request, auth: &AdminAuth) -> Response {
    if !auth.can_create_realm() {
        return error(None, 403, FORBIDDEN);
    }
    let (name, staging) = match stage_with_stored(&request.body).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Built only where it is kept: stored, or logged by `jboss-logging` with the realm's details on.
    let representation = if auth.realm.column_bool("admin_events_enabled")
        || auth.realm.column_bool("admin_events_details_enabled")
    {
        Realm::from_tables(&staging.tables, &name).map(|r| rep::full(&r))
    } else {
        None
    };
    let (tables, inserts) = staging.finish();
    let grants = if auth.has_realm_role("admin") {
        Vec::new()
    } else {
        creator_grants(&tables, &auth.user.id)
    };
    // The create event goes to the caller's realm, with the new realm's representation.
    let mut writes = inserts;
    writes.extend(grants);
    let mut event = AdminEventBuilder::new(&auth.realm, auth, request)
        .resource("REALM")
        .operation(Operation::Create)
        .resource_path(&[&name]);
    if let Some(representation) = representation {
        event = event.representation(representation);
    }
    // Sent whether or not it is stored: the listeners (`jboss-logging`) get it either way.
    if let Some(w) = event.success(auth.realm.column_bool("admin_events_details_enabled")) {
        writes.push(w);
    }
    let backend = crate::store::backend();
    if let Err(e) = backend.insert_tables(&tables, &writes).await {
        warn(&e);
        // A unique constraint the in-process checks did not see (a concurrent create).
        if super::unique_violation(&e) {
            return error_message(409, "Duplicate resource error");
        }
        return error(None, 500, super::SERVER_ERROR);
    }
    // The new realm, and master's `<name>-realm` client.
    let created: Vec<String> = tables
        .rows("realm")
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let created: Vec<&str> = created.iter().map(String::as_str).collect();
    if let Err(e) = realm::reload_realms_and_master(&created).await {
        warn(&e);
    }
    // `RealmManager.importRealm`: `StoreSyncEvent` once the realm is committed.
    for id in &created {
        crate::user_storage_sync::fire_realm(id, false).await;
    }
    let location = format!(
        "{}/admin/realms/{}",
        crate::realm::http::base_url(request),
        crate::realm::http::path_segment(&name)
    );
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// [`stage`] with what the store holds for the body's federated users (`realm::import::fed_users::Stored`).
async fn stage_with_stored(body: &[u8]) -> Result<(String, realm::rows::Staging), Response> {
    let rep: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let stored = match realm::import::fed_users::load_stored(&rep).await {
        Ok(s) => s,
        Err(e) => {
            warn(&e);
            return Err(error(None, 500, super::SERVER_ERROR));
        }
    };
    realm::import::fed_users::with_stored(stored, || stage(body))
}

/// `RealmManager.importRealm`'s rows for a `RealmRepresentation` body, staged over a new realm (nothing written): the
/// parsed input, the realm's id and name, and the staging; an answer when the body is refused.
fn stage(body: &[u8]) -> Result<(String, realm::rows::Staging), Response> {
    // `JsonSerialization.readValue` of a JSON `null` is a null representation: `rep.getRealm()`.
    if serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| v.is_null()) {
        return Err(super::uncaught_null(
            None,
            "org.keycloak.representations.idm.RealmRepresentation.getRealm()",
            "rep",
        ));
    }
    let Some(input) = realm_input::parse(body) else {
        return Err(error_message(400, "unable to read contents from stream"));
    };
    let id = match input.id() {
        Some(id) => {
            if let Some(m) = realm_input::reserved_char(&id) {
                return Err(bad_request(&m));
            }
            id
        }
        None => crate::crypto::uuid_v4(),
    };
    let name = input.realm().unwrap_or_default();
    if name.trim().is_empty() {
        return Err(error_message(400, "Realm name cannot be empty"));
    }
    if realm::realm(&name).is_some() {
        // `RealmManager.importRealm`'s `ModelDuplicateException`, caught as `Conflict detected`.
        return Err(import_failure(realm::import::Failure::Conflict(Some(
            format!("Realm {name} already exists"),
        ))));
    }
    if let Some(m) = realm_input::reserved_char(&name) {
        return Err(bad_request(&m));
    }
    if let Some(realm_input::Unsupported(property)) = input.unsupported() {
        warn(&format!(
            "keyclaw: importing the realm property '{property}' is not supported yet"
        ));
        return Err(error(None, 500, super::SERVER_ERROR));
    }
    // `RealmManager.importRealm` treats the admin realm apart (`createMasterAdminManagement` inside it, no
    // `realm-management`); only an import with no master yet gets here with that name (`kc.sh import`,
    // `--import-realm`).
    let template = if name == realm::seed::ADMIN_REALM {
        realm::template::new_admin_realm(&id)
    } else {
        realm::template::new_realm(&name, &id, &resolve)
    };
    let mut tables = match template {
        Ok(t) => t,
        Err(e) => {
            warn(&e);
            return Err(error(None, 500, super::SERVER_ERROR));
        }
    };
    // `createDefaultClientScopes` when the representation has no `clientScopes`, before the representation's import.
    if input
        .0
        .get("clientScopes")
        .is_none_or(serde_json::Value::is_null)
    {
        realm::seed::log_default_client_scopes_created(&tables, &name);
    }
    // The template's key providers: `DefaultKeyProviders.createProviders`, if they survive the import.
    let default_keys: Vec<(String, String)> = tables
        .rows("component")
        .iter()
        .filter(|c| c.str("provider_type") == realm::keys::KEY_PROVIDER)
        .map(|c| (c.str("id").to_owned(), c.str("provider_id").to_owned()))
        .collect();
    match input.apply(&mut tables, &id) {
        Ok(()) => {}
        Err(realm_input::ImportError::Model(m)) => return Err(error_message(400, &m)),
        Err(
            realm_input::ImportError::Server(m)
            | realm_input::ImportError::Unsupported(realm_input::Unsupported(m)),
        ) => {
            warn(&m);
            return Err(error(None, 500, super::SERVER_ERROR));
        }
    }
    if let Some(r) = locales_and_policy(&input, &mut tables) {
        return Err(r);
    }
    // The sub-collections, onto the new realm's rows.
    let mut staging = realm::rows::Staging::new(tables);
    existing_master_admin_client(&mut staging, &id, &name);
    if let Err(f) = realm::import::import(&mut staging, &id, &input.0) {
        return Err(import_failure(f));
    }
    let created: Vec<&str> = default_keys
        .iter()
        .filter(|(c, _)| staging.find("component", &[("id", c)]).is_some())
        .map(|(_, p)| p.as_str())
        .collect();
    realm::seed::log_default_key_providers(&name, &created);
    if realm::realm_by_id(&id).is_some() {
        return Err(error_message(409, "Duplicate resource error"));
    }
    Ok((name, staging))
}

/// `setupMasterAdminManagement` when the admin realm already has the realm's management client (`<name>-realm`, kept
/// by an imported master realm that was exported with this realm): the realm's master admin client is that one, and
/// the template's own is not created.
fn existing_master_admin_client(staging: &mut realm::rows::Staging, id: &str, name: &str) {
    if name == realm::seed::ADMIN_REALM {
        return;
    }
    let Some(master) = realm::realm(realm::seed::ADMIN_REALM) else {
        return;
    };
    let client_id = format!("{name}-realm");
    let Some(existing) = master.clients.iter().find(|c| c.client_id == client_id) else {
        return;
    };
    realm::import::remove_template_client(staging, &master.id, &client_id);
    if let Some(i) = staging.position("realm", |r| r.str("id") == id) {
        staging.set(
            "realm",
            i,
            "master_admin_client",
            serde_json::json!(existing.id),
        );
    }
}

/// `ImportUtils.importRealm` / `RealmManager.importRealm` without an admin request (a run-on-server lambda): the realm
/// written and the read model reloaded, with no admin event and no creator grants. `Err` carries the answer the admin
/// endpoint would give for a refused body, or a server failure.
pub(crate) async fn import(body: &[u8]) -> Result<String, Response> {
    let (name, staging) = crate::stack::debug_boxed(|| stage_with_stored(body)).await?;
    let (tables, inserts) = staging.finish();
    if let Err(e) = crate::store::backend()
        .insert_tables(&tables, &inserts)
        .await
    {
        warn(&e);
        return Err(error(None, 500, super::SERVER_ERROR));
    }
    if let Err(e) = realm::reload().await {
        warn(&e);
    }
    // `RealmManager.importRealm`: `StoreSyncEvent` once the realm is committed.
    for r in tables.rows("realm").iter() {
        crate::user_storage_sync::fire_realm(r.str("id"), false).await;
    }
    Ok(name)
}

/// `ReservedCharValidator.validateLocales` and the password policy (`PasswordPolicy.parse`), which the import applies
/// before its sub-collections; an answer when either refuses.
fn locales_and_policy(
    input: &realm_input::RealmInput,
    tables: &mut crate::realm::Tables,
) -> Option<Response> {
    let get = |k: &str| input.0.get(k).filter(|v| !v.is_null());
    if let Some(serde_json::Value::Array(locales)) = get("supportedLocales") {
        for l in locales.iter().filter_map(|l| l.as_str()) {
            if let Some(m) = realm_input::reserved_char(l) {
                return Some(bad_request(&m));
            }
        }
    }
    // `SMTPUtil.checkSMTPConfiguration(session, rep.getSmtpServer())`.
    if let Some(serde_json::Value::Object(smtp)) = get("smtpServer") {
        let config = crate::email::SmtpConfig(
            smtp.iter()
                .map(|(k, v)| {
                    let v = match v {
                        serde_json::Value::String(s) => Some(s.clone()),
                        serde_json::Value::Null => None,
                        other => Some(other.to_string()),
                    };
                    (k.clone(), v)
                })
                .collect(),
        );
        if let Err(e) = crate::email::validate(&config) {
            return Some(bad_request(e.message()));
        }
    }
    if let Some(policy) = get("passwordPolicy").and_then(|v| realm::import::text(Some(v))) {
        use super::realm_update::Failure as F;
        let stored = match super::realm_update::password_policy(&policy) {
            Ok(p) => p,
            Err(F::BadRequest(m)) => return Some(error_message(400, &m)),
            // The policy's exception escapes `importRealm` to `KeycloakErrorHandler` (oracle).
            Err(F::Failed(m)) => return Some(super::uncaught(&m)),
            Err(F::Unsupported(m)) => {
                warn(&m);
                return Some(error(None, 500, super::SERVER_ERROR));
            }
            Err(F::Conflict) => return Some(error(None, 500, super::SERVER_ERROR)),
        };
        if let Some(t) = tables.table_mut("realm") {
            let i = t.column("password_policy");
            for row in &mut t.rows {
                row[i] = stored
                    .clone()
                    .map_or(serde_json::Value::Null, serde_json::Value::String);
            }
        }
    }
    None
}

/// `RealmsAdminResource.importRealm`'s answers for a failed import.
/// `RealmsAdminResource`'s logger.
const REALMS_ADMIN_RESOURCE: &str = "org.keycloak.services.resources.admin.RealmsAdminResource";

fn import_failure(f: realm::import::Failure) -> Response {
    use realm::import::Failure as F;
    match f {
        F::BadRequest(m) => error_message(400, &m),
        F::Conflict(m) => {
            // `logger.error("Conflict detected", mde)`: the exception follows the message.
            let exception = match &m {
                Some(m) => format!("org.keycloak.models.ModelDuplicateException: {m}"),
                None => "org.keycloak.models.ModelDuplicateException".to_owned(),
            };
            super::log_error_in(
                REALMS_ADMIN_RESOURCE,
                &format!("Conflict detected: {exception}"),
            );
            match m {
                Some(m) => error_message(409, &m),
                None => error(None, 409, "{}"),
            }
        }
        F::PasswordPolicy { user, key } => {
            // `logger.error("Password policy not met for user " + e.getUsername(), e)`.
            super::log_error_in(
                REALMS_ADMIN_RESOURCE,
                &super::with_exception(
                    &format!("Password policy not met for user {user}"),
                    &realm::import::policy_not_met_exception(&key),
                ),
            );
            error_message(400, "Password policy not met. See logs for details")
        }
        // Nothing in `importRealm` catches it: `KeycloakErrorHandler`'s `Uncaught server error: <exception>` and 500.
        // Outside a request (`--import-realm`, `kc.sh import`) the exception goes to the command line's handler instead.
        F::Server(m) => {
            if realm::import::capture_failure(&import_exception(m.clone())) {
                error(None, 500, super::SERVER_ERROR)
            } else {
                super::uncaught(&import_exception(m))
            }
        }
        // `ModelValidationException`: `importRealm` answers it as `ErrorResponse.error(message, BAD_REQUEST)`, no record
        // (oracle; a partial import answers the bare `{"error":"unknown_error"}` instead).
        F::Validation(m) => error_message(400, &m),
    }
}

/// The exception a realm import's [`realm::import::Failure::Server`] message stands for, as the log prints it:
/// `RepresentationToModel` throws a bare `RuntimeException`, except `IllegalArgumentException` for an unknown identity
/// provider id (`IdentityProviderStorageProvider.create`; oracle). A text that already names a Java class is
/// kept.
pub(super) fn import_exception(m: String) -> String {
    if super::java_message(&m).is_some() {
        m
    } else if m.starts_with("Invalid identity provider id [") {
        format!("java.lang.IllegalArgumentException: {m}")
    } else {
        format!("java.lang.RuntimeException: {m}")
    }
}

/// `grantPermissionsToRealmCreator`: a creator without master's `admin` role gets every admin role of the new realm's
/// master admin client.
fn creator_grants(tables: &crate::realm::Tables, user_id: &str) -> Vec<crate::store::Write> {
    let Some(client) = tables
        .rows("realm")
        .first()
        .and_then(|r| r.opt("master_admin_client").map(str::to_owned))
    else {
        return Vec::new();
    };
    let roles = tables.rows("keycloak_role");
    super::auth::ALL_REALM_ROLES
        .iter()
        .filter_map(|name| {
            roles
                .iter()
                .find(|r| r.opt("client") == Some(client.as_str()) && r.str("name") == *name)
                .map(|r| crate::store::Write::Insert {
                    table: "user_role_mapping",
                    values: vec![
                        ("role_id", serde_json::Value::String(r.str("id").to_owned())),
                        ("user_id", serde_json::Value::String(user_id.to_owned())),
                    ],
                })
        })
        .collect()
}

/// `DELETE /admin/realms/{realm}`: `RealmAdminResource.deleteRealm`. The event goes to the caller's realm.
pub async fn delete(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_manage_realm()) {
        return r;
    }
    if target.name == realm::seed::ADMIN_REALM {
        return super::error_message_in(Some(target), 400, "Can't remove master realm");
    }
    let backend = crate::store::backend();
    // `RealmManager.removeRealm`'s `StoreSyncEvent` reads the removed realm's providers; read them while they exist.
    let providers = match crate::user_storage_sync::user_storage_providers(&target.id).await {
        Ok(p) => p,
        Err(e) => {
            warn(&e);
            return error(None, 500, super::SERVER_ERROR);
        }
    };
    // `UserStorageManager.preRemove(realm)`: each enabled `user-password-map-arq` component counts it.
    crate::users::pre_remove(&target.id, crate::users::Removal::Realm);
    let mut writes = match super::realm_removal::writes(backend, target).await {
        Ok(w) => w,
        Err(e) => {
            warn(&e);
            return error(None, 500, super::SERVER_ERROR);
        }
    };
    let event = AdminEventBuilder::new(&auth.realm, auth, request)
        .operation(Operation::Delete)
        .resource("REALM")
        .resource_path(&[&target.name]);
    // The caller's realm is never the one removed (master cannot be).
    if let Some(w) = event.success(auth.realm.column_bool("admin_events_details_enabled")) {
        writes.push(w);
    }
    if let Err(e) = backend.execute(&writes).await {
        warn(&e);
        return error(None, 500, super::SERVER_ERROR);
    }
    super::attack_detection::realm_removed(target);
    if let Err(e) = realm::reload_realms_and_master(&[&target.id]).await {
        warn(&e);
    }
    // `RealmManager.removeRealm`: `StoreSyncEvent` with `removed` once committed, the providers' sync tasks cancelled.
    for p in &providers {
        crate::user_storage_sync::fire(p, true).await;
    }
    super::no_content(request, Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_creator_without_admin_gets_the_new_realms_admin_roles_in_admin_roles_order() {
        let tables =
            realm::template::new_realm("granted", "granted-id", &|_| Some("x".into())).unwrap();
        let grants = creator_grants(&tables, "user-1");
        assert_eq!(grants.len(), super::super::auth::ALL_REALM_ROLES.len());
        let names: Vec<String> = grants
            .iter()
            .map(|w| match w {
                crate::store::Write::Insert { table, values } => {
                    assert_eq!(*table, "user_role_mapping");
                    let role = values[0].1.as_str().unwrap();
                    tables
                        .rows("keycloak_role")
                        .iter()
                        .find(|r| r.str("id") == role)
                        .unwrap()
                        .str("name")
                        .to_owned()
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(names, super::super::auth::ALL_REALM_ROLES);
    }
}
