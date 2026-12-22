//! The sub-collections of a `RealmRepresentation` that `RealmManager.importRealm` imports into a new realm, after the
//! new realm's own rows (`template`) and its scalar settings (`admin::realm_input`): `DefaultExportImportManager
//! .importRealm` from the identity providers on, then `setupClientServiceAccountsAndAuthorizationOnImport` and the
//! client policies, in that order.
//!
//! Each step writes the rows its JPA adapter writes, onto a [`Staging`]; the submodules are the row writers the admin
//! resources for the same models reuse (013 groups and roles, 014 clients and client scopes):
//! [`roles`], [`clients`], [`groups`], [`users`], [`idps`]; [`flows`] (authenticator configs, flows, required
//! actions) and [`realm_settings`] (default role, OTP/WebAuthn policies, localization texts, flow bindings) write the
//! realm's own rows.
//!
//! [`client_scopes`] (with the default scope lists), [`components`] and [`builtin`] (the built-in clients a
//! representation gives instead of `RealmManager`'s setup) first take away the template rows the oracle would not
//! have written for the representation; [`deprecated`] converts the pre-client collections as `importRealm` does.
//!
//! [`migrations`] runs the `migrateImport` steps for an older `keycloakVersion`.
//!
//! [`organizations`] runs last, as `importOrganizations` does.
//!
//! [`federation`] converts the legacy user federation providers and mappers into components.
//!
//! [`fed_users`] writes the `federatedUsers` into the `FED_USER_*` tables, after the users.
//!
//! What keyclaw does not import yet would be refused before anything is written ([`unsupported`]); nothing is today.

pub mod builtin;
pub mod client_scopes;
pub mod clients;
pub mod components;
pub mod deprecated;
pub mod fed_users;
pub mod federation;
pub mod flows;
pub mod groups;
pub mod idps;
pub mod migrations;
pub mod organizations;
pub mod realm_settings;
pub mod roles;
pub mod users;

use serde_json::{Map, Value, json};

use super::rows::Staging;

tokio::task_local! {
    /// The thread the realm import's log lines name when it runs outside a request: `main` for the startup import
    /// (`--import-realm`) and `kc.sh import`, which Keycloak runs on its main thread.
    static LOG_THREAD: String;
}

tokio::task_local! {
    /// Where a run outside a request (`--import-realm`, `kc.sh import`) collects the message of a [`Failure::Server`]:
    /// no request means no `KeycloakErrorHandler` record, the exception goes up to the command line's handler.
    static SERVER_FAILURE: std::cell::RefCell<Option<String>>;
}

/// Runs `fut` collecting the message of a [`Failure::Server`] it reports instead of logging it as an uncaught server
/// error (that record is `KeycloakErrorHandler`'s, a request's); the message is returned beside the output.
pub async fn capture_server_failure<F: std::future::Future>(fut: F) -> (F::Output, Option<String>) {
    SERVER_FAILURE
        .scope(std::cell::RefCell::new(None), async {
            let out = fut.await;
            let captured = SERVER_FAILURE.with(|c| c.borrow_mut().take());
            (out, captured)
        })
        .await
}

/// Hands `message` to the enclosing [`capture_server_failure`] scope; `false` when there is none.
pub fn capture_failure(message: &str) -> bool {
    SERVER_FAILURE
        .try_with(|c| *c.borrow_mut() = Some(message.to_owned()))
        .is_ok()
}

/// The thread name for a log line written now: the [`with_log_thread`] scope's, else `executor-thread-1` (the request
/// thread `POST /admin/realms` and the other admin resources name).
pub fn log_thread() -> String {
    LOG_THREAD
        .try_with(String::clone)
        .unwrap_or_else(|_| "executor-thread-1".to_owned())
}

/// Runs `fut` with its import (and admin) log lines on thread `thread`.
pub async fn with_log_thread<F: std::future::Future>(thread: &str, fut: F) -> F::Output {
    LOG_THREAD.scope(thread.to_owned(), fut).await
}

/// `EntityManagerProxy`'s `ModelDuplicateException` text for a unique key violated at the flush.
pub const DUPLICATE_RESOURCE: &str = "Duplicate resource error";

/// How an import fails, as `RealmsAdminResource.importRealm` answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `ModelException`: 400 `{"errorMessage":...}`.
    BadRequest(String),
    /// `ModelDuplicateException`: 409 (`ErrorResponse.exists`).
    Conflict(Option<String>),
    /// `PasswordPolicyNotMetException` for the user `user`, around the policy's `ModelException` with message key `key`:
    /// 400 `Password policy not met. See logs for details`.
    PasswordPolicy { user: String, key: String },
    /// Any other exception: 500 with the generic body, the message logged.
    Server(String),
    /// `ModelValidationException` (a policy naming an unknown scope): 400 `{"error":"unknown_error"}`, nothing logged.
    Validation(String),
}

/// `RepresentationToModel.createCredentials`' `PasswordPolicyNotMetException(e.getMessage(), username, e)` around the
/// policy's `ModelException` with message key `key`, as the log prints it (oracle).
pub fn policy_not_met_exception(key: &str) -> String {
    format!(
        "org.keycloak.policy.PasswordPolicyNotMetException: {key}\nCaused by: org.keycloak.models.ModelException: {key}"
    )
}

/// A property's non-null value.
pub fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.get(name).filter(|v| !v.is_null())
}

/// Jackson's `String` from a scalar.
pub fn text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Jackson's `Boolean` from a scalar (an empty string is null).
pub fn boolean(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64() != Some(0)),
        Value::String(s) => match s.trim() {
            "" => None,
            t => Some(t.eq_ignore_ascii_case("true")),
        },
        _ => None,
    }
}

/// Jackson's `Integer`/`Long` from a scalar.
pub fn int(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A `List<String>` / `Set<String>` (null elements left out).
pub fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items.iter().filter_map(|i| text(Some(i))).collect(),
        _ => Vec::new(),
    }
}

/// A `Map<String, String>` in document order (null values kept as `None`).
pub fn string_map(v: Option<&Value>) -> Vec<(String, Option<String>)> {
    match v {
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), text(Some(v)))).collect(),
        _ => Vec::new(),
    }
}

/// A `Map<String, List<String>>` in document order (null lists left out).
pub fn string_lists(v: Option<&Value>) -> Vec<(String, Vec<String>)> {
    match v {
        Some(Value::Object(m)) => m
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), strings(Some(v))))
            .collect(),
        _ => Vec::new(),
    }
}

/// The first part of `rep` this import cannot apply yet, named for the log: none (every `keycloakVersion` migrates,
/// the LDAP steps before 1.8.0 included).
pub fn unsupported(_rep: &Map<String, Value>) -> Option<String> {
    None
}

/// `clientPolicy().updateRealmModelFromRepresentation` on the new realm (`realm::client_policies`); the context realm
/// is the new one, so `client-scopes` conditions are checked against its scopes.
fn client_policies(st: &mut Staging, realm_id: &str, v: &Value) -> Result<(), Failure> {
    use super::client_policies as cp;
    let fail = |f: cp::Failure| Failure::Server(f.message);
    let realm = text(field(v, "realm")).unwrap_or_else(|| "null".into());
    let feature = |f: &str| super::features::enabled(f);
    if let Some(p) = field(v, "clientProfiles") {
        match cp::parse_profiles(&cp::from_value(p)) {
            Ok(rep) => {
                let json = {
                    let snapshot: &Staging = st;
                    let has_client_scope =
                        |s: &str| clients::client_scope_by_name(snapshot, realm_id, s).is_some();
                    let ctx = cp::Context {
                        feature: &feature,
                        has_client_scope: &has_client_scope,
                    };
                    cp::validated_profiles(&rep, &ctx).map_err(fail)?
                };
                set_realm_attribute(st, realm_id, cp::PROFILES_ATTRIBUTE, &json);
            }
            Err(e) => crate::admin::warn(&format!(
                "Failed to deserialize client profiles in the realm {realm}. Fallback to return empty profiles. Details: {e}"
            )),
        }
    }
    if let Some(p) = field(v, "clientPolicies") {
        match cp::parse_policies(&cp::from_value(p)) {
            Ok(rep) => {
                let json = {
                    let snapshot: &Staging = st;
                    let stored = snapshot
                        .find(
                            "realm_attribute",
                            &[("realm_id", realm_id), ("name", cp::PROFILES_ATTRIBUTE)],
                        )
                        .map(|r| r.str("value").to_owned());
                    let has_client_scope =
                        |s: &str| clients::client_scope_by_name(snapshot, realm_id, s).is_some();
                    let ctx = cp::Context {
                        feature: &feature,
                        has_client_scope: &has_client_scope,
                    };
                    cp::validated_policies(&rep, &cp::stored_profiles(stored.as_deref()), &ctx)
                        .map_err(fail)?
                };
                set_realm_attribute(st, realm_id, cp::POLICIES_ATTRIBUTE, &json);
            }
            Err(e) => crate::admin::warn(&format!(
                "Failed to deserialize client policies in the realm {realm}. Fallback to return empty profiles. Details: {e}"
            )),
        }
    }
    Ok(())
}

/// `RealmAdapter.setAttribute` on the staged rows.
fn set_realm_attribute(st: &mut Staging, realm_id: &str, name: &str, value: &str) {
    match st.position("realm_attribute", |r| {
        r.str("realm_id") == realm_id && r.str("name") == name
    }) {
        Some(i) => st.set("realm_attribute", i, "value", json!(value)),
        None => {
            st.insert(
                "realm_attribute",
                vec![
                    ("name", json!(name)),
                    ("realm_id", json!(realm_id)),
                    ("value", json!(value)),
                ],
            );
        }
    }
}

/// Replaces the realm's rows of a `(realm_id, value)` collection table (`setEventsListeners`, ...): a `Set`, each
/// value once.
fn replace_values(st: &mut Staging, table: &'static str, realm_id: &str, values: &[String]) {
    while let Some(i) = st.position(table, |r| r.str("realm_id") == realm_id) {
        st.remove(table, i);
    }
    let mut seen: Vec<&String> = Vec::new();
    for v in values {
        if seen.contains(&v) {
            continue;
        }
        seen.push(v);
        st.insert(
            table,
            vec![("realm_id", json!(realm_id)), ("value", json!(v))],
        );
    }
}

/// The realm-level collections of `importRealm` that are settings rather than models: event listeners and types,
/// required credentials, SMTP, browser security headers and supported locales.
fn import_settings(
    st: &mut Staging,
    realm_id: &str,
    rep: &Map<String, Value>,
) -> Result<(), Failure> {
    let rep = Value::Object(rep.clone());
    if field(&rep, "enabledEventTypes").is_some() {
        replace_values(
            st,
            "realm_enabled_event_types",
            realm_id,
            &strings(field(&rep, "enabledEventTypes")),
        );
    }
    if field(&rep, "eventsListeners").is_some() {
        replace_values(
            st,
            "realm_events_listeners",
            realm_id,
            &strings(field(&rep, "eventsListeners")),
        );
    }
    if field(&rep, "requiredCredentials").is_some() {
        // `addRequiredCredential` for each given type instead of the default `password`.
        while let Some(i) = st.position("realm_required_credential", |r| {
            r.str("realm_id") == realm_id
        }) {
            st.remove("realm_required_credential", i);
        }
        for t in strings(field(&rep, "requiredCredentials")) {
            let Some((_, label, input, secret)) = crate::admin::realm_update::REQUIRED_CREDENTIALS
                .iter()
                .find(|(n, ..)| *n == t)
            else {
                return Err(Failure::Server(format!("Unknown credential type {t}")));
            };
            // A repeated type is one row (`updateRequiredCredentials` takes a set): the oracle answers 201.
            if st
                .find(
                    "realm_required_credential",
                    &[("realm_id", realm_id), ("type", &t)],
                )
                .is_some()
            {
                continue;
            }
            st.insert(
                "realm_required_credential",
                vec![
                    ("type", json!(t)),
                    ("form_label", json!(label)),
                    ("input", json!(input)),
                    ("secret", json!(secret)),
                    ("realm_id", json!(realm_id)),
                ],
            );
        }
    }
    Ok(())
}

/// The part of `importRealm` after the scalars, onto `st` (the new realm's rows with the scalars applied).
pub fn import(st: &mut Staging, realm_id: &str, rep: &Map<String, Value>) -> Result<(), Failure> {
    let mut v = Value::Object(rep.clone());
    // `DefaultExportImportManager.importRealm`'s `getModelVersionFromRep`: a client of a representation older than
    // 26.4.0 gets the SAML encryption algorithms that were the defaults then.
    let saml_encryption = migrations::older_than(&v, 26, 4, 0);
    // What `RealmManager.importRealm` decides from the representation as given, before `importRealm` converts it.
    let snapshot = migrations::snapshot(st, realm_id);
    let builtins = builtin::prepare(st, realm_id, &v);
    client_scopes::prepare(st, realm_id, &mut v);
    components::prepare(st, realm_id, &v);
    deprecated::convert(&mut v);
    let rep = v.as_object().cloned().unwrap_or_default();
    let rep = &rep;
    // `RealmManager.importRealm`: the representation's default role instead of `setupDefaultRole`.
    if let Some(role) = field(&v, "defaultRole") {
        realm_settings::default_role(st, realm_id, role)?;
    } else {
        realm_settings::default_role_name_when_taken(st, realm_id, &v);
    }
    let authz = |e: crate::authz::resource_server::Error| match e {
        crate::authz::resource_server::Error::Validation(m) => Failure::Validation(m),
        e => Failure::Server(e.message().to_owned()),
    };
    // `RealmManager.importRealm` with fine-grained admin permissions v2: the representation's
    // `adminPermissionsClient` (`RepresentationToModel.createClient` with no mapped flows, named in the realm, with its
    // resource server and no default roles), else `AdminPermissionsSchema.init` for a representation that enables
    // them; then `importRealm`'s `setAdminPermissionsEnabled` (which leaves an existing client alone).
    let mut admin_client: Option<clients::Created> = None;
    if crate::authz::admin_permissions::v2_enabled()
        && let Some(rep) = field(&v, "adminPermissionsClient").filter(|c| c.is_object())
    {
        let client = clients::create_client_model(st, realm_id, rep)?;
        clients::create_client_extras(st, realm_id, &client, rep)?;
        crate::authz::admin_permissions::set_client(st, realm_id, &client.id);
        crate::authz::resource_server::create_resource_server(st, realm_id, &client.id, false)
            .map_err(authz)?;
        admin_client = Some(client);
    }
    if let Some(enabled) = boolean(field(&v, "adminPermissionsEnabled")) {
        crate::authz::admin_permissions::set_enabled(st, realm_id, enabled);
    }
    import_settings(st, realm_id, rep)?;
    realm_settings::apply(st, realm_id, &v);
    flows::import_flows(st, realm_id, &v)?;
    realm_settings::flow_bindings(st, realm_id, &v)?;
    flows::import_required_actions(st, realm_id, &v)?;
    // Identity providers and their mappers.
    for idp in field(&v, "identityProviders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        idps::create(st, realm_id, idp)?;
    }
    for m in field(&v, "identityProviderMappers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        idps::create_mapper(st, realm_id, m)?;
    }
    // Client scopes and the realm's default client scopes.
    client_scopes::import(st, realm_id, &v)?;
    // Clients (the built-in ones the representation gives were taken out of the template by `builtin::prepare`).
    let mut created: Vec<(clients::Created, Value)> = Vec::new();
    let mut validation_realm: Option<super::Realm> = None;
    for c in field(&v, "clients")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        // `createClients`: the admin permissions client is already imported; the steps that walk the
        // representation's clients afterwards (authorization settings, service accounts) still see it.
        let is_admin = |a: &&clients::Created| {
            text(field(c, "clientId")).as_deref() == Some(a.client_id.as_str())
        };
        if let Some(admin) = admin_client.as_ref().filter(is_admin) {
            created.push((admin.clone(), c.clone()));
            continue;
        }
        let client = clients::create_client(st, realm_id, c)?;
        // The saml artifact binding identifier, flow binding overrides (the flows keep their ids, so `mappedFlows` maps
        // each to itself), registered nodes and the deprecated `clientTemplate`.
        clients::create_client_extras(st, realm_id, &client, c)?;
        if saml_encryption {
            clients::saml_encryption_attributes(st, &client);
        }
        validate_client(st, realm_id, &mut validation_realm, &client.id)?;
        created.push((client, c.clone()));
    }
    // Roles, then the deprecated default roles.
    let default_role = st
        .find("realm", &[("id", realm_id)])
        .and_then(|r| r.opt("default_role").map(str::to_owned))
        .unwrap_or_default();
    let default_role_name = st
        .find("keycloak_role", &[("id", &default_role)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    roles::import_roles(st, realm_id, &default_role_name, field(&v, "roles"))?;
    for name in strings(field(&v, "defaultRoles")) {
        let role = roles::realm_role_or_add(st, realm_id, name.trim())?;
        roles::add_composite(st, &default_role, &role);
    }
    for (client, rep) in &created {
        for name in strings(field(rep, "defaultRoles")) {
            let role = roles::client_role_or_add(st, realm_id, &client.id, name.trim())?;
            roles::add_composite(st, &default_role, &role);
        }
    }
    // Client scope mappings, then scope mappings.
    if let Some(Value::Object(m)) = field(&v, "clientScopeMappings") {
        for (client_id, mappings) in m {
            let client = roles::client_by_client_id(st, realm_id, client_id).ok_or_else(|| {
                Failure::Server(format!(
                    "Unable to find client role mappings for client: {client_id}"
                ))
            })?;
            for mapping in mappings.as_array().into_iter().flatten() {
                let container = scope_container(st, realm_id, mapping)?;
                for name in strings(field(mapping, "roles")) {
                    let role = roles::client_role_or_add(st, realm_id, &client, name.trim())?;
                    add_scope_mapping(st, &container, &role);
                }
            }
        }
    }
    for mapping in field(&v, "scopeMappings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let container = scope_container(st, realm_id, mapping)?;
        for name in strings(field(mapping, "roles")) {
            let trimmed = name.trim();
            // `newRealm.getRolesStream()` (the realm roles) keyed by id, then a realm role by name.
            let by_id = st
                .rows("keycloak_role")
                .into_iter()
                .find(|r| {
                    r.str("id") == trimmed
                        && r.value("realm_id").as_str() == Some(realm_id)
                        && r.value("client_role").as_bool() != Some(true)
                })
                .map(|r| r.str("id").to_owned());
            let role = match by_id {
                Some(id) => id,
                None => match roles::realm_role(st, realm_id, trimmed) {
                    Some(id) => id,
                    None => roles::add_realm_role(st, realm_id, None, &name)?,
                },
            };
            add_scope_mapping(st, &container, &role);
        }
    }
    // SMTP and browser security headers.
    if let Some(smtp) = field(&v, "smtpServer") {
        while let Some(i) = st.position("realm_smtp_config", |r| r.str("realm_id") == realm_id) {
            st.remove("realm_smtp_config", i);
        }
        for (k, value) in string_map(Some(smtp)) {
            st.insert(
                "realm_smtp_config",
                vec![
                    ("realm_id", json!(realm_id)),
                    ("value", value.map_or(Value::Null, Value::String)),
                    ("name", json!(k)),
                ],
            );
        }
    }
    if let Some(headers) = field(&v, "browserSecurityHeaders") {
        for (k, value) in string_map(Some(headers)) {
            set_realm_attribute(
                st,
                realm_id,
                &format!("_browser_header.{k}"),
                &value.unwrap_or_default(),
            );
        }
    }
    // Groups (default groups only with groups).
    if let Some(gs) = field(&v, "groups").and_then(Value::as_array) {
        for g in gs {
            groups::import_group(st, realm_id, None, g)?;
        }
        groups::set_default_groups(st, realm_id, &strings(field(&v, "defaultGroups")))?;
    }
    components::import(st, realm_id, &v)?;
    federation::import(st, realm_id, &v)?;
    // Users.
    if let Some(us) = field(&v, "users")
        .and_then(Value::as_array)
        .filter(|u| !u.is_empty())
    {
        // The realm as the users' password policy check reads it.
        let name = st
            .find("realm", &[("id", realm_id)])
            .map(|r| r.str("name").to_owned())
            .unwrap_or_default();
        let realm = super::Realm::from_tables(&st.tables, &name)
            .ok_or_else(|| Failure::Server("the new realm's rows are incomplete".into()))?;
        for u in us {
            let user = users::create_user(st, &realm, u)?;
            // `createUser`'s `clientConsents` (after the role mappings; the steps after them write other tables).
            users::create_consents(st, realm_id, &user, u)?;
        }
    }
    fed_users::import(st, realm_id, &v)?;
    // `importRealmAuthorizationSettings` (the admin API's import always has a user import step).
    if crate::authz::enabled() {
        for (client, rep) in &created {
            crate::authz::resource_server::import_authorization_settings(
                st, realm_id, &client.id, rep,
            )
            .map_err(authz)?;
        }
    }
    realm_settings::apply_late(st, realm_id, &v);
    // Supported locales.
    if field(&v, "supportedLocales").is_some() {
        replace_values(
            st,
            "realm_supported_locales",
            realm_id,
            &strings(field(&v, "supportedLocales")),
        );
    }
    // `DefaultKeyProviders.createProviders` with the representation's `privateKey`.
    components::private_key_providers(st, realm_id, &v)?;
    organizations::import(st, realm_id, &v)?;
    // `setupClientServiceAccountsAndAuthorizationOnImport`: the client as stored now (the authorization settings turn
    // service accounts on); a resource server gets the default roles only when its service account was missing.
    for (client, rep) in &created {
        let service_accounts = st
            .find("client", &[("id", &client.id)])
            .is_some_and(|r| r.value("service_accounts_enabled").as_bool() == Some(true));
        let mut account_missing = true;
        if service_accounts {
            account_missing =
                crate::authz::resource_server::service_account(st, &client.id).is_none();
            if account_missing {
                clients::enable_service_account(st, realm_id, client, true);
            }
        }
        // `getAuthorizationServicesEnabled()`: `authorizationSettings` alone counts.
        if crate::authz::enabled()
            && crate::authz::resource_server::authorization_services_enabled(rep)
        {
            crate::authz::resource_server::create_resource_server(
                st,
                realm_id,
                &client.id,
                account_missing,
            )
            .map_err(authz)?;
            crate::authz::resource_server::import_authorization_settings(
                st, realm_id, &client.id, rep,
            )
            .map_err(authz)?;
        }
    }
    // The setup steps `RealmManager.importRealm` runs after the import for the built-in clients.
    builtin::finish(st, realm_id, &v, &builtins)?;
    // `StoreMigrateRepresentationEvent` for an older `keycloakVersion`.
    migrations::run(st, realm_id, &v, &snapshot);
    // `updateRealmModelFromRepresentation`.
    client_policies(st, realm_id, &v)?;
    Ok(())
}

/// `createClients`' `ValidationUtil.validateClient(session, app, false, ...)` on the client just created
/// ([`crate::validation::validate_import`] over the staged rows: the realm's attributes, settings and flows are in
/// place by now); a refusal is `RuntimeException("Invalid client <clientId>: <getAllErrorsAsString()>")`. `realm`
/// caches the new realm as the validation reads it (nothing a client import writes changes what it reads).
fn validate_client(
    st: &Staging,
    realm_id: &str,
    realm: &mut Option<super::Realm>,
    id: &str,
) -> Result<(), Failure> {
    use crate::validation;
    if realm.is_none() {
        let name = st
            .find("realm", &[("id", realm_id)])
            .map(|r| r.str("name").to_owned())
            .unwrap_or_default();
        *realm = Some(
            super::Realm::from_tables(&st.tables, &name)
                .ok_or_else(|| Failure::Server("the new realm's rows are incomplete".into()))?,
        );
    }
    let Some(realm) = realm.as_ref() else {
        return Ok(());
    };
    let view = validation::ClientView::from_staging(st, id);
    let sectors = validation::pairwise_sectors(st, id, &Value::Null, None);
    let errors =
        validation::validate_import(realm, &st.tables, &view, &sectors).map_err(Failure::Server)?;
    if errors.is_empty() {
        return Ok(());
    }
    Err(Failure::Server(format!(
        "Invalid client {}: {}",
        view.client_id.as_deref().unwrap_or("null"),
        validation::all_errors_as_string(&errors)
    )))
}

/// Removes the rows of `table` whose `column` is `value`.
fn remove_rows(st: &mut Staging, table: &'static str, column: &str, value: &str) {
    while let Some(i) = st.position(table, |r| r.value(column).as_str() == Some(value)) {
        st.remove(table, i);
    }
}

/// Removes a protocol mapper and its configuration.
fn remove_mapper(st: &mut Staging, id: &str) {
    remove_rows(st, "protocol_mapper_config", "protocol_mapper_id", id);
    remove_rows(st, "protocol_mapper", "id", id);
}

/// Removes a role the template created and every row that refers to it.
pub fn remove_role(st: &mut Staging, id: &str) {
    for (table, column) in [
        ("composite_role", "composite"),
        ("composite_role", "child_role"),
        ("role_attribute", "role_id"),
        ("client_scope_role_mapping", "role_id"),
        ("scope_mapping", "role_id"),
        ("user_role_mapping", "role_id"),
        ("group_role_mapping", "role_id"),
        ("keycloak_role", "id"),
    ] {
        remove_rows(st, table, column, id);
    }
}

/// Removes a client scope the template created and every row that refers to it.
pub fn remove_scope(st: &mut Staging, id: &str) {
    let mappers: Vec<String> = st
        .rows("protocol_mapper")
        .iter()
        .filter(|r| r.opt("client_scope_id") == Some(id))
        .map(|r| r.str("id").to_owned())
        .collect();
    for m in mappers {
        remove_mapper(st, &m);
    }
    for (table, column) in [
        ("client_scope_attributes", "scope_id"),
        ("client_scope_role_mapping", "scope_id"),
        ("client_scope_client", "scope_id"),
        ("default_client_scope", "scope_id"),
        ("client_scope", "id"),
    ] {
        remove_rows(st, table, column, id);
    }
}

/// Removes a built-in client the template created (`RealmManager`'s setup steps) and every row that hangs off it: its
/// roles, attributes, mappers, redirect URIs, web origins, client scopes and scope mappings.
pub fn remove_template_client(st: &mut Staging, realm_id: &str, client_id: &str) {
    let Some(id) = roles::client_by_client_id(st, realm_id, client_id) else {
        return;
    };
    let client_roles: Vec<String> = st
        .rows("keycloak_role")
        .iter()
        .filter(|r| r.opt("client") == Some(id.as_str()))
        .map(|r| r.str("id").to_owned())
        .collect();
    for r in client_roles {
        remove_role(st, &r);
    }
    let mappers: Vec<String> = st
        .rows("protocol_mapper")
        .iter()
        .filter(|r| r.opt("client_id") == Some(id.as_str()))
        .map(|r| r.str("id").to_owned())
        .collect();
    for m in mappers {
        remove_mapper(st, &m);
    }
    for (table, column) in [
        ("client_attributes", "client_id"),
        ("client_scope_client", "client_id"),
        ("redirect_uris", "client_id"),
        ("web_origins", "client_id"),
        ("scope_mapping", "client_id"),
        ("client", "id"),
    ] {
        remove_rows(st, table, column, &id);
    }
}

/// Where a scope mapping goes: a client's `scope_mapping` or a client scope's `client_scope_role_mapping`.
enum Container {
    Client(String),
    Scope(String),
}

/// `getScopeContainerHavingScope`.
fn scope_container(st: &Staging, realm_id: &str, mapping: &Value) -> Result<Container, Failure> {
    if let Some(c) = text(field(mapping, "client")) {
        return roles::client_by_client_id(st, realm_id, &c)
            .map(Container::Client)
            .ok_or_else(|| {
                Failure::Server(format!(
                    "Unknown client specification in scope mappings: {c}"
                ))
            });
    }
    if let Some(s) = text(field(mapping, "clientScope")) {
        return clients::client_scope_by_name(st, realm_id, &s)
            .map(|(id, _)| Container::Scope(id))
            .ok_or_else(|| {
                Failure::Server(format!(
                    "Unknown clientScope specification in scope mappings: {s}"
                ))
            });
    }
    // Backwards compatibility: the deprecated `clientTemplate`, by its converted name (`convertClientScopeName`).
    if let Some(t) = text(field(mapping, "clientTemplate")) {
        let name = t.replace(' ', "_");
        return clients::client_scope_by_name(st, realm_id, &name)
            .map(|(id, _)| Container::Scope(id))
            .ok_or_else(|| {
                Failure::Server(format!(
                    "Unknown clientScope specification in scope mappings: {name}"
                ))
            });
    }
    Err(Failure::Server(
        "Either client or clientScope needs to be specified in scope mappings".into(),
    ))
}

/// `addScopeMapping`: once per role.
fn add_scope_mapping(st: &mut Staging, container: &Container, role: &str) {
    let (table, column, id) = match container {
        Container::Client(id) => ("scope_mapping", "client_id", id),
        Container::Scope(id) => ("client_scope_role_mapping", "scope_id", id),
    };
    if st.find(table, &[(column, id), ("role_id", role)]).is_none() {
        st.insert(table, vec![(column, json!(id)), ("role_id", json!(role))]);
    }
}

#[cfg(test)]
mod tests;
