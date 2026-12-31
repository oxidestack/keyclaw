//! Keycloak's export/import engine: `ExportImportManager` with the `dir` and `singleFile` providers
//! (`DirExportProvider`, `SingleFileExportProvider`, `DirImportProvider`, `SingleFileImportProvider`), the
//! strategies `IGNORE_EXISTING` / `OVERWRITE_EXISTING`, `usersPerFile`, `realmName` and the users export strategy.
//! `kc.sh export` / `kc.sh import` and the old suite's `testing/export-import/run-export|run-import` run it.
//!
//! A realm is exported as `ExportUtils.exportRealm(session, realm, includeUsers, internal = true)`: the admin partial
//! export's representation (`crate::admin::partial_export`, groups, roles and clients included) with the secrets it
//! strips put back from the stored rows (client secrets, the rotated secret, component configuration, identity
//! provider configuration, the SMTP password), no service-account-only users, and the realm's users with their
//! credentials when the strategy puts them into the realm file. Users files hold `{"realm", "users"}` as
//! `ExportUtils.exportUsersToStream` writes them. Files are written with Jackson's `DefaultPrettyPrinter` layout;
//! object keys come in serde_json's (sorted) order, which is not part of the contract.
//!
//! A realm is imported through `POST /admin/realms`'s import (`crate::admin::realms::import`): a users
//! file's users are added to the realm representation's `users` before that import, which leaves the same rows as
//! `DirImportProvider` importing them in a second step.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::logging;

const SERVICES: &str = "org.keycloak.services";
const DIR_EXPORT: &str = "org.keycloak.exportimport.dir.DirExportProvider";
const DIR_IMPORT: &str = "org.keycloak.exportimport.dir.DirImportProvider";
const FILE_EXPORT: &str = "org.keycloak.exportimport.singlefile.SingleFileExportProvider";
const FILE_IMPORT: &str = "org.keycloak.exportimport.singlefile.SingleFileImportProvider";
const IMPORT_UTILS: &str = "org.keycloak.exportimport.util.ImportUtils";
const EXPORT_IMPORT_MANAGER: &str = "org.keycloak.exportimport.ExportImportManager";
const ADMIN_REALM: &str = "master";

/// `Strategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    IgnoreExisting,
    OverwriteExisting,
}

impl Strategy {
    pub fn name(self) -> &'static str {
        match self {
            Strategy::IgnoreExisting => "IGNORE_EXISTING",
            Strategy::OverwriteExisting => "OVERWRITE_EXISTING",
        }
    }

    /// `Enum.valueOf(Strategy.class, name)`.
    pub fn parse(name: &str) -> Result<Strategy, String> {
        match name {
            "IGNORE_EXISTING" => Ok(Strategy::IgnoreExisting),
            "OVERWRITE_EXISTING" => Ok(Strategy::OverwriteExisting),
            other => Err(format!(
                "No enum constant org.keycloak.exportimport.Strategy.{other}"
            )),
        }
    }
}

/// `UsersExportStrategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsersStrategy {
    Skip,
    RealmFile,
    SameFile,
    DifferentFiles,
}

impl UsersStrategy {
    /// `Enum.valueOf(UsersExportStrategy.class, value.toUpperCase())`.
    pub fn parse(value: &str) -> Result<UsersStrategy, String> {
        match value.to_uppercase().as_str() {
            "SKIP" => Ok(UsersStrategy::Skip),
            "REALM_FILE" => Ok(UsersStrategy::RealmFile),
            "SAME_FILE" => Ok(UsersStrategy::SameFile),
            "DIFFERENT_FILES" => Ok(UsersStrategy::DifferentFiles),
            other => Err(format!(
                "No enum constant org.keycloak.exportimport.UsersExportStrategy.{other}"
            )),
        }
    }
}

/// What an export provider is created with.
#[derive(Debug, Clone)]
pub enum Export {
    Dir {
        /// `None`: `<tmp>/keycloak-export`.
        dir: Option<String>,
        realm: Option<String>,
        users: UsersStrategy,
        users_per_file: i64,
    },
    SingleFile {
        file: String,
        realm: Option<String>,
    },
}

/// What an import provider is created with.
#[derive(Debug, Clone)]
pub enum Import {
    Dir {
        /// `None`: `<tmp>/keycloak-export`.
        dir: Option<String>,
        realm: Option<String>,
        strategy: Strategy,
    },
    SingleFile {
        file: String,
        strategy: Strategy,
    },
}

/// Where the engine runs: the thread its log lines name (`main` at startup, the request's executor thread for the
/// testsuite endpoints), and whether `keycloak.migration.action` is set (`Realm '...' imported` is logged only then).
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub thread: &'a str,
    pub action_set: bool,
}

/// An exception out of the engine: its message and its causes' messages, outermost first, as
/// `ExecutionExceptionHandler` prints them (`Failed to run import`, `/x.json (No such file or directory)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The Java exception class of the outermost exception, for the testsuite endpoints' uncaught error line.
    pub class: &'static str,
    pub messages: Vec<String>,
}

impl Failure {
    fn new(class: &'static str, message: impl Into<String>) -> Failure {
        Failure {
            class,
            messages: vec![message.into()],
        }
    }

    /// `new RuntimeException(outer, cause)`.
    fn wrapped(outer: &str, cause: Failure) -> Failure {
        let mut messages = vec![outer.to_owned()];
        messages.extend(cause.messages);
        Failure {
            class: "java.lang.RuntimeException",
            messages,
        }
    }

    /// The exception as `Throwable.toString()` writes it.
    pub fn exception(&self) -> String {
        format!("{}: {}", self.class, self.messages[0])
    }
}

fn io(path: &Path, e: &std::io::Error) -> Failure {
    let reason = match e.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory",
        std::io::ErrorKind::PermissionDenied => "Permission denied",
        std::io::ErrorKind::IsADirectory => "Is a directory",
        _ => "Input/output error",
    };
    Failure::new(
        "java.io.FileNotFoundException",
        format!("{} ({reason})", path.display()),
    )
}

fn info(ctx: Context, category: &str, message: &str) {
    logging::info(category, ctx.thread, message);
}

/// `File.getAbsolutePath()`: relative paths against the working directory, nothing normalised.
fn absolute(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

/// `Platform.getPlatform().getTmpDirectory()` + `keycloak-export`.
fn default_dir() -> PathBuf {
    std::env::temp_dir().join("keycloak-export")
}

// ---------------------------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------------------------

/// `ExportImportManager.runExport()`.
pub async fn export(settings: &Export, ctx: Context<'_>) -> Result<(), Failure> {
    match settings {
        Export::Dir {
            dir,
            realm,
            users,
            users_per_file,
        } => {
            if *users_per_file < 1 {
                return Err(Failure::new(
                    "java.lang.IllegalArgumentException",
                    "usersPerFile must be greater than 0",
                ));
            }
            let root = dir.as_deref().map_or_else(default_dir, absolute);
            let mut announced = false;
            let names: Vec<String> = match realm {
                Some(name) => {
                    info(
                        ctx,
                        SERVICES,
                        &format!("KC-SERVICES0034: Export of realm '{name}' requested."),
                    );
                    vec![name.clone()]
                }
                None => {
                    info(
                        ctx,
                        SERVICES,
                        "KC-SERVICES0033: Full model export requested",
                    );
                    crate::realm::realms()
                        .iter()
                        .map(|r| r.name.clone())
                        .collect()
                }
            };
            for name in names {
                export_dir_realm(
                    &root,
                    &mut announced,
                    &name,
                    *users,
                    *users_per_file as usize,
                    ctx,
                )
                .await?;
            }
        }
        Export::SingleFile { file, realm } => {
            let path = absolute(file);
            let reps = match realm {
                Some(name) => {
                    info(
                        ctx,
                        SERVICES,
                        &format!("KC-SERVICES0034: Export of realm '{name}' requested."),
                    );
                    info(
                        ctx,
                        FILE_EXPORT,
                        &format!("Exporting realm '{name}' into file {}", path.display()),
                    );
                    let target = realm_named(name)?;
                    realm_representation(&target, true).await?
                }
                None => {
                    info(
                        ctx,
                        SERVICES,
                        "KC-SERVICES0033: Full model export requested",
                    );
                    info(
                        ctx,
                        FILE_EXPORT,
                        &format!("Exporting model into file {}", path.display()),
                    );
                    let mut all = Vec::new();
                    for target in crate::realm::realms() {
                        all.push(realm_representation(&target, true).await?);
                    }
                    Value::Array(all)
                }
            };
            write(&path, &reps)?;
        }
    }
    info(
        ctx,
        SERVICES,
        "KC-SERVICES0035: Export finished successfully",
    );
    Ok(())
}

fn realm_named(name: &str) -> Result<std::sync::Arc<crate::realm::Realm>, Failure> {
    crate::realm::realm(name).ok_or_else(|| {
        Failure::new(
            "java.lang.NullPointerException",
            format!("realm not found by realm name '{name}'"),
        )
    })
}

/// A file written; an `IOException` comes out of `runExport` as `RuntimeException("Failed to run export", e)`.
fn write(path: &Path, value: &Value) -> Result<(), Failure> {
    std::fs::write(path, pretty(value))
        .map_err(|e| Failure::wrapped("Failed to run export", io(path, &e)))
}

/// `MultipleStepsExportProvider.exportRealmImpl` for the directory provider.
async fn export_dir_realm(
    root: &Path,
    announced: &mut bool,
    name: &str,
    users: UsersStrategy,
    per_file: usize,
    ctx: Context<'_>,
) -> Result<(), Failure> {
    let target = realm_named(name)?;
    let rep = realm_representation(&target, users == UsersStrategy::RealmFile).await?;
    // `getRootDirectory()`: created and announced on the first file written.
    if !*announced {
        let _ = std::fs::create_dir_all(root);
        info(
            ctx,
            DIR_EXPORT,
            &format!("Exporting into directory {}", root.display()),
        );
        *announced = true;
    }
    write(&root.join(format!("{name}-realm.json")), &rep)?;
    info(ctx, DIR_EXPORT, &format!("Realm '{name}' - data exported"));
    if users == UsersStrategy::Skip || users == UsersStrategy::RealmFile {
        return Ok(());
    }
    let all = realm_users(&target).await.map_err(server)?;
    let count_per_page = (users != UsersStrategy::SameFile).then_some(per_file);
    let batches: Vec<&[Value]> = match count_per_page {
        Some(n) => all.chunks(n).collect(),
        None if all.is_empty() => Vec::new(),
        None => vec![&all[..]],
    };
    for (file, batch) in batches.into_iter().enumerate() {
        let doc = json!({ "realm": name, "users": batch });
        write(&root.join(format!("{name}-users-{file}.json")), &doc)?;
        let start = count_per_page.map_or(0, |n| n * file);
        info(
            ctx,
            DIR_EXPORT,
            &format!("Users {start} - {} exported", start + batch.len() - 1),
        );
    }
    // The federated storage's users, in their own files (`writeFederatedUsers`).
    let ids = federated_user_ids(&target).await.map_err(server)?;
    let batches: Vec<&[String]> = match count_per_page {
        Some(n) => ids.chunks(n).collect(),
        None if ids.is_empty() => Vec::new(),
        None => vec![&ids[..]],
    };
    for (file, batch) in batches.into_iter().enumerate() {
        let mut users = Vec::with_capacity(batch.len());
        for id in batch {
            users.push(export_federated_user(&target, id).await.map_err(server)?);
        }
        let doc = json!({ "realm": name, "federatedUsers": users });
        write(
            &root.join(format!("{name}-federated-users-{file}.json")),
            &doc,
        )?;
        let start = count_per_page.map_or(0, |n| n * file);
        info(
            ctx,
            DIR_EXPORT,
            &format!(
                "Federated Users {start} - {} exported",
                start + batch.len() - 1
            ),
        );
    }
    Ok(())
}

fn server(message: String) -> Failure {
    Failure::new("java.lang.RuntimeException", message)
}

/// The caller `ExportUtils` acts as: every realm-management role of `target`, so the admin readers answer without
/// permission checks.
fn reader(
    target: &std::sync::Arc<crate::realm::Realm>,
) -> Result<crate::admin::auth::AdminAuth, Failure> {
    use crate::admin::auth::{ALL_REALM_ROLES, AdminAuth, Identity};
    let realm = target.clone();
    let client_id = if realm.name == ADMIN_REALM {
        target
            .column_str("master_admin_client")
            .and_then(|id| realm.client_by_id(id))
            .map(|c| c.client_id.clone())
    } else {
        Some("realm-management".to_owned())
    };
    let mut identity = Identity::default();
    if let Some(c) = client_id {
        identity
            .client_roles
            .insert(c, ALL_REALM_ROLES.iter().map(|r| (*r).to_owned()).collect());
    }
    let client = realm
        .clients
        .first()
        .cloned()
        .ok_or_else(|| server(format!("realm {} has no client", realm.name)))?;
    Ok(AdminAuth {
        realm,
        user: crate::users::User::default(),
        client,
        token: json!({}),
        identity,
        scoped_role_ids: Default::default(),
        fgap: None,
    })
}

/// `ExportUtils.exportRealm(session, realm, includeUsers, true)` as JSON.
pub async fn realm_representation(
    target: &std::sync::Arc<crate::realm::Realm>,
    include_users: bool,
) -> Result<Value, Failure> {
    let auth = reader(target)?;
    let request = crate::http1::Request {
        method: "POST".into(),
        target: format!(
            "/admin/realms/{}/partial-export?exportGroupsAndRoles=true&exportClients=true",
            target.name
        ),
        headers: Vec::new(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    let response = Box::pin(crate::admin::partial_export::handle(
        &request, &auth, target, "",
    ))
    .await;
    if response.status != 200 {
        return Err(server(format!(
            "the export of realm {} failed ({})",
            target.name, response.status
        )));
    }
    let body = dechunk(&response.body).map_err(server)?;
    let mut rep: Map<String, Value> = match serde_json::from_slice(&body) {
        Ok(Value::Object(m)) => m,
        _ => return Err(server("the realm export is not an object".into())),
    };
    unstrip(target, &mut rep).await.map_err(server)?;
    rep.remove("users");
    rep.remove("federatedUsers");
    if include_users {
        let users = realm_users(target).await.map_err(server)?;
        if !users.is_empty() {
            rep.insert("users".into(), Value::Array(users));
        }
        // `userFederatedStorage(session).getStoredUsersStream(realm, 0, -1)`, each as `exportFederatedUser`.
        let mut federated = Vec::new();
        for id in federated_user_ids(target).await.map_err(server)? {
            federated.push(export_federated_user(target, &id).await.map_err(server)?);
        }
        if !federated.is_empty() {
            rep.insert("federatedUsers".into(), Value::Array(federated));
        }
    }
    // `Profile.isFeatureEnabled(ORGANIZATION) && !options.isPartial()`: the organizations, after the localization texts.
    if crate::realm::features::enabled("organization") {
        let orgs = crate::admin::organizations::export_representations(target)
            .await
            .map_err(server)?;
        if !orgs.is_empty() {
            rep.insert("organizations".into(), Value::Array(orgs));
        }
    }
    Ok(Value::Object(rep))
}

/// `JpaUserFederatedStorageProvider.getStoredUsersStream(realm, …)`: the realm's `FEDERATED_USER` ids (the query has
/// no order; these come by id).
async fn federated_user_ids(target: &crate::realm::Realm) -> Result<Vec<String>, String> {
    let rows = crate::store::backend()
        .select("federated_user", &[("realm_id", json!(target.id))])
        .await?;
    let mut ids: Vec<String> = rows.iter().map(|r| r.str("id").to_owned()).collect();
    ids.sort();
    Ok(ids)
}

/// `ExportUtils.exportFederatedUser(session, realm, id, options)` with groups and roles: what the federated storage
/// keeps of the user (`JpaUserFederatedStorageProvider`'s reads: attributes and required actions by user and realm,
/// the rest by user alone).
async fn export_federated_user(target: &crate::realm::Realm, id: &str) -> Result<Value, String> {
    let backend = crate::store::backend();
    let by_user = [("user_id", json!(id))];
    let by_user_realm = [("user_id", json!(id)), ("realm_id", json!(target.id))];
    let mut rep = Map::new();
    rep.insert("id".into(), json!(id));
    let mut attributes = Map::new();
    for a in backend
        .select("fed_user_attribute", &by_user_realm)
        .await?
        .iter()
    {
        let value = a
            .opt("value")
            .or(a.value("long_value").as_str())
            .map_or(Value::Null, |v| json!(v));
        if let Value::Array(list) = attributes
            .entry(a.str("name").to_owned())
            .or_insert_with(|| json!([]))
        {
            list.push(value);
        }
    }
    let not_before = attributes
        .get("fedNotBefore")
        .and_then(|v| v.get(0))
        .and_then(Value::as_str)
        .map_or(Ok(0), |v| {
            v.parse::<i32>()
                .map_err(|_| format!("java.lang.NumberFormatException: For input string: \"{v}\""))
        })?;
    if !attributes.is_empty() {
        rep.insert("attributes".into(), Value::Object(attributes));
    }
    let mut actions: Vec<Value> = Vec::new();
    for r in backend
        .select("fed_user_required_action", &by_user_realm)
        .await?
        .iter()
    {
        let a = json!(r.str("required_action"));
        if !actions.contains(&a) {
            actions.push(a);
        }
    }
    if !actions.is_empty() {
        rep.insert("requiredActions".into(), Value::Array(actions));
    }
    let links: Vec<Value> = backend
        .select("broker_link", &by_user)
        .await?
        .iter()
        .map(|l| {
            let mut m = Map::new();
            m.insert("identityProvider".into(), json!(l.str("identity_provider")));
            m.insert("userId".into(), l.value("broker_user_id").clone());
            m.insert("userName".into(), l.value("broker_username").clone());
            Value::Object(m)
        })
        .collect();
    if !links.is_empty() {
        rep.insert("federatedIdentities".into(), Value::Array(links));
    }
    let mut realm_roles: Vec<Value> = Vec::new();
    let mut client_roles: Map<String, Value> = Map::new();
    for r in backend
        .select("fed_user_role_mapping", &by_user)
        .await?
        .iter()
    {
        // `realm::getRoleById`: a role of another realm is null, and `role.getContainer()` dereferences it.
        let Some(role) = target.roles.get(r.str("role_id")) else {
            return Err(format!(
                "java.lang.NullPointerException: role {} of federated user {id}",
                r.str("role_id")
            ));
        };
        match &role.client {
            None => realm_roles.push(json!(role.name)),
            Some(c) => {
                let app = target
                    .client_by_id(c)
                    .map(|c| c.client_id.clone())
                    .unwrap_or_default();
                if let Value::Array(list) = client_roles.entry(app).or_insert_with(|| json!([])) {
                    list.push(json!(role.name));
                }
            }
        }
    }
    if !realm_roles.is_empty() {
        rep.insert("realmRoles".into(), Value::Array(realm_roles));
    }
    if !client_roles.is_empty() {
        rep.insert("clientRoles".into(), Value::Object(client_roles));
    }
    let mut creds: Vec<(i64, Value)> = backend
        .select("fed_user_credential", &by_user)
        .await?
        .iter()
        .map(|c| {
            let mut m = Map::new();
            m.insert("id".into(), json!(c.str("id")));
            m.insert("type".into(), c.value("type").clone());
            if let Some(label) = c.value("user_label").as_str() {
                m.insert("userLabel".into(), json!(label));
            }
            if let Some(d) = c.value("created_date").as_i64() {
                m.insert("createdDate".into(), json!(d));
            }
            m.insert("secretData".into(), c.value("secret_data").clone());
            m.insert("credentialData".into(), c.value("credential_data").clone());
            (c.value("priority").as_i64().unwrap_or(0), Value::Object(m))
        })
        .collect();
    creds.sort_by_key(|(p, _)| *p);
    rep.insert(
        "credentials".into(),
        Value::Array(creds.into_iter().map(|(_, c)| c).collect()),
    );
    // `session.users().getConsentsStream(realm, id)`: an `f:` id reads the federated storage's consents.
    let local = crate::providers::custom_storage::storage_id(id).is_none();
    let consents = consents(target, id, local).await?;
    if !consents.is_empty() {
        rep.insert("clientConsents".into(), Value::Array(consents));
    }
    rep.insert("notBefore".into(), json!(not_before));
    let mut paths = Vec::new();
    for g in backend
        .select("fed_user_group_membership", &by_user)
        .await?
        .iter()
    {
        // `realm::getGroupById` then `buildGroupPath`: another realm's group is null.
        match group_path(target, g.str("group_id")).await? {
            Some(path) => paths.push(json!(path)),
            None => {
                return Err(format!(
                    "java.lang.NullPointerException: group {} of federated user {id}",
                    g.str("group_id")
                ));
            }
        }
    }
    rep.insert("groups".into(), Value::Array(paths));
    Ok(Value::Object(rep))
}

fn dechunk(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    loop {
        let end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk size")?;
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..end])
                .map_err(|e| e.to_string())?
                .trim(),
            16,
        )
        .map_err(|e| e.to_string())?;
        rest = &rest[end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// What `StripSecretsUtils` took away, from the stored rows (`internal = true`).
async fn unstrip(target: &crate::realm::Realm, rep: &mut Map<String, Value>) -> Result<(), String> {
    // The realm's own representation, internal: the SMTP password.
    if let Ok(Value::Object(internal)) = serde_json::from_str(&crate::realm::rep::internal(target))
    {
        if let Some(smtp) = internal.get("smtpServer") {
            rep.insert("smtpServer".into(), smtp.clone());
        }
    }
    // Client secrets (`exportClient`: the stored secret) and the rotated secret attribute.
    if let Some(Value::Array(clients)) = rep.get_mut("clients") {
        for c in clients.iter_mut() {
            let Value::Object(m) = c else { continue };
            let id = m
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let Some(client) = target.client_by_id(&id) else {
                continue;
            };
            match &client.secret {
                Some(secret) => {
                    m.insert("secret".into(), json!(secret));
                }
                None => {
                    m.remove("secret");
                }
            }
            let rows = crate::store::backend()
                .select("client_attributes", &[("client_id", json!(id))])
                .await?;
            if let Some(Value::Object(attrs)) = m.get_mut("attributes") {
                for row in rows.iter() {
                    if row.str("name") == "client.secret.rotated" {
                        attrs.insert("client.secret.rotated".into(), row.value("value").clone());
                    }
                }
            }
        }
    }
    // Identity providers: the stored configuration.
    if let Some(Value::Array(idps)) = rep.get_mut("identityProviders") {
        for idp in idps.iter_mut() {
            let Value::Object(m) = idp else { continue };
            let alias = m.get("alias").and_then(Value::as_str).unwrap_or_default();
            let Some(stored) = target
                .identity_providers
                .iter()
                .find(|p| p.alias.as_deref() == Some(alias))
            else {
                continue;
            };
            if let Some(Value::Object(config)) = m.get_mut("config") {
                for (k, v) in &stored.config {
                    if config.get(k).and_then(Value::as_str)
                        == Some(crate::realm::idps::SECRET_VALUE)
                    {
                        config.insert(k.clone(), json!(v));
                    }
                }
            }
        }
    }
    // Components: `component.getConfig()`, every stored key.
    let rows = crate::store::backend()
        .select("component_config", &[])
        .await?;
    let mut configs: std::collections::HashMap<String, Map<String, Value>> = Default::default();
    for row in rows.iter() {
        let entry = configs
            .entry(row.str("component_id").to_owned())
            .or_default();
        let list = entry
            .entry(row.str("name").to_owned())
            .or_insert_with(|| json!([]));
        if let Value::Array(values) = list {
            values.push(row.value("value").clone());
        }
    }
    if let Some(Value::Object(components)) = rep.get_mut("components") {
        restore_components(components, &configs);
    }
    Ok(())
}

fn restore_components(
    components: &mut Map<String, Value>,
    configs: &std::collections::HashMap<String, Map<String, Value>>,
) {
    for list in components.values_mut() {
        let Value::Array(items) = list else { continue };
        for c in items.iter_mut() {
            let Value::Object(m) = c else { continue };
            let id = m
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            m.insert(
                "config".into(),
                Value::Object(configs.get(&id).cloned().unwrap_or_default()),
            );
            if let Some(Value::Object(subs)) = m.get_mut("subComponents") {
                restore_components(subs, configs);
            }
        }
    }
}

/// `searchForUserStream(realm, Map.of())` (every user, service accounts included, by username), each as
/// `ExportUtils.exportUser(session, realm, user, new ExportOptions(), true)`.
async fn realm_users(target: &crate::realm::Realm) -> Result<Vec<Value>, String> {
    let rows = crate::store::backend()
        .select("user_entity", &[("realm_id", json!(target.id))])
        .await?;
    let mut ids: Vec<(String, String)> = rows
        .iter()
        .map(|r| (r.str("username").to_owned(), r.str("id").to_owned()))
        .collect();
    ids.sort();
    let mut out = Vec::with_capacity(ids.len());
    for (_, id) in ids {
        if let Some(user) = crate::users::by_id(&id).await? {
            out.push(export_user(target, &user).await?);
        }
    }
    Ok(out)
}

/// `ExportUtils.exportUser(..., internal = true)` with groups and roles.
async fn export_user(
    target: &crate::realm::Realm,
    user: &crate::users::User,
) -> Result<Value, String> {
    let mut rep: Map<String, Value> =
        match serde_json::from_str(&crate::admin::users::basic_representation(target, user)) {
            Ok(Value::Object(m)) => m,
            _ => return Err(format!("user {} has no representation", user.username)),
        };
    let user_key = [("user_id", json!(user.id))];
    let links = crate::store::backend()
        .select("federated_identity", &user_key)
        .await?;
    if !links.is_empty() {
        let links: Vec<Value> = links
            .iter()
            .map(|l| {
                let mut m = Map::new();
                m.insert("identityProvider".into(), json!(l.str("identity_provider")));
                m.insert("userId".into(), json!(l.str("federated_user_id")));
                if let Some(name) = l.opt("federated_username") {
                    m.insert("userName".into(), json!(name));
                }
                Value::Object(m)
            })
            .collect();
        rep.insert("federatedIdentities".into(), Value::Array(links));
    }
    let mut realm_roles: Vec<Value> = Vec::new();
    let mut client_roles: Map<String, Value> = Map::new();
    for id in &user.role_ids {
        let Some(role) = target.roles.get(id) else {
            continue;
        };
        match &role.client {
            None => realm_roles.push(json!(role.name)),
            Some(c) => {
                let app = target
                    .client_by_id(c)
                    .map(|c| c.client_id.clone())
                    .unwrap_or_default();
                if let Value::Array(list) = client_roles.entry(app).or_insert_with(|| json!([])) {
                    list.push(json!(role.name));
                }
            }
        }
    }
    if !realm_roles.is_empty() {
        rep.insert("realmRoles".into(), Value::Array(realm_roles));
    }
    if !client_roles.is_empty() {
        rep.insert("clientRoles".into(), Value::Object(client_roles));
    }
    let credentials: Vec<Value> = user
        .credentials
        .iter()
        .map(|c| {
            let mut m = Map::new();
            m.insert("id".into(), json!(c.id));
            m.insert("type".into(), json!(c.kind));
            if let Some(label) = &c.user_label {
                m.insert("userLabel".into(), json!(label));
            }
            if let Some(d) = c.created_date {
                m.insert("createdDate".into(), json!(d));
            }
            m.insert("secretData".into(), json!(c.secret_data));
            m.insert("credentialData".into(), json!(c.credential_data));
            Value::Object(m)
        })
        .collect();
    rep.insert("credentials".into(), Value::Array(credentials));
    if let Some(link) = &user.federation_link {
        rep.insert("federationLink".into(), json!(link));
    }
    // Grants: `session.users().getConsentsStream(realm, user.getId())`.
    let consents = consents(
        target,
        &user.id,
        crate::providers::custom_storage::storage_id(&user.id).is_none(),
    )
    .await?;
    if !consents.is_empty() {
        rep.insert("clientConsents".into(), Value::Array(consents));
    }
    rep.insert("notBefore".into(), json!(user.not_before));
    if let Some(client) = user
        .service_account_client_link
        .as_deref()
        .and_then(|c| target.client_by_id(c))
    {
        rep.insert("serviceAccountClientId".into(), json!(client.client_id));
    }
    let mut paths = Vec::new();
    for g in &user.groups {
        if let Some(path) = group_path(target, &g.id).await? {
            paths.push(json!(path));
        }
    }
    rep.insert("groups".into(), Value::Array(paths));
    Ok(Value::Object(rep))
}

/// `UserStorageManager.getConsentsStream(realm, userId)`, each as `ModelToRepresentation.toRepresentation(
/// UserConsentModel)`: `JpaUserProvider`'s `USER_CONSENT` rows for a local id, `JpaUserFederatedStorageProvider`'s
/// `FED_USER_CONSENT` rows otherwise (both queries unordered; stored order here). A consent whose client is gone
/// (`toConsentModel`: `client == null`) is skipped as the providers do; a granted scope is a client scope's name or,
/// for a client used as a scope (`KeycloakModelUtils.findClientScopeById`), that client's clientId.
async fn consents(
    target: &crate::realm::Realm,
    user_id: &str,
    local: bool,
) -> Result<Vec<Value>, String> {
    let backend = crate::store::backend();
    let (consent_table, scope_table) = if local {
        ("user_consent", "user_consent_client_scope")
    } else {
        ("fed_user_consent", "fed_user_consent_cl_scope")
    };
    let mut out = Vec::new();
    for row in backend
        .select(consent_table, &[("user_id", json!(user_id))])
        .await?
        .iter()
    {
        let client_id = match row.value("client_id").as_str() {
            Some(internal) => target.client_by_id(internal).map(|c| c.client_id.clone()),
            None => {
                let internal = crate::providers::custom_storage::keycloak_id(
                    row.value("client_storage_provider")
                        .as_str()
                        .unwrap_or_default(),
                    row.value("external_client_id").as_str().unwrap_or_default(),
                );
                crate::providers::custom_storage::hardcoded_by_id(&target.id, &internal)
                    .await?
                    .and_then(|c| c.client_id)
            }
        };
        let Some(client_id) = client_id else { continue };
        let mut scopes = Vec::new();
        for s in backend
            .select(scope_table, &[("user_consent_id", json!(row.str("id")))])
            .await?
            .iter()
        {
            let scope_id = s.str("scope_id");
            if let Some(scope) = target.client_scope(scope_id) {
                scopes.push(json!(scope.name));
            } else if let Some(client) = target.client_by_id(scope_id) {
                scopes.push(json!(client.client_id));
            }
        }
        let num = |name: &str| {
            let v = row.value(name);
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        let mut m = Map::new();
        m.insert("clientId".into(), json!(client_id));
        m.insert("grantedClientScopes".into(), Value::Array(scopes));
        if let Some(d) = num("created_date") {
            m.insert("createdDate".into(), json!(d));
        }
        if let Some(d) = num("last_updated_date") {
            m.insert("lastUpdatedDate".into(), json!(d));
        }
        out.push(Value::Object(m));
    }
    Ok(out)
}

/// `ModelToRepresentation.buildGroupPath`.
async fn group_path(target: &crate::realm::Realm, id: &str) -> Result<Option<String>, String> {
    let mut segments: Vec<String> = Vec::new();
    let mut current = Some(id.to_owned());
    let mut depth = 0;
    while let Some(gid) = current {
        let rows = crate::store::backend()
            .select("keycloak_group", &[("id", json!(gid))])
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if row.str("realm_id") != target.id {
            return Ok(None);
        }
        segments.push(row.str("name").replace('/', "~/"));
        current = row
            .opt("parent_group")
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned);
        depth += 1;
        if depth > 1000 {
            break;
        }
    }
    segments.reverse();
    Ok(Some(format!("/{}", segments.join("/"))))
}

// ---------------------------------------------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------------------------------------------

/// A parsed import source: the realms to import with their users files.
pub struct Prepared {
    settings: Import,
    root: Option<PathBuf>,
    /// singleFile: the parsed realms (`ImportUtils.getRealmsFromStream`), keyed by name.
    reps: Option<Vec<(String, Value)>>,
}

/// The construction of a startup import's providers (`new ExportImportManager(session)`, plus
/// `isImportMasterIncluded`), which logs "Importing from directory" and may fail.
pub type Construct = Box<dyn FnOnce() -> Result<Vec<Prepared>, Failure> + Send>;

enum Deferred {
    Pending(Construct),
    Done(Result<Vec<Prepared>, Failure>),
}

static DEFERRED: std::sync::Mutex<Option<Deferred>> = std::sync::Mutex::new(None);

/// Registers the startup import (`--import-realm`, `kc.sh import`) whose providers `KeycloakApplication.bootstrap`
/// constructs inside the boot transaction: after the database is migrated, before the master realm is created (whose
/// realm then fills the main thread's MDC), so the "Importing from directory" line carries an empty MDC.
pub fn defer_startup_import(construct: Construct) {
    *DEFERRED.lock().unwrap_or_else(|e| e.into_inner()) = Some(Deferred::Pending(construct));
}

/// `KeycloakApplication.bootstrap`'s `new ExportImportManager(session)`: constructs the registered startup import, if
/// any and not done yet. The stores' bootstraps call it before they look for the master realm.
pub fn construct_startup_import() {
    let mut deferred = DEFERRED.lock().unwrap_or_else(|e| e.into_inner());
    *deferred = match deferred.take() {
        Some(Deferred::Pending(construct)) => Some(Deferred::Done(construct())),
        other => other,
    };
}

/// Whether constructing the startup import failed: `new ExportImportManager(session)` (or `isImportMasterIncluded`)
/// threw inside the boot transaction, so the bootstrap stops before the master realm is looked for or created and
/// the caller reports the failure from [`take_startup_import`].
pub fn startup_import_failed() -> bool {
    matches!(
        &*DEFERRED.lock().unwrap_or_else(|e| e.into_inner()),
        Some(Deferred::Done(Err(_)))
    )
}

/// Whether a startup import was constructed and is still to run: `KeycloakApplication.bootstrap` creates the temporary
/// admin after `runImport()`, so a new install with one leaves it for [`temporary_admin_after_import`].
pub fn startup_import_pending() -> bool {
    matches!(
        &*DEFERRED.lock().unwrap_or_else(|e| e.into_inner()),
        Some(Deferred::Done(Ok(_)))
    )
}

/// `KeycloakApplication.bootstrap` on a new install: `exportImportManager.isImportMasterIncluded()`, whether a
/// constructed startup import brings the admin realm, in which case `ApplianceBootstrap.createMasterRealm` is skipped
/// and the import creates master. A provider that fails to answer (an unreadable single file) ends the boot
/// transaction as a failed construction does: [`startup_import_failed`] then holds and the caller reports it.
pub fn startup_import_includes_master() -> bool {
    let mut deferred = DEFERRED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(Deferred::Done(Ok(providers))) = deferred.as_mut() else {
        return false;
    };
    // `importProviders.stream().anyMatch(...)`: the first provider that brings master ends the search.
    let mut failure = None;
    let mut included = false;
    for p in providers.iter_mut() {
        match p.master_included() {
            Ok(true) => {
                included = true;
                break;
            }
            Ok(false) => {}
            Err(f) => {
                failure = Some(f);
                break;
            }
        }
    }
    if let Some(f) = failure {
        *deferred = Some(Deferred::Done(Err(f)));
        return false;
    }
    included
}

/// The constructed startup import's providers (constructed now if no bootstrap did), or `None` when none was
/// registered.
pub fn take_startup_import() -> Option<Result<Vec<Prepared>, Failure>> {
    construct_startup_import();
    match DEFERRED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        Some(Deferred::Done(result)) => Some(result),
        _ => None,
    }
}

/// `KeycloakApplication.bootstrap`'s `createTemporaryAdmin` after `runImport()` on a new install with a startup import
/// (`realm::admin_after_import`; the new installs without one created it with the master realm). Its
/// `RuntimeException` aborts the startup as a failed import does.
pub async fn temporary_admin_after_import(config: &crate::config::Config) -> Result<(), Failure> {
    if !crate::realm::admin_after_import() {
        return Ok(());
    }
    crate::realm::temp_admin::create_after_import(config)
        .await
        .map_err(|m| Failure::new("java.lang.RuntimeException", m))
}

/// The end of a new install's boot transaction once the startup import and `createTemporaryAdmin` ran: committed on
/// success; a failure in either rolls the whole bootstrap back (`realm::end_new_install`) and is reported as it was.
/// A commit that fails is the startup's failure.
pub async fn end_new_install(outcome: Result<(), Failure>) -> Result<(), Failure> {
    match (
        crate::realm::end_new_install(outcome.is_ok()).await,
        outcome,
    ) {
        (Ok(()), outcome) => outcome,
        (Err(e), Ok(())) => Err(Failure::new("java.lang.RuntimeException", e)),
        (Err(e), Err(mut failure)) => {
            failure.messages.push(e);
            Err(failure)
        }
    }
}

/// `DirImportProviderFactory.create` / `SingleFileImportProviderFactory.create`: the directory must exist.
pub fn prepare(settings: &Import, ctx: Context<'_>) -> Result<Prepared, Failure> {
    let root = match settings {
        Import::Dir { dir, .. } => {
            let root = dir.as_deref().map_or_else(default_dir, PathBuf::from);
            if !root.exists() {
                return Err(Failure::new(
                    "java.lang.IllegalStateException",
                    format!("Directory {} doesn't exist", root.display()),
                ));
            }
            let absolute = absolute(&root.to_string_lossy());
            info(
                ctx,
                DIR_IMPORT,
                &format!("Importing from directory {}", absolute.display()),
            );
            Some(root)
        }
        Import::SingleFile { .. } => None,
    };
    Ok(Prepared {
        settings: settings.clone(),
        root,
        reps: None,
    })
}

impl Prepared {
    /// `ImportProvider.isMasterRealmExported()`.
    pub fn master_included(&mut self) -> Result<bool, Failure> {
        match &self.settings {
            Import::Dir { .. } => Ok(self.realm_names()?.iter().any(|n| n == ADMIN_REALM)),
            Import::SingleFile { .. } => {
                self.load_single_file()?;
                Ok(self
                    .reps
                    .as_ref()
                    .is_some_and(|r| r.iter().any(|(n, _)| n == ADMIN_REALM)))
            }
        }
    }

    /// `DirImportProvider.getRealmsToImport()`: every `*-realm.json`, master first.
    fn realm_names(&self) -> Result<Vec<String>, Failure> {
        let root = self.root.as_ref().expect("dir provider");
        let mut names = Vec::new();
        let entries = std::fs::read_dir(root).map_err(|_| {
            Failure::new(
                "java.lang.NullPointerException",
                format!(
                    "Directory not found: {}",
                    root.file_name()
                        .map(|n| n.to_string_lossy())
                        .unwrap_or_default()
                ),
            )
        })?;
        let mut files: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with("-realm.json"))
            .collect();
        files.sort();
        for f in files {
            let name = f[..f.len() - "-realm.json".len()].to_owned();
            if name == ADMIN_REALM {
                names.insert(0, name);
            } else {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn load_single_file(&mut self) -> Result<(), Failure> {
        if self.reps.is_some() {
            return Ok(());
        }
        let Import::SingleFile { file, .. } = &self.settings else {
            return Ok(());
        };
        let path = PathBuf::from(file);
        let text = read(&path).map_err(|e| Failure::wrapped("Failed to run import", e))?;
        let parsed: Value =
            parse_json(&text).map_err(|e| Failure::wrapped("Failed to run import", e))?;
        let mut reps: Vec<(String, Value)> = Vec::new();
        let mut add = |rep: Value| {
            let name = rep
                .get("realm")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match reps.iter_mut().find(|(n, _)| *n == name) {
                Some(slot) => slot.1 = rep,
                None => reps.push((name, rep)),
            }
        };
        match parsed {
            Value::Array(items) => {
                for item in items {
                    if item.is_object() {
                        add(item);
                    } else {
                        break;
                    }
                }
            }
            Value::Object(_) => add(parsed),
            _ => {}
        }
        self.reps = Some(reps);
        Ok(())
    }

    /// `ImportProvider.importModel()`.
    pub async fn run(&mut self, ctx: Context<'_>) -> Result<(), Failure> {
        match self.settings.clone() {
            Import::Dir {
                realm, strategy, ..
            } => {
                match &realm {
                    Some(name) => {
                        info(
                            ctx,
                            SERVICES,
                            &format!(
                                "KC-SERVICES0031: Import of realm '{name}' requested. Strategy: {}",
                                strategy.name()
                            ),
                        );
                        crate::stack::debug_boxed(|| self.import_dir_realm(name, strategy, ctx))
                            .await?;
                    }
                    None => {
                        info(
                            ctx,
                            SERVICES,
                            &format!(
                                "KC-SERVICES0030: Full model import requested. Strategy: {}",
                                strategy.name()
                            ),
                        );
                        for name in self.realm_names()? {
                            crate::stack::debug_boxed(|| {
                                self.import_dir_realm(&name, strategy, ctx)
                            })
                            .await?;
                        }
                    }
                }
                info(
                    ctx,
                    SERVICES,
                    "KC-SERVICES0032: Import finished successfully",
                );
            }
            Import::SingleFile { file, strategy } => {
                info(
                    ctx,
                    FILE_IMPORT,
                    &format!("Full importing from file {}", absolute(&file).display()),
                );
                self.load_single_file()?;
                let reps = self.reps.clone().unwrap_or_default();
                crate::stack::debug_boxed(|| import_realms(&reps, strategy, ctx)).await?;
            }
        }
        Ok(())
    }

    /// `DirImportProvider.importRealm`.
    async fn import_dir_realm(
        &self,
        name: &str,
        strategy: Strategy,
        ctx: Context<'_>,
    ) -> Result<(), Failure> {
        let root = self.root.clone().expect("dir provider");
        let realm_file = root.join(format!("{name}-realm.json"));
        let mut user_files: Vec<PathBuf> = std::fs::read_dir(&root)
            .map_err(|e| io(&root, &e))?
            .filter_map(|e| e.ok())
            .filter(|e| users_file(&e.file_name().to_string_lossy(), name))
            .map(|e| e.path())
            .collect();
        user_files.sort();
        let mut federated_files: Vec<PathBuf> = std::fs::read_dir(&root)
            .map_err(|e| io(&root, &e))?
            .filter_map(|e| e.ok())
            .filter(|e| federated_users_file(&e.file_name().to_string_lossy(), name))
            .map(|e| e.path())
            .collect();
        federated_files.sort();
        let text = read(&realm_file)?;
        let mut rep = parse_json(&text)?;
        let rep_name = rep
            .get("realm")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if rep_name != name {
            return Err(Failure::new(
                "java.lang.IllegalStateException",
                format!(
                    "File name / realm name mismatch. {name}-realm.json, contains realm {rep_name}. File name should be {rep_name}-realm.json"
                ),
            ));
        }
        // The users files' users join the realm's own.
        let mut imported_files = Vec::new();
        for file in &user_files {
            let text = read(file).map_err(|e| {
                Failure::wrapped(&format!("Error during import: {}", e.messages[0]), e)
            })?;
            let doc = parse_json(&text).map_err(|e| {
                Failure::wrapped(&format!("Error during import: {}", e.messages[0]), e)
            })?;
            if let Some(file_realm) = doc.get("realm").and_then(Value::as_str)
                && file_realm != name
            {
                return Err(Failure::new(
                    "java.lang.IllegalStateException",
                    format!(
                        "Trying to import users into invalid realm. Realm name: {name}, Expected realm name: {file_realm}"
                    ),
                ));
            }
            if let (Some(Value::Array(users)), Value::Object(m)) = (doc.get("users"), &mut rep) {
                let list = m.entry("users").or_insert_with(|| json!([]));
                if let Value::Array(list) = list {
                    list.extend(users.iter().cloned());
                }
            }
            imported_files.push(absolute(&file.to_string_lossy()));
        }
        let mut user_lines: Vec<String> = imported_files
            .iter()
            .map(|f| format!("Imported users from {}", f.display()))
            .collect();
        // `importUsers(realmName, federatedUserFiles, true)`: their `federatedUsers` join the realm's own.
        for file in &federated_files {
            let text = read(file).map_err(|e| {
                Failure::wrapped(&format!("Error during import: {}", e.messages[0]), e)
            })?;
            let doc = parse_json(&text).map_err(|e| {
                Failure::wrapped(&format!("Error during import: {}", e.messages[0]), e)
            })?;
            if let Some(file_realm) = doc.get("realm").and_then(Value::as_str)
                && file_realm != name
            {
                return Err(Failure::new(
                    "java.lang.IllegalStateException",
                    format!(
                        "Trying to import users into invalid realm. Realm name: {name}, Expected realm name: {file_realm}"
                    ),
                ));
            }
            if let (Some(Value::Array(users)), Value::Object(m)) =
                (doc.get("federatedUsers"), &mut rep)
            {
                let list = m.entry("federatedUsers").or_insert_with(|| json!([]));
                if let Value::Array(list) = list {
                    list.extend(users.iter().cloned());
                }
            }
            user_lines.push(format!(
                "Imported federated users from {}",
                absolute(&file.to_string_lossy()).display()
            ));
        }
        crate::stack::debug_boxed(|| import_realm(&rep, strategy, ctx, &user_lines)).await?;
        Ok(())
    }
}

/// `ExportImportManager.getStartupImportProviders()` for an import at startup (`keycloak.migration.dir` set without an
/// action): a `singleFile` provider for every `*.json` file in the directory that is neither `-realm.json` nor
/// `-users-`, then the `dir` provider over it, all with strategy `IGNORE_EXISTING`; any other entry (a directory, a
/// file without the extension) is skipped with a debug record. Keycloak streams the factories out of
/// a `HashMap` keyed by id, where `singleFile` (bucket 10) comes before `dir` (bucket 12): the oracle lists the
/// directory and logs the skipped entries before "Importing from directory", and imports the single files first.
pub fn startup_providers(
    dir: &str,
    realm: Option<String>,
    ctx: Context<'_>,
) -> Result<Vec<Prepared>, Failure> {
    let strategy = Strategy::IgnoreExisting;
    let mut providers = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|_| Failure::new("java.lang.NullPointerException", "directory not found"))?;
    let mut entries: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    let mut files = Vec::new();
    for name in entries {
        // `Files.exists && Files.isRegularFile && endsWith(".json")` on the entry's path, or a debug record naming the
        // entry as `File.toString()` writes it (the import directory, `/`, the name).
        let path = Path::new(dir).join(&name);
        if !(path.is_file() && name.ends_with(".json")) {
            logging::log_lazy(
                logging::Level::Debug,
                EXPORT_IMPORT_MANAGER,
                ctx.thread,
                if ctx.thread == "main" { 1 } else { 0 },
                || {
                    format!(
                        "Ignoring import file because it is not a valid file: {}",
                        path.display()
                    )
                },
            );
            continue;
        }
        if !name.contains("-realm.json") && !name.contains("-users-") {
            files.push(name);
        }
    }
    for f in files {
        let file = absolute(&Path::new(dir).join(f).to_string_lossy());
        providers.push(prepare(
            &Import::SingleFile {
                file: file.to_string_lossy().into_owned(),
                strategy,
            },
            ctx,
        )?);
    }
    providers.push(prepare(
        &Import::Dir {
            dir: Some(dir.to_owned()),
            realm,
            strategy,
        },
        ctx,
    )?);
    Ok(providers)
}

/// `name.matches(realmName + "-federated-users-[0-9]+\\.json")`.
fn federated_users_file(file: &str, realm: &str) -> bool {
    file.strip_prefix(realm)
        .and_then(|r| r.strip_prefix("-federated-users-"))
        .and_then(|r| r.strip_suffix(".json"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// `name.matches(realmName + "-users-[0-9]+\\.json")`.
fn users_file(file: &str, realm: &str) -> bool {
    file.strip_prefix(realm)
        .and_then(|r| r.strip_prefix("-users-"))
        .and_then(|r| r.strip_suffix(".json"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

fn read(path: &Path) -> Result<String, Failure> {
    let bytes = std::fs::read(path).map_err(|e| io(path, &e))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(replace_placeholders(&text))
}

/// `AbstractFileBasedImportProvider.parseFile` with placeholders replaced: `${NAME}` / `${NAME:default}` from the
/// environment (`StringPropertyReplacer` over `System.getenv`); unresolved ones stay.
fn replace_placeholders(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &after[..end];
        let (name, default) = match inner.split_once(':') {
            Some((n, d)) => (n, Some(d)),
            None => (inner, None),
        };
        match std::env::var(name)
            .ok()
            .or_else(|| default.map(str::to_owned))
        {
            Some(v) if !name.is_empty() => out.push_str(&v),
            _ => out.push_str(&rest[start..start + 2 + end + 1]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Jackson's reading of a file: its first syntax error, as Jackson words the common ones.
fn parse_json(text: &str) -> Result<Value, Failure> {
    serde_json::from_str(text).map_err(|e| {
        let token: String = text
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        let message = if !token.is_empty() && !matches!(token.as_str(), "true" | "false" | "null") {
            // Jackson's location: where the reader stopped, one character past the token unless the input ended.
            let start = text.len() - text.trim_start().len();
            let before = &text[..start];
            let line = 1 + before.matches('\n').count();
            let line_start = before.rfind('\n').map_or(0, |i| i + 1);
            let end = start + token.len();
            let mut column = text[line_start..end].chars().count() + 1;
            if end < text.len() {
                column += 1;
            }
            format!(
                "Unrecognized token '{token}': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: {line}, column: {column}]"
            )
        } else {
            e.to_string()
        };
        Failure::new("com.fasterxml.jackson.core.JsonParseException", message)
    })
}

/// `ImportUtils.importRealms`: the admin realm first, then the others; management clients re-created when the admin
/// realm was imported.
async fn import_realms(
    reps: &[(String, Value)],
    strategy: Strategy,
    ctx: Context<'_>,
) -> Result<(), Failure> {
    let mut master_imported = false;
    for (name, rep) in reps {
        if name == ADMIN_REALM
            && crate::stack::debug_boxed(|| import_realm(rep, strategy, ctx, &[])).await?
        {
            master_imported = true;
        }
    }
    for (name, rep) in reps {
        if name != ADMIN_REALM {
            crate::stack::debug_boxed(|| import_realm(rep, strategy, ctx, &[])).await?;
        }
    }
    if master_imported {
        for r in crate::realm::realms() {
            if r.column_str("master_admin_client").is_none() {
                info(
                    ctx,
                    IMPORT_UTILS,
                    &format!(
                        "Re-created management client in master realm for realm '{}'",
                        r.name
                    ),
                );
            }
        }
    }
    Ok(())
}

/// `ImportUtils.importRealm`: an existing realm is kept (`IGNORE_EXISTING`) or removed first; the import is
/// `RealmManager.importRealm` (the admin realm import). `user_lines` are the users files' lines, logged once their
/// users are in.
async fn import_realm(
    rep: &Value,
    strategy: Strategy,
    ctx: Context<'_>,
    user_lines: &[String],
) -> Result<bool, Failure> {
    let name = rep
        .get("realm")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if let Some(existing) = crate::realm::realm(&name) {
        // `ImportUtils.importRealm`: `session.getContext().setRealm(realm)` for an existing realm, `setRealm(null)`
        // once it is removed.
        logging::mdc_put(ctx.thread, "realmName", &name);
        if strategy == Strategy::IgnoreExisting {
            info(
                ctx,
                IMPORT_UTILS,
                &format!("Realm '{name}' already exists. Import skipped"),
            );
            return Ok(false);
        }
        info(
            ctx,
            IMPORT_UTILS,
            &format!("Realm '{name}' already exists. Removing it before import"),
        );
        crate::stack::debug_boxed(|| remove_realm(&existing))
            .await
            .map_err(server)?;
        logging::mdc_remove(ctx.thread, "realmName");
    }
    // `RealmManager.importRealm` builds the realm's client models, so with the `client-types` feature the first import
    // in a process that has built none yet loads the global client types: on a new install whose import brings the
    // admin realm, `createMasterRealm` is skipped and the line comes here, between `KC-SERVICES0030` and the realm's
    // "imported" line (oracle, `tests/process/client_types_master_import`). Once per process.
    crate::realm::features::log_global_client_types_loaded();
    let body = serde_json::to_vec(rep).unwrap_or_default();
    let imported = crate::stack::debug_boxed(|| crate::admin::realms::import(&body));
    let (outcome, server_failure) = crate::realm::import::capture_server_failure(
        crate::realm::import::with_log_thread(ctx.thread, imported),
    )
    .await;
    match outcome {
        Ok(_) => {}
        // A non-model exception (`RuntimeException("Invalid client c1: ...")`): the command line reports its message
        // (`ExecutionExceptionHandler`), the request's uncaught-error record is not written.
        Err(_) if server_failure.is_some() => {
            let exception = server_failure.unwrap_or_default();
            let class = if exception.starts_with("java.lang.IllegalArgumentException: ") {
                "java.lang.IllegalArgumentException"
            } else {
                "java.lang.RuntimeException"
            };
            let message = crate::admin::java_message(&exception).unwrap_or(&exception);
            return Err(Failure::new(class, message));
        }
        Err(response) => {
            let message = serde_json::from_slice::<Value>(&response.body)
                .ok()
                .and_then(|v| {
                    v.get("errorMessage")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| {
                    format!("the import of realm '{name}' failed ({})", response.status)
                });
            return Err(Failure::new("org.keycloak.models.ModelException", message));
        }
    }
    for line in user_lines {
        info(ctx, DIR_IMPORT, line);
    }
    if ctx.action_set {
        info(ctx, IMPORT_UTILS, &format!("Realm '{name}' imported"));
    }
    Ok(true)
}

/// `RealmProvider.removeRealm(id)` (`RealmManager.removeRealm`'s rows). `ImportUtils.importRealm` calls the provider,
/// not `RealmManager.removeRealm`, so `UserSessionProvider.onRealmRemoved` never runs: the realm's user sessions stay
/// and live on in the realm imported under the same id (the old suite's `ExportImportTest` full dir and single-file
/// imports overwrite `master` and its admin client refreshes its token afterwards; oracle 10/10).
async fn remove_realm(realm: &crate::realm::Realm) -> Result<(), String> {
    let backend = crate::store::backend();
    let mut writes = crate::admin::realm_removal::writes(backend, realm).await?;
    writes.retain(|w| {
        !matches!(
            w,
            crate::store::Write::DeleteIn {
                table: "offline_user_session" | "offline_client_session",
                ..
            }
        )
    });
    backend.execute(&writes).await?;
    crate::admin::attack_detection::realm_removed(realm);
    crate::realm::reload().await
}

// ---------------------------------------------------------------------------------------------------------------
// Jackson's DefaultPrettyPrinter
// ---------------------------------------------------------------------------------------------------------------

/// `JsonSerialization.prettyMapper` output: objects one entry per line indented by two spaces per object level,
/// `"key" : value`, arrays inline (`[ a, b ]`, `[ {` ... `} ]`), `[ ]` and `{ }` when empty, no trailing newline.
pub fn pretty(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value, 0);
    out
}

fn write_value(out: &mut String, value: &Value, level: usize) {
    match value {
        Value::Object(m) => {
            if m.is_empty() {
                out.push_str("{ }");
                return;
            }
            out.push('{');
            let mut first = true;
            for (k, v) in m {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('\n');
                out.push_str(&"  ".repeat(level + 1));
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push_str(" : ");
                write_value(out, v, level + 1);
            }
            out.push('\n');
            out.push_str(&"  ".repeat(level));
            out.push('}');
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[ ]");
                return;
            }
            out.push_str("[ ");
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_value(out, v, level);
            }
            out.push_str(" ]");
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pretty_printing_follows_jacksons_default_printer() {
        let v = json!({"realm": "imp", "users": [{"id": "1", "groups": [], "credentials": [{"type": "password"}], "attributes": {}}], "list": ["a", "b"]});
        assert_eq!(
            pretty(&v),
            "{\n  \"list\" : [ \"a\", \"b\" ],\n  \"realm\" : \"imp\",\n  \"users\" : [ {\n    \"attributes\" : { },\n    \"credentials\" : [ {\n      \"type\" : \"password\"\n    } ],\n    \"groups\" : [ ],\n    \"id\" : \"1\"\n  } ]\n}"
        );
        assert_eq!(pretty(&json!([{"a": 1}])), "[ {\n  \"a\" : 1\n} ]");
    }

    #[test]
    fn users_files_are_matched_by_realm_and_number() {
        assert!(users_file("dimp-users-0.json", "dimp"));
        assert!(users_file("dimp-users-12.json", "dimp"));
        assert!(!users_file("dimp-users-.json", "dimp"));
        assert!(!users_file("dimp-federated-users-0.json", "dimp"));
        assert!(federated_users_file("dimp-federated-users-0.json", "dimp"));
        assert!(!federated_users_file("dimp-users-0.json", "dimp"));
        assert!(!federated_users_file("dimp-federated-users-x.json", "dimp"));
        assert!(!users_file("other-users-0.json", "dimp"));
    }

    #[test]
    fn placeholders_come_from_the_environment_or_their_default() {
        assert_eq!(
            replace_placeholders("a ${KC_217_NOSUCH:dflt} b"),
            "a dflt b"
        );
        assert_eq!(replace_placeholders("${KC_217_NOSUCH}"), "${KC_217_NOSUCH}");
        assert_eq!(replace_placeholders("x ${"), "x ${");
    }

    #[test]
    fn jackson_words_an_unrecognized_token() {
        let e = parse_json("not json\n").unwrap_err();
        assert_eq!(
            e.messages,
            vec!["Unrecognized token 'not': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]".to_owned()]
        );
    }
}
