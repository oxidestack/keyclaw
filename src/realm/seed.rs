//! The master realm a first start creates (`KeycloakApplication.bootstrap` -> `ApplianceBootstrap.createMasterRealm`,
//! `createTemporaryAdmin`; persistence research §8). Its rows are the oracle's own, recorded into
//! `golden/master.json` by `tests/postgres.rs record_master_realm_golden`, replayed with:
//!
//! - every UUID replaced by a fresh one, consistently (ids and the UUID-valued `kid`s of the secret keys);
//! - fresh key material where the golden says `{{generated}}`: RSA keys of the configured size with Keycloak's
//!   self-signed certificate, 128-byte HMAC and 16-byte AES secrets (`DefaultKeyProviders`);
//! - the bootstrap admin's username, argon2 password hash and creation times, or no user rows without a password;
//! - the temporary admin service account's client id, secret and service-account username, or none of its rows
//!   without a client secret.

use serde_json::Value;
use std::collections::HashMap;

use super::{Table, Tables};
use crate::config::{Config, Source};
use crate::crypto;
use crate::logging::Level;

const GOLDEN: &str = include_str!("golden/master.json");
const GENERATED: &str = "{{generated}}";

/// `Config.getAdminRealm()`.
pub const ADMIN_REALM: &str = "master";

/// `BootstrapAdminOptions.DEFAULT_TEMP_ADMIN_USERNAME` and `DEFAULT_TEMP_ADMIN_SERVICE`.
const DEFAULT_TEMP_ADMIN: &str = "temp-admin";

/// The temporary admin from `bootstrap-admin-username`/`-password` (`KC_BOOTSTRAP_ADMIN_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAdmin {
    pub username: String,
    pub password: String,
}

impl BootstrapAdmin {
    /// The options, with `QuarkusKeycloakApplication.getOption`'s fallback: an option the user gave (its default does
    /// not count) wins, else the deprecated `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD`, each logging
    /// KC-SERVICES0110 when set. Username first, then password, as the oracle reads and logs them.
    pub fn from_config(config: &Config) -> Option<BootstrapAdmin> {
        let username = legacy_fallback(config, "bootstrap-admin-username", "KEYCLOAK_ADMIN");
        let password = legacy_fallback(
            config,
            "bootstrap-admin-password",
            "KEYCLOAK_ADMIN_PASSWORD",
        );
        BootstrapAdmin::new(username, password)
    }

    /// `createTemporaryAdmin`: a user only with a non-blank password; a blank username is `temp-admin`.
    fn new(username: Option<String>, password: Option<String>) -> Option<BootstrapAdmin> {
        let password = password.filter(|p| !p.trim().is_empty())?;
        let username = username
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TEMP_ADMIN.into());
        Some(BootstrapAdmin {
            // `KeycloakModelUtils.toLowerCaseSafe` on every stored username.
            username: username.to_lowercase(),
            password,
        })
    }
}

/// The temporary admin service account from `bootstrap-admin-client-id`/`-client-secret`
/// (`ApplianceBootstrap.createTemporaryMasterRealmAdminService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapClient {
    pub client_id: String,
    pub secret: String,
}

impl BootstrapClient {
    /// A service account only with a non-blank secret; a blank client id is `temp-admin`.
    pub fn from_config(config: &Config) -> Option<BootstrapClient> {
        let secret = config
            .value("bootstrap-admin-client-secret")
            .filter(|s| !s.trim().is_empty())?;
        let client_id = config
            .value("bootstrap-admin-client-id")
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TEMP_ADMIN.into());
        Some(BootstrapClient { client_id, secret })
    }

    /// `ServiceAccountConstants.SERVICE_ACCOUNT_USER_PREFIX` + client id, lower-cased as every stored username.
    pub fn service_account_username(&self) -> String {
        format!("service-account-{}", self.client_id).to_lowercase()
    }
}

/// What a first start creates beside the master realm (`QuarkusKeycloakApplication.createTemporaryAdmin`): the
/// temporary admin user, then the temporary admin service account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bootstrap {
    pub user: Option<BootstrapAdmin>,
    pub client: Option<BootstrapClient>,
}

impl Bootstrap {
    /// The user first (with the deprecated variables' warnings), then the service account.
    pub fn from_config(config: &Config) -> Bootstrap {
        Bootstrap {
            user: BootstrapAdmin::from_config(config),
            client: BootstrapClient::from_config(config),
        }
    }

    /// `createdTemporaryAdminUser` (KC-SERVICES0077) and `createdTemporaryAdminService` (KC-SERVICES0078), once the
    /// rows are written.
    pub fn log_created(&self) {
        if let Some(user) = &self.user {
            services(
                Level::Info,
                &format!(
                    "KC-SERVICES0077: Created temporary admin user with username {}",
                    user.username
                ),
            );
        }
        if let Some(client) = &self.client {
            services(
                Level::Info,
                &format!(
                    "KC-SERVICES0078: Created temporary admin service account with client id {}",
                    client.client_id
                ),
            );
        }
    }
}

/// The DEBUG records of creating a realm's defaults, once its rows are written: the default client
/// scopes ([`log_default_client_scopes_created`]), then the generated key providers ([`log_default_key_providers`]).
pub fn log_realm_defaults_created(tables: &Tables) {
    let Some(realm) = tables
        .rows("realm")
        .first()
        .map(|r| r.str("name").to_owned())
    else {
        return;
    };
    log_default_client_scopes_created(tables, &realm);
    let components = tables.rows("component");
    let providers: Vec<&str> = components.iter().map(|c| c.str("provider_id")).collect();
    log_default_key_providers(&realm, &providers);
}

/// `OIDCLoginProtocolFactory.addDefaults`' records for the scopes `createDefaultClientScopes` adds to a new realm:
/// `Client scope '%s' created in the realm '%s'.` for `acr`, `basic` and `service_account`
/// (`OIDCLoginProtocolFactory.java:434`, `:458`, `:486`), and for `acr` without `step-up-authentication` (the template
/// then has none) `Skip creating client scope 'acr' ...` (`:440`).
pub fn log_default_client_scopes_created(tables: &Tables, realm: &str) {
    let category = "org.keycloak.protocol.oidc.OIDCLoginProtocolFactory";
    let debug =
        |message: String| crate::logging::log_lazy(Level::Debug, category, "main", 1, || message);
    let realm_id = tables
        .rows("realm")
        .iter()
        .find(|r| r.str("name") == realm)
        .map(|r| r.str("id").to_owned())
        .unwrap_or_default();
    let has = |scope: &str| {
        tables
            .rows("client_scope")
            .iter()
            .any(|s| s.str("name") == scope && s.str("realm_id") == realm_id)
    };
    // `OID4VCLoginProtocolFactory.createDefaultClientScopes` runs first (OID4VCLoginProtocolFactory.java:122, :126).
    if super::features::enabled("oid4vc-vci") {
        let category = "org.keycloak.protocol.oid4vc.OID4VCLoginProtocolFactory";
        crate::logging::log_lazy(Level::Debug, category, "main", 1, || {
            format!("Create default scopes for realm {realm}")
        });
        if has(super::template::NATURAL_PERSON_SCOPE) {
            crate::logging::log_lazy(Level::Debug, category, "main", 1, || {
                "Add natural person scope".to_owned()
            });
        }
    }
    for scope in ["acr", "basic", "service_account"] {
        if has(scope) {
            debug(format!(
                "Client scope '{scope}' created in the realm '{realm}'."
            ));
        } else if scope == "acr" {
            debug(format!(
                "Skip creating client scope '{scope}' in the realm '{realm}' due the step-up authentication feature is disabled."
            ));
        }
    }
}

/// `DefaultKeyProviders.createProviders`' records: each provider it adds is validated by its factory, which generates
/// the key material and logs it ([`crate::realm::keys::log_generated`]), in the order it adds them (RSA, RSA-OAEP, HMAC,
/// AES); `providers` are the ones created.
pub fn log_default_key_providers(realm: &str, providers: &[&str]) {
    for provider in [
        "rsa-generated",
        "rsa-enc-generated",
        "hmac-generated",
        "aes-generated",
    ] {
        if providers.contains(&provider) {
            crate::realm::keys::log_generated(provider, realm);
        }
    }
}

fn services(level: Level, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "main",
        thread_id: 1,
        message,
    });
}

/// `Configuration.getOptionalKcValue` with `PropertyMappingInterceptor` disabled: a value the user gave, not the
/// option's default; an empty value counts as unset.
fn user_value(config: &Config, option: &str) -> Option<String> {
    config
        .get(option)
        .ok()
        .flatten()
        .filter(|r| r.source != Source::Default && !r.value.is_empty())
        .map(|r| r.value)
}

/// `QuarkusKeycloakApplication.getOption`.
fn legacy_fallback(config: &Config, option: &str, variable: &str) -> Option<String> {
    user_value(config, option).or_else(|| {
        let value = config.process_env.get(variable).cloned()?;
        services(
            Level::Warn,
            &format!(
                "KC-SERVICES0110: Environment variable '{variable}' is deprecated, use 'KC_{}' instead",
                option.to_uppercase().replace('-', "_")
            ),
        );
        Some(value)
    })
}

/// Generated RSA key sizes: `spi-keys--<provider>--key-size`, else 2048 (`AbstractGeneratedRsaKeyProviderFactory.init`).
pub fn rsa_key_size(config: &Config, provider: &str) -> usize {
    [
        format!("spi-keys--{provider}--key-size"),
        format!("spi-keys-{provider}-key-size"),
    ]
    .iter()
    .find_map(|k| config.value(k))
    .and_then(|v| v.trim().parse().ok())
    .unwrap_or(2048)
}

pub(crate) fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit() && !c.is_ascii_uppercase(),
        })
}

pub(crate) fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// The master realm's rows with the temporary admin user only (or none), ready to insert in table order.
pub fn master_realm(
    admin: Option<&BootstrapAdmin>,
    rsa_sizes: &HashMap<String, usize>,
) -> Result<Tables, String> {
    master_realm_with(
        &Bootstrap {
            user: admin.cloned(),
            client: None,
        },
        rsa_sizes,
    )
}

/// The tables of the master realm's golden with no rows: the store a new install starts from when the startup import
/// brings the admin realm and `createMasterRealm` is skipped.
pub fn empty_tables() -> Tables {
    let golden: Value = serde_json::from_str(GOLDEN).expect("master realm golden");
    Tables(
        golden["tables"]
            .as_array()
            .expect("tables")
            .iter()
            .map(|t| Table {
                name: t["name"].as_str().unwrap().to_owned(),
                columns: t["columns"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_str().unwrap().to_owned())
                    .collect(),
                rows: Vec::new(),
            })
            .collect(),
    )
}

/// The master realm's rows with what `bootstrap` asks for, ready to insert in table order.
///
/// The golden holds both the temporary admin user (the user row without `service_account_client_link`) and the
/// temporary admin service account (the client that row links to, and its service-account user); an unwanted one is
/// dropped with every row that names its id, which leaves the rows the oracle writes without it, in the same order.
pub fn master_realm_with(
    bootstrap: &Bootstrap,
    rsa_sizes: &HashMap<String, usize>,
) -> Result<Tables, String> {
    let golden: Value = serde_json::from_str(GOLDEN).expect("master realm golden");
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut remap = |v: &Value| -> Value {
        match v {
            Value::String(s) if is_uuid(s) => {
                Value::String(ids.entry(s.clone()).or_insert_with(crypto::uuid_v4).clone())
            }
            other => other.clone(),
        }
    };
    let mut tables = Vec::new();
    for t in golden["tables"].as_array().expect("tables") {
        let name = t["name"].as_str().unwrap().to_owned();
        let columns: Vec<String> = t["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        let rows: Vec<Vec<Value>> = t["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_array().unwrap().iter().map(&mut remap).collect())
            .collect();
        tables.push(Table {
            name,
            columns,
            rows,
        });
    }
    let mut tables = Tables(tables);
    let golden_ids = TemporaryAdmins::find(&tables);
    let mut unwanted = Vec::new();
    match &bootstrap.user {
        Some(user) => set_admin(&mut tables, &golden_ids.user, user),
        None => unwanted.push(golden_ids.user.clone()),
    }
    match &bootstrap.client {
        Some(client) => set_service_account(&mut tables, &golden_ids, client),
        None => unwanted.extend([
            golden_ids.client.clone(),
            golden_ids.service_account.clone(),
        ]),
    }
    for table in &mut tables.0 {
        table.rows.retain(|row| {
            !row.iter()
                .any(|v| v.as_str().is_some_and(|s| unwanted.iter().any(|u| u == s)))
        });
    }
    super::template::feature_executions(&mut tables);
    generate_keys(&mut tables, rsa_sizes)?;
    Ok(tables)
}

/// The ids of the golden's temporary admin user, temporary admin client and its service-account user.
struct TemporaryAdmins {
    user: String,
    client: String,
    service_account: String,
}

impl TemporaryAdmins {
    fn find(tables: &Tables) -> TemporaryAdmins {
        let users = tables.rows("user_entity");
        let user = users
            .iter()
            .find(|u| u.get("service_account_client_link").is_null())
            .expect("the golden's temporary admin user");
        let service_account = users
            .iter()
            .find(|u| !u.get("service_account_client_link").is_null())
            .expect("the golden's temporary admin service account");
        TemporaryAdmins {
            user: user.str("id").to_owned(),
            client: service_account
                .str("service_account_client_link")
                .to_owned(),
            service_account: service_account.str("id").to_owned(),
        }
    }
}

/// `DefaultKeyProviders`: what each generated provider stores where the golden has a placeholder.
pub(crate) fn generate_keys(
    tables: &mut Tables,
    rsa_sizes: &HashMap<String, usize>,
) -> Result<(), String> {
    let providers: HashMap<String, String> = tables
        .rows("component")
        .iter()
        .map(|c| (c.str("id").to_owned(), c.str("provider_id").to_owned()))
        .collect();
    let realm_name = tables
        .rows("realm")
        .first()
        .map(|r| r.str("name").to_owned())
        .unwrap_or_else(|| ADMIN_REALM.into());
    let table = tables
        .table_mut("component_config")
        .expect("component_config");
    let (cid, name, value) = (
        table.column("component_id"),
        table.column("name"),
        table.column("value"),
    );
    // One RSA key per provider; both generated at once.
    let wanted: Vec<String> = table
        .rows
        .iter()
        .filter(|r| r[name] == "privateKey" && r[value] == GENERATED)
        .map(|r| r[cid].as_str().unwrap_or_default().to_owned())
        .collect();
    let keys: HashMap<String, (crypto::RsaKey, i64)> = std::thread::scope(|scope| {
        let handles: Vec<_> = wanted
            .iter()
            .map(|component| {
                let provider = providers.get(component).cloned().unwrap_or_default();
                let bits = rsa_sizes.get(&provider).copied().unwrap_or(2048);
                scope.spawn(move || {
                    crypto::RsaKey::generate(bits).map(|k| (component.clone(), (k, now_millis())))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("key generation thread"))
            .collect::<Result<_, _>>()
    })?;
    for row in &mut table.rows {
        if row[value] != GENERATED {
            continue;
        }
        let component = row[cid].as_str().unwrap_or_default().to_owned();
        let generated = match row[name].as_str().unwrap_or_default() {
            "privateKey" => keys[&component].0.stored_private_key(),
            "certificate" => {
                let (key, at) = &keys[&component];
                crypto::b64(&key.self_signed_v1(&realm_name, *at))
            }
            "secret" => {
                let size = match providers.get(&component).map(String::as_str) {
                    Some("aes-generated") => 16,
                    _ => 128,
                };
                crypto::b64url(&crypto::random_bytes(size))
            }
            other => return Err(format!("no generator for component config {other}")),
        };
        row[value] = Value::String(generated);
    }
    Ok(())
}

fn set_admin(tables: &mut Tables, id: &str, admin: &BootstrapAdmin) {
    let created = now_millis();
    if let Some(users) = tables.table_mut("user_entity") {
        let (uid, username, at) = (
            users.column("id"),
            users.column("username"),
            users.column("created_timestamp"),
        );
        for row in users.rows.iter_mut().filter(|r| r[uid] == id) {
            row[username] = Value::String(admin.username.clone());
            row[at] = Value::from(created);
        }
    }
    if let Some(credentials) = tables.table_mut("credential") {
        let (uid, secret, data, at) = (
            credentials.column("user_id"),
            credentials.column("secret_data"),
            credentials.column("credential_data"),
            credentials.column("created_date"),
        );
        let (secret_data, credential_data) = crypto::argon2_password(&admin.password);
        for row in credentials.rows.iter_mut().filter(|r| r[uid] == id) {
            row[secret] = Value::String(secret_data.clone());
            row[data] = Value::String(credential_data.clone());
            row[at] = Value::from(now_millis());
        }
    }
}

fn set_service_account(tables: &mut Tables, ids: &TemporaryAdmins, client: &BootstrapClient) {
    if let Some(clients) = tables.table_mut("client") {
        let (id, client_id, secret) = (
            clients.column("id"),
            clients.column("client_id"),
            clients.column("secret"),
        );
        for row in clients
            .rows
            .iter_mut()
            .filter(|r| r[id] == ids.client.as_str())
        {
            row[client_id] = Value::String(client.client_id.clone());
            row[secret] = Value::String(client.secret.clone());
        }
    }
    if let Some(users) = tables.table_mut("user_entity") {
        let (uid, username, at) = (
            users.column("id"),
            users.column("username"),
            users.column("created_timestamp"),
        );
        for row in users
            .rows
            .iter_mut()
            .filter(|r| r[uid] == ids.service_account.as_str())
        {
            row[username] = Value::String(client.service_account_username());
            row[at] = Value::from(now_millis());
        }
    }
}

/// A SQL literal for a JSON value as `json_build_array` recorded it.
fn literal(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        other => format!("'{}'", other.to_string().replace('\'', "''")),
    }
}

/// The INSERT statements for `tables`, in order, each table's rows in their recorded physical order.
pub fn inserts(tables: &Tables, qualifier: &str) -> Vec<String> {
    let mut out = Vec::new();
    for table in &tables.0 {
        if table.rows.is_empty() {
            continue;
        }
        for chunk in table.rows.chunks(200) {
            let values: Vec<String> = chunk
                .iter()
                .map(|r| format!("({})", r.iter().map(literal).collect::<Vec<_>>().join(", ")))
                .collect();
            out.push(format!(
                "INSERT INTO {qualifier}{} ({}) VALUES {}",
                table.name,
                table.columns.join(", "),
                values.join(", ")
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seed_remaps_ids_consistently_and_fills_every_placeholder() {
        let admin = BootstrapAdmin {
            username: "admin".into(),
            password: "secret".into(),
        };
        let tables = master_realm(Some(&admin), &HashMap::new()).unwrap();
        let golden: Value = serde_json::from_str(GOLDEN).unwrap();
        let realm = &tables.rows("realm")[0];
        assert_ne!(realm.str("id"), golden["tables"][0]["rows"][0][0]);
        assert!(
            tables
                .rows("keycloak_role")
                .iter()
                .all(|r| r.str("realm_id") == realm.str("id"))
        );
        assert!(
            !serde_json::to_string(&tables.0.iter().map(|t| &t.rows).collect::<Vec<_>>())
                .unwrap()
                .contains(GENERATED)
        );
        let users = tables.rows("user_entity");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].str("username"), "admin");
        assert_eq!(tables.rows("credential").len(), 1);
        assert!(
            !tables
                .rows("client")
                .iter()
                .any(|c| c.str("client_id") == "temp-admin")
        );
        let without = master_realm(None, &HashMap::new()).unwrap();
        for table in [
            "user_entity",
            "user_attribute",
            "credential",
            "user_role_mapping",
        ] {
            assert!(without.rows(table).is_empty(), "{table}");
        }
        assert_eq!(without.rows("client").len(), 6);
        let statements = inserts(&without, "");
        assert!(statements[0].starts_with("INSERT INTO realm (id, "));
        assert!(
            !statements
                .iter()
                .any(|s| s.starts_with("INSERT INTO user_entity "))
        );
    }

    #[test]
    fn the_service_account_takes_the_configured_client_id_and_secret() {
        let bootstrap = Bootstrap {
            user: None,
            client: Some(BootstrapClient {
                client_id: "Robot".into(),
                secret: "s3cret".into(),
            }),
        };
        let tables = master_realm_with(&bootstrap, &HashMap::new()).unwrap();
        let clients = tables.rows("client");
        let robot = clients
            .iter()
            .find(|c| c.str("client_id") == "Robot")
            .unwrap();
        assert_eq!(robot.str("secret"), "s3cret");
        assert!(robot.get("service_accounts_enabled").as_bool().unwrap());
        let users = tables.rows("user_entity");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].str("username"), "service-account-robot");
        assert_eq!(users[0].str("service_account_client_link"), robot.str("id"));
        assert!(tables.rows("credential").is_empty());
        assert!(tables.rows("user_attribute").is_empty());
        let roles = tables.rows("user_role_mapping");
        assert_eq!(roles.len(), 2);
        assert!(roles.iter().all(|r| r.str("user_id") == users[0].str("id")));
        let attribute_rows = tables.rows("client_attributes");
        let attributes: Vec<(&str, &str)> = attribute_rows
            .iter()
            .filter(|a| a.str("client_id") == robot.str("id"))
            .map(|a| (a.str("name"), a.str("value")))
            .collect();
        assert_eq!(
            attributes,
            [
                ("client.use.lightweight.access.token.enabled", "true"),
                ("is_temporary_admin", "true")
            ]
        );
        assert!(
            tables
                .rows("client_scope_client")
                .iter()
                .any(|s| s.str("client_id") == robot.str("id"))
        );
    }

    fn config(cli: &[(&str, &str)], env: &[(&str, &str)]) -> Config {
        Config {
            cli: cli
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), v.to_string()))
                .collect(),
            process_env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Config::default()
        }
    }

    #[test]
    fn the_deprecated_variables_fill_in_for_unset_options() {
        let legacy = config(
            &[],
            &[
                ("KEYCLOAK_ADMIN", "Boss"),
                ("KEYCLOAK_ADMIN_PASSWORD", "pw"),
            ],
        );
        assert_eq!(
            Bootstrap::from_config(&legacy).user,
            Some(BootstrapAdmin {
                username: "boss".into(),
                password: "pw".into()
            })
        );
        let password_only = config(&[], &[("KEYCLOAK_ADMIN_PASSWORD", "pw")]);
        assert_eq!(
            Bootstrap::from_config(&password_only)
                .user
                .unwrap()
                .username,
            "temp-admin"
        );
        let options_win = config(
            &[("bootstrap-admin-password", "opt")],
            &[
                ("KEYCLOAK_ADMIN", "boss"),
                ("KEYCLOAK_ADMIN_PASSWORD", "env"),
            ],
        );
        assert_eq!(
            Bootstrap::from_config(&options_win).user,
            Some(BootstrapAdmin {
                username: "boss".into(),
                password: "opt".into()
            })
        );
        let name_only = config(&[], &[("KEYCLOAK_ADMIN", "boss")]);
        assert_eq!(Bootstrap::from_config(&name_only), Bootstrap::default());
        let client = config(&[("bootstrap-admin-client-secret", "cs")], &[]);
        assert_eq!(
            Bootstrap::from_config(&client).client,
            Some(BootstrapClient {
                client_id: "temp-admin".into(),
                secret: "cs".into()
            })
        );
    }
}
