//! `POST /admin/realms/{realm}/partialImport` (`RealmAdminResource.partialImport`, `PartialImportManager` and its
//! per-type `*PartialImport` classes under `services/.../partialimport/`): users, groups, clients, realm and client
//! roles, identity providers and their mappers imported into an existing realm, each existing one failed (409),
//! skipped or overwritten as `ifResourceExists` says.
//!
//! As upstream, every handler first `prepare`s (existence checks in the order clients, roles, identity providers,
//! mappers, groups, users; the first `FAIL` conflict answers 409), then per type removes what it overwrites and
//! creates the rest. The rows are written by the realm import's row writers (`realm::import`) on a [`Staging`] over
//! the realm's stored rows; the removals are the admin resources' removal writes. Everything, with one admin event per
//! added (`CREATE`) or overwritten (`UPDATE`) resource (resource type `REALM`, the request's representation), commits
//! in one transaction.

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::events::{AdminEventBuilder, Operation};
use super::{SERVER_ERROR, entity_with, error, error_message_in, log_error, warn};
use crate::http1::{Request, Response};
use crate::json::{BindError, Class, Json, Shape, bind_object, bind_shape};
use crate::realm::Realm;
use crate::realm::import::{self as model, Failure, field, text};
use crate::realm::rows::Staging;
use crate::store::{self, Write};

// ---------------------------------------------------------------------------------------------------------------
// The bound representation
// ---------------------------------------------------------------------------------------------------------------

static STRINGS: Shape = Shape::List(&Shape::Str);
static STRING_MAP: Shape = Shape::Map(&Shape::Str);

/// `CredentialRepresentation` (as `admin::users` binds it).
static CREDENTIAL_REP: Class = Class {
    name: "CredentialRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("type", Shape::Str),
        ("userLabel", Shape::Str),
        ("createdDate", Shape::Long),
        ("secretData", Shape::Str),
        ("credentialData", Shape::Str),
        ("priority", Shape::Int),
        ("value", Shape::Str),
        ("temporary", Shape::Bool),
        ("device", Shape::Str),
        ("hashedSaltedValue", Shape::Str),
        ("salt", Shape::Str),
        ("hashIterations", Shape::Int),
        ("counter", Shape::Int),
        ("algorithm", Shape::Str),
        ("digits", Shape::Int),
        ("period", Shape::Int),
        ("config", Shape::Map(&STRINGS)),
        ("federationLink", Shape::Str),
    ],
};

/// `UserRepresentation` (as `admin::users` binds it).
static USER_REP: Class = Class {
    name: "UserRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("username", Shape::Str),
        ("firstName", Shape::Str),
        ("lastName", Shape::Str),
        ("email", Shape::Str),
        ("emailVerified", Shape::Bool),
        ("attributes", Shape::Any),
        ("userProfileMetadata", Shape::Any),
        ("enabled", Shape::Bool),
        ("self", Shape::Str),
        ("origin", Shape::Str),
        ("createdTimestamp", Shape::Long),
        ("totp", Shape::Bool),
        ("federationLink", Shape::Str),
        ("serviceAccountClientId", Shape::Str),
        ("credentials", Shape::List(&Shape::Class(&CREDENTIAL_REP))),
        ("disableableCredentialTypes", STRINGS),
        ("requiredActions", STRINGS),
        ("federatedIdentities", Shape::List(&Shape::Any)),
        ("realmRoles", STRINGS),
        ("clientRoles", Shape::Map(&STRINGS)),
        ("clientConsents", Shape::List(&Shape::Any)),
        ("notBefore", Shape::Int),
        ("applicationRoles", Shape::Map(&STRINGS)),
        ("socialLinks", Shape::List(&Shape::Any)),
        ("groups", STRINGS),
        ("access", Shape::Map(&Shape::Bool)),
    ],
};

/// `IdentityProviderRepresentation` (as `admin::identity_providers` binds it).
static IDP_REP: Class = Class {
    name: "IdentityProviderRepresentation",
    properties: &[
        ("alias", Shape::Str),
        ("displayName", Shape::Str),
        ("internalId", Shape::Str),
        ("providerId", Shape::Str),
        ("enabled", Shape::Bool),
        ("updateProfileFirstLoginMode", Shape::Str),
        ("updateProfileFirstLogin", Shape::Bool),
        ("trustEmail", Shape::Bool),
        ("storeToken", Shape::Bool),
        ("addReadTokenRoleOnCreate", Shape::Bool),
        ("authenticateByDefault", Shape::Bool),
        ("linkOnly", Shape::Bool),
        ("hideOnLogin", Shape::Bool),
        ("firstBrokerLoginFlowAlias", Shape::Str),
        ("postBrokerLoginFlowAlias", Shape::Str),
        ("organizationId", Shape::Str),
        ("config", STRING_MAP),
        ("types", Shape::List(&Shape::Str)),
    ],
};

/// `IdentityProviderMapperRepresentation`.
static IDP_MAPPER_REP: Class = Class {
    name: "IdentityProviderMapperRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("identityProviderAlias", Shape::Str),
        ("identityProviderMapper", Shape::Str),
        ("config", STRING_MAP),
    ],
};

static ROLE_MAP: Shape = Shape::Map(&super::roles::ROLE_LIST);

/// `RolesRepresentation`.
pub(crate) static ROLES_REP: Class = Class {
    name: "RolesRepresentation",
    properties: &[
        ("realm", super::roles::ROLE_LIST),
        ("client", ROLE_MAP),
        ("application", ROLE_MAP),
    ],
};

static USERS: Shape = Shape::List(&Shape::Class(&USER_REP));
static GROUPS: Shape = Shape::List(&Shape::Class(&super::groups::GROUP_REP));
static CLIENTS: Shape = Shape::List(&Shape::Class(&super::clients::CLIENT_REP));
static IDPS: Shape = Shape::List(&Shape::Class(&IDP_REP));
static IDP_MAPPERS: Shape = Shape::List(&Shape::Class(&IDP_MAPPER_REP));
static ROLES: Shape = Shape::Class(&ROLES_REP);

/// The properties of `PartialImportRepresentation` (`@JsonIgnoreProperties(ignoreUnknown=true)`; `policy` has no
/// setter, so it is ignored as unknown ones are).
fn property(name: &str) -> Option<&'static Shape> {
    Some(match name {
        "users" => &USERS,
        "groups" => &GROUPS,
        "clients" => &CLIENTS,
        "identityProviders" => &IDPS,
        "identityProviderMappers" => &IDP_MAPPERS,
        "roles" => &ROLES,
        _ => return None,
    })
}

/// `PartialImportRepresentation.Policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Skip,
    Overwrite,
    Fail,
}

impl Policy {
    fn parse(v: &Json) -> Result<Option<Policy>, ()> {
        let name = match v {
            Json::Null => return Ok(None),
            Json::String(s) | Json::Number(s) => s.clone(),
            Json::Bool(b) => b.to_string(),
            _ => return Err(()),
        };
        // `Policy.valueOf`: case-sensitive.
        match name.as_str() {
            "SKIP" => Ok(Some(Policy::Skip)),
            "OVERWRITE" => Ok(Some(Policy::Overwrite)),
            "FAIL" => Ok(Some(Policy::Fail)),
            _ => Err(()),
        }
    }
}

/// The request as `JsonSerialization.readValue(requestBody, PartialImportRepresentation.class)` binds it: the policy
/// (`None` for an explicit `null`) and the lists, each as JSON values plus the bound members (for the events).
struct Rep {
    policy: Option<Policy>,
    members: Vec<(String, Json)>,
}

impl Rep {
    fn json(&self, name: &str) -> Option<&Json> {
        self.members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .filter(|v| !matches!(v, Json::Null))
    }

    fn list(&self, name: &str) -> Vec<Json> {
        match self.json(name) {
            Some(Json::Array(items)) => items.clone(),
            _ => Vec::new(),
        }
    }
}

/// Why the body does not bind: `JsonSerialization.readValue` fails, which `partialImportRealm` wraps in a
/// `ModelException`; `KeycloakErrorHandler` answers 500 with the Jackson exception's error.
enum Unbound {
    Mapping,
    Syntax,
    /// A JSON `null`: the manager gets a null representation (`NullPointerException`).
    Null,
}

fn bind(body: &[u8]) -> Result<Rep, Unbound> {
    let check = |name: &str, v: &Json| -> Option<bool> {
        if name == "ifResourceExists" {
            return Some(Policy::parse(v).is_ok());
        }
        let Some(shape) = property(name) else {
            // Unknown properties are ignored.
            return Some(true);
        };
        if matches!(v, Json::Null) {
            return Some(true);
        }
        Some(
            bind_shape(
                v.to_text().as_bytes(),
                *shape,
                "PartialImportRepresentation",
            )
            .is_ok(),
        )
    };
    match bind_object(body, check) {
        Ok(members) => {
            let policy = match members.iter().rev().find(|(k, _)| k == "ifResourceExists") {
                None => Some(Policy::Fail),
                Some((_, v)) => Policy::parse(v).map_err(|()| Unbound::Mapping)?,
            };
            Ok(Rep { policy, members })
        }
        // Input that ends inside a value is a mapping failure to Jackson's bean reader, not a syntax error.
        Err(BindError::Syntax) if truncated(body) => Err(Unbound::Mapping),
        Err(BindError::Syntax) => Err(Unbound::Syntax),
        Err(BindError::Null) if body.iter().all(u8::is_ascii_whitespace) => Err(Unbound::Mapping),
        Err(BindError::Null) => Err(Unbound::Null),
        Err(_) => Err(Unbound::Mapping),
    }
}

/// Whether `body` is a well-formed JSON document cut short: closing its open string, value and containers makes it
/// parse.
fn truncated(body: &[u8]) -> bool {
    let mut stack: Vec<u8> = Vec::new();
    let (mut in_string, mut escape) = (false, false);
    for &b in body {
        if in_string {
            match (escape, b) {
                (true, _) => escape = false,
                (false, b'\\') => escape = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' if stack.pop() != Some(b) => return false,
            _ => {}
        }
    }
    if stack.is_empty() && !in_string {
        return false;
    }
    let mut text = String::from_utf8_lossy(body).into_owned();
    if in_string {
        if escape {
            text.pop();
        }
        text.push('"');
    }
    let trimmed = text.trim_end();
    if trimmed.ends_with(':') {
        text = format!("{trimmed}null");
    } else if let Some(t) = trimmed.strip_suffix(',') {
        text = t.to_owned();
    }
    while let Some(c) = stack.pop() {
        text.push(c as char);
    }
    crate::json::parse(&text).is_some()
}

// ---------------------------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------------------------

/// `org.keycloak.partialimport.ResourceType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    User,
    Group,
    Client,
    Idp,
    IdpMapper,
    RealmRole,
    ClientRole,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::User => "USER",
            Kind::Group => "GROUP",
            Kind::Client => "CLIENT",
            Kind::Idp => "IDP",
            Kind::IdpMapper => "IDP_MAPPER",
            Kind::RealmRole => "REALM_ROLE",
            Kind::ClientRole => "CLIENT_ROLE",
        }
    }

    /// `getPath`: the first element of the event's resource path.
    fn path(self) -> &'static str {
        match self {
            Kind::User => "users",
            Kind::Group => "groups",
            Kind::Client | Kind::ClientRole => "clients",
            Kind::Idp => "identity-provider-settings",
            Kind::IdpMapper => "mappers",
            Kind::RealmRole => "realms",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Added,
    Skipped,
    Overwritten,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Added => "ADDED",
            Action::Skipped => "SKIPPED",
            Action::Overwritten => "OVERWRITTEN",
        }
    }
}

/// `PartialImportResult`: the representation (as the admin event writes it) is not part of the answer.
struct Outcome {
    action: Action,
    kind: Kind,
    name: Option<String>,
    id: Option<String>,
    representation: String,
    /// The reference chain of the failure that writing the event's representation meets (see [`event_failure`]).
    event_failure: Option<String>,
}

/// `PartialImportResults` as Jackson writes it (null members left out).
fn results_json(results: &[Outcome]) -> String {
    let count = |a: Action| results.iter().filter(|r| r.action == a).count();
    let items: Vec<String> = results
        .iter()
        .map(|r| {
            let mut parts = vec![
                format!("\"action\":\"{}\"", r.action.name()),
                format!("\"resourceType\":\"{}\"", r.kind.name()),
            ];
            if let Some(n) = &r.name {
                parts.push(format!("\"resourceName\":{}", crate::json::json_string(n)));
            }
            if let Some(id) = &r.id {
                parts.push(format!("\"id\":{}", crate::json::json_string(id)));
            }
            format!("{{{}}}", parts.join(","))
        })
        .collect();
    format!(
        "{{\"overwritten\":{},\"added\":{},\"skipped\":{},\"results\":[{}]}}",
        count(Action::Overwritten),
        count(Action::Added),
        count(Action::Skipped),
        items.join(",")
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Event representations: the request's representation as the import left it, through `StripSecretsUtils`, written
// by `JsonSerialization` (null properties left out, initialised fields present).
// ---------------------------------------------------------------------------------------------------------------

fn members(v: &Json) -> Vec<(String, Json)> {
    let mut out: Vec<(String, Json)> = Vec::new();
    for (k, v) in v.members().unwrap_or_default() {
        out.retain(|(n, _)| n != k);
        if !matches!(v, Json::Null) {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

fn set(members: &mut Vec<(String, Json)>, name: &str, value: Json) {
    match members.iter_mut().find(|(k, _)| k == name) {
        Some((_, v)) => *v = value,
        None => members.push((name.to_owned(), value)),
    }
}

fn set_default(members: &mut Vec<(String, Json)>, name: &str, value: Json) {
    if !members.iter().any(|(k, _)| k == name) {
        members.push((name.to_owned(), value));
    }
}

fn get<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn masked(v: &Json) -> Json {
    match v {
        Json::String(s) => Json::String(crate::realm::idps::mask_non_vault(s)),
        other => other.clone(),
    }
}

/// `GroupRepresentation`: `getSubGroups` initialises the list, nested groups included.
fn group_members(v: &Json) -> Vec<(String, Json)> {
    let mut m = members(v);
    let subs = match get(&m, "subGroups") {
        Some(Json::Array(items)) => Json::Array(
            items
                .iter()
                .map(|g| Json::Object(group_members(g)))
                .collect(),
        ),
        _ => Json::Array(Vec::new()),
    };
    set(&mut m, "subGroups", subs);
    m
}

fn event_representation(kind: Kind, v: &Json) -> String {
    let mut m = members(v);
    match kind {
        // `stripUser`: no credentials.
        Kind::User => m.retain(|(k, _)| k != "credentials"),
        // `stripClient`: the secret and the rotated secret attribute masked; mappers' `config` initialised.
        Kind::Client => {
            if let Some(s) = get(&m, "secret").map(masked) {
                set(&mut m, "secret", s);
            }
            if let Some(Json::Object(attrs)) = get(&m, "attributes").cloned() {
                let attrs = attrs
                    .into_iter()
                    .map(|(k, v)| {
                        if k == "client.secret.rotated" {
                            (k, masked(&v))
                        } else {
                            (k, v)
                        }
                    })
                    .collect();
                set(&mut m, "attributes", Json::Object(attrs));
            }
            if let Some(Json::Array(mappers)) = get(&m, "protocolMappers").cloned() {
                let mappers = mappers
                    .iter()
                    .map(|p| {
                        // `boolean consentRequired`, `config = new HashMap<>()`.
                        let mut pm = members(p);
                        set_default(&mut pm, "consentRequired", Json::Bool(false));
                        set_default(&mut pm, "config", Json::Object(Vec::new()));
                        Json::Object(pm)
                    })
                    .collect();
                set(&mut m, "protocolMappers", Json::Array(mappers));
            }
        }
        Kind::Group => m = group_members(v),
        // `boolean composite`.
        Kind::RealmRole | Kind::ClientRole => set_default(&mut m, "composite", Json::Bool(false)),
        // `boolean enabled = true`, `config = new HashMap<>()`; `stripBroker` masks `clientSecret`.
        Kind::Idp => {
            set_default(&mut m, "enabled", Json::Bool(true));
            let config = match get(&m, "config") {
                Some(Json::Object(c)) => c
                    .iter()
                    .map(|(k, v)| {
                        if k == "clientSecret" {
                            (k.clone(), masked(v))
                        } else {
                            (k.clone(), v.clone())
                        }
                    })
                    .collect(),
                _ => Vec::new(),
            };
            set(&mut m, "config", Json::Object(config));
        }
        Kind::IdpMapper => set_default(&mut m, "config", Json::Object(Vec::new())),
    }
    Json::Object(m).to_text()
}

// ---------------------------------------------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------------------------------------------

/// How the import stops.
enum Stop {
    /// An answer to give as it is.
    Answer(Response),
    /// `ModelDuplicateException`: `partialImport` answers `ErrorResponse.exists(message)`. The text is the JDBC
    /// driver's `Caused by:` line(s) of a unique key hit at the flush, when the create knows its table ([`dup_of`]).
    Duplicate(Option<String>),
    /// The same answer for a unique key (the email constraint) hit by the `UPDATE` the flush at commit sends, after
    /// `doImport`'s catch: `partialImport` answers 409 and nothing is logged (oracle).
    DuplicateAtCommit,
    /// Any other exception (`KeycloakErrorHandler`): 500, the exception logged as the log prints it.
    Server(String),
    /// `ModelValidationException`: logged by `doImport`, then the error handler's 400 without a record.
    Validation(String),
}

impl From<Failure> for Stop {
    fn from(f: Failure) -> Stop {
        match f {
            Failure::Conflict(_) => Stop::Duplicate(None),
            // Nothing catches a `ModelException` here: `KeycloakErrorHandler` answers 500 (oracle).
            Failure::BadRequest(m) => {
                Stop::Server(format!("org.keycloak.models.ModelException: {m}"))
            }
            // Uncaught here (oracle): 500 with the generic body.
            Failure::PasswordPolicy { key, .. } => {
                Stop::Server(model::policy_not_met_exception(&key))
            }
            Failure::Server(m) => Stop::Server(java_exception(m)),
            Failure::Validation(m) => Stop::Validation(m),
        }
    }
}

/// A realm import failure's text as the exception the log prints: the row writers name the class only where it is
/// not `RuntimeException` (`RepresentationToModel`'s and `DefaultExportImportManager`'s `throw new
/// RuntimeException(...)`), except `toModel`'s `IllegalArgumentException` for an unknown identity provider id.
fn java_exception(m: String) -> String {
    if super::java_message(&m).is_some() {
        m
    } else if m.starts_with("Invalid identity provider id [") {
        format!("java.lang.IllegalArgumentException: {m}")
    } else {
        format!("java.lang.RuntimeException: {m}")
    }
}

/// Which loop of `AbstractPartialImport.doImport` a `create` failed in.
#[derive(Clone, Copy)]
enum Step {
    /// `toOverwrite`: `ServicesLogger.overwriteError` (`KC-SERVICES0036`).
    Overwrite,
    /// The rest of the list, `getModelId` included: `ServicesLogger.creationError` (`KC-SERVICES0037`).
    Create,
}

/// `AbstractPartialImport.doImport`'s catch: the record `<getName(rep)>` with the exception, before the rethrow.
fn logged<T>(step: Step, name: Option<&str>, result: Result<T, Stop>) -> Result<T, Stop> {
    result.map_err(|stop| {
        let exception = match &stop {
            Stop::Server(e) => Some(e.clone()),
            Stop::Validation(m) => {
                Some(format!("org.keycloak.models.ModelValidationException: {m}"))
            }
            // The JDBC driver's `Caused by:` text, not its frames.
            Stop::Duplicate(cause) => Some(format!(
                "org.keycloak.models.ModelDuplicateException: Duplicate resource error{}",
                cause
                    .as_deref()
                    .map(|c| format!("\nCaused by: {c}"))
                    .unwrap_or_default()
            )),
            Stop::Answer(_) | Stop::DuplicateAtCommit => None,
        };
        if let Some(e) = exception {
            let name = name.unwrap_or("null");
            let message = match step {
                Step::Overwrite => format!("KC-SERVICES0036: Error overwriting {name}"),
                Step::Create => format!("KC-SERVICES0037: Error creating {name}"),
            };
            log_error(&super::with_exception(&message, &e));
        }
        stop
    })
}

/// The unique key a duplicate create of this resource type hits on the dev-file (H2) store: the driver's message as
/// `Caused by:` prints it (the index, its columns and values, the statement Hibernate batched). The row key in the
/// message is the engine's own counter; `1` stands in for it.
#[derive(Clone, Copy)]
enum Dup {
    Client,
    Idp,
    User,
}

/// Fills a `Stop::Duplicate` of a create with the driver's cause for `kind`, `realm_id` and the resource's
/// representation `rep` (its key, and on PostgreSQL the whole inserted row).
fn dup_of<T>(result: Result<T, Stop>, kind: Dup, realm_id: &str, rep: &Value) -> Result<T, Stop> {
    result.map_err(|stop| match stop {
        Stop::Duplicate(None) => {
            let name = match kind {
                Dup::Client => s(rep, "clientId"),
                Dup::Idp => s(rep, "alias"),
                Dup::User => s(rep, "username"),
            };
            let name = name.as_deref().unwrap_or("null");
            if on_postgres() {
                return Stop::Duplicate(Some(pg_duplicate(kind, realm_id, rep, name)));
            }
            if let Some(cause) = mysql_duplicate(kind, realm_id, name) {
                return Stop::Duplicate(Some(cause));
            }
            if let Some(cause) = mssql_duplicate(kind, realm_id, name) {
                return Stop::Duplicate(Some(cause));
            }
            if let Some(cause) = oracle_duplicate(kind, realm_id, name) {
                return Stop::Duplicate(Some(cause));
            }
            let (index, table, columns, values, insert) = match kind {
                Dup::Client => (
                    "UK_B71CJLBENV945RB6GCON438AT_INDEX_3",
                    "CLIENT",
                    "REALM_ID NULLS FIRST, CLIENT_ID NULLS FIRST",
                    format!("'{realm_id}', '{name}'"),
                    "insert into CLIENT (ALWAYS_DISPLAY_IN_CONSOLE,BASE_URL,BEARER_ONLY,CLIENT_AUTHENTICATOR_TYPE,CLIENT_ID,CONSENT_REQUIRED,DESCRIPTION,DIRECT_ACCESS_GRANTS_ENABLED,ENABLED,FRONTCHANNEL_LOGOUT,FULL_SCOPE_ALLOWED,IMPLICIT_FLOW_ENABLED,MANAGEMENT_URL,NAME,NODE_REREG_TIMEOUT,NOT_BEFORE,PROTOCOL,PUBLIC_CLIENT,REALM_ID,REGISTRATION_TOKEN,ROOT_URL,SECRET,SERVICE_ACCOUNTS_ENABLED,STANDARD_FLOW_ENABLED,SURROGATE_AUTH_REQUIRED,ID) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ),
                Dup::Idp => (
                    "UK_2DAELWNIBJI49AVXSRTUF6XJ33_INDEX_B",
                    "IDENTITY_PROVIDER",
                    "PROVIDER_ALIAS NULLS FIRST, REALM_ID NULLS FIRST",
                    format!("'{name}', '{realm_id}'"),
                    "insert into IDENTITY_PROVIDER (ADD_TOKEN_ROLE,PROVIDER_ALIAS,AUTHENTICATE_BY_DEFAULT,PROVIDER_DISPLAY_NAME,ENABLED,FIRST_BROKER_LOGIN_FLOW_ID,HIDE_ON_LOGIN,LINK_ONLY,ORGANIZATION_ID,POST_BROKER_LOGIN_FLOW_ID,PROVIDER_ID,REALM_ID,STORE_TOKEN,TRUST_EMAIL,INTERNAL_ID) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ),
                Dup::User => (
                    "UK_RU8TT6T700S9V50BU18WS5HA6_INDEX_B",
                    "USER_ENTITY",
                    "REALM_ID NULLS FIRST, USERNAME NULLS FIRST",
                    format!("'{realm_id}', '{}'", name.to_lowercase()),
                    "insert into USER_ENTITY (CREATED_TIMESTAMP,EMAIL,EMAIL_CONSTRAINT,EMAIL_VERIFIED,ENABLED,FEDERATION_LINK,FIRST_NAME,LAST_NAME,NOT_BEFORE,REALM_ID,SERVICE_ACCOUNT_CLIENT_LINK,USERNAME,ID) values (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ),
            };
            Stop::Duplicate(Some(format!(
                "org.h2.jdbc.JdbcBatchUpdateException: Unique index or primary key violation: \"PUBLIC.{index} ON PUBLIC.{table}({columns}) VALUES ( /* key:1 */ {values})\"; SQL statement:\n{insert} [23505-230]"
            )))
        }
        other => other,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The PostgreSQL driver's wording
// ---------------------------------------------------------------------------------------------------------------

/// The store is PostgreSQL: a failing flush carries the PostgreSQL driver's exception (`BatchUpdateException`
/// wrapping `PSQLException`, the batched statement with its bound values inlined), not H2's.
/// The driver's cause of a duplicate create on MariaDB/MySQL: the key's value is the unique index's
/// columns joined by `-`, the user name lower-cased; `None` on any other store.
fn mysql_duplicate(kind: Dup, realm_id: &str, name: &str) -> Option<String> {
    let backend = store::installed()?;
    let crate::store::Backend::Database(crate::store::Database::MySql(db)) = backend else {
        return None;
    };
    let (table, index, key) = match kind {
        Dup::Client => (
            "CLIENT",
            "UK_B71CJLBENV945RB6GCON438AT",
            format!("{realm_id}-{name}"),
        ),
        Dup::Idp => (
            "IDENTITY_PROVIDER",
            "UK_2DAELWNIBJI49AVXSRTUF6XJ33",
            format!("{name}-{realm_id}"),
        ),
        Dup::User => (
            "USER_ENTITY",
            "UK_RU8TT6T700S9V50BU18WS5HA6",
            format!("{realm_id}-{}", name.to_lowercase()),
        ),
    };
    Some(db.duplicate_cause(table, index, &key))
}

/// The driver's cause of a duplicate create on SQL Server (recorded from 26.5.3): error 2627 names the
/// unique key, the table and the key's columns' values joined by `, ` (the user name lower-cased); `None` on any
/// other store.
fn mssql_duplicate(kind: Dup, realm_id: &str, name: &str) -> Option<String> {
    let backend = store::installed()?;
    if !matches!(
        backend,
        crate::store::Backend::Database(crate::store::Database::MsSql(_))
    ) {
        return None;
    }
    let (table, index, key) = match kind {
        Dup::Client => (
            "CLIENT",
            "UK_B71CJLBENV945RB6GCON438AT",
            format!("{realm_id}, {name}"),
        ),
        Dup::Idp => (
            "IDENTITY_PROVIDER",
            "UK_2DAELWNIBJI49AVXSRTUF6XJ33",
            format!("{name}, {realm_id}"),
        ),
        Dup::User => (
            "USER_ENTITY",
            "UK_RU8TT6T700S9V50BU18WS5HA6",
            format!("{realm_id}, {}", name.to_lowercase()),
        ),
    };
    Some(format!(
        "java.sql.BatchUpdateException: Violation of UNIQUE KEY constraint '{index}'. Cannot insert duplicate key in object 'dbo.{table}'. The duplicate key value is ({key})."
    ))
}

/// The driver's cause of a duplicate create on Oracle (recorded from 26.5.3, `tests/oracle/duplicates.golden.json`):
/// ORA-00001 names the unique constraint, the table (both qualified by the connected user, upper case) and its columns, and
/// the driver's detail line (ORA-03301) the row's key values. `NVARCHAR2` columns (the user name) show as `''` there; the
/// user name is not echoed. `None` on any other store.
fn oracle_duplicate(kind: Dup, realm_id: &str, name: &str) -> Option<String> {
    let backend = store::installed()?;
    let crate::store::Backend::Database(crate::store::Database::Oracle(oracle)) = backend else {
        return None;
    };
    let schema = oracle.schema();
    let (table, constraint, columns, values) = match kind {
        Dup::Client => (
            "CLIENT",
            "UK_B71CJLBENV945RB6GCON438AT",
            "REALM_ID, CLIENT_ID",
            format!("REALM_ID:'{realm_id}', CLIENT_ID:'{name}'"),
        ),
        Dup::Idp => (
            "IDENTITY_PROVIDER",
            "UK_2DAELWNIBJI49AVXSRTUF6XJ33",
            "PROVIDER_ALIAS, REALM_ID",
            format!("PROVIDER_ALIAS:'{name}', REALM_ID:'{realm_id}'"),
        ),
        Dup::User => (
            "USER_ENTITY",
            "UK_RU8TT6T700S9V50BU18WS5HA6",
            "REALM_ID, USERNAME",
            format!("REALM_ID:'{realm_id}', USERNAME:''"),
        ),
    };
    Some(format!(
        "java.sql.BatchUpdateException: ORA-00001: unique constraint ({schema}.{constraint}) violated on table {schema}.{table} columns ({columns})\nORA-03301: (ORA-00001 details) row with column values ({values}) already exists"
    ))
}

fn on_postgres() -> bool {
    store::installed().is_some_and(|b| b.postgres().is_some())
}

/// A bound string as the driver prints it in `Batch entry N <sql>`: `('x')`, quotes doubled, or `(NULL)`.
fn pg_str(v: Option<&str>) -> String {
    match v {
        Some(v) => format!("('{}')", v.replace('\'', "''")),
        None => "(NULL)".into(),
    }
}

fn pg_bool(v: bool) -> String {
    format!("('{}'::boolean)", if v { "TRUE" } else { "FALSE" })
}

fn pg_int(v: i64, ty: &str) -> String {
    format!("('{v}'::{ty})")
}

/// A `Boolean` column of the identity provider row: `NULL` unless the representation sets it.
fn opt_bool(rep: &Value, name: &str) -> String {
    match field(rep, name).and_then(Value::as_bool) {
        Some(b) => pg_bool(b),
        None => "(NULL)".to_owned(),
    }
}

/// Members the import adds to an identity provider's representation before [`dup_of`] reads it: the ids of the flows
/// its `firstBrokerLoginFlowAlias` and `postBrokerLoginFlowAlias` name (the row stores ids).
const FIRST_FLOW_ID: &str = "_firstBrokerLoginFlowId";
const POST_FLOW_ID: &str = "_postBrokerLoginFlowId";

fn idp_row_rep(st: &Staging, realm_id: &str, rep: &Value) -> Value {
    let mut rep = rep.clone();
    for (alias, member) in [
        ("firstBrokerLoginFlowAlias", FIRST_FLOW_ID),
        ("postBrokerLoginFlowAlias", POST_FLOW_ID),
    ] {
        let id = s(&rep, alias)
            .filter(|a| !a.trim().is_empty())
            .and_then(|a| model::realm_settings::flow_by_alias(st, realm_id, &a));
        if let (Some(id), Some(o)) = (id, rep.as_object_mut()) {
            o.insert(member.into(), Value::String(id));
        }
    }
    rep
}

fn flag(rep: &Value, name: &str, default: bool) -> bool {
    field(rep, name).and_then(Value::as_bool).unwrap_or(default)
}

/// `java.sql.BatchUpdateException` + `PSQLException` for a unique key violated by the batched `insert`. Client and
/// user rows carry only the key and the defaults (Hibernate flushes the insert inside `createClient`/`addUser`,
/// before the representation's fields are applied; oracle), the identity provider's row is its whole model:
/// the constraint, the key's columns and values, the row as the driver inlines it.
fn pg_duplicate(kind: Dup, realm_id: &str, rep: &Value, name: &str) -> String {
    let id = |n: &str| s(rep, n).unwrap_or_else(crate::crypto::uuid_v4);
    let (constraint, columns, key, insert, values) = match kind {
        Dup::Client => (
            "uk_b71cjlbenv945rb6gcon438at",
            "realm_id, client_id",
            format!("{realm_id}, {name}"),
            "insert into CLIENT (ALWAYS_DISPLAY_IN_CONSOLE,BASE_URL,BEARER_ONLY,CLIENT_AUTHENTICATOR_TYPE,CLIENT_ID,CONSENT_REQUIRED,DESCRIPTION,DIRECT_ACCESS_GRANTS_ENABLED,ENABLED,FRONTCHANNEL_LOGOUT,FULL_SCOPE_ALLOWED,IMPLICIT_FLOW_ENABLED,MANAGEMENT_URL,NAME,NODE_REREG_TIMEOUT,NOT_BEFORE,PROTOCOL,PUBLIC_CLIENT,REALM_ID,REGISTRATION_TOKEN,ROOT_URL,SECRET,SERVICE_ACCOUNTS_ENABLED,STANDARD_FLOW_ENABLED,SURROGATE_AUTH_REQUIRED,ID)",
            [
                pg_bool(false),
                pg_str(None),
                pg_bool(false),
                pg_str(None),
                pg_str(Some(name)),
                pg_bool(false),
                pg_str(None),
                pg_bool(false),
                pg_bool(true),
                pg_bool(false),
                pg_bool(false),
                pg_bool(false),
                pg_str(None),
                pg_str(None),
                pg_int(0, "int4"),
                pg_int(0, "int4"),
                pg_str(None),
                pg_bool(false),
                pg_str(Some(realm_id)),
                pg_str(None),
                pg_str(None),
                pg_str(None),
                pg_bool(false),
                pg_bool(true),
                pg_bool(false),
                pg_str(Some(&id("id"))),
            ]
            .join(","),
        ),
        Dup::Idp => (
            "uk_2daelwnibji49avxsrtuf6xj33",
            "provider_alias, realm_id",
            format!("{name}, {realm_id}"),
            "insert into IDENTITY_PROVIDER (ADD_TOKEN_ROLE,PROVIDER_ALIAS,AUTHENTICATE_BY_DEFAULT,PROVIDER_DISPLAY_NAME,ENABLED,FIRST_BROKER_LOGIN_FLOW_ID,HIDE_ON_LOGIN,LINK_ONLY,ORGANIZATION_ID,POST_BROKER_LOGIN_FLOW_ID,PROVIDER_ID,REALM_ID,STORE_TOKEN,TRUST_EMAIL,INTERNAL_ID)",
            [
                opt_bool(rep, "addReadTokenRoleOnCreate"),
                pg_str(Some(name)),
                opt_bool(rep, "authenticateByDefault"),
                pg_str(s(rep, "displayName").as_deref()),
                pg_bool(flag(rep, "enabled", true)),
                pg_str(s(rep, FIRST_FLOW_ID).as_deref()),
                opt_bool(rep, "hideOnLogin"),
                opt_bool(rep, "linkOnly"),
                pg_str(s(rep, "organizationId").as_deref()),
                pg_str(s(rep, POST_FLOW_ID).as_deref()),
                pg_str(s(rep, "providerId").as_deref()),
                pg_str(Some(realm_id)),
                opt_bool(rep, "storeToken"),
                opt_bool(rep, "trustEmail"),
                pg_str(Some(&id("internalId"))),
            ]
            .join(","),
        ),
        Dup::User => {
            let username = name.to_lowercase();
            (
                "uk_ru8tt6t700s9v50bu18ws5ha6",
                "realm_id, username",
                format!("{realm_id}, {username}"),
                "insert into USER_ENTITY (CREATED_TIMESTAMP,EMAIL,EMAIL_CONSTRAINT,EMAIL_VERIFIED,ENABLED,FEDERATION_LINK,FIRST_NAME,LAST_NAME,NOT_BEFORE,REALM_ID,SERVICE_ACCOUNT_CLIENT_LINK,USERNAME,ID)",
                [
                    pg_int(now_millis(), "int8"),
                    pg_str(None),
                    pg_str(Some(&crate::crypto::uuid_v4())),
                    pg_bool(false),
                    pg_bool(false),
                    "(NULL)".to_owned(),
                    pg_str(None),
                    pg_str(None),
                    pg_int(0, "int4"),
                    pg_str(Some(realm_id)),
                    "(NULL)".to_owned(),
                    pg_str(Some(&username)),
                    pg_str(Some(&id("id"))),
                ]
                .join(","),
            )
        }
    };
    let error = format!("ERROR: duplicate key value violates unique constraint \"{constraint}\"");
    let detail = format!("Detail: Key ({columns})=({key}) already exists.");
    format!(
        "java.sql.BatchUpdateException: Batch entry 0 {insert} values ({values}) was aborted: {error}\n  {detail}  Call getNextException to see other errors in the batch.\nCaused by: org.postgresql.util.PSQLException: {error}\n  {detail}"
    )
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn stop_response(target: &Realm, stop: Stop) -> Response {
    match stop {
        Stop::Answer(r) => r,
        Stop::Duplicate(_) | Stop::DuplicateAtCommit => {
            error_message_in(Some(target), 409, "Duplicate resource error")
        }
        Stop::Validation(_) => error(Some(target), 400, r#"{"error":"unknown_error"}"#),
        Stop::Server(m) => {
            super::log_uncaught(&m);
            error(Some(target), 500, SERVER_ERROR)
        }
    }
}

/// `ErrorResponse.exists(message)`.
fn exists(target: &Realm, message: String) -> Stop {
    Stop::Answer(error_message_in(Some(target), 409, &message))
}

/// A `NullPointerException` (or another unchecked exception) where upstream dereferences a missing model.
/// `RepresentationToModel.importGroup`: a null in `realmRoles` / `clientRoles` fails on `String.trim()`, the group's
/// own roles first, then each sub-group's.
fn null_group_role(rep: &Value) -> Option<Stop> {
    let has_null = |v: Option<&Value>| {
        v.and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(Value::is_null))
    };
    if has_null(rep.get("realmRoles")) {
        return Some(npe(
            "Cannot invoke \"String.trim()\" because \"roleString\" is null",
        ));
    }
    if let Some(clients) = rep.get("clientRoles").and_then(Value::as_object) {
        if clients.values().any(|v| has_null(Some(v))) {
            return Some(npe(
                "Cannot invoke \"String.trim()\" because \"roleName\" is null",
            ));
        }
    }
    rep.get("subGroups")
        .and_then(Value::as_array)
        .and_then(|subs| subs.iter().find_map(null_group_role))
}

fn import_group(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<String, Stop> {
    if let Some(stop) = null_group_role(rep) {
        return Err(stop);
    }
    Ok(model::groups::import_group(st, realm_id, None, rep)?)
}

/// A client protocol mapper missing `name`, `protocol` or `protocolMapper`: `createClient` persists it, and the
/// `PROTOCOL_MAPPER` insert is flushed by the next query (`getModelId`, or `getClientByClientId` on the overwrite
/// path), where the store rejects the NULL. Hibernate's batch `ConstraintViolationException` wraps the driver's
/// `JdbcBatchUpdateException` (`Caused by:`); the columns are checked in insert order, the mappers in list order.
fn mapper_constraint(rep: &Value, client_id: &str) -> Option<Stop> {
    const INSERT: &str = "insert into PROTOCOL_MAPPER (CLIENT_ID,CLIENT_SCOPE_ID,NAME,PROTOCOL,PROTOCOL_MAPPER_NAME,ID) values (?,?,?,?,?,?)";
    let Some(Value::Array(mappers)) = field(rep, "protocolMappers") else {
        return None;
    };
    for (index, m) in mappers.iter().enumerate() {
        let column = [
            ("name", "NAME"),
            ("protocol", "PROTOCOL"),
            ("protocolMapper", "PROTOCOL_MAPPER_NAME"),
        ]
        .into_iter()
        .find(|(f, _)| s(m, f).is_none());
        if let Some((_, column)) = column {
            if on_postgres() {
                return Some(Stop::Server(pg_mapper_constraint(
                    m, index, column, client_id, INSERT,
                )));
            }
            if let Some(text) = mssql_mapper_constraint(column, INSERT) {
                return Some(Stop::Server(text));
            }
            let cause = format!(
                "NULL not allowed for column \"{column}\"; SQL statement:\n{INSERT} [23502-230]"
            );
            return Some(Stop::Server(format!(
                "org.hibernate.exception.ConstraintViolationException: could not execute batch [{cause}] [{INSERT}]\nCaused by: org.h2.jdbc.JdbcBatchUpdateException: {cause}"
            )));
        }
    }
    None
}

/// [`mapper_constraint`]'s text on SQL Server (recorded from 26.5.3): error 515 names the column and the table
/// qualified by the database; Hibernate's batch exception carries the driver's message and the statement, the
/// driver's `BatchUpdateException` the message alone. `None` on any other store.
fn mssql_mapper_constraint(column: &str, insert: &str) -> Option<String> {
    let crate::store::Backend::Database(crate::store::Database::MsSql(db)) = store::installed()?
    else {
        return None;
    };
    let database = db.database_name()?;
    let cause = format!(
        "Cannot insert the value NULL into column '{column}', table '{database}.dbo.PROTOCOL_MAPPER'; column does not allow nulls. INSERT fails."
    );
    Some(format!(
        "org.hibernate.exception.ConstraintViolationException: could not execute batch [{cause}] [{insert}]\nCaused by: java.sql.BatchUpdateException: {cause}"
    ))
}

/// [`mapper_constraint`]'s text on PostgreSQL: Hibernate's `ConstraintViolationException` over the driver's
/// `BatchUpdateException` over the server's `PSQLException` (the failing row in table column order).
fn pg_mapper_constraint(
    m: &Value,
    index: usize,
    column: &str,
    client_id: &str,
    insert: &str,
) -> String {
    let id = crate::crypto::uuid_v4();
    let (name, protocol, mapper) = (s(m, "name"), s(m, "protocol"), s(m, "protocolMapper"));
    let row = |v: &Option<String>| v.clone().unwrap_or_else(|| "null".into());
    let error = format!(
        "ERROR: null value in column \"{}\" of relation \"protocol_mapper\" violates not-null constraint",
        column.to_lowercase()
    );
    let detail = format!(
        "Detail: Failing row contains ({id}, {}, {}, {}, {client_id}, null).",
        row(&name),
        row(&protocol),
        row(&mapper)
    );
    let batch = format!(
        "Batch entry {index} {} values (({}),(NULL),{},{},{},({})) was aborted: {error}\n  {detail}  Call getNextException to see other errors in the batch.",
        insert.split(" values ").next().unwrap_or(insert),
        pg_str(Some(client_id)).trim_matches(['(', ')']),
        pg_str(name.as_deref()),
        pg_str(protocol.as_deref()),
        pg_str(mapper.as_deref()),
        pg_str(Some(&id)).trim_matches(['(', ')']),
    );
    format!(
        "org.hibernate.exception.ConstraintViolationException: could not execute batch [{batch}] [{insert}]\nCaused by: java.sql.BatchUpdateException: {batch}\nCaused by: org.postgresql.util.PSQLException: {error}\n  {detail}"
    )
}

fn npe(what: &str) -> Stop {
    Stop::Server(format!("java.lang.NullPointerException: {what}"))
}

// ---------------------------------------------------------------------------------------------------------------
// Lookups on the staged rows
// ---------------------------------------------------------------------------------------------------------------

fn s(v: &Value, name: &str) -> Option<String> {
    text(field(v, name))
}

fn client_id_of(st: &Staging, realm_id: &str, client_id: &str) -> Option<String> {
    model::roles::client_by_client_id(st, realm_id, client_id)
}

fn duplicate_emails(st: &Staging, realm_id: &str) -> bool {
    st.find("realm", &[("id", realm_id)])
        .is_some_and(|r| r.value("duplicate_emails_allowed").as_bool() == Some(true))
}

/// `getUserByUsername` (usernames are stored lower-cased).
fn user_by_username(st: &Staging, realm_id: &str, username: &str) -> Option<String> {
    let lower = crate::user_profile::java_lower(username);
    st.find(
        "user_entity",
        &[("realm_id", realm_id), ("username", &lower)],
    )
    .map(|r| r.str("id").to_owned())
}

/// `getUserByEmail`.
fn user_by_email(st: &Staging, realm_id: &str, email: &str) -> Option<String> {
    let lower = crate::user_profile::java_lower(email);
    st.find("user_entity", &[("realm_id", realm_id), ("email", &lower)])
        .map(|r| r.str("id").to_owned())
}

fn idp_by_alias(st: &Staging, realm_id: &str, alias: &str) -> Option<String> {
    st.find(
        "identity_provider",
        &[("realm_id", realm_id), ("provider_alias", alias)],
    )
    .map(|r| r.str("internal_id").to_owned())
}

fn mapper_by_name(st: &Staging, realm_id: &str, alias: &str, name: &str) -> Option<String> {
    st.find(
        "identity_provider_mapper",
        &[("realm_id", realm_id), ("idp_alias", alias), ("name", name)],
    )
    .map(|r| r.str("id").to_owned())
}

fn remove_rows(
    st: &mut Staging,
    table: &'static str,
    matches: impl Fn(&crate::realm::Row) -> bool,
) {
    while let Some(i) = st.position(table, &matches) {
        st.remove(table, i);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The import
// ---------------------------------------------------------------------------------------------------------------

/// `Constants.defaultClients` and `<name>-realm`: never processed (`ClientsPartialImport.isInternalClient`).
fn is_internal_client(client_id: Option<&str>) -> bool {
    match client_id {
        Some(c) => {
            c.ends_with("-realm")
                || [
                    "account",
                    "account-console",
                    "admin-cli",
                    "broker",
                    "realm-management",
                    "security-admin-console",
                ]
                .contains(&c)
        }
        None => false,
    }
}

/// One resource of a list, with the JSON value the row writers read and the bound one the event writes.
#[derive(Clone)]
struct Item {
    value: Value,
    json: Json,
}

impl Item {
    fn new(json: Json) -> Item {
        Item {
            value: json.value(),
            json,
        }
    }

    /// Sets a property on both forms (`setId`, `setInternalId`).
    fn set(&mut self, name: &str, v: &str) {
        if let Value::Object(m) = &mut self.value {
            m.insert(name.to_owned(), Value::String(v.to_owned()));
        }
        if let Json::Object(m) = &mut self.json {
            m.retain(|(k, _)| k != name);
            m.insert(0, (name.to_owned(), Json::String(v.to_owned())));
        }
    }
}

/// The per-type split of `prepare`: indexes into the list of what to skip and what to overwrite.
#[derive(Default)]
struct Plan {
    skip: Vec<usize>,
    overwrite: Vec<usize>,
}

impl Plan {
    fn is_planned(&self, i: usize) -> bool {
        self.skip.contains(&i) || self.overwrite.contains(&i)
    }
}

/// `AbstractPartialImport.prepare`'s switch on the policy for an existing resource.
fn decide(
    policy: Option<Policy>,
    plan: &mut Plan,
    i: usize,
    target: &Realm,
    message: impl FnOnce() -> String,
) -> Result<(), Stop> {
    match policy {
        Some(Policy::Skip) => plan.skip.push(i),
        Some(Policy::Overwrite) => plan.overwrite.push(i),
        Some(Policy::Fail) => return Err(exists(target, message())),
        None => {
            return Err(npe(
                "Cannot invoke \"org.keycloak.representations.idm.PartialImportRepresentation$Policy.ordinal()\"",
            ));
        }
    }
    Ok(())
}

struct Import<'a> {
    target: &'a Realm,
    realm_id: String,
    policy: Option<Policy>,
    st: Staging,
    /// Removal writes of overwritten resources, applied before the staged rows.
    removals: Vec<Write>,
    results: Vec<Outcome>,
    /// Identity providers whose cached keys go when the import commits.
    removed_idps: Vec<String>,
    /// Overwritten users (`UserManager.removeUser`), whose login failures go when the import commits.
    removed_users: Vec<String>,
    /// The authorization synchronizers of the whole import: one transaction upstream, so every overwritten object is
    /// judged on one staging per resource server, after the ones removed before it.
    authz: crate::authz::stored::ObjectRemovals,
}

impl Import<'_> {
    fn outcome(
        &mut self,
        action: Action,
        kind: Kind,
        name: Option<String>,
        id: Option<String>,
        json: &Json,
    ) {
        self.results.push(Outcome {
            action,
            kind,
            name,
            id,
            representation: event_representation(kind, json),
            event_failure: event_failure(kind, json),
        });
    }

    // --- Clients -----------------------------------------------------------------------------------------------

    fn client_exists(&self, rep: &Value) -> bool {
        s(rep, "clientId").is_some_and(|c| client_id_of(&self.st, &self.realm_id, &c).is_some())
    }

    fn prepare_clients(&self, items: &[Item], plan: &mut Plan) -> Result<(), Stop> {
        for (i, item) in items.iter().enumerate() {
            if self.client_exists(&item.value) {
                let name = s(&item.value, "clientId").unwrap_or_default();
                decide(self.policy, plan, i, self.target, || {
                    format!("Client id '{name}' already exists")
                })?;
            }
        }
        Ok(())
    }

    async fn remove_client(&mut self, rep: &Value) -> Result<(), Stop> {
        let client_id = s(rep, "clientId").unwrap_or_default();
        let Some(id) = client_id_of(&self.st, &self.realm_id, &client_id) else {
            return Err(npe(
                "Cannot invoke \"org.keycloak.models.ClientModel.isServiceAccountsEnabled()\"",
            ));
        };
        if let Some(client) = self.target.client_by_id(&id) {
            // The import's synchronizers see the client's roles and the client, so later overwrites find the
            // permissions as the client removal left them.
            match super::clients::removal_writes(self.target, client, &mut self.authz).await {
                Ok(Some(w)) => self.removals.extend(w),
                Ok(None) => {}
                Err(r) => return Err(Stop::Answer(r)),
            }
        }
        // The rows later lookups must not see: the client, its roles and its service account user.
        remove_rows(&mut self.st, "keycloak_role", |r| {
            r.value("client").as_str() == Some(id.as_str())
        });
        remove_rows(&mut self.st, "user_entity", |r| {
            r.value("service_account_client_link").as_str() == Some(id.as_str())
        });
        remove_rows(&mut self.st, "client", |r| r.str("id") == id);
        Ok(())
    }

    /// `ClientsPartialImport.create`: a new id (the mappers' too), `createClient`, then `importAuthorizationSettings`.
    fn create_client(&mut self, item: &mut Item) -> Result<String, Stop> {
        // `ClientsPartialImport.create` gives each mapper an id first: a null element is a `NullPointerException`.
        if let Some(Value::Array(m)) = field(&item.value, "protocolMappers")
            && m.iter().any(Value::is_null)
        {
            return Err(npe(
                "Cannot invoke \"org.keycloak.representations.idm.ProtocolMapperRepresentation.setId(String)\" because \"mapper\" is null",
            ));
        }
        item.set("id", &crate::crypto::uuid_v4());
        let mappers = match field(&item.value, "protocolMappers") {
            Some(Value::Array(m)) => m.len(),
            _ => 0,
        };
        if mappers > 0 {
            let ids: Vec<String> = (0..mappers).map(|_| crate::crypto::uuid_v4()).collect();
            if let Some(Value::Array(m)) = item.value.get_mut("protocolMappers") {
                for (p, id) in m.iter_mut().zip(&ids) {
                    if let Value::Object(o) = p {
                        o.insert("id".into(), Value::String(id.clone()));
                    }
                }
            }
            if let Json::Object(m) = &mut item.json
                && let Some((_, Json::Array(list))) =
                    m.iter_mut().rev().find(|(k, _)| k == "protocolMappers")
            {
                for (p, id) in list.iter_mut().zip(&ids) {
                    if let Json::Object(o) = p {
                        o.retain(|(k, _)| k != "id");
                        o.insert(0, ("id".into(), Json::String(id.clone())));
                    }
                }
            }
        }
        // `getPostLogoutRedirectUris()` falls back to the redirect URIs, so it is never null here and no `+` default
        // is set (unlike the realm import's `createClients`).
        let created =
            model::clients::create_client_model(&mut self.st, &self.realm_id, &item.value)?;
        model::clients::create_client_extras(&mut self.st, &self.realm_id, &created, &item.value)?;
        if crate::authz::enabled() {
            crate::authz::resource_server::import_authorization_settings(
                &mut self.st,
                &self.realm_id,
                &created.id,
                &item.value,
            )
            .map_err(|e| match e {
                crate::authz::resource_server::Error::Validation(m) => Stop::Validation(m),
                e => Stop::Server(java_exception(e.message().to_owned())),
            })?;
        }
        Ok(created.id)
    }

    async fn import_clients(&mut self, mut items: Vec<Item>, plan: &Plan) -> Result<(), Stop> {
        for &i in &plan.overwrite {
            let rep = items[i].value.clone();
            self.remove_client(&rep).await?;
        }
        let mut flush_failure: Option<Stop> = None;
        for &i in &plan.overwrite {
            let name = s(&items[i].value, "clientId");
            let realm = self.realm_id.clone();
            let created = self.create_client(&mut items[i]);
            // Nothing queries after the create here: the NULL column fails at the first flush after the loop, outside its
            // `try` (no `KC-SERVICES0036`), before the skip and create loops and whatever importer follows.
            if created.is_ok() && flush_failure.is_none() {
                flush_failure = created
                    .as_ref()
                    .ok()
                    .and_then(|id| mapper_constraint(&items[i].value, id));
            }
            let id = logged(
                Step::Overwrite,
                name.as_deref(),
                dup_of(created, Dup::Client, &realm, &items[i].value),
            )?;
            self.outcome(
                Action::Overwritten,
                Kind::Client,
                name,
                Some(id),
                &items[i].json.clone(),
            );
        }
        if let Some(stop) = flush_failure {
            return Err(stop);
        }
        for &i in &plan.skip {
            let name = s(&items[i].value, "clientId");
            let id = client_id_of(
                &self.st,
                &self.realm_id,
                name.as_deref().unwrap_or_default(),
            );
            self.outcome(
                Action::Skipped,
                Kind::Client,
                name,
                id,
                &items[i].json.clone(),
            );
        }
        for (i, item) in items.iter_mut().enumerate() {
            if plan.is_planned(i) {
                continue;
            }
            let name = s(&item.value, "clientId");
            let realm = self.realm_id.clone();
            // `getModelId` after the create: `realm.getClientByClientId(null).getId()` of a client without a
            // clientId finds nothing and throws, inside the loop's `try` (`KC-SERVICES0037: Error creating null`).
            // A SAML client takes its identifier from the clientId on creation: `String.getBytes` of null.
            let saml_null = name.is_none() && s(&item.value, "protocol").as_deref() == Some("saml");
            let created = if saml_null {
                Err(Stop::Server(
                    "java.lang.NullPointerException: Cannot invoke \"String.getBytes(java.nio.charset.Charset)\" because \"identifierFrom\" is null".into(),
                ))
            } else {
                self.create_client(item)
            }
            .and_then(|id| mapper_constraint(&item.value, &id).map_or(Ok(id), Err))
            .and_then(|id| {
                if name.is_some() {
                    return Ok(id);
                }
                Err(Stop::Server(
                    "java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.ClientModel.getId()\" because the return value of \"org.keycloak.models.RealmModel.getClientByClientId(String)\" is null".into(),
                ))
            });
            let id = logged(
                Step::Create,
                name.as_deref(),
                dup_of(created, Dup::Client, &realm, &item.value),
            )?;
            self.outcome(
                Action::Added,
                Kind::Client,
                name,
                Some(id),
                &item.json.clone(),
            );
        }
        Ok(())
    }

    // --- Roles -------------------------------------------------------------------------------------------------

    fn realm_role(&self, name: &str) -> Option<String> {
        model::roles::realm_role(&self.st, &self.realm_id, name)
    }

    fn default_role_name(&self) -> Option<String> {
        let id = self
            .st
            .find("realm", &[("id", &self.realm_id)])?
            .opt("default_role")?
            .to_owned();
        self.st
            .find("keycloak_role", &[("id", &id)])
            .map(|r| r.str("name").to_owned())
    }

    fn remove_role(&mut self, id: &str, client: Option<&str>) {
        let role = super::roles::RoleData {
            id: id.to_owned(),
            name: String::new(),
            description: None,
            client: client.map(str::to_owned),
            composites: Vec::new(),
        };
        self.removals.extend(super::roles::removal_writes(&role));
        remove_rows(&mut self.st, "keycloak_role", |r| r.str("id") == id);
    }

    // --- Identity providers and mappers ------------------------------------------------------------------------

    fn remove_idp(&mut self, alias: &str) {
        let Some(internal) = idp_by_alias(&self.st, &self.realm_id, alias) else {
            return;
        };
        let mappers: Vec<String> = self
            .st
            .rows("identity_provider_mapper")
            .iter()
            .filter(|r| r.str("realm_id") == self.realm_id && r.str("idp_alias") == alias)
            .map(|r| r.str("id").to_owned())
            .collect();
        // `IdentityProviderStorageProvider.remove`: the users' links, the config, the provider and its mappers (as
        // `DELETE identity-provider/instances/{alias}` does).
        self.removals.push(Write::Delete {
            table: "federated_identity",
            key: vec![
                ("realm_id", json!(self.realm_id)),
                ("identity_provider", json!(alias)),
            ],
        });
        self.removals.push(Write::Delete {
            table: "identity_provider_config",
            key: vec![("identity_provider_id", json!(internal))],
        });
        self.removals.push(Write::Delete {
            table: "identity_provider",
            key: vec![("internal_id", json!(internal))],
        });
        self.removals.push(Write::DeleteIn {
            table: "idp_mapper_config",
            column: "idp_mapper_id",
            values: mappers.clone(),
        });
        self.removals.push(Write::DeleteIn {
            table: "identity_provider_mapper",
            column: "id",
            values: mappers.clone(),
        });
        remove_rows(&mut self.st, "identity_provider_mapper", |r| {
            mappers.contains(&r.str("id").to_owned())
        });
        remove_rows(&mut self.st, "identity_provider", |r| {
            r.str("internal_id") == internal
        });
        self.removed_idps.push(internal);
    }

    /// `IdentityProviderStorageProvider.removeMapper` of a stored mapper, or of one this import staged.
    fn remove_mapper(&mut self, id: &str) {
        self.removals.push(Write::Delete {
            table: "idp_mapper_config",
            key: vec![("idp_mapper_id", json!(id))],
        });
        self.removals.push(Write::Delete {
            table: "identity_provider_mapper",
            key: vec![("id", json!(id))],
        });
        remove_rows(&mut self.st, "idp_mapper_config", |r| {
            r.str("idp_mapper_id") == id
        });
        remove_rows(&mut self.st, "identity_provider_mapper", |r| {
            r.str("id") == id
        });
    }

    // --- Groups ------------------------------------------------------------------------------------------------

    fn group_by_path(&self, path: Option<&str>) -> Option<String> {
        model::users::group_by_path(&self.st, &self.realm_id, path?)
    }

    /// `JpaRealmProvider.removeGroup`, subgroups first (`admin::groups`' removal).
    fn remove_group(&mut self, id: &str) {
        let children: Vec<String> = self
            .st
            .rows("keycloak_group")
            .iter()
            .filter(|g| g.str("parent_group") == id)
            .map(|g| g.str("id").to_owned())
            .collect();
        let by = |table: &'static str, column: &'static str| Write::Delete {
            table,
            key: vec![(column, json!(id))],
        };
        self.removals.push(by("user_group_membership", "group_id"));
        self.removals
            .push(by("fed_user_group_membership", "group_id"));
        self.removals.push(by("realm_default_groups", "group_id"));
        for c in children {
            self.remove_group(&c);
        }
        self.removals.push(by("group_role_mapping", "group_id"));
        self.removals.push(by("group_attribute", "group_id"));
        self.removals.push(by("keycloak_group", "id"));
        remove_rows(&mut self.st, "realm_default_groups", |r| {
            r.str("group_id") == id
        });
        remove_rows(&mut self.st, "keycloak_group", |r| r.str("id") == id);
    }

    // --- Users -------------------------------------------------------------------------------------------------

    /// `UsersPartialImport.getName`: the username, else the email.
    fn user_name(rep: &Value) -> Option<String> {
        s(rep, "username").or_else(|| s(rep, "email"))
    }

    fn user_exists(&self, rep: &Value) -> Result<bool, Stop> {
        // `UsersPartialImport.exists` asks for the username, else the email; neither: nothing exists, and the
        // user fails later at its creation (`create_user`).
        let Some(username) = Self::user_name(rep) else {
            return Ok(false);
        };
        if user_by_username(&self.st, &self.realm_id, &username).is_some() {
            return Ok(true);
        }
        Ok(match s(rep, "email") {
            Some(email) => {
                !duplicate_emails(&self.st, &self.realm_id)
                    && user_by_email(&self.st, &self.realm_id, &email).is_some()
            }
            None => false,
        })
    }

    /// `UsersPartialImport.getModelId`.
    fn user_model_id(
        &self,
        created: &[(String, String)],
        rep: &Value,
    ) -> Result<Option<String>, Stop> {
        let name = Self::user_name(rep);
        if let Some((_, id)) = created.iter().rev().find(|(n, _)| Some(n) == name.as_ref()) {
            return Ok(Some(id.clone()));
        }
        if let Some(username) = s(rep, "username") {
            return user_by_username(&self.st, &self.realm_id, &username)
                .map(Some)
                .ok_or_else(|| npe("Cannot invoke \"org.keycloak.models.UserModel.getId()\""));
        }
        if !duplicate_emails(&self.st, &self.realm_id) {
            let email = s(rep, "email").unwrap_or_default();
            return user_by_email(&self.st, &self.realm_id, &email)
                .map(Some)
                .ok_or_else(|| npe("Cannot invoke \"org.keycloak.models.UserModel.getId()\""));
        }
        Ok(None)
    }

    async fn remove_user(&mut self, rep: &Value) -> Result<(), Stop> {
        let mut id =
            s(rep, "username").and_then(|u| user_by_username(&self.st, &self.realm_id, &u));
        if id.is_none() && !duplicate_emails(&self.st, &self.realm_id) {
            id = s(rep, "email").and_then(|e| user_by_email(&self.st, &self.realm_id, &e));
        }
        if let Some(id) = id {
            let w = super::users::removal_writes(&id)
                .await
                .map_err(Stop::Server)?;
            self.removals.extend(w);
            let removed = [crate::authz::stored::Removed::User(&id)];
            self.authz.remove(&removed).await.map_err(Stop::Server)?;
            remove_rows(&mut self.st, "user_entity", |r| r.str("id") == id);
            self.removed_users.push(id);
        }
        Ok(())
    }

    /// `UsersPartialImport.create`: the given id or a new one, then `createUser`; the unique keys JPA would hit at
    /// flush checked on the staged rows.
    fn create_user(
        &mut self,
        item: &mut Item,
        created: &mut Vec<(String, String)>,
    ) -> Result<(), Stop> {
        // `UserProvider.addUser` lowercases the username.
        if s(&item.value, "username").is_none() {
            return Err(npe(
                "Cannot invoke \"String.toLowerCase()\" because \"username\" is null",
            ));
        }
        if s(&item.value, "id").is_none() {
            item.set("id", &crate::crypto::uuid_v4());
        }
        let id = model::users::create_user(&mut self.st, self.target, &item.value)?;
        // A `null` consent: `RepresentationToModel.createUser` reads `consentRep.getClientId()` on it, after the consents
        // before it have been resolved.
        if let Some(Value::Array(consents)) = field(&item.value, "clientConsents") {
            if let Some(k) = consents.iter().position(Value::is_null) {
                let mut head = item.value.clone();
                if let Some(o) = head.as_object_mut() {
                    o.insert(
                        "clientConsents".into(),
                        Value::Array(consents[..k].to_vec()),
                    );
                }
                model::users::create_consents(&mut self.st, &self.realm_id, &id, &head)?;
                return Err(npe(
                    "Cannot invoke \"org.keycloak.representations.idm.UserConsentRepresentation.getClientId()\" because \"consentRep\" is null",
                ));
            }
        }
        model::users::create_consents(&mut self.st, &self.realm_id, &id, &item.value)?;
        let rows = self.st.rows("user_entity");
        let me = rows.iter().find(|r| r.str("id") == id).map(|r| {
            (
                r.str("username").to_owned(),
                r.str("email_constraint").to_owned(),
            )
        });
        if let Some((username, constraint)) = me {
            let clash = rows.iter().filter(|r| r.str("id") == id).count() > 1
                || rows.iter().any(|r| {
                    r.str("id") != id
                        && r.str("realm_id") == self.realm_id
                        && r.str("username") == username
                });
            if clash {
                return Err(Stop::Duplicate(None));
            }
            // The email is set by an update after the insert; its key is checked at the commit's flush.
            if rows.iter().any(|r| {
                r.str("id") != id
                    && r.str("realm_id") == self.realm_id
                    && r.str("email_constraint") == constraint
            }) {
                return Err(Stop::DuplicateAtCommit);
            }
        }
        if let Some(name) = Self::user_name(&item.value) {
            created.push((name, id));
        }
        Ok(())
    }
}

mod jackson_model {
    //! The Jackson model of `PartialImportRepresentation` and everything reachable from it, probed on the oracle
    //! (26.5.3): per class the properties in Jackson's "known properties" order with their declared Java types as the
    //! oracle prints them. Generated by probing; `ifResourceExists` is read as a String and converted by
    //! `Policy.valueOf`.

    use crate::json::jackson::{Class, Mode, Model};

    pub static MODEL: Model = Model {
        root: "org.keycloak.representations.idm.PartialImportRepresentation",
        classes: &[
            Class {
                fq: "org.keycloak.representations.idm.PartialImportRepresentation",
                mode: Mode::Lenient,
                from_string: false,
                props: &[
                    ("ifResourceExists", "java.lang.String"),
                    (
                        "users",
                        "java.util.ArrayList<org.keycloak.representations.idm.UserRepresentation>",
                    ),
                    (
                        "groups",
                        "java.util.ArrayList<org.keycloak.representations.idm.GroupRepresentation>",
                    ),
                    (
                        "clients",
                        "java.util.ArrayList<org.keycloak.representations.idm.ClientRepresentation>",
                    ),
                    (
                        "identityProviders",
                        "java.util.ArrayList<org.keycloak.representations.idm.IdentityProviderRepresentation>",
                    ),
                    (
                        "identityProviderMappers",
                        "java.util.ArrayList<org.keycloak.representations.idm.IdentityProviderMapperRepresentation>",
                    ),
                    (
                        "roles",
                        "org.keycloak.representations.idm.RolesRepresentation",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.UserRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "disableableCredentialTypes",
                        "java.util.HashSet<java.lang.String>",
                    ),
                    ("lastName", "java.lang.String"),
                    ("emailVerified", "java.lang.Boolean"),
                    ("self", "java.lang.String"),
                    (
                        "applicationRoles",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("createdTimestamp", "java.lang.Long"),
                    ("groups", "java.util.ArrayList<java.lang.String>"),
                    ("username", "java.lang.String"),
                    ("attributes", "java.lang.Object"),
                    ("id", "java.lang.String"),
                    ("email", "java.lang.String"),
                    ("federationLink", "java.lang.String"),
                    ("serviceAccountClientId", "java.lang.String"),
                    (
                        "access",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Boolean>",
                    ),
                    ("origin", "java.lang.String"),
                    (
                        "userProfileMetadata",
                        "org.keycloak.representations.idm.UserProfileMetadata",
                    ),
                    ("realmRoles", "java.util.ArrayList<java.lang.String>"),
                    (
                        "clientRoles",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("totp", "java.lang.Boolean"),
                    (
                        "credentials",
                        "java.util.ArrayList<org.keycloak.representations.idm.CredentialRepresentation>",
                    ),
                    ("enabled", "java.lang.Boolean"),
                    (
                        "clientConsents",
                        "java.util.ArrayList<org.keycloak.representations.idm.UserConsentRepresentation>",
                    ),
                    (
                        "socialLinks",
                        "java.util.ArrayList<org.keycloak.representations.idm.SocialLinkRepresentation>",
                    ),
                    ("firstName", "java.lang.String"),
                    ("requiredActions", "java.util.ArrayList<java.lang.String>"),
                    ("notBefore", "java.lang.Integer"),
                    (
                        "federatedIdentities",
                        "java.util.ArrayList<org.keycloak.representations.idm.FederatedIdentityRepresentation>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.GroupRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("subGroupCount", "java.lang.Long"),
                    (
                        "clientRoles",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    (
                        "subGroups",
                        "java.util.ArrayList<org.keycloak.representations.idm.GroupRepresentation>",
                    ),
                    ("path", "java.lang.String"),
                    (
                        "attributes",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("id", "java.lang.String"),
                    ("description", "java.lang.String"),
                    ("realmRoles", "java.util.ArrayList<java.lang.String>"),
                    ("parentId", "java.lang.String"),
                    ("name", "java.lang.String"),
                    (
                        "access",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Boolean>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.ClientRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("enabled", "java.lang.Boolean"),
                    ("clientAuthenticatorType", "java.lang.String"),
                    ("redirectUris", "java.util.ArrayList<java.lang.String>"),
                    ("clientId", "java.lang.String"),
                    (
                        "authenticationFlowBindingOverrides",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("authorizationServicesEnabled", "java.lang.Boolean"),
                    ("name", "java.lang.String"),
                    ("implicitFlowEnabled", "java.lang.Boolean"),
                    (
                        "registeredNodes",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Integer>",
                    ),
                    ("nodeReRegistrationTimeout", "java.lang.Integer"),
                    ("publicClient", "java.lang.Boolean"),
                    (
                        "attributes",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("protocol", "java.lang.String"),
                    ("webOrigins", "java.util.ArrayList<java.lang.String>"),
                    (
                        "protocolMappers",
                        "java.util.ArrayList<org.keycloak.representations.idm.ProtocolMapperRepresentation>",
                    ),
                    ("id", "java.lang.String"),
                    ("baseUrl", "java.lang.String"),
                    ("surrogateAuthRequired", "java.lang.Boolean"),
                    ("adminUrl", "java.lang.String"),
                    ("fullScopeAllowed", "java.lang.Boolean"),
                    ("frontchannelLogout", "java.lang.Boolean"),
                    ("clientTemplate", "java.lang.String"),
                    ("origin", "java.lang.String"),
                    (
                        "defaultClientScopes",
                        "java.util.ArrayList<java.lang.String>",
                    ),
                    ("directGrantsOnly", "java.lang.Boolean"),
                    ("rootUrl", "java.lang.String"),
                    ("secret", "java.lang.String"),
                    ("useTemplateMappers", "java.lang.Boolean"),
                    ("notBefore", "java.lang.Integer"),
                    ("useTemplateScope", "java.lang.Boolean"),
                    ("standardFlowEnabled", "java.lang.Boolean"),
                    ("type", "java.lang.String"),
                    ("description", "java.lang.String"),
                    ("directAccessGrantsEnabled", "java.lang.Boolean"),
                    ("alwaysDisplayInConsole", "java.lang.Boolean"),
                    ("useTemplateConfig", "java.lang.Boolean"),
                    ("serviceAccountsEnabled", "java.lang.Boolean"),
                    (
                        "optionalClientScopes",
                        "java.util.ArrayList<java.lang.String>",
                    ),
                    ("consentRequired", "java.lang.Boolean"),
                    (
                        "access",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Boolean>",
                    ),
                    ("bearerOnly", "java.lang.Boolean"),
                    ("registrationAccessToken", "java.lang.String"),
                    ("defaultRoles", "java.lang.String[]"),
                    (
                        "authorizationSettings",
                        "org.keycloak.representations.idm.authorization.ResourceServerRepresentation",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.IdentityProviderRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("enabled", "boolean"),
                    ("firstBrokerLoginFlowAlias", "java.lang.String"),
                    ("trustEmail", "java.lang.Boolean"),
                    ("linkOnly", "java.lang.Boolean"),
                    ("hideOnLogin", "java.lang.Boolean"),
                    ("providerId", "java.lang.String"),
                    ("displayName", "java.lang.String"),
                    ("organizationId", "java.lang.String"),
                    ("alias", "java.lang.String"),
                    ("postBrokerLoginFlowAlias", "java.lang.String"),
                    ("addReadTokenRoleOnCreate", "java.lang.Boolean"),
                    ("authenticateByDefault", "java.lang.Boolean"),
                    ("internalId", "java.lang.String"),
                    ("types", "java.util.ArrayList<java.lang.String>"),
                    ("updateProfileFirstLoginMode", "java.lang.String"),
                    (
                        "config",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("storeToken", "java.lang.Boolean"),
                    ("updateProfileFirstLogin", "java.lang.Boolean"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.IdentityProviderMapperRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("identityProviderMapper", "java.lang.String"),
                    ("identityProviderAlias", "java.lang.String"),
                    (
                        "config",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("id", "java.lang.String"),
                    ("name", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.RolesRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "application",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<org.keycloak.representations.idm.RoleRepresentation>>",
                    ),
                    (
                        "client",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<org.keycloak.representations.idm.RoleRepresentation>>",
                    ),
                    (
                        "realm",
                        "java.util.ArrayList<org.keycloak.representations.idm.RoleRepresentation>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.UserProfileMetadata",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "groups",
                        "java.util.ArrayList<org.keycloak.representations.idm.UserProfileAttributeGroupMetadata>",
                    ),
                    (
                        "attributes",
                        "java.util.ArrayList<org.keycloak.representations.idm.UserProfileAttributeMetadata>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.CredentialRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("credentialData", "java.lang.String"),
                    (
                        "config",
                        "org.keycloak.common.util.MultivaluedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("priority", "java.lang.Integer"),
                    ("digits", "java.lang.Integer"),
                    ("userLabel", "java.lang.String"),
                    ("hashedSaltedValue", "java.lang.String"),
                    ("value", "java.lang.String"),
                    ("createdDate", "java.lang.Long"),
                    ("type", "java.lang.String"),
                    ("id", "java.lang.String"),
                    ("counter", "java.lang.Integer"),
                    ("federationLink", "java.lang.String"),
                    ("period", "java.lang.Integer"),
                    ("hashIterations", "java.lang.Integer"),
                    ("algorithm", "java.lang.String"),
                    ("temporary", "java.lang.Boolean"),
                    ("device", "java.lang.String"),
                    ("secretData", "java.lang.String"),
                    ("salt", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.UserConsentRepresentation",
                mode: Mode::Lenient,
                from_string: false,
                props: &[
                    ("clientId", "java.lang.String"),
                    (
                        "grantedClientScopes",
                        "java.util.ArrayList<java.lang.String>",
                    ),
                    ("createdDate", "java.lang.Long"),
                    ("lastUpdatedDate", "java.lang.Long"),
                    ("grantedRealmRoles", "java.util.ArrayList<java.lang.String>"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.SocialLinkRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("socialUserId", "java.lang.String"),
                    ("socialProvider", "java.lang.String"),
                    ("socialUsername", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.FederatedIdentityRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("userId", "java.lang.String"),
                    ("identityProvider", "java.lang.String"),
                    ("userName", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.ProtocolMapperRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "config",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("consentText", "java.lang.String"),
                    ("protocol", "java.lang.String"),
                    ("protocolMapper", "java.lang.String"),
                    ("id", "java.lang.String"),
                    ("consentRequired", "boolean"),
                    ("name", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.ResourceServerRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("allowRemoteResourceManagement", "boolean"),
                    (
                        "policyEnforcementMode",
                        "org.keycloak.representations.idm.authorization.PolicyEnforcementMode",
                    ),
                    (
                        "resources",
                        "java.util.ArrayList<org.keycloak.representations.idm.authorization.ResourceRepresentation>",
                    ),
                    ("clientId", "java.lang.String"),
                    (
                        "authorizationSchema",
                        "org.keycloak.representations.idm.authorization.AuthorizationSchema",
                    ),
                    ("id", "java.lang.String"),
                    (
                        "scopes",
                        "java.util.ArrayList<org.keycloak.representations.idm.authorization.ScopeRepresentation>",
                    ),
                    (
                        "policies",
                        "java.util.ArrayList<org.keycloak.representations.idm.authorization.PolicyRepresentation>",
                    ),
                    ("name", "java.lang.String"),
                    (
                        "decisionStrategy",
                        "org.keycloak.representations.idm.authorization.DecisionStrategy",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.RoleRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("clientRole", "java.lang.Boolean"),
                    ("composite", "boolean"),
                    ("scopeParamRequired", "java.lang.Boolean"),
                    ("id", "java.lang.String"),
                    ("description", "java.lang.String"),
                    (
                        "attributes",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("name", "java.lang.String"),
                    (
                        "composites",
                        "org.keycloak.representations.idm.RoleRepresentation$Composites",
                    ),
                    ("containerId", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.UserProfileAttributeGroupMetadata",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("displayDescription", "java.lang.String"),
                    ("name", "java.lang.String"),
                    (
                        "annotations",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Object>",
                    ),
                    ("displayHeader", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.UserProfileAttributeMetadata",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("defaultValue", "java.lang.String"),
                    (
                        "validators",
                        "java.util.LinkedHashMap<java.lang.String,java.util.Map<java.lang.String,java.lang.Object>>",
                    ),
                    ("readOnly", "boolean"),
                    (
                        "annotations",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.Object>",
                    ),
                    ("name", "java.lang.String"),
                    ("multivalued", "boolean"),
                    ("displayName", "java.lang.String"),
                    ("required", "boolean"),
                    ("group", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.ResourceRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    ("ownerManagedAccess", "java.lang.Boolean"),
                    (
                        "owner",
                        "org.keycloak.representations.idm.authorization.ResourceOwnerRepresentation",
                    ),
                    ("icon_uri", "java.lang.String"),
                    ("attributes", "java.lang.Object"),
                    ("type", "java.lang.String"),
                    ("name", "java.lang.String"),
                    ("uri", "java.lang.String"),
                    ("displayName", "java.lang.String"),
                    (
                        "scopes",
                        "java.util.HashSet<org.keycloak.representations.idm.authorization.ScopeRepresentation>",
                    ),
                    (
                        "resource_scopes",
                        "java.util.HashSet<org.keycloak.representations.idm.authorization.ScopeRepresentation>",
                    ),
                    ("uris", "java.util.HashSet<java.lang.String>"),
                    ("_id", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.AuthorizationSchema",
                mode: Mode::Creator {
                    params: &["resourceTypes"],
                    non_null: "",
                },
                from_string: false,
                // `resourceTypes` is read by `ResourceTypeDeserializer` (`src/admin/json.rs`).
                props: &[("resourceTypes", "java.lang.Object")],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.ResourceType",
                mode: Mode::Creator {
                    params: &["type", "scopes"],
                    non_null: "scopes",
                },
                from_string: false,
                props: &[
                    ("groupType", "java.lang.String"),
                    ("type", "java.lang.String"),
                    ("scopes", "java.util.HashSet<java.lang.String>"),
                    (
                        "scopeAliases",
                        "java.util.LinkedHashMap<java.lang.String,java.util.Set<java.lang.String>>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.ScopeRepresentation",
                mode: Mode::Strict,
                from_string: true,
                props: &[
                    (
                        "policies",
                        "java.util.ArrayList<org.keycloak.representations.idm.authorization.PolicyRepresentation>",
                    ),
                    ("iconUri", "java.lang.String"),
                    (
                        "resources",
                        "java.util.ArrayList<org.keycloak.representations.idm.authorization.ResourceRepresentation>",
                    ),
                    ("id", "java.lang.String"),
                    ("displayName", "java.lang.String"),
                    ("name", "java.lang.String"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.PolicyRepresentation",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "config",
                        "java.util.LinkedHashMap<java.lang.String,java.lang.String>",
                    ),
                    ("resources", "java.util.HashSet<java.lang.String>"),
                    ("resourceType", "java.lang.String"),
                    (
                        "scopesData",
                        "java.util.HashSet<org.keycloak.representations.idm.authorization.ScopeRepresentation>",
                    ),
                    ("name", "java.lang.String"),
                    (
                        "decisionStrategy",
                        "org.keycloak.representations.idm.authorization.DecisionStrategy",
                    ),
                    ("policies", "java.util.HashSet<java.lang.String>"),
                    ("owner", "java.lang.String"),
                    ("type", "java.lang.String"),
                    ("id", "java.lang.String"),
                    ("description", "java.lang.String"),
                    (
                        "logic",
                        "org.keycloak.representations.idm.authorization.Logic",
                    ),
                    ("scopes", "java.util.HashSet<java.lang.String>"),
                    (
                        "resourcesData",
                        "java.util.HashSet<org.keycloak.representations.idm.authorization.ResourceRepresentation>",
                    ),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.RoleRepresentation$Composites",
                mode: Mode::Strict,
                from_string: false,
                props: &[
                    (
                        "application",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    (
                        "client",
                        "java.util.LinkedHashMap<java.lang.String,java.util.List<java.lang.String>>",
                    ),
                    ("realm", "java.util.HashSet<java.lang.String>"),
                ],
            },
            Class {
                fq: "org.keycloak.representations.idm.authorization.ResourceOwnerRepresentation",
                mode: Mode::Strict,
                from_string: true,
                props: &[("id", "java.lang.String"), ("name", "java.lang.String")],
            },
        ],
        enums: &[
            (
                "org.keycloak.representations.idm.authorization.DecisionStrategy",
                &["AFFIRMATIVE", "UNANIMOUS", "CONSENSUS"],
            ),
            (
                "org.keycloak.representations.idm.authorization.PolicyEnforcementMode",
                &["DISABLED", "PERMISSIVE", "ENFORCING"],
            ),
            (
                "org.keycloak.representations.idm.authorization.Logic",
                &["POSITIVE", "NEGATIVE"],
            ),
        ],
    };
}

/// `partialImportRealm`'s wrapper of a `JsonSerialization.readValue` failure (logged by `KeycloakErrorHandler`).
const UNREADABLE: &str = "org.keycloak.models.ModelException: unable to read contents from stream";

/// The record's exception: the `ModelException` and Jackson's `Caused by:` chain of what it could not read.
fn unreadable(chain: &str) -> String {
    format!("{UNREADABLE}\n{chain}")
}

/// `POST partialImport`.
async fn partial_import(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    // `@Consumes(APPLICATION_JSON)`: refused by `consumes` before the request gets here.
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    // Jackson's own reading of the body, as far as the model of `PartialImportRepresentation` covers it: the failure's
    // class decides the answer (a parse error no deserializer wrapped is `invalid_request`) and its chain the record.
    if let Some(failure) = crate::json::jackson::failure(&request.body, &jackson_model::MODEL) {
        super::log_uncaught(&unreadable(&failure.text));
        let body = if failure.syntax {
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#
        } else {
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#
        };
        return error(Some(target), 500, body);
    }
    let rep = match bind(&request.body) {
        Ok(rep) => rep,
        Err(Unbound::Mapping) => {
            super::log_uncaught(UNREADABLE);
            return error(
                Some(target),
                500,
                r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
            );
        }
        Err(Unbound::Syntax) => {
            super::log_uncaught(UNREADABLE);
            return error(
                Some(target),
                500,
                r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#,
            );
        }
        Err(Unbound::Null) => {
            return super::uncaught_null(
                Some(target),
                "org.keycloak.representations.idm.PartialImportRepresentation.getClients()",
                "partialImportRep",
            );
        }
    };
    let clients: Vec<Item> = rep
        .list("clients")
        .into_iter()
        .map(Item::new)
        .filter(|c| !is_internal_client(s(&c.value, "clientId").as_deref()))
        .collect();
    let users: Vec<Item> = rep.list("users").into_iter().map(Item::new).collect();
    // `grantedRealmRoles` with `offline_access` reads the consented client's optional scopes.
    let offline_consents = users.iter().any(|u| match field(&u.value, "clientConsents") {
        Some(Value::Array(consents)) => consents.iter().any(|c| {
            matches!(field(c, "grantedRealmRoles"), Some(Value::Array(r)) if r.iter().any(|r| r.as_str() == Some("offline_access")))
        }),
        _ => false,
    });
    let tables = match snapshot(&target.id, offline_consents).await {
        Ok(t) => t,
        Err(e) => {
            super::log_uncaught(&e);
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let mut import = Import {
        target,
        realm_id: target.id.clone(),
        policy: rep.policy,
        st: Staging::stored(tables),
        removals: Vec::new(),
        results: Vec::new(),
        removed_idps: Vec::new(),
        removed_users: Vec::new(),
        authz: crate::authz::stored::ObjectRemovals::new(target),
    };
    if let Err(stop) = run(&mut import, &rep, clients, users).await {
        return stop_response(target, stop);
    }
    let Import {
        st,
        removals,
        results,
        removed_idps,
        removed_users,
        authz,
        ..
    } = import;
    let (_, staged) = st.finish();
    let mut writes = removals;
    writes.extend(authz.finish());
    writes.extend(staged);
    let details = target.column_bool("admin_events_details_enabled");
    for r in &results {
        let op = match r.action {
            Action::Added => Operation::Create,
            Action::Overwritten => Operation::Update,
            Action::Skipped => continue,
        };
        if let Some(chain) = &r.event_failure {
            const NPE: &str = "Cannot invoke \"java.util.Map.getClass()\" because \"m\" is null";
            super::log_uncaught(&format!(
                "java.lang.RuntimeException: com.fasterxml.jackson.databind.JsonMappingException: {NPE} (through reference chain: {chain})\nCaused by: com.fasterxml.jackson.databind.JsonMappingException: {NPE} (through reference chain: {chain})\nCaused by: java.lang.NullPointerException: {NPE}"
            ));
            return error(
                Some(target),
                500,
                r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
            );
        }
        let id = r.id.clone().unwrap_or_else(|| "null".into());
        let event = AdminEventBuilder::new(target, auth, request)
            .operation(op)
            .resource("REALM")
            .resource_path(&[r.kind.path(), &id])
            .representation(r.representation.clone());
        if let Some(w) = event.success(details) {
            writes.push(w);
        }
    }
    if let Err(e) = store::backend().execute(&writes).await {
        if super::unique_violation(&e) {
            return error_message_in(Some(target), 409, "Duplicate resource error");
        }
        super::log_uncaught(&e);
        return error(Some(target), 500, SERVER_ERROR);
    }
    for internal in &removed_idps {
        crate::oidc::federated::invalidate_keys(&target.id, internal);
    }
    for user in &removed_users {
        super::attack_detection::user_removed(target, user);
    }
    if let Err(e) = crate::realm::reload().await {
        warn(&e);
    }
    let updated = crate::realm::realm_by_id(&target.id);
    entity_with(
        updated.as_deref().or(Some(target)),
        results_json(&results),
        false,
    )
}

/// `AdminEventBuilder.representation` writes the created client as JSON (`stripClient`): an `AuthorizationSchema` whose
/// `getResourceTypes()` or a `ResourceType`'s `getScopeAliases()` wraps a null (`Collections.unmodifiableMap(null)`)
/// fails there, after the import and before the commit. The reference chain of that failure, if the client has one.
fn event_failure(kind: Kind, rep: &Json) -> Option<String> {
    if !matches!(kind, Kind::Client) {
        return None;
    }
    let get = |j: &Json, name: &str| -> Option<Json> {
        j.members()?
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let schema = get(&get(rep, "authorizationSettings")?, "authorizationSchema")?;
    schema.members()?;
    const BASE: &str = "org.keycloak.representations.idm.ClientRepresentation[\"authorizationSettings\"]->org.keycloak.representations.idm.authorization.ResourceServerRepresentation[\"authorizationSchema\"]->org.keycloak.representations.idm.authorization.AuthorizationSchema[\"resourceTypes\"]";
    let entries: Vec<(String, Json)> = match get(&schema, "resourceTypes") {
        None | Some(Json::Null) => return Some(BASE.to_owned()),
        Some(Json::Object(m)) => m,
        Some(Json::Array(items)) => items
            .into_iter()
            .map(|t| {
                let key = match get(&t, "type") {
                    Some(Json::String(k)) => k,
                    Some(Json::Number(n)) => n,
                    Some(Json::Bool(b)) => b.to_string(),
                    _ => "null".to_owned(),
                };
                (key, t)
            })
            .collect(),
        _ => return None,
    };
    entries
        .into_iter()
        .find(|(_, t)| matches!(get(t, "scopeAliases"), Some(Json::Null)))
        .map(|(key, _)| {
            format!(
                "{BASE}->java.util.Collections$UnmodifiableMap[\"{key}\"]->org.keycloak.representations.idm.authorization.ResourceType[\"scopeAliases\"]"
            )
        })
}

/// The realm's stored rows the import reads and writes next to.
async fn snapshot(realm_id: &str, client_scopes: bool) -> Result<crate::realm::Tables, String> {
    let realm = || vec![("realm_id", json!(realm_id))];
    let mut tables = vec![
        ("realm", vec![("id", json!(realm_id))]),
        ("realm_attribute", realm()),
        ("client", realm()),
        ("client_scope", realm()),
        ("default_client_scope", realm()),
        ("keycloak_role", realm()),
        ("keycloak_group", realm()),
        ("realm_default_groups", realm()),
        ("required_action_provider", realm()),
        ("user_entity", realm()),
        ("identity_provider", realm()),
        ("identity_provider_mapper", realm()),
        ("authentication_flow", realm()),
        // The user storage providers `UserCredentialManager.updateCredential` checks for a federated user's `value`.
        ("component", realm()),
        ("component_config", vec![]),
    ];
    if client_scopes {
        tables.push(("client_scope_client", vec![]));
    }
    super::clients::stored(&tables).await
}

/// `PartialImportManager.saveResources`: every `prepare`, then per type `removeOverwrites` and `doImport`.
async fn run(
    import: &mut Import<'_>,
    rep: &Rep,
    clients: Vec<Item>,
    users: Vec<Item>,
) -> Result<(), Stop> {
    let target = import.target;
    let policy = import.policy;
    let realm_id = import.realm_id.clone();
    // The roles: `RolesRepresentation.realm` and `client` (a `HashMap`; its order is not contract).
    let roles = rep.json("roles").map(members).unwrap_or_default();
    let realm_roles: Vec<Item> = match get(&roles, "realm") {
        Some(Json::Array(items)) => items.iter().cloned().map(Item::new).collect(),
        _ => Vec::new(),
    };
    let client_roles: Vec<(String, Vec<Item>)> = match get(&roles, "client") {
        Some(Json::Object(m)) => {
            let mut out: Vec<(String, Vec<Item>)> = Vec::new();
            for (k, v) in m {
                out.retain(|(n, _)| n != k);
                let items = match v {
                    Json::Array(items) => items.iter().cloned().map(Item::new).collect(),
                    _ => Vec::new(),
                };
                out.push((k.clone(), items));
            }
            out
        }
        _ => Vec::new(),
    };
    let idps: Vec<Item> = rep
        .list("identityProviders")
        .into_iter()
        .map(Item::new)
        .collect();
    let mappers: Vec<Item> = rep
        .list("identityProviderMappers")
        .into_iter()
        .map(Item::new)
        .collect();
    let groups: Vec<Item> = rep.list("groups").into_iter().map(Item::new).collect();
    let all_clients = rep.list("clients");

    // --- prepare ---
    // A JSON `null` list element reaches the importer's `getModelId` (or the clients' filter) as a null representation.
    let null_in = |items: &[Item], method: &str, variable: &str| -> Result<(), Stop> {
        if items.iter().any(|i| matches!(i.json, Json::Null)) {
            return Err(Stop::Server(super::null_pointer(method, variable)));
        }
        Ok(())
    };
    let client_items: Vec<Item> = all_clients.iter().cloned().map(Item::new).collect();
    null_in(
        &client_items,
        "org.keycloak.representations.idm.ClientRepresentation.getClientId()",
        "c",
    )?;
    let mut client_plan = Plan::default();
    import.prepare_clients(&clients, &mut client_plan)?;

    let mut realm_role_plan = Plan::default();
    let role_name = |item: &Item, what: &str| {
        s(&item.value, "name").ok_or_else(|| {
            Stop::Server(format!(
                "java.lang.IllegalStateException: {what} role to import does not have a name"
            ))
        })
    };
    null_in(
        &realm_roles,
        "org.keycloak.representations.idm.RoleRepresentation.getName()",
        "roleRep",
    )?;
    for (i, item) in realm_roles.iter().enumerate() {
        let name = role_name(item, "Realm")?;
        if import.realm_role(&name).is_some() {
            decide(policy, &mut realm_role_plan, i, target, || {
                format!("Realm role '{name}' already exists.")
            })?;
        }
    }
    let mut client_role_plans: Vec<Plan> = Vec::new();
    for (client_id, items) in &client_roles {
        let exists_now = client_id_of(&import.st, &realm_id, client_id);
        let in_import = all_clients
            .iter()
            .any(|c| matches!(c.members().and_then(|m| m.iter().rev().find(|(k, _)| k == "clientId")), Some((_, Json::String(c))) if c == client_id));
        if exists_now.is_none() && !in_import {
            return Err(Stop::Answer(
                error_message_in(
                    Some(target),
                    412,
                    &format!(
                        "Can not import client roles for nonexistent client named {client_id}"
                    ),
                )
                .reason("Precondition Failed"),
            ));
        }
        let mut plan = Plan::default();
        for (i, item) in items.iter().enumerate() {
            let name = role_name(item, "Client")?;
            let exists = exists_now
                .as_deref()
                .is_some_and(|c| model::roles::client_role(&import.st, c, &name).is_some());
            if exists {
                decide(policy, &mut plan, i, target, || {
                    format!("Client role '{name}' for client '{client_id}' already exists.")
                })?;
            }
        }
        client_role_plans.push(plan);
    }

    null_in(
        &idps,
        "org.keycloak.representations.idm.IdentityProviderRepresentation.getAlias()",
        "idpRep",
    )?;
    let mut idp_plan = Plan::default();
    for (i, item) in idps.iter().enumerate() {
        let alias = s(&item.value, "alias");
        if alias
            .as_deref()
            .is_some_and(|a| idp_by_alias(&import.st, &realm_id, a).is_some())
        {
            let alias = alias.unwrap_or_default();
            decide(policy, &mut idp_plan, i, target, || {
                format!("Identity Provider '{alias}' already exists.")
            })?;
        }
    }
    let mut mapper_plan = Plan::default();
    for (i, item) in mappers.iter().enumerate() {
        let alias = s(&item.value, "identityProviderAlias").unwrap_or_default();
        let name = s(&item.value, "name").unwrap_or_default();
        if mapper_by_name(&import.st, &realm_id, &alias, &name).is_some() {
            decide(policy, &mut mapper_plan, i, target, || {
                format!("Identity Provider Mapper'{name}' already exists.")
            })?;
        }
    }
    null_in(
        &groups,
        "org.keycloak.representations.idm.GroupRepresentation.getPath()",
        "groupRep",
    )?;
    let mut group_plan = Plan::default();
    for (i, item) in groups.iter().enumerate() {
        let path = s(&item.value, "path");
        if import.group_by_path(path.as_deref()).is_some() {
            let path = path.unwrap_or_default();
            decide(policy, &mut group_plan, i, target, || {
                format!("Group '{path}' already exists")
            })?;
        }
    }
    null_in(
        &users,
        "org.keycloak.representations.idm.UserRepresentation.getUsername()",
        "user",
    )?;
    let mut user_plan = Plan::default();
    let duplicates = duplicate_emails(&import.st, &realm_id);
    for (i, item) in users.iter().enumerate() {
        if import.user_exists(&item.value)? {
            let name = Import::user_name(&item.value).unwrap_or_else(|| "null".into());
            let email = s(&item.value, "email");
            decide(policy, &mut user_plan, i, target, || match email {
                Some(e) if duplicates => {
                    format!("User with user name {name} or with email {e} already exists.")
                }
                _ => format!("User with user name {name} already exists."),
            })?;
        }
    }

    // --- clients ---
    import.import_clients(clients, &client_plan).await?;

    // --- roles (`RolesPartialImport`) ---
    import_roles(
        import,
        realm_roles,
        &realm_role_plan,
        client_roles,
        &client_role_plans,
    )
    .await?;

    // --- identity providers ---
    let mut idps = idps;
    for &i in &idp_plan.overwrite {
        let alias = s(&idps[i].value, "alias").unwrap_or_default();
        import.remove_idp(&alias);
    }
    let create_idp = |import: &mut Import<'_>, item: &mut Item| -> Result<String, Stop> {
        item.set("internalId", &crate::crypto::uuid_v4());
        Ok(model::idps::create(
            &mut import.st,
            &import.realm_id,
            &item.value,
        )?)
    };
    for &i in &idp_plan.overwrite {
        let alias = s(&idps[i].value, "alias");
        let created = create_idp(import, &mut idps[i]);
        let id = logged(
            Step::Overwrite,
            alias.as_deref(),
            dup_of(
                created,
                Dup::Idp,
                &realm_id,
                &idp_row_rep(&import.st, &realm_id, &idps[i].value),
            ),
        )?;
        import.outcome(
            Action::Overwritten,
            Kind::Idp,
            s(&idps[i].value, "alias"),
            Some(id),
            &idps[i].json.clone(),
        );
    }
    for &i in &idp_plan.skip {
        let alias = s(&idps[i].value, "alias");
        let id = alias
            .as_deref()
            .and_then(|a| idp_by_alias(&import.st, &realm_id, a));
        import.outcome(Action::Skipped, Kind::Idp, alias, id, &idps[i].json.clone());
    }
    for (i, item) in idps.iter_mut().enumerate() {
        if !idp_plan.is_planned(i) {
            let alias = s(&item.value, "alias");
            let created = create_idp(import, item);
            let id = logged(
                Step::Create,
                alias.as_deref(),
                dup_of(
                    created,
                    Dup::Idp,
                    &realm_id,
                    &idp_row_rep(&import.st, &realm_id, &item.value),
                ),
            )?;
            import.outcome(
                Action::Added,
                Kind::Idp,
                s(&item.value, "alias"),
                Some(id),
                &item.json.clone(),
            );
        }
    }

    // --- identity provider mappers ---
    let key = |item: &Item| {
        (
            s(&item.value, "identityProviderAlias").unwrap_or_default(),
            s(&item.value, "name").unwrap_or_default(),
        )
    };
    for &i in &mapper_plan.overwrite {
        let (alias, name) = key(&mappers[i]);
        if let Some(id) = mapper_by_name(&import.st, &realm_id, &alias, &name) {
            import.remove_mapper(&id);
        }
    }
    // `create`: a mapper of the same name goes first.
    let create_mapper = |import: &mut Import<'_>, item: &Item| -> Result<String, Stop> {
        let (alias, name) = key(item);
        if let Some(id) = mapper_by_name(&import.st, &import.realm_id, &alias, &name) {
            import.remove_mapper(&id);
        }
        Ok(model::idps::create_mapper(
            &mut import.st,
            &import.realm_id,
            &item.value,
        )?)
    };
    let mapper_id = |import: &Import<'_>, item: &Item| {
        let (alias, name) = key(item);
        mapper_by_name(&import.st, &import.realm_id, &alias, &name).ok_or_else(|| {
            npe("Cannot invoke \"org.keycloak.models.IdentityProviderMapperModel.getId()\"")
        })
    };
    for &i in &mapper_plan.overwrite {
        let name = s(&mappers[i].value, "name");
        logged(
            Step::Overwrite,
            name.as_deref(),
            create_mapper(import, &mappers[i]),
        )?;
        let id = mapper_id(import, &mappers[i])?;
        import.outcome(
            Action::Overwritten,
            Kind::IdpMapper,
            s(&mappers[i].value, "name"),
            Some(id),
            &mappers[i].json.clone(),
        );
    }
    for &i in &mapper_plan.skip {
        let id = mapper_id(import, &mappers[i])?;
        import.outcome(
            Action::Skipped,
            Kind::IdpMapper,
            s(&mappers[i].value, "name"),
            Some(id),
            &mappers[i].json.clone(),
        );
    }
    for (i, item) in mappers.iter().enumerate() {
        if !mapper_plan.is_planned(i) {
            let name = s(&item.value, "name");
            let created = create_mapper(import, item).and_then(|_| mapper_id(import, item));
            let id = logged(Step::Create, name.as_deref(), created)?;
            import.outcome(
                Action::Added,
                Kind::IdpMapper,
                s(&item.value, "name"),
                Some(id),
                &item.json.clone(),
            );
        }
    }

    // --- groups ---
    let group_id = |import: &Import<'_>, item: &Item| {
        import
            .group_by_path(s(&item.value, "path").as_deref())
            .ok_or_else(|| {
                npe(concat!(
                    "Cannot invoke \"org.keycloak.models.GroupModel.getId()\" because the return value of ",
                    "\"org.keycloak.partialimport.GroupsPartialImport.findGroupModel(org.keycloak.models.KeycloakSession, ",
                    "org.keycloak.models.RealmModel, org.keycloak.representations.idm.GroupRepresentation)\" is null"
                ))
            })
    };
    for &i in &group_plan.overwrite {
        let id = group_id(import, &groups[i])?;
        // `GroupRemovedEvent` -> `GroupSynchronizer` for the group and each group below it.
        let mut subtree = vec![id.clone()];
        let mut k = 0;
        while k < subtree.len() {
            let parent = subtree[k].clone();
            let rows = import.st.rows("keycloak_group");
            subtree.extend(
                rows.iter()
                    .filter(|g| g.str("parent_group") == parent)
                    .map(|g| g.str("id").to_owned()),
            );
            k += 1;
        }
        let removed: Vec<_> = subtree
            .iter()
            .map(|g| crate::authz::stored::Removed::Group(g))
            .collect();
        import.authz.remove(&removed).await.map_err(Stop::Server)?;
        import.remove_group(&id);
    }
    for &i in &group_plan.overwrite {
        let name = s(&groups[i].value, "name");
        let created = import_group(&mut import.st, &realm_id, &groups[i].value);
        logged(Step::Overwrite, name.as_deref(), created)?;
        let id = group_id(import, &groups[i])?;
        import.outcome(
            Action::Overwritten,
            Kind::Group,
            s(&groups[i].value, "name"),
            Some(id),
            &groups[i].json.clone(),
        );
    }
    for &i in &group_plan.skip {
        let id = group_id(import, &groups[i])?;
        import.outcome(
            Action::Skipped,
            Kind::Group,
            s(&groups[i].value, "name"),
            Some(id),
            &groups[i].json.clone(),
        );
    }
    for (i, item) in groups.iter().enumerate() {
        if !group_plan.is_planned(i) {
            let name = s(&item.value, "name");
            let created = import_group(&mut import.st, &realm_id, &item.value)
                .and_then(|_| group_id(import, item));
            let id = logged(Step::Create, name.as_deref(), created)?;
            import.outcome(
                Action::Added,
                Kind::Group,
                s(&item.value, "name"),
                Some(id),
                &item.json.clone(),
            );
        }
    }

    // --- users ---
    let mut users = users;
    let mut created: Vec<(String, String)> = Vec::new();
    for &i in &user_plan.overwrite {
        let rep = users[i].value.clone();
        import.remove_user(&rep).await?;
    }
    for &i in &user_plan.overwrite {
        let name = Import::user_name(&users[i].value);
        let made = import.create_user(&mut users[i], &mut created);
        let realm = import.realm_id.clone();
        logged(
            Step::Overwrite,
            name.as_deref(),
            dup_of(made, Dup::User, &realm, &users[i].value),
        )?;
        let id = import.user_model_id(&created, &users[i].value)?;
        import.outcome(
            Action::Overwritten,
            Kind::User,
            Import::user_name(&users[i].value),
            id,
            &users[i].json.clone(),
        );
    }
    for &i in &user_plan.skip {
        let id = import.user_model_id(&created, &users[i].value)?;
        import.outcome(
            Action::Skipped,
            Kind::User,
            Import::user_name(&users[i].value),
            id,
            &users[i].json.clone(),
        );
    }
    for (i, item) in users.iter_mut().enumerate() {
        if !user_plan.is_planned(i) {
            let name = Import::user_name(&item.value);
            let made = import
                .create_user(item, &mut created)
                .and_then(|_| import.user_model_id(&created, &item.value));
            let realm = import.realm_id.clone();
            let id = logged(
                Step::Create,
                name.as_deref(),
                dup_of(made, Dup::User, &realm, &item.value),
            )?;
            import.outcome(
                Action::Added,
                Kind::User,
                Import::user_name(&item.value),
                id,
                &item.json.clone(),
            );
        }
    }
    Ok(())
}

/// `RolesPartialImport.removeOverwrites` + `doImport`.
async fn import_roles(
    import: &mut Import<'_>,
    mut realm_roles: Vec<Item>,
    realm_plan: &Plan,
    mut client_roles: Vec<(String, Vec<Item>)>,
    client_plans: &[Plan],
) -> Result<(), Stop> {
    let realm_id = import.realm_id.clone();
    let name = |item: &Item| s(&item.value, "name").unwrap_or_default();
    // `prepareRealmRoles`: an overwritten default role is recreated as the realm's default role.
    let default_name = import.default_role_name();
    let new_default = realm_plan
        .overwrite
        .iter()
        .copied()
        .find(|&i| Some(name(&realm_roles[i])) == default_name);
    // `removeOverwrites`: client roles (of the client as it is now), then realm roles; each `RoleRemovedEvent` goes
    // to the synchronizers (`RoleSynchronizer`).
    let mut removed: Vec<String> = Vec::new();
    for ((client_id, items), plan) in client_roles.iter().zip(client_plans) {
        let Some(client) = client_id_of(&import.st, &realm_id, client_id) else {
            continue;
        };
        for &i in &plan.overwrite {
            if let Some(role) = model::roles::client_role(&import.st, &client, &name(&items[i])) {
                import.remove_role(&role, Some(&client));
                removed.push(role);
            }
        }
    }
    for &i in &realm_plan.overwrite {
        if let Some(role) = import.realm_role(&name(&realm_roles[i])) {
            import.remove_role(&role, None);
            removed.push(role);
        }
    }
    let removed: Vec<_> = removed
        .iter()
        .map(|r| crate::authz::stored::Removed::Role(r))
        .collect();
    import.authz.remove(&removed).await.map_err(Stop::Server)?;
    if realm_roles.is_empty() && client_roles.iter().all(|(_, items)| items.is_empty()) {
        return Ok(());
    }
    // Skipped roles leave the representation (`removeRealmRoleSkips`, `removeClientRoleSkips`).
    for &i in &realm_plan.skip {
        let id = import.realm_role(&name(&realm_roles[i]));
        let json = realm_roles[i].json.clone();
        import.outcome(
            Action::Skipped,
            Kind::RealmRole,
            Some(name(&realm_roles[i])),
            id,
            &json,
        );
    }
    for ((client_id, items), plan) in client_roles.iter().zip(client_plans) {
        for &i in &plan.skip {
            let id = client_id_of(&import.st, &realm_id, client_id);
            let json = items[i].json.clone();
            import.outcome(
                Action::Skipped,
                Kind::ClientRole,
                Some(format!("{client_id}-->{}", name(&items[i]))),
                id,
                &json,
            );
        }
    }
    let keep = |items: Vec<Item>, plan: &Plan| -> Vec<(usize, Item)> {
        items
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !plan.skip.contains(i))
            .collect()
    };
    let mut realm_kept = keep(std::mem::take(&mut realm_roles), realm_plan);
    let mut client_kept: Vec<(String, Vec<(usize, Item)>)> = client_roles
        .iter_mut()
        .zip(client_plans)
        .map(|((c, items), plan)| (c.clone(), keep(std::mem::take(items), plan)))
        .collect();
    // `setUniqueIds`.
    for (_, item) in realm_kept.iter_mut() {
        item.set("id", &crate::crypto::uuid_v4());
    }
    for (_, items) in client_kept.iter_mut() {
        for (_, item) in items.iter_mut() {
            item.set("id", &crate::crypto::uuid_v4());
        }
    }
    if let Some(d) = new_default
        && let Some((_, item)) = realm_kept.iter().find(|(i, _)| *i == d)
    {
        let id = model::roles::create_realm_role(&mut import.st, &realm_id, &item.value)?;
        // `realm.setDefaultRole`.
        import.removals.push(Write::Update {
            table: "realm",
            key: vec![("id", json!(realm_id))],
            set: vec![("default_role", json!(id))],
        });
        // The stored realm row changes in place (the write above is its update), so later lookups see the new role.
        if let Some(t) = import.st.tables.table_mut("realm")
            && let (Some(id_col), Some(role_col)) = (
                t.columns.iter().position(|n| n == "id"),
                t.columns.iter().position(|n| n == "default_role"),
            )
            && let Some(row) = t
                .rows
                .iter_mut()
                .find(|r| r[id_col].as_str() == Some(realm_id.as_str()))
        {
            row[role_col] = json!(id);
        }
    }
    // `RepresentationToModel.importRoles`; a failure is `ErrorResponse.error(message, 500)`.
    let default_now = import.default_role_name().unwrap_or_default();
    let roles_value = json!({
        "realm": realm_kept.iter().map(|(_, i)| i.value.clone()).collect::<Vec<_>>(),
        "client": client_kept
            .iter()
            .map(|(c, items)| (c.clone(), Value::Array(items.iter().map(|(_, i)| i.value.clone()).collect())))
            .collect::<serde_json::Map<String, Value>>(),
    });
    if let Err(f) =
        model::roles::import_roles(&mut import.st, &realm_id, &default_now, Some(&roles_value))
    {
        let message = match f {
            Failure::Server(m) | Failure::BadRequest(m) | Failure::Validation(m) => Some(m),
            Failure::Conflict(m) => m,
            Failure::PasswordPolicy { user, .. } => Some(user),
        };
        log_error(&format!(
            "KC-SERVICES0038: Error importing roles: {}",
            message.as_deref().unwrap_or("")
        ));
        let body = match message {
            Some(m) => format!(r#"{{"errorMessage":{}}}"#, crate::json::json_string(&m)),
            None => "{}".to_owned(),
        };
        return Err(Stop::Answer(error(Some(import.target), 500, body)));
    }
    // `realmRoleAdds`, `clientRoleAdds`: an overwritten role is in its set under the id it had before `setUniqueIds`,
    // so it is reported as added too.
    for (_, item) in &realm_kept {
        let id = import.realm_role(&name(item));
        import.outcome(
            Action::Added,
            Kind::RealmRole,
            Some(name(item)),
            id,
            &item.json.clone(),
        );
    }
    for (client_id, items) in &client_kept {
        for (_, item) in items {
            let id = client_id_of(&import.st, &realm_id, client_id);
            import.outcome(
                Action::Added,
                Kind::ClientRole,
                Some(format!("{client_id}-->{}", name(item))),
                id,
                &item.json.clone(),
            );
        }
    }
    // `addResultsForOverwrittenRealmRoles`, `addResultsForOverwrittenClientRoles`.
    for (i, item) in &realm_kept {
        if realm_plan.overwrite.contains(i) {
            let id = import.realm_role(&name(item));
            import.outcome(
                Action::Overwritten,
                Kind::RealmRole,
                Some(name(item)),
                id,
                &item.json.clone(),
            );
        }
    }
    for ((client_id, items), plan) in client_kept.iter().zip(client_plans) {
        for (i, item) in items {
            if plan.overwrite.contains(i) {
                let id = client_id_of(&import.st, &realm_id, client_id);
                import.outcome(
                    Action::Overwritten,
                    Kind::ClientRole,
                    Some(format!("{client_id}-->{}", name(item))),
                    id,
                    &item.json.clone(),
                );
            }
        }
    }
    Ok(())
}

/// Everything under `/admin/realms/{realm}/partialImport`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if rest.is_empty() && request.method == "POST" {
        return partial_import(request, auth, target).await;
    }
    error(Some(target), 404, super::NOT_FOUND)
}
