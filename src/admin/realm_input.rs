//! A `RealmRepresentation` as the admin API reads it: Jackson's binding of the request body (unknown properties and
//! uncoercible values fail with `unable to read contents from stream`), and the scalar part of
//! `DefaultExportImportManager.importRealm` applied to a new realm's rows.
//!
//! The scalar settings are applied here; the sub-collections in [`IMPORTED`] by `realm::import`. A property whose
//! import keyclaw does not do yet (user federation, organizations, ...) is accepted when it is
//! absent, null or a no-op as Keycloak treats it; otherwise the request is refused with [`Unsupported`] rather than
//! half-applied (`docs/divergences.md`).

use serde_json::{Map, Value};

use crate::json::{self, BindError, Json};
use crate::realm::Tables;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Str,
    Bool,
    Int,
    Long,
    /// `RealmRepresentation.BruteForceStrategy`.
    Strategy,
    List,
    Map,
    Object,
    /// A `JsonNode`: anything.
    Node,
}

use Kind::*;

/// Every property Jackson binds on `RealmRepresentation`, in the class's field declaration order (the order
/// `JsonSerialization` writes them in, the `@JsonProperty` fields last): fields with setters or getters. `@JsonIgnore`d
/// and computed getters are known too (Jackson skips them without failing) and come last; they are never written.
const PROPERTIES: &[(&str, Kind)] = &[
    ("id", Str),
    ("realm", Str),
    ("displayName", Str),
    ("displayNameHtml", Str),
    ("notBefore", Int),
    ("defaultSignatureAlgorithm", Str),
    ("revokeRefreshToken", Bool),
    ("refreshTokenMaxReuse", Int),
    ("accessTokenLifespan", Int),
    ("accessTokenLifespanForImplicitFlow", Int),
    ("ssoSessionIdleTimeout", Int),
    ("ssoSessionMaxLifespan", Int),
    ("ssoSessionIdleTimeoutRememberMe", Int),
    ("ssoSessionMaxLifespanRememberMe", Int),
    ("offlineSessionIdleTimeout", Int),
    ("offlineSessionMaxLifespanEnabled", Bool),
    ("offlineSessionMaxLifespan", Int),
    ("clientSessionIdleTimeout", Int),
    ("clientSessionMaxLifespan", Int),
    ("clientOfflineSessionIdleTimeout", Int),
    ("clientOfflineSessionMaxLifespan", Int),
    ("accessCodeLifespan", Int),
    ("accessCodeLifespanUserAction", Int),
    ("accessCodeLifespanLogin", Int),
    ("actionTokenGeneratedByAdminLifespan", Int),
    ("actionTokenGeneratedByUserLifespan", Int),
    ("oauth2DeviceCodeLifespan", Int),
    ("oauth2DevicePollingInterval", Int),
    ("enabled", Bool),
    ("sslRequired", Str),
    ("passwordCredentialGrantAllowed", Bool),
    ("registrationAllowed", Bool),
    ("registrationEmailAsUsername", Bool),
    ("rememberMe", Bool),
    ("verifyEmail", Bool),
    ("loginWithEmailAllowed", Bool),
    ("duplicateEmailsAllowed", Bool),
    ("resetPasswordAllowed", Bool),
    ("editUsernameAllowed", Bool),
    ("userCacheEnabled", Bool),
    ("realmCacheEnabled", Bool),
    ("bruteForceProtected", Bool),
    ("permanentLockout", Bool),
    ("maxTemporaryLockouts", Int),
    ("bruteForceStrategy", Strategy),
    ("maxFailureWaitSeconds", Int),
    ("minimumQuickLoginWaitSeconds", Int),
    ("waitIncrementSeconds", Int),
    ("quickLoginCheckMilliSeconds", Long),
    ("maxDeltaTimeSeconds", Int),
    ("failureFactor", Int),
    ("privateKey", Str),
    ("publicKey", Str),
    ("certificate", Str),
    ("codeSecret", Str),
    ("roles", Object),
    ("groups", List),
    ("defaultRoles", List),
    ("defaultRole", Object),
    ("adminPermissionsClient", Object),
    ("defaultGroups", List),
    ("requiredCredentials", List),
    ("passwordPolicy", Str),
    ("otpPolicyType", Str),
    ("otpPolicyAlgorithm", Str),
    ("otpPolicyInitialCounter", Int),
    ("otpPolicyDigits", Int),
    ("otpPolicyLookAheadWindow", Int),
    ("otpPolicyPeriod", Int),
    ("otpPolicyCodeReusable", Bool),
    ("otpSupportedApplications", List),
    ("localizationTexts", Map),
    ("webAuthnPolicyRpEntityName", Str),
    ("webAuthnPolicySignatureAlgorithms", List),
    ("webAuthnPolicyRpId", Str),
    ("webAuthnPolicyAttestationConveyancePreference", Str),
    ("webAuthnPolicyAuthenticatorAttachment", Str),
    ("webAuthnPolicyRequireResidentKey", Str),
    ("webAuthnPolicyUserVerificationRequirement", Str),
    ("webAuthnPolicyCreateTimeout", Int),
    ("webAuthnPolicyAvoidSameAuthenticatorRegister", Bool),
    ("webAuthnPolicyAcceptableAaguids", List),
    ("webAuthnPolicyExtraOrigins", List),
    ("webAuthnPolicyPasswordlessRpEntityName", Str),
    ("webAuthnPolicyPasswordlessSignatureAlgorithms", List),
    ("webAuthnPolicyPasswordlessRpId", Str),
    (
        "webAuthnPolicyPasswordlessAttestationConveyancePreference",
        Str,
    ),
    ("webAuthnPolicyPasswordlessAuthenticatorAttachment", Str),
    ("webAuthnPolicyPasswordlessRequireResidentKey", Str),
    ("webAuthnPolicyPasswordlessUserVerificationRequirement", Str),
    ("webAuthnPolicyPasswordlessCreateTimeout", Int),
    (
        "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister",
        Bool,
    ),
    ("webAuthnPolicyPasswordlessAcceptableAaguids", List),
    ("webAuthnPolicyPasswordlessExtraOrigins", List),
    ("webAuthnPolicyPasswordlessPasskeysEnabled", Bool),
    ("users", List),
    ("federatedUsers", List),
    ("scopeMappings", List),
    ("clientScopeMappings", Map),
    ("clients", List),
    ("clientScopes", List),
    ("defaultDefaultClientScopes", List),
    ("defaultOptionalClientScopes", List),
    ("browserSecurityHeaders", Map),
    ("smtpServer", Map),
    ("userFederationProviders", List),
    ("userFederationMappers", List),
    ("loginTheme", Str),
    ("accountTheme", Str),
    ("adminTheme", Str),
    ("emailTheme", Str),
    ("eventsEnabled", Bool),
    ("eventsExpiration", Long),
    ("eventsListeners", List),
    ("enabledEventTypes", List),
    ("adminEventsEnabled", Bool),
    ("adminEventsDetailsEnabled", Bool),
    ("identityProviders", List),
    ("identityProviderMappers", List),
    ("protocolMappers", List),
    ("components", Map),
    ("internationalizationEnabled", Bool),
    ("supportedLocales", List),
    ("defaultLocale", Str),
    ("authenticationFlows", List),
    ("authenticatorConfig", List),
    ("requiredActions", List),
    ("browserFlow", Str),
    ("registrationFlow", Str),
    ("directGrantFlow", Str),
    ("resetCredentialsFlow", Str),
    ("clientAuthenticationFlow", Str),
    ("dockerAuthenticationFlow", Str),
    ("firstBrokerLoginFlow", Str),
    ("attributes", Map),
    ("keycloakVersion", Str),
    ("userManagedAccessAllowed", Bool),
    ("organizationsEnabled", Bool),
    ("organizations", List),
    ("verifiableCredentialsEnabled", Bool),
    ("adminPermissionsEnabled", Bool),
    ("social", Bool),
    ("updateProfileOnInitialSocialLogin", Bool),
    ("socialProviders", Map),
    ("applicationScopeMappings", Map),
    ("applications", List),
    ("oauthClients", List),
    ("clientTemplates", List),
    // `@JsonProperty` fields: Jackson renames them, which moves them after the others.
    ("clientProfiles", Node),
    ("clientPolicies", Node),
    ("parsedClientProfiles", Node),
    ("parsedClientPolicies", Node),
    ("attributesOrEmpty", Node),
    ("identityFederationEnabled", Node),
];

/// Properties the import never reads, or reads only together with one keyclaw refuses anyway.
const IGNORED: &[&str] = &[
    "id",
    "realm",
    "passwordCredentialGrantAllowed",
    "userCacheEnabled",
    "realmCacheEnabled",
    "publicKey",
    "codeSecret",
    "certificate",
    // Read only by `realm::import::deprecated` together with `socialProviders`.
    "social",
    "updateProfileOnInitialSocialLogin",
    "parsedClientProfiles",
    "parsedClientPolicies",
    "attributesOrEmpty",
    "identityFederationEnabled",
    // `RealmRepresentation.getOtpSupportedApplications` is written for display; `importRealm` never reads it.
    "otpSupportedApplications",
];

/// Properties `realm::import` applies (it refuses the parts it cannot, see `realm::import::unsupported`).
pub const IMPORTED: &[&str] = &[
    "users",
    "groups",
    "defaultGroups",
    "clients",
    "roles",
    "defaultRoles",
    "scopeMappings",
    "clientScopeMappings",
    "identityProviders",
    "identityProviderMappers",
    "smtpServer",
    "browserSecurityHeaders",
    "supportedLocales",
    "eventsListeners",
    "enabledEventTypes",
    "requiredCredentials",
    "clientProfiles",
    "clientPolicies",
    "passwordPolicy",
    "adminPermissionsEnabled",
    "adminPermissionsClient",
    // `realm::import::realm_settings`.
    "defaultRole",
    "otpPolicyType",
    "otpPolicyAlgorithm",
    "otpPolicyInitialCounter",
    "otpPolicyDigits",
    "otpPolicyLookAheadWindow",
    "otpPolicyPeriod",
    "otpPolicyCodeReusable",
    "localizationTexts",
    "webAuthnPolicyRpEntityName",
    "webAuthnPolicySignatureAlgorithms",
    "webAuthnPolicyRpId",
    "webAuthnPolicyAttestationConveyancePreference",
    "webAuthnPolicyAuthenticatorAttachment",
    "webAuthnPolicyRequireResidentKey",
    "webAuthnPolicyUserVerificationRequirement",
    "webAuthnPolicyCreateTimeout",
    "webAuthnPolicyAvoidSameAuthenticatorRegister",
    "webAuthnPolicyAcceptableAaguids",
    "webAuthnPolicyExtraOrigins",
    "webAuthnPolicyPasswordlessRpEntityName",
    "webAuthnPolicyPasswordlessSignatureAlgorithms",
    "webAuthnPolicyPasswordlessRpId",
    "webAuthnPolicyPasswordlessAttestationConveyancePreference",
    "webAuthnPolicyPasswordlessAuthenticatorAttachment",
    "webAuthnPolicyPasswordlessRequireResidentKey",
    "webAuthnPolicyPasswordlessUserVerificationRequirement",
    "webAuthnPolicyPasswordlessCreateTimeout",
    "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister",
    "webAuthnPolicyPasswordlessAcceptableAaguids",
    "webAuthnPolicyPasswordlessExtraOrigins",
    "webAuthnPolicyPasswordlessPasskeysEnabled",
    "browserFlow",
    "registrationFlow",
    "directGrantFlow",
    "resetCredentialsFlow",
    "clientAuthenticationFlow",
    "dockerAuthenticationFlow",
    "firstBrokerLoginFlow",
    "organizationsEnabled",
    "verifiableCredentialsEnabled",
    "keycloakVersion",
    // `realm::import::flows`.
    "authenticatorConfig",
    "authenticationFlows",
    "requiredActions",
    // `realm::import::client_scopes`, `components`, `deprecated`.
    "clientScopes",
    "defaultDefaultClientScopes",
    "defaultOptionalClientScopes",
    "components",
    "applications",
    "oauthClients",
    "applicationScopeMappings",
    "clientTemplates",
    "socialProviders",
    // `realm::import::components::private_key_providers`.
    "privateKey",
    // `realm::import::organizations`.
    "organizations",
    // `realm::import::federation`.
    "userFederationProviders",
    "userFederationMappers",
    // `realm::import::fed_users`.
    "federatedUsers",
];

/// Collections whose import is a no-op when empty.
const NO_OP_WHEN_EMPTY: &[&str] = &[
    "users",
    "federatedUsers",
    "groups",
    "clients",
    "scopeMappings",
    "clientScopeMappings",
    "identityProviders",
    "identityProviderMappers",
    "organizations",
    "applications",
    "oauthClients",
    "clientTemplates",
    "socialProviders",
    "applicationScopeMappings",
    "localizationTexts",
    "supportedLocales",
    "attributes",
];

/// Jackson's coercion of one JSON value into the property's Java type (`ALLOW_COERCION_OF_SCALARS`,
/// `ACCEPT_FLOAT_AS_INT`, empty strings as null for wrappers).
fn binds(kind: Kind, v: &Value) -> bool {
    if v.is_null() {
        return true;
    }
    match kind {
        Node => true,
        Str => !v.is_object() && !v.is_array(),
        Bool => match v {
            Value::Bool(_) => true,
            Value::Number(n) => n.is_i64() || n.is_u64(),
            Value::String(s) => matches!(
                s.trim(),
                "" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
            ),
            _ => false,
        },
        Int | Long => {
            let fits = |n: f64| {
                if kind == Int {
                    n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX)
                } else {
                    n.abs() < 9.3e18
                }
            };
            match v {
                Value::Number(n) => n.as_f64().is_some_and(fits),
                Value::String(s) => {
                    let s = s.trim();
                    s.is_empty()
                        || if kind == Int {
                            s.parse::<i32>().is_ok()
                        } else {
                            s.parse::<i64>().is_ok()
                        }
                }
                _ => false,
            }
        }
        Strategy => match v {
            Value::String(s) => matches!(s.as_str(), "LINEAR" | "MULTIPLE" | ""),
            Value::Number(n) => matches!(n.as_u64(), Some(0 | 1)),
            _ => false,
        },
        List => v.is_array(),
        Map | Object => v.is_object(),
    }
}

/// The bound representation: the request's properties, values as JSON.
#[derive(Debug, Clone)]
pub struct RealmInput(pub Map<String, Value>);

/// `JsonSerialization.readValue(body, RealmRepresentation.class)`; `None` where Jackson throws.
pub fn parse(body: &[u8]) -> Option<RealmInput> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let Value::Object(map) = v else {
        return None;
    };
    for (k, v) in &map {
        let kind = PROPERTIES.iter().find(|(n, _)| n == k)?.1;
        if !binds(kind, v) {
            return None;
        }
        // `Map<String, String>` values bind as strings.
        if STRING_MAPS.contains(&k.as_str())
            && v.as_object()
                .is_some_and(|m| m.values().any(|x| !binds(Str, x)))
        {
            return None;
        }
    }
    Some(RealmInput(map))
}

/// `Map<String, String>` properties: their values bind as strings.
const STRING_MAPS: &[&str] = &[
    "attributes",
    "browserSecurityHeaders",
    "smtpServer",
    "socialProviders",
];

/// `List<String>` properties (written with each element as a string).
const STRING_LISTS: &[&str] = &[
    "defaultRoles",
    "defaultGroups",
    "otpSupportedApplications",
    "webAuthnPolicySignatureAlgorithms",
    "webAuthnPolicyAcceptableAaguids",
    "webAuthnPolicyExtraOrigins",
    "webAuthnPolicyPasswordlessSignatureAlgorithms",
    "webAuthnPolicyPasswordlessAcceptableAaguids",
    "webAuthnPolicyPasswordlessExtraOrigins",
    "defaultDefaultClientScopes",
    "defaultOptionalClientScopes",
    "eventsListeners",
    "enabledEventTypes",
];

/// `Set<String>` properties: Jackson fills a `HashSet`.
const STRING_SETS: &[&str] = &["requiredCredentials", "supportedLocales"];

/// Getter-only properties: bound (ignored) on input, never written.
const NOT_WRITTEN: &[&str] = &[
    "parsedClientProfiles",
    "parsedClientPolicies",
    "attributesOrEmpty",
    "identityFederationEnabled",
];

/// A JSON scalar as Jackson coerces it to `String` (numbers keep their text).
pub fn json_text(v: &Json) -> Option<String> {
    match v {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A JSON scalar as Jackson coerces it to `Integer`/`Long` (floats truncated, empty strings null).
pub fn json_int(v: &Json) -> Option<i64> {
    match v {
        Json::Number(n) => n
            .parse::<i64>()
            .ok()
            .or_else(|| n.parse::<f64>().ok().map(|f| f.trunc() as i64)),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A JSON scalar as Jackson coerces it to `Boolean` (empty strings null).
pub fn json_bool(v: &Json) -> Option<bool> {
    match v {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => Some(n.trim_start_matches('-').trim_start_matches('0') != ""),
        Json::String(s) => match s.trim() {
            "" => None,
            t => Some(t.eq_ignore_ascii_case("true")),
        },
        _ => None,
    }
}

/// A `Map<String, String>` as Jackson binds it into a `LinkedHashMap`: document order of first occurrence, last value
/// wins, values coerced to strings.
pub fn string_map(v: &Json) -> Option<Vec<(String, Option<String>)>> {
    let members = v.members()?;
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for (k, v) in members {
        let value = json_text(v);
        match out.iter_mut().find(|(n, _)| n == k) {
            Some(e) => e.1 = value,
            None => out.push((k.clone(), value)),
        }
    }
    Some(out)
}

/// `^\$\{vault\.(.+?)}$`.
fn is_vault(v: &str) -> bool {
    v.len() > "${vault.}".len() && v.starts_with("${vault.") && v.ends_with('}')
}

/// The `RealmRepresentation` parameter of a typed `@Consumes(APPLICATION_JSON)` method (`PUT /admin/realms/{realm}`):
/// the members in document order and the bound values.
#[derive(Debug, Clone)]
pub struct Typed {
    pub members: Vec<(String, Json)>,
    pub input: RealmInput,
}

/// Binds a typed `RealmRepresentation` body; see [`json::bind_object`].
pub fn bind(body: &[u8]) -> Result<Typed, BindError> {
    let members = json::bind_object(body, |name, v| {
        let kind = PROPERTIES.iter().find(|(n, _)| *n == name)?.1;
        let value = v.value();
        Some(
            binds(kind, &value)
                && (!STRING_MAPS.contains(&name)
                    || value
                        .as_object()
                        .is_none_or(|m| m.values().all(|x| binds(Str, x)))),
        )
    })?;
    let mut map = Map::new();
    for (k, v) in &members {
        map.insert(k.clone(), v.value());
    }
    Ok(Typed {
        members,
        input: RealmInput(map),
    })
}

impl Typed {
    /// The last value given for `name`, unless null.
    pub fn get(&self, name: &str) -> Option<&Json> {
        self.members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .filter(|v| **v != Json::Null)
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.get(name).and_then(json_text)
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        self.get(name).and_then(json_int)
    }

    pub fn boolean(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(json_bool)
    }

    pub fn string_map(&self, name: &str) -> Option<Vec<(String, Option<String>)>> {
        self.get(name).and_then(string_map)
    }

    /// A `List<String>` (or `Set<String>`) property's elements as strings.
    pub fn strings(&self, name: &str) -> Option<Vec<Option<String>>> {
        match self.get(name)? {
            Json::Array(items) => Some(items.iter().map(json_text).collect()),
            _ => None,
        }
    }

    /// `JsonSerialization.writeValueAsString(rep)` after `StripSecretsUtils.stripSecrets`: properties in field order,
    /// nulls left out, values as their Java types write them. Nested representations are written as given (minus
    /// nulls), not re-ordered into their own classes' field order.
    pub fn jackson(&self) -> String {
        let mut out: Vec<(String, Json)> = Vec::new();
        for (name, kind) in PROPERTIES {
            if NOT_WRITTEN.contains(name) {
                continue;
            }
            let Some(v) = self.get(name) else { continue };
            let written = match kind {
                Str => json_text(v).map(Json::String),
                Bool => json_bool(v).map(Json::Bool),
                Int | Long => json_int(v).map(|n| Json::Number(n.to_string())),
                Strategy => match v {
                    Json::Number(n) => Some(Json::String(
                        if n == "0" { "LINEAR" } else { "MULTIPLE" }.into(),
                    )),
                    other => json_text(other).filter(|s| !s.is_empty()).map(Json::String),
                },
                // A `Set<String>`: each element once, in request order.
                List if STRING_SETS.contains(name) => self.strings(name).map(|items| {
                    let mut set: Vec<String> = Vec::new();
                    for item in items.into_iter().flatten() {
                        if !set.contains(&item) {
                            set.push(item);
                        }
                    }
                    Json::Array(set.into_iter().map(Json::String).collect())
                }),
                List if STRING_LISTS.contains(name) => self.strings(name).map(|items| {
                    Json::Array(
                        items
                            .into_iter()
                            .map(|s| s.map_or(Json::Null, Json::String))
                            .collect(),
                    )
                }),
                Map if STRING_MAPS.contains(name) => string_map(v).map(|entries| {
                    Json::Object(
                        entries
                            .into_iter()
                            .filter_map(|(k, v)| {
                                let v = v?;
                                let masked = *name == "smtpServer"
                                    && (k == "password" || k == "authTokenClientSecret")
                                    && !is_vault(&v);
                                Some((
                                    k,
                                    Json::String(if masked { "**********".into() } else { v }),
                                ))
                            })
                            .collect(),
                    )
                }),
                // A `JsonNode` as Jackson's tree holds it (numbers by node class, repeated members collapsed).
                Node => Some(crate::realm::client_policies::node(v)),
                _ => Some(without_nulls(v)),
            };
            if let Some(w) = written {
                out.push(((*name).to_owned(), w));
            }
        }
        Json::Object(out).to_text()
    }
}

/// Object members with null values dropped, recursively (`NON_NULL` on nested representations).
fn without_nulls(v: &Json) -> Json {
    match v {
        Json::Object(m) => Json::Object(
            m.iter()
                .filter(|(_, v)| *v != Json::Null)
                .map(|(k, v)| (k.clone(), without_nulls(v)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.iter().map(without_nulls).collect()),
        other => other.clone(),
    }
}

/// A property keyclaw does not import yet.
#[derive(Debug, PartialEq, Eq)]
pub struct Unsupported(pub String);

/// How an import fails.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    /// `ModelException`: 400 `{"errorMessage":...}`.
    Model(String),
    /// An unhandled exception: 500.
    Server(String),
    Unsupported(Unsupported),
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn boolean(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64() != Some(0)),
        Value::String(s) => match s.trim() {
            "" => None,
            t => Some(t.eq_ignore_ascii_case("true")),
        },
        _ => None,
    }
}

/// Where a scalar lands.
#[derive(Clone, Copy)]
enum Target {
    Column(&'static str),
    Attribute(&'static str),
}

/// The scalar setters of `importRealm`, in call order.
const SCALARS: &[(&str, Target)] = &[
    ("displayName", Target::Attribute("displayName")),
    ("displayNameHtml", Target::Attribute("displayNameHtml")),
    ("enabled", Target::Column("enabled")),
    (
        "userManagedAccessAllowed",
        Target::Column("allow_user_managed_access"),
    ),
    (
        "bruteForceProtected",
        Target::Attribute("bruteForceProtected"),
    ),
    ("permanentLockout", Target::Attribute("permanentLockout")),
    (
        "maxTemporaryLockouts",
        Target::Attribute("maxTemporaryLockouts"),
    ),
    (
        "bruteForceStrategy",
        Target::Attribute("bruteForceStrategy"),
    ),
    (
        "maxFailureWaitSeconds",
        Target::Attribute("maxFailureWaitSeconds"),
    ),
    (
        "minimumQuickLoginWaitSeconds",
        Target::Attribute("minimumQuickLoginWaitSeconds"),
    ),
    (
        "waitIncrementSeconds",
        Target::Attribute("waitIncrementSeconds"),
    ),
    (
        "quickLoginCheckMilliSeconds",
        Target::Attribute("quickLoginCheckMilliSeconds"),
    ),
    (
        "maxDeltaTimeSeconds",
        Target::Attribute("maxDeltaTimeSeconds"),
    ),
    ("failureFactor", Target::Attribute("failureFactor")),
    ("eventsEnabled", Target::Column("events_enabled")),
    ("eventsExpiration", Target::Column("events_expiration")),
    ("adminEventsEnabled", Target::Column("admin_events_enabled")),
    (
        "adminEventsDetailsEnabled",
        Target::Column("admin_events_details_enabled"),
    ),
    ("notBefore", Target::Column("not_before")),
    (
        "defaultSignatureAlgorithm",
        Target::Attribute("defaultSignatureAlgorithm"),
    ),
    ("revokeRefreshToken", Target::Column("revoke_refresh_token")),
    (
        "refreshTokenMaxReuse",
        Target::Column("refresh_token_max_reuse"),
    ),
    (
        "accessTokenLifespan",
        Target::Column("access_token_lifespan"),
    ),
    (
        "accessTokenLifespanForImplicitFlow",
        Target::Column("access_token_life_implicit"),
    ),
    ("ssoSessionIdleTimeout", Target::Column("sso_idle_timeout")),
    ("ssoSessionMaxLifespan", Target::Column("sso_max_lifespan")),
    (
        "ssoSessionMaxLifespanRememberMe",
        Target::Column("sso_max_lifespan_remember_me"),
    ),
    (
        "ssoSessionIdleTimeoutRememberMe",
        Target::Column("sso_idle_timeout_remember_me"),
    ),
    (
        "offlineSessionIdleTimeout",
        Target::Column("offline_session_idle_timeout"),
    ),
    (
        "offlineSessionMaxLifespanEnabled",
        Target::Attribute("offlineSessionMaxLifespanEnabled"),
    ),
    (
        "offlineSessionMaxLifespan",
        Target::Attribute("offlineSessionMaxLifespan"),
    ),
    (
        "clientSessionIdleTimeout",
        Target::Attribute("clientSessionIdleTimeout"),
    ),
    (
        "clientSessionMaxLifespan",
        Target::Attribute("clientSessionMaxLifespan"),
    ),
    (
        "clientOfflineSessionIdleTimeout",
        Target::Attribute("clientOfflineSessionIdleTimeout"),
    ),
    (
        "clientOfflineSessionMaxLifespan",
        Target::Attribute("clientOfflineSessionMaxLifespan"),
    ),
    ("accessCodeLifespan", Target::Column("access_code_lifespan")),
    (
        "accessCodeLifespanUserAction",
        Target::Column("user_action_lifespan"),
    ),
    ("accessCodeLifespanLogin", Target::Column("login_lifespan")),
    (
        "actionTokenGeneratedByAdminLifespan",
        Target::Attribute("actionTokenGeneratedByAdminLifespan"),
    ),
    (
        "actionTokenGeneratedByUserLifespan",
        Target::Attribute("actionTokenGeneratedByUserLifespan"),
    ),
    (
        "oauth2DeviceCodeLifespan",
        Target::Attribute("oauth2DeviceCodeLifespan"),
    ),
    (
        "oauth2DevicePollingInterval",
        Target::Attribute("oauth2DevicePollingInterval"),
    ),
    ("sslRequired", Target::Column("ssl_required")),
    (
        "registrationAllowed",
        Target::Column("registration_allowed"),
    ),
    (
        "registrationEmailAsUsername",
        Target::Column("reg_email_as_username"),
    ),
    ("rememberMe", Target::Column("remember_me")),
    ("verifyEmail", Target::Column("verify_email")),
    (
        "loginWithEmailAllowed",
        Target::Column("login_with_email_allowed"),
    ),
    (
        "duplicateEmailsAllowed",
        Target::Column("duplicate_emails_allowed"),
    ),
    (
        "resetPasswordAllowed",
        Target::Column("reset_password_allowed"),
    ),
    (
        "editUsernameAllowed",
        Target::Column("edit_username_allowed"),
    ),
    ("loginTheme", Target::Column("login_theme")),
    ("accountTheme", Target::Column("account_theme")),
    ("adminTheme", Target::Column("admin_theme")),
    ("emailTheme", Target::Column("email_theme")),
    (
        "internationalizationEnabled",
        Target::Column("internationalization_enabled"),
    ),
    ("defaultLocale", Target::Column("default_locale")),
];

/// `checkNonNegativeNumber` messages.
const NON_NEGATIVE: &[(&str, &str)] = &[
    ("maxTemporaryLockouts", "Maximum temporary lockouts"),
    ("maxFailureWaitSeconds", "Maximum failure wait seconds"),
    (
        "minimumQuickLoginWaitSeconds",
        "Minimum quick login wait seconds",
    ),
    ("waitIncrementSeconds", "Wait increment seconds"),
    (
        "quickLoginCheckMilliSeconds",
        "Quick login check milliseconds",
    ),
    ("maxDeltaTimeSeconds", "Maximum delta time seconds"),
    ("failureFactor", "Failure factor"),
];

impl RealmInput {
    fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name).filter(|v| !v.is_null())
    }

    /// The trimmed-empty-is-absent id (`importRealm`'s `id == null || id.trim().isEmpty()`).
    pub fn id(&self) -> Option<String> {
        self.get("id")
            .and_then(text)
            .filter(|s| !s.trim().is_empty())
    }

    pub fn realm(&self) -> Option<String> {
        self.get("realm").and_then(text)
    }

    /// The first property set to something keyclaw cannot import yet.
    pub fn unsupported(&self) -> Option<Unsupported> {
        self.unsupported_property()
            .or_else(|| crate::realm::import::unsupported(&self.0).map(Unsupported))
    }

    fn unsupported_property(&self) -> Option<Unsupported> {
        self.0.iter().find_map(|(k, v)| {
            if v.is_null()
                || IGNORED.contains(&k.as_str())
                || SCALARS.iter().any(|(n, _)| n == k)
                || IMPORTED.contains(&k.as_str())
                || k == "attributes"
                    && v.as_object()
                        .is_some_and(|m| m.values().all(|x| !x.is_object() && !x.is_array()))
                || NO_OP_WHEN_EMPTY.contains(&k.as_str())
                    && (v.as_array().is_some_and(Vec::is_empty)
                        || v.as_object().is_some_and(Map::is_empty))
            {
                None
            } else {
                Some(Unsupported(k.clone()))
            }
        })
    }

    /// The scalar setters and the `attributes` map applied to the new realm's rows.
    pub fn apply(&self, tables: &mut Tables, realm_id: &str) -> Result<(), ImportError> {
        for (field, message) in NON_NEGATIVE {
            if let Some(n) = self.get(field).and_then(int) {
                // `getQuickLoginCheckMilliSeconds().intValue()`.
                let n = if *field == "quickLoginCheckMilliSeconds" {
                    n as i32 as i64
                } else {
                    n
                };
                if n < 0 {
                    return Err(ImportError::Model(format!(
                        "{message} may not be a negative value"
                    )));
                }
            }
        }
        for (field, target) in SCALARS {
            let Some(v) = self.get(field) else { continue };
            let value = match (field, target) {
                (&"sslRequired", _) => {
                    let upper = text(v).unwrap_or_default().to_uppercase();
                    if !matches!(upper.as_str(), "ALL" | "EXTERNAL" | "NONE") {
                        return Err(ImportError::Server(format!(
                            "No enum constant org.keycloak.common.enums.SslRequired.{upper}"
                        )));
                    }
                    Value::String(upper)
                }
                (_, Target::Column(column)) => {
                    let kind = PROPERTIES.iter().find(|(n, _)| n == field).map(|p| p.1);
                    match kind {
                        Some(Bool) => match boolean(v) {
                            Some(b) => Value::Bool(b),
                            None => continue,
                        },
                        Some(Int | Long) => match int(v) {
                            Some(n) => Value::from(n),
                            None => continue,
                        },
                        _ => {
                            let _ = column;
                            match text(v) {
                                Some(s) => Value::String(s),
                                None => continue,
                            }
                        }
                    }
                }
                (_, Target::Attribute(_)) => {
                    let kind = PROPERTIES.iter().find(|(n, _)| n == field).map(|p| p.1);
                    let s = match kind {
                        Some(Bool) => boolean(v).map(|b| b.to_string()),
                        Some(Int | Long) => int(v).map(|n| n.to_string()),
                        Some(Strategy) => match v {
                            Value::Number(n) => Some(
                                if n.as_u64() == Some(0) {
                                    "LINEAR"
                                } else {
                                    "MULTIPLE"
                                }
                                .to_owned(),
                            ),
                            other => text(other).filter(|s| !s.is_empty()),
                        },
                        _ => text(v),
                    };
                    match s {
                        Some(s) => Value::String(s),
                        None => continue,
                    }
                }
            };
            // The JPA adapter's setters clear the settings that contradict the one set.
            let side_effects: &[(&str, bool)] = match (target, value.as_bool()) {
                (
                    Target::Column("reg_email_as_username" | "login_with_email_allowed"),
                    Some(true),
                ) => &[("duplicate_emails_allowed", false)],
                (Target::Column("duplicate_emails_allowed"), Some(true)) => &[
                    ("login_with_email_allowed", false),
                    ("reg_email_as_username", false),
                ],
                _ => &[],
            };
            match target {
                Target::Column(c) => set_column(tables, c, value),
                Target::Attribute(a) => set_attribute(tables, realm_id, a, value.as_str()),
            }
            for (column, v) in side_effects {
                set_column(tables, column, Value::Bool(*v));
            }
        }
        // `RepresentationToModel.importRealm`: a null `actionTokenGeneratedByUserLifespan` takes the realm's
        // `accessCodeLifespanUserAction`, not the template's 300.
        if self
            .get("actionTokenGeneratedByUserLifespan")
            .and_then(int)
            .is_none()
        {
            let user_action = tables.table("realm").and_then(|t| {
                let i = t.column("user_action_lifespan");
                t.rows.first().and_then(|row| row[i].as_i64())
            });
            if let Some(n) = user_action {
                set_attribute(
                    tables,
                    realm_id,
                    "actionTokenGeneratedByUserLifespan",
                    Some(&n.to_string()),
                );
            }
        }
        if let Some(Value::Object(attributes)) = self.get("attributes") {
            for (k, v) in attributes {
                match text(v) {
                    Some(s) => set_attribute(tables, realm_id, k, Some(&s)),
                    // `setAttribute(name, (String) null)` stores a row with a null value.
                    None => set_attribute(tables, realm_id, k, None),
                }
            }
        }
        Ok(())
    }
}

fn set_column(tables: &mut Tables, column: &str, value: Value) {
    if let Some(t) = tables.table_mut("realm") {
        let i = t.column(column);
        for row in &mut t.rows {
            row[i] = value.clone();
        }
    }
}

/// `RealmAdapter.setAttribute`: the existing row's value, or a new row after the realm's others.
fn set_attribute(tables: &mut Tables, realm_id: &str, name: &str, value: Option<&str>) {
    let value = value.map_or(Value::Null, |v| Value::String(v.to_owned()));
    let Some(t) = tables.table_mut("realm_attribute") else {
        return;
    };
    let (n, r, v) = (t.column("name"), t.column("realm_id"), t.column("value"));
    if let Some(row) = t
        .rows
        .iter_mut()
        .find(|row| row[n] == name && row[r] == realm_id)
    {
        row[v] = value;
        return;
    }
    let mut row = vec![Value::Null; t.columns.len()];
    row[n] = Value::String(name.to_owned());
    row[r] = Value::String(realm_id.to_owned());
    row[v] = value;
    let at = t
        .rows
        .iter()
        .rposition(|row| row[r] == realm_id)
        .map_or(t.rows.len(), |i| i + 1);
    t.rows.insert(at, row);
}

/// `ReservedCharValidator.validate`: the first reserved character, as `Character 'c' not allowed.`.
pub fn reserved_char(s: &str) -> Option<String> {
    s.chars()
        .find(|c| ":/?#@!$&()*+,;=[]\\".contains(*c))
        .map(|c| format!("Character '{c}' not allowed."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fails_as_jackson_does() {
        assert!(parse(br#"{"realm":"a"}"#).is_some());
        assert!(parse(br#"{"realm":123}"#).is_some());
        assert!(parse(br#"{"realm":"a","accessTokenLifespan":"120"}"#).is_some());
        assert!(parse(br#"{"realm":"a","social":true,"identityFederationEnabled":1}"#).is_some());
        assert!(parse(br#"{"realm":"a","unknownProp":1}"#).is_none());
        assert!(parse(br#"{"realm":"a","enabled":"yes"}"#).is_none());
        assert!(parse(br#"{"realm":"a","bruteForceStrategy":"x"}"#).is_none());
        assert!(parse(br#"{"realm":"a","users":{}}"#).is_none());
        assert!(parse(br#"{"realm":"a","attributes":{"k":{"x":1}}}"#).is_none());
        assert!(parse(b"[]").is_none());
        assert!(parse(b"").is_none());
        assert!(parse(br#"{"realm":"a""#).is_none());
    }

    #[test]
    fn unsupported_names_the_first_property_keyclaw_cannot_import() {
        let p = |b: &str| parse(b.as_bytes()).unwrap().unsupported();
        assert_eq!(
            p(r#"{"realm":"a","users":[],"enabled":true,"attributes":{"x":"1"}}"#),
            None
        );
        assert_eq!(
            p(r#"{"realm":"a","users":[{}],"passwordPolicy":"length(8)"}"#),
            None
        );
        assert_eq!(
            p(r#"{"realm":"a","federatedUsers":[{"username":"o"}]}"#),
            None
        );
        assert_eq!(p(r#"{"realm":"a","keycloakVersion":"8.0.2"}"#), None);
        assert_eq!(p(r#"{"realm":"a","clientScopes":[{"name":"s"}]}"#), None);
        assert_eq!(
            p(r#"{"realm":"a","clients":[{"clientId":"admin-cli"}]}"#),
            None
        );
        assert_eq!(
            p(r#"{"realm":"a","clients":[{"clientId":"account"}]}"#),
            None
        );
        assert_eq!(
            p(r#"{"realm":"a","applications":[{"name":"x","claims":{"name":true}}]}"#),
            None
        );
        assert_eq!(p(r#"{"realm":"a","passwordPolicy":null}"#), None);
    }

    #[test]
    fn a_typed_body_is_written_back_as_jackson_writes_the_representation() {
        let t = bind(
            br#"{"accessTokenLifespan":"77","enabled":1,"bruteForceStrategy":0,"sslRequired":"all","social":true,"id":"zz","attributes":{"x":"1","y":null},"smtpServer":{"password":"p","from":"a@b"}}"#,
        )
        .unwrap();
        // The oracle's admin event representation for the same body (smtpServer added).
        assert_eq!(
            t.jackson(),
            r#"{"id":"zz","accessTokenLifespan":77,"enabled":true,"sslRequired":"all","bruteForceStrategy":"LINEAR","smtpServer":{"password":"**********","from":"a@b"},"attributes":{"x":"1"},"social":true}"#
        );
        assert_eq!(t.int("accessTokenLifespan"), Some(77));
        assert_eq!(t.boolean("enabled"), Some(true));
        assert_eq!(
            t.string_map("attributes").unwrap(),
            vec![
                ("x".to_owned(), Some("1".to_owned())),
                ("y".to_owned(), None)
            ]
        );
        assert!(matches!(
            bind(br#"{"nope":1}"#),
            Err(BindError::Unrecognized { .. })
        ));
        assert_eq!(
            bind(br#"{"enabled":"yes"}"#).unwrap_err(),
            BindError::Mapping
        );
        assert_eq!(
            bind(br#"{"attributes":{"k":{"x":1}}}"#).unwrap_err(),
            BindError::Mapping
        );
    }

    #[test]
    fn reserved_characters_are_reported_by_first_occurrence() {
        assert_eq!(
            reserved_char("a/b?"),
            Some("Character '/' not allowed.".into())
        );
        assert_eq!(reserved_char("a b"), None);
    }
}
