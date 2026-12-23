//! A realm's client profiles and client policies as `DefaultClientPolicyManager.updateRealmModelFromRepresentation`
//! stores them: `RealmRepresentation.getParsedClientProfiles` / `getParsedClientPolicies` (Jackson's `convertValue`
//! of the `JsonNode`s, a binding failure logged and treated as absent), `ClientPoliciesUtil
//! .getValidatedClientProfilesForUpdate` / `getValidatedClientPoliciesForUpdate` (names, the global profiles of
//! `keycloak-default-client-profiles.json`, executor and condition providers, executor configurations bound to their
//! classes and `validateConfig`, `ClientScopesConditionFactory.validateConfiguration`), and the realm attributes
//! `client-policies.profiles` / `client-policies.policies` written as `JsonSerialization` writes the representations.
//!
//! Executor and condition configurations are `JsonNode`s: stored as given, with Jackson's tree normalisation (numbers
//! as `IntNode`/`LongNode`/`BigIntegerNode`/`DoubleNode` write them, a repeated member's last value in the first one's
//! place). Running the policies ([`trigger`]) reads the stored attributes back with
//! [`stored_profiles`] / [`stored_policies`].

use crate::json::{self, Json};

mod redirect_uris;
mod trigger;

pub use redirect_uris::BaseUrls;
pub use trigger::{
    AuthFacts, CibaFacts, ClientFacts, Event, JwtGrant, Outcome, PreAuthFacts, Refusal,
    RequestObjectFacts, SamlFacts, SecretRotation, TargetClient, TokenFacts, Trigger, Updater,
    UpdaterUser, expand_role_ids, has_enabled_policies, run, source_host_lists, trigger,
};

/// `Constants.CLIENT_PROFILES` / `Constants.CLIENT_POLICIES`: the realm attributes holding the documents.
pub const PROFILES_ATTRIBUTE: &str = "client-policies.profiles";
pub const POLICIES_ATTRIBUTE: &str = "client-policies.policies";

/// `keycloak-default-client-profiles.json`, copied verbatim from
/// `upstream/keycloak/services/src/main/resources/keycloak-default-client-profiles.json` (26.5.3): the
/// global profiles of the default `none-security-profile` (whose global policies are empty).
pub const GLOBAL_PROFILES_JSON: &str = include_str!("keycloak-default-client-profiles.json");

/// `ClientPolicyExecutorProviderFactory` ids with their `Configuration` classes' typed properties (the rest go to the
/// `@JsonAnySetter` map) and the feature that must be on for the factory to be listed.
const EXECUTORS: &[(&str, &[(&str, Ty)], Option<&str>)] = &[
    (
        "secure-response-type",
        &[
            ("auto-configure", Ty::Bool),
            ("allow-token-response-type", Ty::Bool),
        ],
        None,
    ),
    (
        "secure-request-object",
        &[
            ("available-period", Ty::Int),
            ("verify-nbf", Ty::Bool),
            ("encryption-required", Ty::Bool),
            ("allowed-clock-skew", Ty::Int),
        ],
        None,
    ),
    (
        "secure-client-authenticator",
        &[
            ("allowed-client-authenticators", Ty::StrList),
            ("default-client-authenticator", Ty::Str),
        ],
        None,
    ),
    ("pkce-enforcer", &[("auto-configure", Ty::Bool)], None),
    ("secure-session", &[], None),
    (
        "secure-signature-algorithm",
        &[("default-algorithm", Ty::Str)],
        None,
    ),
    ("secure-client-uris", &[], None),
    (
        "secure-signature-algorithm-signed-jwt",
        &[("require-client-assertion", Ty::Bool)],
        None,
    ),
    (
        "holder-of-key-enforcer",
        &[("auto-configure", Ty::Bool)],
        None,
    ),
    ("confidential-client", &[], None),
    ("consent-required", &[("auto-configure", Ty::Bool)], None),
    ("full-scope-disabled", &[("auto-configure", Ty::Bool)], None),
    ("secure-ciba-session", &[], None),
    (
        "secure-ciba-signed-authn-req",
        &[("available-period", Ty::Int)],
        None,
    ),
    (
        "secure-ciba-req-sig-algorithm",
        &[("default-algorithm", Ty::Str)],
        None,
    ),
    (
        "secure-logout",
        &[("allow-front-channel-logout", Ty::Bool)],
        None,
    ),
    ("reject-ropc-grant", &[("auto-configure", Ty::Bool)], None),
    (
        "secret-rotation",
        &[
            ("expiration-period", Ty::Int),
            ("remaining-rotation-period", Ty::Int),
            ("rotated-expiration-period", Ty::Int),
        ],
        Some("client-secret-rotation"),
    ),
    ("reject-request", &[], None),
    (
        "intent-client-bind-checker",
        &[
            ("intent-client-bind-check-endpoint", Ty::Str),
            ("intent-name", Ty::Str),
        ],
        None,
    ),
    ("suppress-refresh-token-rotation", &[], None),
    ("registration-access-token-rotation-disabled", &[], None),
    (
        "reject-implicit-grant",
        &[("auto-configure", Ty::Bool)],
        None,
    ),
    ("secure-par-content", &[], None),
    (
        "dpop-bind-enforcer",
        &[
            ("auto-configure", Ty::Bool),
            ("enforce-authorization-code-binding-to-dpop", Ty::Bool),
            ("allow-only-refresh-token-binding", Ty::Bool),
        ],
        None,
    ),
    ("use-lightweight-access-token", &[], None),
    (
        "secure-redirect-uris-enforcer",
        &[
            ("allow-private-use-uri-scheme", Ty::Bool),
            ("allow-ipv4-loopback-address", Ty::Bool),
            ("allow-ipv6-loopback-address", Ty::Bool),
            ("allow-http-scheme", Ty::Bool),
            ("allow-wildcard-context-path", Ty::Bool),
            ("allow-permitted-domains", Ty::StrList),
            ("oauth-2-1-compliant", Ty::Bool),
            ("allow-open-redirect", Ty::Bool),
        ],
        None,
    ),
    (
        "saml-secure-client-uris",
        &[("allow-wildcard-redirects", Ty::Bool)],
        None,
    ),
    ("saml-avoid-redirect", &[], None),
    ("saml-signature-enforcer", &[], None),
    (
        "auth-flow-enforcer",
        &[("auth-flow-alias", Ty::Str), ("auth-flow-loa", Ty::Int)],
        None,
    ),
    ("secure-client-authentication-assertion", &[], None),
    ("downscope-assertion-grant-enforcer", &[], None),
    (
        "jwt-claim-enforcer",
        &[("claim-name", Ty::Str), ("allowed-value", Ty::Str)],
        None,
    ),
];

/// The executors the old suite's testsuite providers JAR adds (`TestRaiseExceptionExecutorFactory`, always supported, and
/// `TestEnhancedPluggableTokenManagerExecutorFactory`):
/// listed only while that JAR is installed. `events` is a `List<ClientPolicyEvent>`; an unknown constant name would fail
/// Jackson's enum binding on the oracle (not modelled: the names are bound as strings).
const TESTSUITE_EXECUTORS: &[(&str, &[(&str, Ty)])] = &[
    ("test-raise-exception", &[("events", Ty::StrList)]),
    // `TestEnhancedPluggableTokenManagerExecutorFactory`: no properties.
    ("test-enhanced-token-mgr", &[]),
];

/// The conditions the same JAR adds (`TestRaiseExceptionConditionFactory`).
const TESTSUITE_CONDITIONS: [&str; 1] = ["test-raise-exception"];

static TESTSUITE_JAR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Registered once by the server at startup (a registration from above, not a dependency on `providers`): the old
/// suite's testsuite providers JAR is installed.
pub fn register_testsuite_jar(installed: bool) {
    TESTSUITE_JAR.store(installed, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the old suite's testsuite providers JAR is installed (see [`register_testsuite_jar`]).
pub fn testsuite_jar() -> bool {
    TESTSUITE_JAR.load(std::sync::atomic::Ordering::Relaxed)
}

/// `keycloak-strict-client-policies.json`, copied verbatim from
/// `upstream/keycloak/services/src/main/resources/keycloak-strict-client-policies.json` (26.5.3): the global policies of
/// the `strict-security-profile` (`spi-security-profile--default--name`).
const STRICT_POLICIES_JSON: &str = include_str!("keycloak-strict-client-policies.json");

static STRICT_PROFILE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Registered once by the server at startup: the `security-profile` SPI's default provider reads
/// `strict-security-profile` (`DefaultSecurityProfileProviderFactory.init`: `name`, default `none-security-profile`),
/// whose `client-policies` are the strict file; `none-` and `lax-security-profile` have none.
pub fn register_security_profile(name: Option<&str>) {
    STRICT_PROFILE.store(
        name == Some("strict-security-profile"),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The global policies (`getGlobalClientPolicies`): those of the security profile, validated against the global
/// profiles; empty for the default profile.
pub fn global_policies() -> Vec<Policy> {
    if !STRICT_PROFILE.load(std::sync::atomic::Ordering::Relaxed) {
        return Vec::new();
    }
    stored_policies(Some(STRICT_POLICIES_JSON))
}

/// A factory listed under `id`: the built-in table, then the testsuite JAR's when it is installed.
fn executor_factory(
    id: &str,
    feature: &dyn Fn(&str) -> bool,
) -> Option<(&'static str, &'static [(&'static str, Ty)])> {
    EXECUTORS
        .iter()
        .find(|(n, _, f)| *n == id && f.is_none_or(|f| feature(f)))
        .map(|(n, p, _)| (*n, *p))
        .or_else(|| {
            TESTSUITE_EXECUTORS
                .iter()
                .find(|(n, _)| *n == id && testsuite_jar())
                .map(|(n, p)| (*n, *p))
        })
}

/// Whether a condition factory is listed under `id`.
fn condition_listed(id: &str) -> bool {
    CONDITIONS.contains(&id) || (TESTSUITE_CONDITIONS.contains(&id) && testsuite_jar())
}

/// `ClientPolicyConditionProviderFactory` ids.
const CONDITIONS: [&str; 13] = [
    "client-updater-context",
    "client-roles",
    "client-scopes",
    "client-access-type",
    "client-updater-source-host",
    "client-updater-source-groups",
    "client-updater-source-roles",
    "any-client",
    "client-type",
    "client-attributes",
    "acr-condition",
    "grant-type",
    "identity-provider-alias",
];

/// A Java property type, for Jackson's scalar coercions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Str,
    Bool,
    Int,
    StrList,
}

/// Why an update of the client profiles or policies fails: every failure is a 500 (`Failed to update realm`); the
/// message is what Keycloak logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The `RuntimeException` message (`Failed to update client profiles` / `... policies`), or the exception's own.
    pub message: String,
    /// The `ClientPolicyException` error, logged as `VALIDATE SERIALIZE ... FAILED` WARN lines; `None` for other
    /// exceptions (binding errors, null pointers).
    pub error: Option<String>,
    /// The exception is Jackson's (`convertValue` of a configuration that does not bind): `KeycloakErrorHandler`
    /// answers `Cannot parse the JSON` rather than its generic 500 description.
    pub jackson: bool,
}

/// `ClientPolicyExecutorRepresentation`.
#[derive(Debug, Clone, PartialEq)]
pub struct Executor {
    pub executor: Option<String>,
    /// `None` when absent; `Some(Json::Null)` is a `NullNode`.
    pub configuration: Option<Json>,
}

/// `ClientProfileRepresentation`.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub name: Option<String>,
    pub description: Option<String>,
    pub executors: Option<Vec<Option<Executor>>>,
}

/// `ClientProfilesRepresentation`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Profiles {
    pub profiles: Option<Vec<Option<Profile>>>,
    pub global_profiles: Option<Vec<Option<Profile>>>,
}

/// `ClientPolicyConditionRepresentation`.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    pub condition: Option<String>,
    pub configuration: Option<Json>,
}

/// `ClientPolicyRepresentation`.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub conditions: Option<Vec<Option<Condition>>>,
    pub profiles: Option<Vec<Option<String>>>,
}

/// `ClientPoliciesRepresentation`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Policies {
    pub policies: Option<Vec<Option<Policy>>>,
    pub global_policies: Option<Vec<Option<Policy>>>,
}

/// What the validation needs to know about the server and the realm.
pub struct Context<'a> {
    /// `Profile.isFeatureEnabled` of a disabled-by-default feature.
    pub feature: &'a dyn Fn(&str) -> bool,
    /// `realm.getClientScopesStream()` contains a scope of this name (`session.getContext().getRealm()`).
    pub has_client_scope: &'a dyn Fn(&str) -> bool,
}

/// A `serde_json` value as a [`Json`] tree (object members in the map's order).
pub fn from_value(v: &serde_json::Value) -> Json {
    use serde_json::Value;
    match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.to_string()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(from_value).collect()),
        Value::Object(m) => {
            Json::Object(m.iter().map(|(k, v)| (k.clone(), from_value(v))).collect())
        }
    }
}

/// Jackson's tree normalisation of a `JsonNode` read from text: numbers as their node classes write them, a repeated
/// object member's last value kept in the first one's place.
pub fn node(v: &Json) -> Json {
    match v {
        Json::Number(n) => Json::Number(number(n)),
        Json::Array(items) => Json::Array(items.iter().map(node).collect()),
        Json::Object(members) => {
            let mut out: Vec<(String, Json)> = Vec::new();
            for (k, v) in members {
                let v = node(v);
                match out.iter_mut().find(|(n, _)| n == k) {
                    Some(e) => e.1 = v,
                    None => out.push((k.clone(), v)),
                }
            }
            Json::Object(out)
        }
        other => other.clone(),
    }
}

/// A JSON number as its `JsonNode` writes it: integers as digits (`-0` is `IntNode` 0), anything with a fraction or
/// exponent as `DoubleNode` (`Double.toString`).
fn number(n: &str) -> String {
    if n.contains(['.', 'e', 'E']) {
        n.parse::<f64>()
            .map(crate::java::double_to_string)
            .unwrap_or_else(|_| n.to_owned())
    } else if n == "-0" {
        "0".into()
    } else {
        n.to_owned()
    }
}

/// Jackson's coercion of a scalar to a Java property type: `Ok(())` when it binds (null always does).
fn binds(ty: Ty, v: &Json) -> bool {
    match (ty, v) {
        (_, Json::Null) => true,
        (Ty::Str, v) => !matches!(v, Json::Object(_) | Json::Array(_)),
        (Ty::Bool, Json::Bool(_)) => true,
        (Ty::Bool, Json::Number(n)) => !n.contains(['.', 'e', 'E']),
        (Ty::Bool, Json::String(s)) => matches!(
            s.trim(),
            "" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
        ),
        (Ty::Int, Json::Number(n)) => n
            .parse::<f64>()
            .is_ok_and(|f| f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX)),
        (Ty::Int, Json::String(s)) => s.trim().is_empty() || s.trim().parse::<i32>().is_ok(),
        (Ty::StrList, Json::Array(items)) => items.iter().all(|i| binds(Ty::Str, i)),
        _ => false,
    }
}

/// A `String` property's value: scalars as their text, `None` for null.
fn text(v: &Json) -> Option<String> {
    crate::admin::realm_input::json_text(v)
}

/// The members of a bean, failing on an unknown property (`FAIL_ON_UNKNOWN_PROPERTIES`) or a non-object.
fn bean<'a>(v: &'a Json, known: &[&str]) -> Result<&'a [(String, Json)], String> {
    let members = v
        .members()
        .ok_or_else(|| "Cannot deserialize from a non-object value".to_owned())?;
    match members.iter().find(|(k, _)| !known.contains(&k.as_str())) {
        Some((k, _)) => Err(format!("Unrecognized field \"{k}\"")),
        None => Ok(members),
    }
}

fn string_property(v: &Json) -> Result<Option<String>, String> {
    if binds(Ty::Str, v) {
        Ok(text(v))
    } else {
        Err("Cannot deserialize value of type `java.lang.String` from an array or object".into())
    }
}

/// A `List<T>` property: null, or an array of nullable elements.
fn list<T>(
    v: &Json,
    item: impl Fn(&Json) -> Result<T, String>,
) -> Result<Option<Vec<Option<T>>>, String> {
    match v {
        Json::Null => Ok(None),
        Json::Array(items) => items
            .iter()
            .map(|i| {
                if *i == Json::Null {
                    Ok(None)
                } else {
                    item(i).map(Some)
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err(
            "Cannot deserialize value of type `java.util.ArrayList` from a non-array value".into(),
        ),
    }
}

fn executor(v: &Json) -> Result<Executor, String> {
    let mut out = Executor {
        executor: None,
        configuration: None,
    };
    for (k, v) in bean(v, &["executor", "configuration"])? {
        match k.as_str() {
            "executor" => out.executor = string_property(v)?,
            _ => out.configuration = Some(v.clone()),
        }
    }
    Ok(out)
}

fn profile(v: &Json) -> Result<Profile, String> {
    let mut out = Profile {
        name: None,
        description: None,
        executors: None,
    };
    for (k, v) in bean(v, &["name", "description", "executors"])? {
        match k.as_str() {
            "name" => out.name = string_property(v)?,
            "description" => out.description = string_property(v)?,
            _ => out.executors = list(v, executor)?,
        }
    }
    Ok(out)
}

fn condition(v: &Json) -> Result<Condition, String> {
    let mut out = Condition {
        condition: None,
        configuration: None,
    };
    for (k, v) in bean(v, &["condition", "configuration"])? {
        match k.as_str() {
            "condition" => out.condition = string_property(v)?,
            _ => out.configuration = Some(v.clone()),
        }
    }
    Ok(out)
}

fn policy(v: &Json) -> Result<Policy, String> {
    let mut out = Policy {
        name: None,
        description: None,
        enabled: None,
        conditions: None,
        profiles: None,
    };
    for (k, v) in bean(
        v,
        &["name", "description", "enabled", "conditions", "profiles"],
    )? {
        match k.as_str() {
            "name" => out.name = string_property(v)?,
            "description" => out.description = string_property(v)?,
            "enabled" => {
                if !binds(Ty::Bool, v) {
                    return Err("Cannot deserialize value of type `java.lang.Boolean`".into());
                }
                out.enabled = crate::admin::realm_input::json_bool(v);
            }
            "conditions" => out.conditions = list(v, condition)?,
            _ => out.profiles = list(v, |i| string_property(i).map(Option::unwrap_or_default))?,
        }
    }
    Ok(out)
}

/// `JsonSerialization.mapper.convertValue(node, ClientProfilesRepresentation.class)`; the error is Jackson's reason.
pub fn parse_profiles(v: &Json) -> Result<Profiles, String> {
    let v = node(v);
    let mut out = Profiles::default();
    for (k, v) in bean(&v, &["profiles", "globalProfiles"])? {
        let items = list(v, profile)?;
        if k == "profiles" {
            out.profiles = items;
        } else {
            out.global_profiles = items;
        }
    }
    if out.profiles.is_none()
        && !v
            .members()
            .is_some_and(|m| m.iter().any(|(k, _)| k == "profiles"))
    {
        // The field's initial value: `new ArrayList<>()`.
        out.profiles = Some(Vec::new());
    }
    Ok(out)
}

/// `JsonSerialization.mapper.convertValue(node, ClientPoliciesRepresentation.class)`.
pub fn parse_policies(v: &Json) -> Result<Policies, String> {
    let v = node(v);
    let mut out = Policies::default();
    for (k, v) in bean(&v, &["policies", "globalPolicies"])? {
        let items = list(v, policy)?;
        if k == "policies" {
            out.policies = items;
        } else {
            out.global_policies = items;
        }
    }
    if out.policies.is_none()
        && !v
            .members()
            .is_some_and(|m| m.iter().any(|(k, _)| k == "policies"))
    {
        out.policies = Some(Vec::new());
    }
    Ok(out)
}

/// The global profiles (`getGlobalClientProfiles`): `getValidatedGlobalClientProfilesRepresentation` of the file,
/// which keeps name, description and executors (an empty list when absent).
pub fn global_profiles() -> Vec<Profile> {
    let v =
        json::parse(GLOBAL_PROFILES_JSON).expect("keycloak-default-client-profiles.json parses");
    parse_profiles(&v)
        .expect("keycloak-default-client-profiles.json binds")
        .profiles
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .map(|p| Profile {
            executors: Some(p.executors.unwrap_or_default()),
            ..p
        })
        .collect()
}

/// The realm's stored profiles (`getClientProfilesRepresentation`), empty when there are none.
pub fn stored_profiles(attribute: Option<&str>) -> Vec<Profile> {
    attribute
        .and_then(json::parse)
        .and_then(|v| parse_profiles(&v).ok())
        .and_then(|p| p.profiles)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect()
}

/// The realm's stored policies (`getClientPoliciesRepresentation`), empty when there are none.
pub fn stored_policies(attribute: Option<&str>) -> Vec<Policy> {
    attribute
        .and_then(json::parse)
        .and_then(|v| parse_policies(&v).ok())
        .and_then(|p| p.policies)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect()
}

/// `JsonNode.equals`: objects as maps (member order ignored), numbers of the same node class and value.
fn node_equals(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Object(x), Json::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && node_equals(v, v2)))
        }
        (Json::Array(x), Json::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| node_equals(a, b))
        }
        (a, b) => a == b,
    }
}

/// `ClientProfileRepresentation.equals` over `Objects.equals` of the executors' `JsonNode`s.
fn profile_equals(a: &Profile, b: &Profile) -> bool {
    let executor_equals = |x: &Option<Executor>, y: &Option<Executor>| match (x, y) {
        (Some(x), Some(y)) => {
            x.executor == y.executor
                && match (&x.configuration, &y.configuration) {
                    (Some(a), Some(b)) => node_equals(a, b),
                    (a, b) => a == b,
                }
        }
        (x, y) => x == y,
    };
    a.name == b.name
        && a.description == b.description
        && match (&a.executors, &b.executors) {
            (Some(x), Some(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(a, b)| executor_equals(a, b))
            }
            (x, y) => x == y,
        }
}

fn policy_exception(message: &str, error: String) -> Failure {
    Failure {
        message: message.into(),
        error: Some(error),
        jackson: false,
    }
}

fn runtime(message: &str) -> Failure {
    Failure {
        message: message.into(),
        error: None,
        jackson: false,
    }
}

/// A Jackson binding failure (`IllegalArgumentException` caused by a `JsonMappingException`).
fn jackson(message: &str) -> Failure {
    Failure {
        jackson: true,
        ..runtime(message)
    }
}

/// `isValidExecutor`: a listed provider, then the configuration bound to its class and `validateConfig`.
fn valid_executor(e: &Executor, ctx: &Context) -> Result<bool, Failure> {
    // With the `client-policies` feature disabled no executor factory is supported, so every executor is invalid.
    let enabled = crate::realm::features::default_enabled("client-policies");
    let listed = e
        .executor
        .as_deref()
        .filter(|_| enabled)
        .and_then(|id| executor_factory(id, ctx.feature));
    let Some((id, properties)) = listed else {
        crate::admin::warn(&format!(
            "no executor provider found. providerId = {}",
            e.executor.as_deref().unwrap_or("null")
        ));
        return Ok(false);
    };
    // `convertValue(configuration, ...)` is null for a missing or null configuration, and `validateConfig()` on it
    // throws a NullPointerException.
    let config = match &e.configuration {
        None | Some(Json::Null) => {
            return Err(runtime(&format!(
                "Cannot invoke \"org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation.validateConfig()\" because \"configuration\" is null"
            )));
        }
        Some(c) => c,
    };
    let Some(members) = config.members() else {
        return Err(jackson(&format!(
            "Cannot construct instance of the configuration class of executor {id}"
        )));
    };
    for (name, ty) in properties {
        if let Some((_, v)) = members.iter().find(|(k, _)| k == name)
            && !binds(*ty, v)
        {
            return Err(jackson(&format!(
                "Cannot deserialize value of property \"{name}\" of executor {id}"
            )));
        }
    }
    if id == "secret-rotation" {
        // `ClientSecretRotationExecutor.Configuration.validateConfig` unboxes all three periods.
        let int = |name: &str| {
            members
                .iter()
                .find(|(k, _)| k == name)
                .and_then(|(_, v)| crate::admin::realm_input::json_int(v))
        };
        let (Some(expiration), Some(rotated), Some(remaining)) = (
            int("expiration-period"),
            int("rotated-expiration-period"),
            int("remaining-rotation-period"),
        ) else {
            return Err(runtime("Cannot unbox a null secret rotation period"));
        };
        return Ok(expiration > 0 && rotated <= expiration && remaining <= expiration);
    }
    Ok(true)
}

/// `updateClientProfiles`: the validated profiles as the `client-policies.profiles` attribute's JSON.
pub fn validated_profiles(rep: &Profiles, ctx: &Context) -> Result<String, Failure> {
    const FAILED: &str = "Failed to update client profiles";
    let fail = |m: &str| policy_exception(FAILED, m.to_owned());
    let proposed: Vec<Option<Profile>> = rep.profiles.clone().unwrap_or_default();
    let mut list: Vec<&Profile> = Vec::new();
    for p in &proposed {
        // `clientProfile.getName()` on a null element.
        list.push(p.as_ref().ok_or_else(|| {
            runtime("Cannot invoke \"getName()\" because \"clientProfile\" is null")
        })?);
    }
    if list
        .iter()
        .any(|p| p.name.as_deref().is_none_or(str::is_empty))
    {
        return Err(fail("client profile without its name not allowed."));
    }
    let mut names: Vec<&str> = list.iter().filter_map(|p| p.name.as_deref()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != list.len() {
        return Err(fail("proposed client profile name duplicated."));
    }
    let globals = global_profiles();
    if let Some(proposed_globals) = rep.global_profiles.as_ref().filter(|g| !g.is_empty()) {
        let same = proposed_globals.len() == globals.len()
            && proposed_globals
                .iter()
                .zip(&globals)
                .all(|(p, g)| p.as_ref().is_some_and(|p| profile_equals(p, g)));
        if !same {
            return Err(fail("Global profiles cannot be updated"));
        }
    }
    for p in &list {
        let name = p.name.as_deref().unwrap_or_default();
        if globals.iter().any(|g| g.name.as_deref() == Some(name)) {
            return Err(fail(&format!(
                "Proposed profile name '{name}' is duplicated as a global profile"
            )));
        }
    }
    for p in &list {
        for e in p.executors.iter().flatten() {
            let e = e.as_ref().ok_or_else(|| {
                runtime("Cannot invoke \"getExecutorProviderId()\" because \"executorRep\" is null")
            })?;
            if !valid_executor(e, ctx)? {
                return Err(fail(
                    "proposed client profile contains the executor, which does not have valid provider, or has invalid configuration.",
                ));
            }
        }
    }
    Ok(profiles_json(&list))
}

/// `JsonSerialization.writeValueAsString(ClientProfilesRepresentation)` with `globalProfiles` null.
fn profiles_json(list: &[&Profile]) -> String {
    let items: Vec<Json> = list.iter().map(|p| profile_json(p)).collect();
    Json::Object(vec![("profiles".into(), Json::Array(items))]).to_text()
}

/// A validated `ClientPolicyRepresentation` as the policies document holds it: name, description, enabled, conditions
/// (`condition`, `configuration`) and profiles.
fn policy_json(p: &Policy) -> Json {
    let mut m: Vec<(String, Json)> = Vec::new();
    if let Some(n) = &p.name {
        m.push(("name".into(), Json::String(n.clone())));
    }
    if let Some(d) = &p.description {
        m.push(("description".into(), Json::String(d.clone())));
    }
    m.push(("enabled".into(), Json::Bool(p.enabled.unwrap_or(false))));
    let conditions = p
        .conditions
        .iter()
        .flatten()
        .flatten()
        .map(|c| {
            let mut m: Vec<(String, Json)> = Vec::new();
            if let Some(id) = &c.condition {
                m.push(("condition".into(), Json::String(id.clone())));
            }
            if let Some(config) = &c.configuration {
                m.push(("configuration".into(), config.clone()));
            }
            Json::Object(m)
        })
        .collect();
    m.push(("conditions".into(), Json::Array(conditions)));
    let profiles = p
        .profiles
        .iter()
        .flatten()
        .flatten()
        .map(|n| Json::String(n.clone()))
        .collect();
    m.push(("profiles".into(), Json::Array(profiles)));
    Json::Object(m)
}

/// A `ClientProfileRepresentation` as Jackson writes it: declared order, nulls left out.
fn profile_json(p: &Profile) -> Json {
    let mut m: Vec<(String, Json)> = Vec::new();
    if let Some(n) = &p.name {
        m.push(("name".into(), Json::String(n.clone())));
    }
    if let Some(d) = &p.description {
        m.push(("description".into(), Json::String(d.clone())));
    }
    if let Some(executors) = &p.executors {
        let items = executors
            .iter()
            .map(|e| match e {
                None => Json::Null,
                Some(e) => {
                    let mut m: Vec<(String, Json)> = Vec::new();
                    if let Some(id) = &e.executor {
                        m.push(("executor".into(), Json::String(id.clone())));
                    }
                    if let Some(c) = &e.configuration {
                        m.push(("configuration".into(), c.clone()));
                    }
                    Json::Object(m)
                }
            })
            .collect();
        m.push(("executors".into(), Json::Array(items)));
    }
    Json::Object(m)
}

/// `validateConditionConfig`: only `ClientScopesConditionFactory` checks its configuration.
fn validate_condition_config(c: &Condition, ctx: &Context) -> Result<(), Failure> {
    const FAILED: &str = "Failed to update client policies";
    if c.condition.as_deref() != Some("client-scopes") {
        return Ok(());
    }
    let config = match &c.configuration {
        None | Some(Json::Null) => {
            return Err(runtime(
                "Cannot invoke \"org.keycloak.services.clientpolicy.condition.ClientScopesCondition$Configuration.getScopes()\" because \"configuration\" is null",
            ));
        }
        Some(c) => c,
    };
    let members = config.members().ok_or_else(|| {
        jackson("Cannot construct instance of `ClientScopesCondition$Configuration`")
    })?;
    let get = |n: &str| members.iter().find(|(k, _)| k == n).map(|(_, v)| v);
    for (name, ty) in [
        ("type", Ty::Str),
        ("scopes", Ty::StrList),
        ("is-negative-logic", Ty::Bool),
    ] {
        if get(name).is_some_and(|v| !binds(ty, v)) {
            return Err(jackson(&format!(
                "Cannot deserialize value of property \"{name}\""
            )));
        }
    }
    if let Some(Json::Array(scopes)) = get("scopes") {
        let scopes: Vec<String> = scopes
            .iter()
            .map(|s| text(s).unwrap_or_else(|| "null".into()))
            .collect();
        if !scopes.iter().all(|s| (ctx.has_client_scope)(s)) {
            return Err(policy_exception(
                FAILED,
                format!(
                    "Invalid client-scopes configuration - Client scopes not allowed: [{}]",
                    scopes.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// `updateClientPolicies`: the validated policies (against `profiles`, the realm's stored profiles after this
/// update's profiles were applied) as the `client-policies.policies` attribute's JSON.
pub fn validated_policies(
    rep: &Policies,
    profiles: &[Profile],
    ctx: &Context,
) -> Result<String, Failure> {
    const FAILED: &str = "Failed to update client policies";
    let fail = |m: String| policy_exception(FAILED, m);
    let globals = global_policies();
    // `isGlobalPoliciesUpdated`: sent and not equal to the security profile's.
    if let Some(sent) = rep.global_policies.as_ref().filter(|g| !g.is_empty()) {
        let sent: Vec<&Policy> = sent.iter().flatten().collect();
        let same = sent.len() == globals.len() && sent.iter().zip(&globals).all(|(a, b)| *a == b);
        if !same {
            return Err(fail("Global policies cannot be updated".into()));
        }
    }
    let proposed: Vec<Option<Policy>> = rep.policies.clone().unwrap_or_default();
    if proposed.is_empty() {
        return Ok(r#"{"policies":[]}"#.into());
    }
    let mut list: Vec<&Policy> = Vec::new();
    for p in &proposed {
        list.push(
            p.as_ref()
                .ok_or_else(|| runtime("Cannot invoke \"getName()\" because \"i\" is null"))?,
        );
    }
    let mut names: Vec<Option<&str>> = list.iter().map(|p| p.name.as_deref()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != list.len() {
        return Err(fail("proposed client policy name duplicated".into()));
    }
    for p in &list {
        if globals.iter().any(|g| g.name == p.name) {
            return Err(fail(format!(
                "Proposed policy name '{}' is duplicated as a global policy",
                p.name.as_deref().unwrap_or("null")
            )));
        }
    }
    let mut known: Vec<String> = profiles.iter().filter_map(|p| p.name.clone()).collect();
    known.extend(global_profiles().into_iter().filter_map(|p| p.name));
    let mut out: Vec<Json> = Vec::new();
    for p in &list {
        let Some(name) = &p.name else {
            return Err(fail("client policy without name not allowed".into()));
        };
        let mut conditions: Vec<Json> = Vec::new();
        for c in p.conditions.iter().flatten() {
            let c = c.as_ref().ok_or_else(|| {
                runtime("Cannot invoke \"getConditionProviderId()\" because \"condition\" is null")
            })?;
            let id = c.condition.as_deref();
            // Both checks are skipped with the `client-policies` feature disabled.
            let feature = crate::realm::features::default_enabled("client-policies");
            if feature && !id.is_some_and(condition_listed) {
                let id = id.unwrap_or("null");
                crate::admin::warn(&format!("no condition provider found. providerId = {id}"));
                return Err(fail(format!(
                    "Policy {name} contains invalid condition {id}"
                )));
            }
            if feature {
                validate_condition_config(c, ctx)?;
            }
            let mut m: Vec<(String, Json)> = id
                .map(|id| ("condition".to_owned(), Json::String(id.into())))
                .into_iter()
                .collect();
            if let Some(config) = &c.configuration {
                m.push(("configuration".into(), config.clone()));
            }
            conditions.push(Json::Object(m));
        }
        let mut wanted: Vec<String> = Vec::new();
        if let Some(ps) = &p.profiles {
            let mut distinct: Vec<&Option<String>> = ps.iter().collect();
            distinct.sort_unstable();
            distinct.dedup();
            if distinct.len() != ps.len() {
                return Err(fail(format!("Policy {name} contains duplicated profiles")));
            }
            for w in ps {
                let w = w.clone().unwrap_or_else(|| "null".into());
                if !known.contains(&w) {
                    return Err(fail(format!("Policy {name} contains invalid profile {w}")));
                }
                wanted.push(w);
            }
        }
        let mut m: Vec<(String, Json)> = vec![("name".into(), Json::String(name.clone()))];
        if let Some(d) = &p.description {
            m.push(("description".into(), Json::String(d.clone())));
        }
        m.push(("enabled".into(), Json::Bool(p.enabled.unwrap_or(false))));
        m.push(("conditions".into(), Json::Array(conditions)));
        m.push((
            "profiles".into(),
            Json::Array(wanted.into_iter().map(Json::String).collect()),
        ));
        out.push(Json::Object(m));
    }
    Ok(Json::Object(vec![("policies".into(), Json::Array(out))]).to_text())
}

/// A stored document (`client-policies.profiles` or `.policies`) as `getClientProfiles(realm, false)` /
/// `getClientPolicies(realm, false)` write it in the realm representation: `{"<field>":[...]}`, empty when absent.
pub fn representation(attribute: Option<&str>, field: &str) -> String {
    let items = attribute
        .and_then(json::parse)
        .and_then(|v| {
            v.members().and_then(|m| {
                m.iter()
                    .rev()
                    .find(|(k, _)| k == field)
                    .map(|(_, v)| v.clone())
            })
        })
        .filter(|v| *v != Json::Null)
        .unwrap_or(Json::Array(Vec::new()));
    Json::Object(vec![(field.to_owned(), items)]).to_text()
}

/// `ClientProfilesResource.getProfiles`: the realm's stored profiles, with `globalProfiles` (the security profile's
/// default profiles) after them when asked for.
pub fn profiles_document(attribute: Option<&str>, include_global: bool) -> String {
    document(
        attribute,
        "profiles",
        include_global.then(|| {
            (
                "globalProfiles",
                global_profiles().iter().map(profile_json).collect(),
            )
        }),
    )
}

/// `ClientPoliciesResource.getPolicies`: the realm's stored policies, with `globalPolicies` (those of
/// `none-security-profile`: none) after them when asked for.
pub fn policies_document(attribute: Option<&str>, include_global: bool) -> String {
    document(
        attribute,
        "policies",
        include_global.then(|| {
            (
                "globalPolicies",
                global_policies().iter().map(policy_json).collect(),
            )
        }),
    )
}

fn document(attribute: Option<&str>, field: &str, global: Option<(&str, Vec<Json>)>) -> String {
    let stored = representation(attribute, field);
    let Some((name, items)) = global else {
        return stored;
    };
    let mut members = json::parse(&stored)
        .and_then(|v| v.members().map(<[_]>::to_vec))
        .unwrap_or_default();
    members.push((name.to_owned(), Json::Array(items)));
    Json::Object(members).to_text()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Context<'static> {
        Context {
            feature: &|_| false,
            has_client_scope: &|s| s == "profile",
        }
    }

    #[test]
    fn admin_documents_append_the_global_ones_when_asked() {
        assert_eq!(policies_document(None, false), r#"{"policies":[]}"#);
        assert_eq!(
            policies_document(None, true),
            r#"{"policies":[],"globalPolicies":[]}"#
        );
        let stored = r#"{"profiles":[{"name":"x"}]}"#;
        assert_eq!(profiles_document(Some(stored), false), stored);
        let with_globals = profiles_document(Some(stored), true);
        assert!(with_globals.starts_with(
            r#"{"profiles":[{"name":"x"}],"globalProfiles":[{"name":"fapi-1-baseline","#
        ));
        let file = json::parse(GLOBAL_PROFILES_JSON).unwrap();
        let globals = file
            .members()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "profiles")
            .unwrap()
            .1
            .to_text();
        assert!(with_globals.ends_with(&format!("\"globalProfiles\":{globals}}}")));
    }

    fn profiles(text: &str) -> Result<String, Failure> {
        let rep = parse_profiles(&json::parse(text).unwrap()).unwrap();
        validated_profiles(&rep, &ctx())
    }

    fn policies(text: &str, stored: &[Profile]) -> Result<String, Failure> {
        let rep = parse_policies(&json::parse(text).unwrap()).unwrap();
        validated_policies(&rep, stored, &ctx())
    }

    #[test]
    fn configurations_are_stored_as_json_nodes_write_them() {
        assert_eq!(
            profiles(
                r#"{"profiles":[{"executors":[{"executor":"jwt-claim-enforcer","configuration":{"z":1,"claim-name":"u","b":[1,2.50,null],"a":1e3,"z":-0}}],"name":"jc","description":"d"}]}"#
            )
            .unwrap(),
            r#"{"profiles":[{"name":"jc","description":"d","executors":[{"executor":"jwt-claim-enforcer","configuration":{"z":0,"claim-name":"u","b":[1,2.5,null],"a":1000.0}}]}]}"#
        );
        assert_eq!(
            profiles(r#"{"profiles":null}"#).unwrap(),
            r#"{"profiles":[]}"#
        );
        assert_eq!(profiles(r#"{}"#).unwrap(), r#"{"profiles":[]}"#);
    }

    #[test]
    fn binding_failures_make_the_document_absent() {
        for bad in [
            r#"{"profiles":[{"name":"a","foo":1}]}"#,
            r#"{"profiles":[],"foo":1}"#,
            r#"[]"#,
            r#""x""#,
            r#"{"profiles":[{"name":{}}]}"#,
        ] {
            assert!(parse_profiles(&json::parse(bad).unwrap()).is_err(), "{bad}");
        }
        for bad in [
            r#"{"policies":[{"name":"e","enabled":"yes"}]}"#,
            r#"{"policies":[{"name":"e","profiles":"a"}]}"#,
        ] {
            assert!(parse_policies(&json::parse(bad).unwrap()).is_err(), "{bad}");
        }
    }

    #[test]
    fn executors_are_checked_as_keycloak_checks_them() {
        let refused = |t: &str| profiles(t).is_err();
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer"}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":null}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":[1]}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":{"auto-configure":"yes"}}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":{"auto-configure":1.5}}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"secure-request-object","configuration":{"available-period":3000000000}}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"secret-rotation","configuration":{}}]}]}"#
        ));
        assert!(refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"nope","configuration":{}}]}]}"#
        ));
        assert!(refused(r#"{"profiles":[{"name":"fapi-1-baseline"}]}"#));
        assert!(refused(r#"{"profiles":[{"name":""}]}"#));
        assert!(refused(r#"{"profiles":[{"name":"d"},{"name":"d"}]}"#));
        assert!(refused(r#"{"profiles":[null]}"#));
        assert!(refused(
            r#"{"profiles":[{"name":"n"}],"globalProfiles":[{"name":"g"}]}"#
        ));
        assert!(!refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":{"auto-configure":" true"}}]}]}"#
        ));
        assert!(!refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"pkce-enforcer","configuration":{"auto-configure":2}}]}]}"#
        ));
        assert!(!refused(
            r#"{"profiles":[{"name":"n","executors":[{"executor":"jwt-claim-enforcer","configuration":{"claim-name":true}}]}]}"#
        ));
        let all = json::parse(GLOBAL_PROFILES_JSON).unwrap();
        let with_globals = format!(
            r#"{{"profiles":[{{"name":"n"}}],"globalProfiles":{}}}"#,
            all.members().unwrap()[0].1.to_text()
        );
        assert!(!refused(&with_globals));
    }

    #[test]
    fn secret_rotation_needs_its_feature_and_a_valid_configuration() {
        let on = Context {
            feature: &|f| f == "client-secret-rotation",
            has_client_scope: &|_| true,
        };
        let check = |c: &str| {
            let rep = parse_profiles(
                &json::parse(&format!(
                    r#"{{"profiles":[{{"name":"n","executors":[{{"executor":"secret-rotation","configuration":{c}}}]}}]}}"#
                ))
                .unwrap(),
            )
            .unwrap();
            validated_profiles(&rep, &on).is_ok()
        };
        assert!(check(
            r#"{"expiration-period":10,"rotated-expiration-period":5,"remaining-rotation-period":5}"#
        ));
        assert!(!check(
            r#"{"expiration-period":10,"rotated-expiration-period":11,"remaining-rotation-period":5}"#
        ));
        assert!(!check(
            r#"{"expiration-period":0,"rotated-expiration-period":0,"remaining-rotation-period":0}"#
        ));
        assert!(!check(r#"{"expiration-period":10}"#));
    }

    #[test]
    fn policies_are_checked_against_the_stored_and_global_profiles() {
        let stored = stored_profiles(Some(r#"{"profiles":[{"name":"jc"}]}"#));
        assert_eq!(
            policies(
                r#"{"policies":[{"name":"p","profiles":["jc","fapi-ciba"]}]}"#,
                &stored
            )
            .unwrap(),
            r#"{"policies":[{"name":"p","enabled":false,"conditions":[],"profiles":["jc","fapi-ciba"]}]}"#
        );
        assert_eq!(
            policies(
                r#"{"policies":[{"name":5,"description":6,"enabled":"true","conditions":[{"condition":"any-client","configuration":null},{"condition":"any-client"}]}]}"#,
                &[]
            )
            .unwrap(),
            r#"{"policies":[{"name":"5","description":"6","enabled":true,"conditions":[{"condition":"any-client","configuration":null},{"condition":"any-client"}],"profiles":[]}]}"#
        );
        let refused = |t: &str| policies(t, &stored).is_err();
        assert!(refused(
            r#"{"policies":[{"name":"p","profiles":["missing"]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","profiles":["jc","jc"]}]}"#
        ));
        assert!(refused(r#"{"policies":[{"name":"p"},{"name":"p"}]}"#));
        assert!(refused(r#"{"policies":[{"name":null}]}"#));
        assert!(refused(r#"{"policies":[null]}"#));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"nope"}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"configuration":{}}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[null]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"client-scopes"}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"client-scopes","configuration":{"scopes":["nope"]}}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"client-scopes","configuration":{"scopes":"profile"}}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"client-scopes","configuration":{"is-negative-logic":"zz"}}]}]}"#
        ));
        assert!(refused(
            r#"{"policies":[{"name":"p"}],"globalPolicies":[{"name":"g"}]}"#
        ));
        assert!(!refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"client-scopes","configuration":{"scopes":["profile"]}}]}],"globalPolicies":[]}"#
        ));
        assert!(!refused(
            r#"{"policies":[{"name":"p","conditions":[{"condition":"any-client","configuration":{"is-negative-logic":"zz"}}]}]}"#
        ));
    }

    #[test]
    fn global_profiles_load() {
        let g = global_profiles();
        assert_eq!(g.len(), 10);
        assert_eq!(g[0].name.as_deref(), Some("fapi-1-baseline"));
    }

    #[test]
    fn the_representation_keeps_the_stored_order() {
        assert_eq!(
            representation(
                Some(
                    r#"{"profiles":[{"name":"a","executors":[{"executor":"x","configuration":{"z":1,"a":2}}]}]}"#
                ),
                "profiles"
            ),
            r#"{"profiles":[{"name":"a","executors":[{"executor":"x","configuration":{"z":1,"a":2}}]}]}"#
        );
        assert_eq!(representation(None, "policies"), r#"{"policies":[]}"#);
    }
}
