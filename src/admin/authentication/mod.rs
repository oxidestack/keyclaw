//! `AuthenticationManagementResource` (`/admin/realms/{realm}/authentication`); the required actions live in
//! [`required_actions`]. Here: the provider listings and config descriptions, flows (list, read, create, update, delete, `copy`),
//! executions (listing, add as provider or as sub-flow, read, update, delete, `raise-priority` / `lower-priority`) and
//! authenticator configs, with the oracle's validation answers, admin events and `AUTHENTICATION_FLOW` /
//! `AUTHENTICATION_EXECUTION` / `AUTHENTICATOR_CONFIG(_ENTRY)` rows.
//!
//! What describes the 26.5.3 distribution's authenticator factories (the listings, each factory's display name,
//! configurable flag, requirement choices and config description) is copied from the oracle into `catalog.json` by
//! `record-catalog.sh` from an oracle with every factory-adding feature on; each request leaves out the factories whose
//! `isSupported` feature the running profile has off ([`FACTORY_FEATURES`]), and `auth-spnego` describes itself as
//! disabled without `kerberos`, so the listings follow `--features` / `--features-disabled` as the oracle's do.
//!
//! The rows are read from the store per request, as `RealmAdapter` reads them: flows in stored order, a flow's
//! executions stably sorted by priority (`ExecutionComparator`, an `int` subtraction).

pub(crate) mod required_actions;

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{commit, relative_path};
use super::events::{AdminEventBuilder, Operation};
use super::users::{jbool, jtext, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self, BindError, Class, Json, Shape};
use crate::main_plane::boxed;
use crate::providers::Known;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::store::{self, Write};

const CATALOG: &str = include_str!("catalog.json");

/// What the recognised provider JARs add to the catalogue, keyed by JAR, recorded from the oracle with the
/// JAR in `providers/` (scenarios `admin_authentication_click_through`, `admin_authentication_testsuite_providers`):
/// each factory and its config description, and per listing either one member with the member it follows (`after` /
/// `member`: the listings are a `HashMap`'s iteration order, so the JAR's factory lands in its hash bucket) or, when
/// the JAR's factories resize that map and reorder the whole listing, the listing as the oracle wrote it with the JAR
/// (`recorded`, by `record-catalog.sh` with the same features as `catalog.json`). The entries are deployed only while
/// the JAR is ([`deployed`]).
const PROVIDER_JARS: &str = include_str!("provider_jars.json");

/// `AuthenticationExecutionModel.Requirement` by ordinal.
const REQUIREMENTS: [&str; 4] = ["REQUIRED", "CONDITIONAL", "ALTERNATIVE", "DISABLED"];

/// `DefaultAuthenticationFlows.SAML_ECP_FLOW`, left out of the flow listing.
const SAML_ECP_FLOW: &str = "saml ecp";

/// The provider interface a factory is registered under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `Authenticator`.
    Authenticator,
    /// `FormAction`.
    FormAction,
    /// `ClientAuthenticator`.
    Client,
}

#[derive(Debug)]
struct Factory {
    kind: Kind,
    display_name: String,
    configurable: bool,
    requirement_choices: Vec<String>,
    /// What `addExecutionToFlow` sets: the only choice, or `DISABLED`.
    requirement: String,
}

#[derive(Debug)]
struct Catalog {
    listings: HashMap<String, String>,
    factories: HashMap<String, Factory>,
    descriptions: HashMap<String, String>,
    /// The listings a deployed JAR replaces whole (`recorded` in `provider_jars.json`), by JAR.
    jar_listings: Vec<(Known, HashMap<String, String>)>,
    /// The factories a recognised provider JAR declares, with the JARs that declare it (both test provider JARs carry
    /// their own `ClickThroughAuthenticator`).
    jar_factories: HashMap<String, Vec<Known>>,
    /// `auth-spnego` without the `kerberos` feature: only `DISABLED` (`SpnegoAuthenticatorFactory.getRequirementChoices`).
    spnego_off: Factory,
}

/// The factories that are `EnvironmentDependentProviderFactory`s, with the feature (unversioned key) their
/// `isSupported` asks for; without it the factory is not deployed (absent from listings, lookups and config
/// descriptions). `auth-script-based` (`scripts`) is no deployed factory of its own: only script JARs add some.
const FACTORY_FEATURES: [(&str, &str); 8] = [
    // OrganizationAuthenticatorFactory, IdpOrganizationAuthenticatorFactory
    ("organization", "organization"),
    ("idp-add-organization-member", "organization"),
    // WebAuthnAuthenticatorFactory, WebAuthnPasswordlessAuthenticatorFactory
    ("webauthn-authenticator", "web-authn"),
    ("webauthn-authenticator-passwordless", "web-authn"),
    // PasskeysConditionalUIAuthenticatorFactory
    (
        "passkeys-authenticator",
        "passkeys-conditional-ui-authenticator",
    ),
    // RecoveryAuthnCodesFormAuthenticatorFactory
    ("auth-recovery-authn-code-form", "recovery-codes"),
    // ConditionalLoaAuthenticatorFactory
    (
        "conditional-level-of-authentication",
        "step-up-authentication",
    ),
    // FederatedJWTClientAuthenticator
    ("federated-jwt", "client-auth-federated"),
];

/// `SpnegoAuthenticatorFactory.getHelpText` with and without the `kerberos` feature.
const SPNEGO_HELP: &str = "Initiates the SPNEGO protocol.  Most often used with Kerberos.";
const SPNEGO_HELP_OFF: &str = "DISABLED. Please enable Kerberos feature and make sure Kerberos available in your \
                               platform. Initiates the SPNEGO protocol. Most often used with Kerberos.";

/// Whether the factory `id` is deployed under the running feature profile and the deployed provider JARs.
fn deployed(id: &str) -> bool {
    if let Some(jars) = catalog().jar_factories.get(id) {
        return jars.iter().any(|jar| crate::providers::enabled(*jar));
    }
    FACTORY_FEATURES
        .iter()
        .find(|(f, _)| *f == id)
        .is_none_or(|(_, feature)| crate::realm::features::enabled(feature))
}

fn kerberos() -> bool {
    crate::realm::features::enabled("kerberos")
}

/// A recorded text with `auth-spnego`'s help text as the running profile has it.
fn spnego_text(text: &str) -> String {
    if kerberos() {
        text.to_owned()
    } else {
        text.replace(SPNEGO_HELP, SPNEGO_HELP_OFF)
    }
}

/// The verbatim members of a compact JSON array (`None` keys) or object (member texts `"key":value`), with each
/// element's or member's `id`/key, so a recorded listing can be filtered without rewriting what stays.
fn members(text: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let object = text.starts_with('{');
    let mut pos = 1;
    while pos < text.len() - 1 {
        let start = pos;
        let id = if object {
            let mut it = serde_json::Deserializer::from_str(&text[pos..]).into_iter::<String>();
            let key = it.next().and_then(Result::ok).unwrap_or_default();
            pos += it.byte_offset() + 1; // the ':'
            key
        } else {
            String::new()
        };
        let mut it = serde_json::Deserializer::from_str(&text[pos..]).into_iter::<Value>();
        let value = it.next().and_then(Result::ok).unwrap_or(Value::Null);
        pos += it.byte_offset();
        let id = if object {
            id
        } else {
            value["id"].as_str().unwrap_or_default().to_owned()
        };
        out.push((id, &text[start..pos]));
        pos += 1; // the ',' or the closing bracket
    }
    out
}

/// The recorded factories (`catalog.json` / `provider_jars.json` shape) by provider id.
fn parse_factories(v: &Value) -> HashMap<String, Factory> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(id, f)| {
                    let kind = match f["kind"].as_str() {
                        Some("form-action") => Kind::FormAction,
                        Some("client") => Kind::Client,
                        _ => Kind::Authenticator,
                    };
                    let factory = Factory {
                        kind,
                        display_name: f["displayName"].as_str().unwrap_or_default().to_owned(),
                        configurable: f["configurable"].as_bool().unwrap_or(false),
                        requirement_choices: f["requirementChoices"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|c| c.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        requirement: f["requirement"].as_str().unwrap_or("DISABLED").to_owned(),
                    };
                    (id.clone(), factory)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A recorded compact listing with `member` inserted right after the member whose id is `after`.
fn insert_member(recorded: &str, after: &str, member: &str) -> String {
    let (open, close) = if recorded.starts_with('{') {
        ('{', '}')
    } else {
        ('[', ']')
    };
    let mut texts: Vec<&str> = Vec::new();
    let mut placed = false;
    for (id, text) in members(recorded) {
        texts.push(text);
        if id == after {
            texts.push(member);
            placed = true;
        }
    }
    assert!(placed, "provider_jars.json: no listing member {after}");
    format!("{open}{}{close}", texts.join(","))
}

fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        let v: Value = serde_json::from_str(CATALOG).expect("authentication catalog");
        let strings = |o: &Value| -> HashMap<String, String> {
            o.as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut factories = parse_factories(&v["factories"]);
        let mut listings = strings(&v["listings"]);
        let mut descriptions = strings(&v["configDescriptions"]);
        let mut jar_factories: HashMap<String, Vec<Known>> = HashMap::new();
        let mut jar_listings = Vec::new();
        let jars: Value = serde_json::from_str(PROVIDER_JARS).expect("provider JAR catalog");
        for (name, jar) in jars.as_object().into_iter().flatten() {
            let known = match name.as_str() {
                "keycloak-tests-custom-providers" => Known::CustomProviders,
                "integration-arquillian-testsuite-providers" => Known::TestsuiteProviders,
                other => panic!("provider_jars.json: unknown JAR {other}"),
            };
            let mut replaced = HashMap::new();
            for (listing, entry) in jar["listings"].as_object().into_iter().flatten() {
                if let Some(whole) = entry["recorded"].as_str() {
                    replaced.insert(listing.clone(), whole.to_owned());
                    continue;
                }
                let recorded = listings
                    .get_mut(listing)
                    .expect("provider_jars.json: unknown listing");
                *recorded = insert_member(
                    recorded,
                    entry["after"].as_str().unwrap_or_default(),
                    entry["member"].as_str().unwrap_or_default(),
                );
            }
            for (id, factory) in parse_factories(&jar["factories"]) {
                jar_factories.entry(id.clone()).or_default().push(known);
                factories.insert(id, factory);
            }
            descriptions.extend(strings(&jar["configDescriptions"]));
            if !replaced.is_empty() {
                jar_listings.push((known, replaced));
            }
        }
        let spnego_off = Factory {
            kind: Kind::Authenticator,
            display_name: factories
                .get("auth-spnego")
                .map(|f| f.display_name.clone())
                .unwrap_or_default(),
            configurable: false,
            requirement_choices: vec!["DISABLED".into()],
            requirement: "DISABLED".into(),
        };
        Catalog {
            listings,
            factories,
            descriptions,
            jar_listings,
            jar_factories,
            spnego_off,
        }
    })
}

/// A deployed script authenticator (`DeployedScriptAuthenticatorFactory`), registered with the preview feature
/// `scripts` (`isSupported`): its shared, read-only authenticator config (`DeployedConfigurationsProvider`) has the
/// factory's id, and the sanitized name (`/` and `.` become `-`) is its alias, display type and help text.
struct ScriptAuthenticator {
    id: String,
    alias: String,
    name: String,
    description: Option<String>,
    code: String,
    factory: Factory,
}

fn script_authenticators() -> &'static [ScriptAuthenticator] {
    static S: OnceLock<Vec<ScriptAuthenticator>> = OnceLock::new();
    // The feature is read on every call: a test server enables `scripts` at run time (`enable-feature`).
    if !crate::realm::features::enabled("scripts") {
        return &[];
    }
    S.get_or_init(|| {
        crate::providers::scripts::deployed(crate::providers::scripts::Kind::Authenticator)
            .map(|s| {
                let alias = s.name.replace(['/', '.'], "-");
                ScriptAuthenticator {
                    id: s.id.clone(),
                    factory: Factory {
                        kind: Kind::Authenticator,
                        display_name: alias.clone(),
                        configurable: true,
                        requirement_choices: ["REQUIRED", "ALTERNATIVE", "DISABLED"]
                            .map(String::from)
                            .to_vec(),
                        requirement: "DISABLED".into(),
                    },
                    alias,
                    name: s.name.clone(),
                    description: s.description.clone(),
                    code: s.code.clone(),
                }
            })
            .collect()
    })
}

fn script_authenticator(id: &str) -> Option<&'static ScriptAuthenticator> {
    script_authenticators().iter().find(|s| s.id == id)
}

/// A deployed script authenticator in `authenticator-providers`: its sanitized name is display type and help text.
fn script_listing_member(id: &str, alias: &str) -> String {
    format!(
        r#"{{"displayName":{a},"description":{a},"id":{}}}"#,
        json_string(id),
        a = json_string(alias)
    )
}

/// `DeployedConfigurationsManager.getDeployedAuthenticatorConfig`.
fn deployed_config(id: &str) -> Option<Config> {
    let s = script_authenticator(id)?;
    Some(Config {
        id: s.id.clone(),
        alias: Some(s.alias.clone()),
        // A `null` value is left out of the representation.
        entries: [
            ("scriptName", Some(s.name.clone())),
            ("scriptCode", Some(s.code.clone())),
            ("scriptDescription", s.description.clone()),
        ]
        .into_iter()
        .filter(|(_, v)| v.is_some())
        .map(|(k, v)| (k.to_owned(), v))
        .collect(),
    })
}

/// `ScriptBasedAuthenticatorFactory`'s config description for a deployed script authenticator.
fn script_config_description(s: &ScriptAuthenticator) -> String {
    let properties = r#"[{"name":"scriptName","label":"Script Name","helpText":"The name of the script used to authenticate.","type":"String","secret":false,"required":false,"readOnly":false},{"name":"scriptDescription","label":"Script Description","helpText":"The description of the script used to authenticate.","type":"String","secret":false,"required":false,"readOnly":false},{"name":"scriptCode","label":"Script Source","helpText":"The script used to authenticate. Scripts must at least define a function with the name 'authenticate(context)' that accepts a context (AuthenticationFlowContext) parameter.\nThis authenticator exposes the following additional variables: 'script', 'realm', 'user', 'session', 'authenticationSession', 'httpRequest', 'LOG'","type":"Script","secret":false,"required":false,"readOnly":false}]"#;
    format!(
        r#"{{"name":{a},"providerId":{id},"helpText":{a},"properties":{properties}}}"#,
        a = json_string(&s.alias),
        id = json_string(&s.id)
    )
}

/// `CredentialHelper.getConfigurableAuthenticatorFactory`: an `Authenticator`, `FormAction` or `ClientAuthenticator`.
fn configurable_factory(id: &str) -> Option<&'static Factory> {
    if let Some(script) = script_authenticator(id) {
        return Some(&script.factory);
    }
    if !deployed(id) {
        return None;
    }
    if id == "auth-spnego" && !kerberos() {
        return Some(&catalog().spnego_off);
    }
    catalog().factories.get(id)
}

/// `getProviderFactory(parentFlow, provider)`: the factory of the interface the parent flow's type takes.
fn provider_factory(parent: &Flow, provider: Option<&str>) -> Option<&'static Factory> {
    let kind = match parent.provider_id.as_deref() {
        Some("client-flow") => Kind::Client,
        Some("form-flow") => Kind::FormAction,
        _ => Kind::Authenticator,
    };
    configurable_factory(provider?).filter(|f| f.kind == kind)
}

#[derive(Debug, Clone)]
struct Flow {
    id: String,
    alias: Option<String>,
    description: Option<String>,
    provider_id: Option<String>,
    top_level: bool,
    built_in: bool,
}

#[derive(Debug, Clone)]
struct Exec {
    id: String,
    authenticator: Option<String>,
    /// The flow holding the execution (`FLOW_ID`).
    parent: Option<String>,
    requirement: i64,
    priority: i64,
    authenticator_flow: bool,
    /// The sub-flow (`AUTH_FLOW_ID`).
    flow_id: Option<String>,
    config: Option<String>,
}

impl Exec {
    fn requirement_name(&self) -> &'static str {
        REQUIREMENTS
            .get(self.requirement as usize)
            .copied()
            .unwrap_or("DISABLED")
    }
}

#[derive(Debug, Clone)]
struct Config {
    id: String,
    alias: Option<String>,
    entries: Vec<(String, Option<String>)>,
}

/// A realm's flows, executions and authenticator configs as stored.
struct Model {
    flows: Vec<Flow>,
    execs: Vec<Exec>,
    configs: Vec<Config>,
}

impl Model {
    async fn load(realm_id: &str) -> Result<Model, String> {
        let backend = store::backend();
        let realm = [("realm_id", json!(realm_id))];
        let flows = backend
            .select("authentication_flow", &realm)
            .await?
            .iter()
            .map(|r| Flow {
                id: r.str("id").to_owned(),
                alias: r.opt("alias").map(str::to_owned),
                description: r.opt("description").map(str::to_owned),
                provider_id: r.opt("provider_id").map(str::to_owned),
                top_level: r.get("top_level").as_bool().unwrap_or(false),
                built_in: r.get("built_in").as_bool().unwrap_or(false),
            })
            .collect();
        let execs = backend
            .select("authentication_execution", &realm)
            .await?
            .iter()
            .map(|r| Exec {
                id: r.str("id").to_owned(),
                authenticator: r.opt("authenticator").map(str::to_owned),
                parent: r.opt("flow_id").map(str::to_owned),
                requirement: r.get("requirement").as_i64().unwrap_or(0),
                priority: r.get("priority").as_i64().unwrap_or(0),
                authenticator_flow: r.get("authenticator_flow").as_bool().unwrap_or(false),
                flow_id: r.opt("auth_flow_id").map(str::to_owned),
                config: r.opt("auth_config").map(str::to_owned),
            })
            .collect();
        let mut configs: Vec<Config> = backend
            .select("authenticator_config", &realm)
            .await?
            .iter()
            .map(|r| Config {
                id: r.str("id").to_owned(),
                alias: r.opt("alias").map(str::to_owned),
                entries: Vec::new(),
            })
            .collect();
        // Each config's own entries, not the whole table.
        for c in &mut configs {
            let entries = backend
                .select(
                    "authenticator_config_entry",
                    &[("authenticator_id", json!(c.id))],
                )
                .await?;
            c.entries = entries
                .iter()
                .map(|e| (e.str("name").to_owned(), e.opt("value").map(str::to_owned)))
                .collect();
        }
        Ok(Model {
            flows,
            execs,
            configs,
        })
    }

    fn flow(&self, id: &str) -> Option<&Flow> {
        self.flows.iter().find(|f| f.id == id)
    }

    /// `getFlowByAlias`: the first flow whose alias equals (`Objects.equals`, so `None` finds a flow without alias).
    fn flow_by_alias(&self, alias: Option<&str>) -> Option<&Flow> {
        self.flows.iter().find(|f| f.alias.as_deref() == alias)
    }

    /// `getAuthenticationExecutionsStream(flowId)`: stored order, stably sorted by `o1.priority - o2.priority`.
    fn executions(&self, flow_id: &str) -> Vec<&Exec> {
        let mut out: Vec<&Exec> = self
            .execs
            .iter()
            .filter(|e| e.parent.as_deref() == Some(flow_id))
            .collect();
        out.sort_by(|a, b| (a.priority as i32).wrapping_sub(b.priority as i32).cmp(&0));
        out
    }

    fn exec(&self, id: &str) -> Option<&Exec> {
        self.execs.iter().find(|e| e.id == id)
    }

    fn config(&self, id: &str) -> Option<&Config> {
        self.configs.iter().find(|c| c.id == id)
    }

    fn config_by_alias(&self, alias: Option<&str>) -> Option<&Config> {
        self.configs.iter().find(|c| c.alias.as_deref() == alias)
    }

    /// `getNextPriority`: the last execution's priority plus one, or 0.
    fn next_priority(&self, flow_id: &str) -> i64 {
        self.executions(flow_id)
            .last()
            .map_or(0, |e| i64::from((e.priority as i32).wrapping_add(1)))
    }
}

fn opt_value(v: &Option<String>) -> Value {
    v.clone().map_or(Value::Null, Value::String)
}

fn insert_flow(flow: &Flow, realm_id: &str) -> Write {
    Write::Insert {
        table: "authentication_flow",
        values: vec![
            ("id", json!(flow.id)),
            ("alias", opt_value(&flow.alias)),
            ("description", opt_value(&flow.description)),
            ("realm_id", json!(realm_id)),
            ("provider_id", opt_value(&flow.provider_id)),
            ("top_level", json!(flow.top_level)),
            ("built_in", json!(flow.built_in)),
        ],
    }
}

fn insert_exec(e: &Exec, realm_id: &str) -> Write {
    Write::Insert {
        table: "authentication_execution",
        values: vec![
            ("id", json!(e.id)),
            ("alias", Value::Null),
            ("authenticator", opt_value(&e.authenticator)),
            ("realm_id", json!(realm_id)),
            ("flow_id", opt_value(&e.parent)),
            ("requirement", json!(e.requirement)),
            ("priority", json!(e.priority)),
            ("authenticator_flow", json!(e.authenticator_flow)),
            ("auth_flow_id", opt_value(&e.flow_id)),
            ("auth_config", opt_value(&e.config)),
        ],
    }
}

/// `updateAuthenticatorExecution`: every mutable column.
fn update_exec(e: &Exec) -> Write {
    Write::Update {
        table: "authentication_execution",
        key: vec![("id", json!(e.id))],
        set: vec![
            ("authenticator_flow", json!(e.authenticator_flow)),
            ("authenticator", opt_value(&e.authenticator)),
            ("priority", json!(e.priority)),
            ("requirement", json!(e.requirement)),
            ("auth_config", opt_value(&e.config)),
            ("auth_flow_id", opt_value(&e.flow_id)),
        ],
    }
}

fn insert_config(c: &Config, realm_id: &str) -> Vec<Write> {
    let mut out = vec![Write::Insert {
        table: "authenticator_config",
        values: vec![
            ("id", json!(c.id)),
            ("alias", opt_value(&c.alias)),
            ("realm_id", json!(realm_id)),
        ],
    }];
    for (name, value) in &c.entries {
        out.push(Write::Insert {
            table: "authenticator_config_entry",
            values: vec![
                ("authenticator_id", json!(c.id)),
                ("value", opt_value(value)),
                ("name", json!(name)),
            ],
        });
    }
    out
}

fn delete_config(id: &str) -> Vec<Write> {
    vec![
        Write::Delete {
            table: "authenticator_config_entry",
            key: vec![("authenticator_id", json!(id))],
        },
        Write::Delete {
            table: "authenticator_config",
            key: vec![("id", json!(id))],
        },
    ]
}

/// `RepresentationToModel.removeEmptyString`: entries with a null or empty value dropped.
fn config_entries(rep: Option<&Json>) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    if let Some(Json::Object(members)) = rep {
        for (k, v) in members {
            let value = jtext(v).filter(|s| !s.is_empty());
            out.retain(|(n, _)| n != k);
            if value.is_some() {
                out.push((k.clone(), value));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// Request bodies and their event representations.

static EXPORT_REP: Class = Class {
    name: "AuthenticationExecutionExportRepresentation",
    properties: &[
        ("authenticatorConfig", Shape::Str),
        ("authenticator", Shape::Str),
        ("authenticatorFlow", Shape::Bool),
        ("requirement", Shape::Str),
        ("priority", Shape::Int),
        ("autheticatorFlow", Shape::Bool),
        ("flowAlias", Shape::Str),
        ("userSetupAllowed", Shape::Bool),
    ],
};
static EXPORT: Shape = Shape::Class(&EXPORT_REP);

pub(crate) static FLOW_REP: Class = Class {
    name: "AuthenticationFlowRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("alias", Shape::Str),
        ("description", Shape::Str),
        ("providerId", Shape::Str),
        ("topLevel", Shape::Bool),
        ("builtIn", Shape::Bool),
        ("authenticationExecutions", Shape::List(&EXPORT)),
    ],
};

static INFO_REP: Class = Class {
    name: "AuthenticationExecutionInfoRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("requirement", Shape::Str),
        ("displayName", Shape::Str),
        ("alias", Shape::Str),
        ("description", Shape::Str),
        ("requirementChoices", Shape::List(&Shape::Str)),
        ("configurable", Shape::Bool),
        ("authenticationFlow", Shape::Bool),
        ("providerId", Shape::Str),
        ("authenticationConfig", Shape::Str),
        ("flowId", Shape::Str),
        ("level", Shape::Int),
        ("index", Shape::Int),
        ("priority", Shape::Int),
    ],
};

static EXECUTION_REP: Class = Class {
    name: "AuthenticationExecutionRepresentation",
    properties: &[
        ("authenticatorConfig", Shape::Str),
        ("authenticator", Shape::Str),
        ("authenticatorFlow", Shape::Bool),
        ("requirement", Shape::Str),
        ("priority", Shape::Int),
        ("autheticatorFlow", Shape::Bool),
        ("id", Shape::Str),
        ("flowId", Shape::Str),
        ("parentFlow", Shape::Str),
    ],
};

pub(crate) static CONFIG_REP: Class = Class {
    name: "AuthenticatorConfigRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("alias", Shape::Str),
        ("config", Shape::Map(&Shape::Str)),
    ],
};

/// How a bean property is written by Jackson (`NON_NULL`): primitives always, wrappers and objects when set.
#[derive(Clone, Copy)]
enum P {
    Str,
    /// `boolean`.
    Bool,
    /// `Boolean`.
    BoolObj,
    /// `int`.
    Int,
    /// `Integer`.
    IntObj,
    StrList,
    StrMap,
    Exports,
}

const FLOW_PROPS: &[(&str, P)] = &[
    ("id", P::Str),
    ("alias", P::Str),
    ("description", P::Str),
    ("providerId", P::Str),
    ("topLevel", P::Bool),
    ("builtIn", P::Bool),
    ("authenticationExecutions", P::Exports),
];

const EXPORT_PROPS: &[(&str, P)] = &[
    ("authenticatorConfig", P::Str),
    ("authenticator", P::Str),
    ("authenticatorFlow", P::Bool),
    ("requirement", P::Str),
    ("priority", P::IntObj),
    ("autheticatorFlow", P::Bool),
    ("flowAlias", P::Str),
    ("userSetupAllowed", P::Bool),
];

const INFO_PROPS: &[(&str, P)] = &[
    ("id", P::Str),
    ("requirement", P::Str),
    ("displayName", P::Str),
    ("alias", P::Str),
    ("description", P::Str),
    ("requirementChoices", P::StrList),
    ("configurable", P::BoolObj),
    ("authenticationFlow", P::BoolObj),
    ("providerId", P::Str),
    ("authenticationConfig", P::Str),
    ("flowId", P::Str),
    ("level", P::Int),
    ("index", P::Int),
    ("priority", P::Int),
];

const EXECUTION_PROPS: &[(&str, P)] = &[
    ("authenticatorConfig", P::Str),
    ("authenticator", P::Str),
    ("authenticatorFlow", P::Bool),
    ("requirement", P::Str),
    ("priority", P::IntObj),
    ("autheticatorFlow", P::Bool),
    ("id", P::Str),
    ("flowId", P::Str),
    ("parentFlow", P::Str),
];

const CONFIG_PROPS: &[(&str, P)] = &[("id", P::Str), ("alias", P::Str), ("config", P::StrMap)];

/// The bound value of `name` (the last occurrence wins, as repeated setter calls do).
fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .filter(|v| !matches!(v, Json::Null))
}

fn int_text(v: &Json) -> Option<String> {
    match v {
        Json::Number(n) => n.parse::<f64>().ok().map(|f| (f as i64).to_string()),
        Json::String(s) if !s.trim().is_empty() => {
            s.trim().parse::<i64>().ok().map(|n| n.to_string())
        }
        _ => None,
    }
}

/// The JSON `JsonSerialization` writes for a bean bound from `members`, with `set` values (already JSON) replacing
/// properties; `authenticatorFlow` and its deprecated twin share one field.
fn bean(members: &[(String, Json)], props: &[(&str, P)], set: &[(&str, String)]) -> String {
    let mut parts = Vec::new();
    for (name, kind) in props {
        if let Some((_, v)) = set.iter().find(|(n, _)| n == name) {
            parts.push(format!("{}:{}", json_string(name), v));
            continue;
        }
        let source = if matches!(*name, "authenticatorFlow" | "autheticatorFlow") {
            members
                .iter()
                .rev()
                .find(|(k, _)| k == "authenticatorFlow" || k == "autheticatorFlow")
                .map(|(_, v)| v)
                .filter(|v| !matches!(v, Json::Null))
        } else {
            member(members, name)
        };
        let text = match kind {
            P::Str => source.and_then(jtext).map(|s| json_string(&s)),
            P::Bool => Some(source.and_then(jbool).unwrap_or(false).to_string()),
            P::BoolObj => source.and_then(jbool).map(|b| b.to_string()),
            P::Int => Some(source.and_then(int_text).unwrap_or_else(|| "0".into())),
            P::IntObj => source.and_then(int_text),
            P::StrList => match source {
                Some(Json::Array(items)) => Some(format!(
                    "[{}]",
                    items
                        .iter()
                        .map(|i| jtext(i).map_or_else(|| "null".into(), |s| json_string(&s)))
                        .collect::<Vec<_>>()
                        .join(",")
                )),
                _ => None,
            },
            P::StrMap => match source {
                Some(Json::Object(entries)) => {
                    let mut keys: Vec<&str> = Vec::new();
                    for (k, _) in entries {
                        if !keys.contains(&k.as_str()) {
                            keys.push(k);
                        }
                    }
                    Some(format!(
                        "{{{}}}",
                        keys.iter()
                            .map(|k| {
                                let v = entries
                                    .iter()
                                    .rev()
                                    .find(|(n, _)| n == k)
                                    .map(|(_, v)| v)
                                    .unwrap();
                                let v = jtext(v).map_or_else(|| "null".into(), |s| json_string(&s));
                                format!("{}:{}", json_string(k), v)
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    ))
                }
                _ => None,
            },
            P::Exports => match source {
                Some(Json::Array(items)) => Some(format!(
                    "[{}]",
                    items
                        .iter()
                        .map(|i| match i {
                            Json::Object(m) => bean(m, EXPORT_PROPS, &[]),
                            _ => "null".into(),
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                )),
                _ => None,
            },
        };
        if let Some(t) = text {
            parts.push(format!("{}:{}", json_string(name), t));
        }
    }
    format!("{{{}}}", parts.join(","))
}

/// A `Map<String, Object>` / `Map<String, String>` body (a `LinkedHashMap`) with `id` put, as Jackson writes it.
fn map_with_id(members: &[(String, Json)], id: &str, strings: bool) -> String {
    let mut keys: Vec<&str> = Vec::new();
    for (k, _) in members {
        if !keys.contains(&k.as_str()) {
            keys.push(k);
        }
    }
    if !keys.contains(&"id") {
        keys.push("id");
    }
    let parts: Vec<String> = keys
        .iter()
        .map(|k| {
            let v = if *k == "id" {
                json_string(id)
            } else {
                let v = members
                    .iter()
                    .rev()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| v)
                    .unwrap();
                if strings {
                    jtext(v).map_or_else(|| "null".into(), |s| json_string(&s))
                } else {
                    v.to_text()
                }
            };
            format!("{}:{}", json_string(k), v)
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// A bound bean body: its members, or the answer for a body that does not bind (`None` members: a null body).
fn bind_bean(
    request: &Request,
    class: &'static Class,
) -> Result<Option<Vec<(String, Json)>>, Response> {
    match json::bind(&request.body, class) {
        Ok(Json::Object(m)) => Ok(Some(m)),
        Ok(_) => Ok(None),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

/// A `Map<String, Object>` (or `Map<String, String>`) body.
fn bind_map(request: &Request, strings: bool) -> Result<Option<Vec<(String, Json)>>, Response> {
    let shape = if strings {
        Shape::Map(&Shape::Str)
    } else {
        Shape::Map(&Shape::Any)
    };
    match json::bind_shape(&request.body, shape, "Map") {
        Ok(Json::Object(m)) => Ok(Some(m)),
        Ok(_) => Ok(None),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Answers.

/// A `WebApplicationException(message)`: `{"error": message}`.
fn fail(target: &Realm, status: u16, message: &str) -> Response {
    error(
        Some(target),
        status,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// `ErrorResponse.error` / `exists`: `{"errorMessage": message}`.
fn message(target: &Realm, status: u16, text: &str) -> Response {
    error_message_in(Some(target), status, text)
}

/// A `NOT NULL` violation on flush (`ModelDuplicateException`).
fn duplicate(target: &Realm) -> Response {
    error(
        Some(target),
        409,
        r#"{"error":"conflict","error_description":"Duplicate resource error"}"#,
    )
}

fn internal_error(message: &str) -> Response {
    super::uncaught(message)
}

/// Whether a value fits its `VARCHAR(255)` column; a longer one fails the flush (500).
fn fits(v: &Option<String>) -> bool {
    v.as_ref().is_none_or(|s| s.encode_utf16().count() <= 255)
}

fn flow_fits(f: &Flow) -> bool {
    fits(&f.alias) && fits(&f.description) && fits(&f.provider_id)
}

const TOO_LONG: &str = "value too long for a VARCHAR(255) column";

/// `ReservedCharValidator.validate`: the first reserved character found (RFC 3986 gen-delims and sub-delims, `\`).
fn reserved(s: Option<&str>) -> Option<String> {
    s?.chars()
        .find(|c| ":/?#@!$&()*+,;=[]\\".contains(*c))
        .map(|c| format!("Character '{c}' not allowed."))
}

/// `uriInfo.getPath()` relative to the realm, decoded (the admin event's resource path).
fn event_path(request: &Request, target: &Realm) -> String {
    percent_decode(&relative_path(request, target))
}

fn event(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    resource: &str,
    op: Operation,
    path: &str,
) -> AdminEventBuilder {
    AdminEventBuilder::new(target, auth, request)
        .resource(resource)
        .operation(op)
        .resource_path(&[path])
}

/// `201 Created` with `Location`.
fn created(request: &Request, location: String) -> Response {
    super::security_headers_only(
        Response::new(201)
            .header("Cache-Control", "no-cache")
            .header("Location", location),
        request,
    )
}

/// `getAbsolutePathBuilder().path(id)`.
fn location_below(request: &Request, id: &str) -> String {
    super::location::below(request, &crate::realm::template::encode_path_as_is(id))
}

/// The `Location` of `addExecutionFlow` / `addExecutionToFlow`: the decoded request path without the method's own
/// path (`UriBuilder.fromMethod(...).build(alias).getPath()`, which `java.net.URI` decodes, so the raw alias is what
/// is removed: spaces, a literal `%20`, non-ASCII, `/` and `?` alike), then `/{collection}/{id}`.
fn location_beside(
    request: &Request,
    target: &Realm,
    alias: Option<&str>,
    method_tail: &str,
    collection: &str,
    id: &str,
) -> String {
    let segment = format!("/flows/{}/{method_tail}", alias.unwrap_or("null"));
    let decoded = percent_decode(request.path().trim_end_matches('/'));
    let base = decoded.replace(&segment, "");
    // `getBaseUriBuilder()`: the target realm's frontend base.
    super::location::frontend(
        request,
        Some(target),
        &format!(
            "{}/{collection}/{}",
            crate::realm::template::encode_path_as_is(&base),
            crate::realm::template::encode_path_as_is(id)
        ),
    )
}

/// A path served for other methods: RESTEasy Reactive answers the usual methods as an unmatched path (the
/// sub-resource locator matched, the method did not), others with 405.
fn not_allowed(target: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        error(Some(target), 404, NOT_FOUND)
    } else {
        error(Some(target), 405, METHOD_NOT_ALLOWED)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Dispatch.

/// Everything under `/admin/realms/{realm}/authentication` this ticket serves; other paths answer 404.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.trim_end_matches('/')
            .split('/')
            .map(percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    let view_realm = || p.require(p.can_view_realm());
    let manage_realm = || p.require(p.can_manage_realm());
    macro_rules! load {
        () => {
            match boxed(|| Model::load(&target.id)).await {
                Ok(m) => m,
                Err(e) => return server_error(&e),
            }
        };
    }
    match (segs.as_slice(), method) {
        (["form-providers" | "authenticator-providers" | "form-action-providers"], "GET") => {
            match view_realm() {
                Err(r) => r,
                Ok(()) => listing(target, segs[0]),
            }
        }
        (["client-authenticator-providers" | "per-client-config-description"], "GET") => {
            let allowed = p.can_view_realm() || p.can_list_client_scopes();
            match p.require(allowed) {
                Err(r) => r,
                Ok(()) => listing(target, segs[0]),
            }
        }
        (
            [
                "form-providers"
                | "authenticator-providers"
                | "form-action-providers"
                | "client-authenticator-providers"
                | "per-client-config-description",
            ],
            _,
        ) => not_allowed(target, method),
        (["config-description", id], "GET") => {
            if let Err(r) = view_realm() {
                return r;
            }
            if let Some(s) = script_authenticator(id) {
                return entity(Some(target), script_config_description(s));
            }
            match catalog().descriptions.get(*id).filter(|_| deployed(id)) {
                Some(body) => entity(Some(target), spnego_text(body)),
                None => fail(target, 404, "Could not find authenticator provider"),
            }
        }
        (["config-description", _], _) => not_allowed(target, method),
        (["flows"], "GET") => {
            let allowed = p.can_view_realm() || auth.has_one_admin_role(target, &["query-clients"]);
            if let Err(r) = p.require(allowed) {
                return r;
            }
            let m = load!();
            let mut items = Vec::new();
            for f in m
                .flows
                .iter()
                .filter(|f| f.top_level && f.alias.as_deref() != Some(SAML_ECP_FLOW))
            {
                match flow_rep(&m, f) {
                    Some(rep) => items.push(rep),
                    None => {
                        return internal_error("authentication execution refers to a missing flow");
                    }
                }
            }
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        (["flows"], "POST") => boxed(|| create_flow(request, auth, target)).await,
        (["flows"], _) => not_allowed(target, method),
        (["flows", id], "GET") => {
            if let Err(r) = view_realm() {
                return r;
            }
            let m = load!();
            match m.flow(id) {
                None => fail(target, 404, "Could not find flow with id"),
                Some(f) => match flow_rep(&m, f) {
                    Some(rep) => entity(Some(target), rep),
                    None => internal_error("authentication execution refers to a missing flow"),
                },
            }
        }
        (["flows", id], "PUT") => boxed(|| update_flow(request, auth, target, id)).await,
        (["flows", id], "DELETE") => boxed(|| delete_flow(request, auth, target, id)).await,
        (["flows", _], _) => not_allowed(target, method),
        (["flows", alias, "copy"], "POST") => {
            boxed(|| copy_flow(request, auth, target, alias)).await
        }
        (["flows", alias, "executions"], "GET") => {
            if let Err(r) = view_realm() {
                return r;
            }
            let m = load!();
            let Some(flow) = m.flow_by_alias(Some(alias)) else {
                return fail(target, 404, "Flow not found");
            };
            let mut out = Vec::new();
            if let Err(r) = recurse_executions(&m, flow, 0, &mut out) {
                return r(target);
            }
            entity(Some(target), format!("[{}]", out.join(",")))
        }
        (["flows", alias, "executions"], "PUT") => {
            boxed(|| update_executions(request, auth, target, alias)).await
        }
        (["flows", alias, "executions", "flow"], "POST") => {
            boxed(|| add_execution_flow(request, auth, target, alias)).await
        }
        (["flows", alias, "executions", "execution"], "POST") => {
            boxed(|| add_execution_to_flow(request, auth, target, alias)).await
        }
        (["flows", _, "copy" | "executions"], _)
        | (["flows", _, "executions", "flow" | "execution"], _) => not_allowed(target, method),
        (["executions"], "POST") => boxed(|| add_execution(request, auth, target)).await,
        (["executions"], _) => not_allowed(target, method),
        (["executions", id], "GET") => {
            if let Err(r) = view_realm() {
                return r;
            }
            let m = load!();
            match m.exec(id) {
                None => fail(target, 404, "Illegal execution"),
                Some(e) => entity(Some(target), execution_rep(e)),
            }
        }
        (["executions", id], "DELETE") => {
            boxed(|| remove_execution(request, auth, target, id)).await
        }
        (["executions", _], _) => not_allowed(target, method),
        (
            [
                "executions",
                id,
                dir @ ("raise-priority" | "lower-priority"),
            ],
            "POST",
        ) => {
            if let Err(r) = manage_realm() {
                return r;
            }
            boxed(|| shift_execution(request, auth, target, id, *dir == "raise-priority")).await
        }
        (["executions", id, "config"], "POST") => {
            boxed(|| new_execution_config(request, auth, target, id)).await
        }
        (
            [
                "executions",
                _,
                "raise-priority" | "lower-priority" | "config",
            ],
            _,
        ) => not_allowed(target, method),
        (["executions", _, "config", id], "GET") | (["config", id], "GET") => {
            if let Err(r) = view_realm() {
                return r;
            }
            let m = load!();
            if let Some(c) = deployed_config(id) {
                return entity(Some(target), config_rep(&c));
            }
            match m.config(id) {
                None => fail(target, 404, "Could not find authenticator config"),
                Some(c) => entity(Some(target), config_rep(c)),
            }
        }
        (["executions", _, "config", _], _) => not_allowed(target, method),
        (["config"], "POST") => boxed(|| create_config(request, auth, target)).await,
        (["config"], _) => not_allowed(target, method),
        (["config", id], "PUT") => boxed(|| update_config(request, auth, target, id)).await,
        (["config", id], "DELETE") => boxed(|| remove_config(request, auth, target, id)).await,
        (["config", _], _) => not_allowed(target, method),
        _ => {
            match boxed(|| required_actions::handle(request, auth, target, segs.as_slice(), method))
                .await
            {
                Some(r) => r,
                None => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// A provider listing: the recorded one (a deployed JAR's own recording when it has one) without the factories the
/// running profile does not deploy.
fn listing(target: &Realm, name: &str) -> Response {
    let c = catalog();
    let recorded = c
        .jar_listings
        .iter()
        .filter(|(jar, _)| crate::providers::enabled(*jar))
        .find_map(|(_, listings)| listings.get(name))
        .or_else(|| c.listings.get(name));
    let Some(recorded) = recorded else {
        return entity(Some(target), "[]".into());
    };
    let (open, close) = if recorded.starts_with('{') {
        ('{', '}')
    } else {
        ('[', ']')
    };
    let mut kept: Vec<String> = members(recorded)
        .into_iter()
        .filter(|(id, _)| deployed(id))
        .map(|(_, text)| text.to_owned())
        .collect();
    if name == "authenticator-providers" {
        // Deployed scripts follow in registration order (the oracle's order is a `HashMap`'s, not contract).
        kept.extend(
            script_authenticators()
                .iter()
                .map(|s| script_listing_member(&s.id, &s.alias)),
        );
    }
    entity(
        Some(target),
        spnego_text(&format!("{open}{}{close}", kept.join(","))),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Representations.

/// `ModelToRepresentation.toRepresentation(AuthenticationExecutionModel)` as exported; `None` when the execution's
/// sub-flow is missing (a `NullPointerException`).
fn export_rep(m: &Model, e: &Exec) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(alias) = e
        .config
        .as_deref()
        .and_then(|c| m.config(c))
        .and_then(|c| c.alias.as_deref())
    {
        parts.push(format!("\"authenticatorConfig\":{}", json_string(alias)));
    }
    if let Some(a) = &e.authenticator {
        parts.push(format!("\"authenticator\":{}", json_string(a)));
    }
    parts.push(format!("\"authenticatorFlow\":{}", e.authenticator_flow));
    parts.push(format!(
        "\"requirement\":{}",
        json_string(e.requirement_name())
    ));
    parts.push(format!("\"priority\":{}", e.priority));
    parts.push(format!("\"autheticatorFlow\":{}", e.authenticator_flow));
    if let Some(flow_id) = &e.flow_id {
        let flow = m.flow(flow_id)?;
        if let Some(a) = &flow.alias {
            parts.push(format!("\"flowAlias\":{}", json_string(a)));
        }
    }
    parts.push("\"userSetupAllowed\":false".into());
    Some(format!("{{{}}}", parts.join(",")))
}

/// `ModelToRepresentation.toRepresentation(session, realm, AuthenticationFlowModel)`.
fn flow_rep(m: &Model, f: &Flow) -> Option<String> {
    let mut parts = vec![format!("\"id\":{}", json_string(&f.id))];
    if let Some(a) = &f.alias {
        parts.push(format!("\"alias\":{}", json_string(a)));
    }
    if let Some(d) = &f.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    if let Some(p) = &f.provider_id {
        parts.push(format!("\"providerId\":{}", json_string(p)));
    }
    parts.push(format!("\"topLevel\":{}", f.top_level));
    parts.push(format!("\"builtIn\":{}", f.built_in));
    let executions: Option<Vec<String>> = m
        .executions(&f.id)
        .into_iter()
        .map(|e| export_rep(m, e))
        .collect();
    parts.push(format!(
        "\"authenticationExecutions\":[{}]",
        executions?.join(",")
    ));
    Some(format!("{{{}}}", parts.join(",")))
}

/// `ModelToRepresentation.toRepresentation(AuthenticationExecutionModel)`.
fn execution_rep(e: &Exec) -> String {
    let mut parts = Vec::new();
    if let Some(c) = &e.config {
        parts.push(format!("\"authenticatorConfig\":{}", json_string(c)));
    }
    if let Some(a) = &e.authenticator {
        parts.push(format!("\"authenticator\":{}", json_string(a)));
    }
    parts.push(format!("\"authenticatorFlow\":{}", e.authenticator_flow));
    parts.push(format!(
        "\"requirement\":{}",
        json_string(e.requirement_name())
    ));
    parts.push(format!("\"priority\":{}", e.priority));
    parts.push(format!("\"autheticatorFlow\":{}", e.authenticator_flow));
    parts.push(format!("\"id\":{}", json_string(&e.id)));
    if let Some(f) = &e.flow_id {
        parts.push(format!("\"flowId\":{}", json_string(f)));
    }
    if let Some(p) = &e.parent {
        parts.push(format!("\"parentFlow\":{}", json_string(p)));
    }
    format!("{{{}}}", parts.join(","))
}

/// `ModelToRepresentation.toRepresentation(AuthenticatorConfigModel)`.
fn config_rep(c: &Config) -> String {
    let mut parts = vec![format!("\"id\":{}", json_string(&c.id))];
    if let Some(a) = &c.alias {
        parts.push(format!("\"alias\":{}", json_string(a)));
    }
    let entries: Vec<String> = c
        .entries
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                json_string(k),
                v.as_deref().map_or_else(|| "null".into(), json_string)
            )
        })
        .collect();
    parts.push(format!("\"config\":{{{}}}", entries.join(",")));
    format!("{{{}}}", parts.join(","))
}

type Failure = fn(&Realm) -> Response;

/// `getAuthenticationConfig`: the config's id when it exists (a WARN line otherwise).
fn authentication_config(m: &Model, flow: &Flow, e: &Exec) -> Option<String> {
    let id = e.config.as_deref()?;
    if let Some(c) = deployed_config(id) {
        return Some(c.id);
    }
    match m.config(id) {
        Some(c) => Some(c.id.clone()),
        None => {
            super::warn(&format!(
                "Authenticator configuration '{id}' is missing for execution '{}' ({}) in flow '{}'",
                e.id,
                e.authenticator.as_deref().unwrap_or("null"),
                flow.alias.as_deref().unwrap_or("null")
            ));
            None
        }
    }
}

/// `recurseExecutions`: the `AuthenticationExecutionInfoRepresentation`s of `flow` and its sub-flows, depth first.
fn recurse_executions(
    m: &Model,
    flow: &Flow,
    level: i64,
    out: &mut Vec<String>,
) -> Result<(), Failure> {
    for (index, e) in m.executions(&flow.id).into_iter().enumerate() {
        let mut parts = vec![format!("\"id\":{}", json_string(&e.id))];
        parts.push(format!(
            "\"requirement\":{}",
            json_string(e.requirement_name())
        ));
        let choices: Vec<&str>;
        if e.authenticator_flow {
            let Some(sub) = e.flow_id.as_deref().and_then(|id| m.flow(id)) else {
                return Err(|_| {
                    internal_error("authentication execution refers to a missing flow")
                });
            };
            let mut provider = None;
            let mut config = None;
            choices = match sub.provider_id.as_deref() {
                Some("basic-flow") => vec!["REQUIRED", "ALTERNATIVE", "DISABLED", "CONDITIONAL"],
                Some("form-flow") => {
                    provider = e.authenticator.clone();
                    config = authentication_config(m, flow, e);
                    vec!["REQUIRED", "DISABLED"]
                }
                Some("client-flow") => vec!["ALTERNATIVE", "REQUIRED", "DISABLED"],
                _ => Vec::new(),
            };
            if let Some(a) = &sub.alias {
                parts.push(format!("\"displayName\":{}", json_string(a)));
            }
            if let Some(d) = &sub.description {
                parts.push(format!("\"description\":{}", json_string(d)));
            }
            parts.push(format!("\"requirementChoices\":{}", string_list(&choices)));
            parts.push("\"configurable\":false".into());
            parts.push("\"authenticationFlow\":true".into());
            if let Some(p) = provider {
                parts.push(format!("\"providerId\":{}", json_string(&p)));
            }
            if let Some(c) = config {
                parts.push(format!("\"authenticationConfig\":{}", json_string(&c)));
            }
            parts.push(format!("\"flowId\":{}", json_string(&sub.id)));
            parts.push(format!("\"level\":{level}"));
            parts.push(format!("\"index\":{index}"));
            parts.push(format!("\"priority\":{}", e.priority));
            out.push(format!("{{{}}}", parts.join(",")));
            recurse_executions(m, sub, level + 1, out)?;
        } else {
            let provider = e.authenticator.clone().unwrap_or_default();
            let Some(factory) = configurable_factory(&provider) else {
                super::warn(&format!(
                    "Cannot find authentication provider implementation with provider ID '{provider}'"
                ));
                return Err(|t| fail(t, 404, "Could not find authenticator provider"));
            };
            parts.push(format!(
                "\"displayName\":{}",
                json_string(&factory.display_name)
            ));
            if factory.configurable
                && let Some(alias) = e.config.as_deref().and_then(|c| {
                    deployed_config(c)
                        .and_then(|c| c.alias)
                        .or_else(|| m.config(c).and_then(|c| c.alias.clone()))
                })
            {
                parts.push(format!("\"alias\":{}", json_string(&alias)));
            }
            let choices: Vec<&str> = factory
                .requirement_choices
                .iter()
                .map(String::as_str)
                .collect();
            parts.push(format!("\"requirementChoices\":{}", string_list(&choices)));
            parts.push(format!("\"configurable\":{}", factory.configurable));
            // A deployed script's id is encoded to be usable as a path parameter.
            let shown = if provider.starts_with("script-") {
                crate::oidc::login_actions::otp_form::base32_encode(provider.as_bytes())
            } else {
                provider.clone()
            };
            parts.push(format!("\"providerId\":{}", json_string(&shown)));
            if let Some(c) = authentication_config(m, flow, e) {
                parts.push(format!("\"authenticationConfig\":{}", json_string(&c)));
            }
            parts.push(format!("\"level\":{level}"));
            parts.push(format!("\"index\":{index}"));
            parts.push(format!("\"priority\":{}", e.priority));
            out.push(format!("{{{}}}", parts.join(",")));
        }
    }
    Ok(())
}

fn string_list(items: &[&str]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| json_string(s))
            .collect::<Vec<_>>()
            .join(",")
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Flows.

/// `POST flows`.
async fn create_flow(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind_bean(request, &FLOW_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(rep) = body else {
        return internal_error(&super::null_pointer(
            "org.keycloak.representations.idm.AuthenticationFlowRepresentation.getAlias()",
            "flow",
        ));
    };
    let alias = member(&rep, "alias").and_then(jtext);
    if alias.as_deref().is_none_or(str::is_empty) {
        return message(target, 409, "Failed to create flow with empty alias name");
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if m.flow_by_alias(alias.as_deref()).is_some() {
        return message(
            target,
            409,
            &format!(
                "Flow {} already exists",
                alias.as_deref().unwrap_or_default()
            ),
        );
    }
    let description = member(&rep, "description")
        .and_then(jtext)
        .unwrap_or_default();
    if let Some(msg) = reserved(alias.as_deref()) {
        return fail(target, 400, &msg);
    }
    let flow = Flow {
        id: member(&rep, "id")
            .and_then(jtext)
            .unwrap_or_else(crate::crypto::uuid_v4),
        alias,
        description: Some(description.clone()),
        provider_id: member(&rep, "providerId").and_then(jtext),
        top_level: member(&rep, "topLevel").and_then(jbool).unwrap_or(false),
        built_in: member(&rep, "builtIn").and_then(jbool).unwrap_or(false),
    };
    if flow.provider_id.is_none() {
        return duplicate(target);
    }
    if !flow_fits(&flow) {
        return internal_error(TOO_LONG);
    }
    let path = format!("{}/{}", event_path(request, target), flow.id);
    let ev =
        event(request, auth, target, "AUTH_FLOW", Operation::Create, &path).representation(bean(
            &rep,
            FLOW_PROPS,
            &[
                ("id", json_string(&flow.id)),
                ("description", json_string(&description)),
            ],
        ));
    if let Err(r) = commit(target, vec![insert_flow(&flow, &target.id)], Some(&ev)).await {
        return r;
    }
    created(request, location_below(request, &flow.id))
}

/// `PUT flows/{id}`.
async fn update_flow(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let body = match bind_bean(request, &FLOW_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    // `getFlow(id)`.
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(existing) = m.flow(id) else {
        return fail(target, 404, "Could not find flow with id");
    };
    let Some(rep) = body else {
        return internal_error("updateFlow: null representation");
    };
    let alias = member(&rep, "alias").and_then(jtext);
    if alias.as_deref().is_none_or(str::is_empty) {
        return message(target, 409, "Failed to update flow with empty alias name");
    }
    if let Some(msg) = reserved(alias.as_deref()) {
        return fail(target, 400, &msg);
    }
    if m.flow_by_alias(alias.as_deref()).is_some() {
        let Some(current) = existing.alias.as_deref() else {
            return internal_error("updateFlow: stored flow without alias");
        };
        if Some(current) != alias.as_deref() {
            return message(target, 409, "Flow alias name already exists");
        }
    }
    let provider_id = member(&rep, "providerId").and_then(jtext);
    if provider_id.is_none() {
        return duplicate(target);
    }
    let description = member(&rep, "description").and_then(jtext);
    if !fits(&alias) || !fits(&description) || !fits(&provider_id) {
        return internal_error(TOO_LONG);
    }
    let write = Write::Update {
        table: "authentication_flow",
        key: vec![("id", json!(existing.id))],
        set: vec![
            ("alias", opt_value(&alias)),
            ("description", opt_value(&description)),
            ("provider_id", opt_value(&provider_id)),
            (
                "built_in",
                json!(member(&rep, "builtIn").and_then(jbool).unwrap_or(false)),
            ),
            (
                "top_level",
                json!(member(&rep, "topLevel").and_then(jbool).unwrap_or(false)),
            ),
        ],
    };
    let ev = event(
        request,
        auth,
        target,
        "AUTH_FLOW",
        Operation::Update,
        &event_path(request, target),
    )
    .representation(bean(&rep, FLOW_PROPS, &[("id", json_string(&existing.id))]));
    if let Err(r) = commit(target, vec![write], Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// Why a deep delete stops.
enum DeleteError {
    BuiltIn,
    /// `KeycloakModelUtils.isFlowUsed`: a `ModelException`.
    InUse,
}

/// `KeycloakModelUtils.isFlowUsed`: bound to the realm, overridden by a client or used by an identity provider.
fn flow_used(target: &Realm, flow_id: &str) -> bool {
    let realm_bound = [
        "browser_flow",
        "registration_flow",
        "client_auth_flow",
        "direct_grant_flow",
        "reset_credentials_flow",
        "docker_auth_flow",
    ]
    .iter()
    .any(|c| target.column_str(c) == Some(flow_id))
        || target.attribute("firstBrokerLoginFlowId") == Some(flow_id);
    let client_bound = target.clients.iter().any(|c| {
        c.flow_bindings
            .iter()
            .any(|(b, f)| (b == "browser" || b == "direct_grant") && f == flow_id)
    });
    let idp_bound = target.identity_providers.iter().any(|i| {
        i.first_broker_login_flow_id.as_deref() == Some(flow_id)
            || i.post_broker_login_flow_id.as_deref() == Some(flow_id)
    });
    realm_bound || client_bound || idp_bound
}

/// The rows a deep delete removes, written as configs, executions, then flows (executions refer to their flow).
#[derive(Default)]
struct Removal {
    configs: Vec<String>,
    executions: Vec<String>,
    flows: Vec<String>,
}

impl Removal {
    fn writes(self) -> Vec<Write> {
        let mut out = Vec::new();
        for c in &self.configs {
            out.extend(delete_config(c));
        }
        for e in self.executions {
            out.push(Write::Delete {
                table: "authentication_execution",
                key: vec![("id", json!(e))],
            });
        }
        for f in self.flows {
            out.push(Write::Delete {
                table: "authentication_flow",
                key: vec![("id", json!(f))],
            });
        }
        out
    }
}

/// `deepDeleteAuthenticationFlow`: `flow`, its executions, sub-flows and their configs.
fn deep_delete_flow(
    m: &Model,
    target: &Realm,
    flow: Option<&Flow>,
    out: &mut Removal,
) -> Result<(), DeleteError> {
    let Some(flow) = flow else {
        return Ok(());
    };
    if flow.built_in {
        return Err(DeleteError::BuiltIn);
    }
    for e in m.executions(&flow.id) {
        deep_delete_execution(m, target, e, out)?;
    }
    if flow_used(target, &flow.id) {
        return Err(DeleteError::InUse);
    }
    out.flows.push(flow.id.clone());
    Ok(())
}

/// `deepDeleteAuthenticationExecutor`.
fn deep_delete_execution(
    m: &Model,
    target: &Realm,
    e: &Exec,
    out: &mut Removal,
) -> Result<(), DeleteError> {
    if let Some(sub) = &e.flow_id {
        deep_delete_flow(m, target, m.flow(sub), out)?;
    }
    if let Some(c) = e.config.as_deref().and_then(|c| m.config(c))
        && !out.configs.contains(&c.id)
    {
        out.configs.push(c.id.clone());
    }
    out.executions.push(e.id.clone());
    Ok(())
}

/// `DELETE flows/{id}`.
async fn delete_flow(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(flow) = m.flow(id) else {
        return fail(target, 404, "Flow not found");
    };
    let mut removal = Removal::default();
    match deep_delete_flow(&m, target, Some(flow), &mut removal) {
        Err(DeleteError::BuiltIn) => return fail(target, 400, "Can't delete built in flow"),
        Err(DeleteError::InUse) => {
            return internal_error("Cannot remove authentication flow, it is currently in use");
        }
        Ok(()) => {}
    }
    let ev = event(
        request,
        auth,
        target,
        "AUTH_FLOW",
        Operation::Delete,
        &event_path(request, target),
    );
    if let Err(r) = commit(target, removal.writes(), Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `AuthenticationManagementResource.copy`: the writes copying `from`'s executions (sub-flows and configs too) into
/// `to`, in the order Keycloak adds them; `added` collects the new flows and configs for alias lookups.
fn copy_executions(
    m: &Model,
    target: &Realm,
    new_name: Option<&str>,
    from: &str,
    to: &str,
    new_configs: &mut Vec<Option<String>>,
    writes: &mut Vec<Write>,
) -> Result<(), String> {
    let prefix = new_name.unwrap_or("null");
    for e in m.executions(from) {
        let mut copy = e.clone();
        if e.authenticator_flow {
            let Some(sub) = e.flow_id.as_deref().and_then(|id| m.flow(id)) else {
                return Err("authentication execution refers to a missing flow".into());
            };
            let flow = Flow {
                id: crate::crypto::uuid_v4(),
                alias: Some(format!(
                    "{prefix} {}",
                    sub.alias.as_deref().unwrap_or("null")
                )),
                description: sub.description.clone(),
                provider_id: sub.provider_id.clone(),
                top_level: false,
                built_in: false,
            };
            if flow.provider_id.is_none() {
                return Err("copied flow without provider".into());
            }
            if !flow_fits(&flow) {
                return Err(TOO_LONG.into());
            }
            writes.push(insert_flow(&flow, &target.id));
            copy.flow_id = Some(flow.id.clone());
            copy_executions(m, target, new_name, &sub.id, &flow.id, new_configs, writes)?;
        }
        if let Some(config_id) = &e.config
            && deployed_config(config_id).is_some()
        {
            // A deployed provider's configuration is shared.
            copy.config = Some(config_id.clone());
        } else if let Some(config_id) = &e.config {
            let Some(config) = m.config(config_id) else {
                return Err("Authentication execution configuration not found".into());
            };
            let alias = config.alias.as_ref().map(|a| format!("{prefix} {a}"));
            if alias.is_some()
                && (m.config_by_alias(alias.as_deref()).is_some() || new_configs.contains(&alias))
            {
                super::warn(&format!(
                    "Authentication execution configuration [{}] already exists",
                    alias.as_deref().unwrap_or_default()
                ));
                return Err(format!(
                    "Authentication execution configuration {} already exists.",
                    alias.as_deref().unwrap_or_default()
                ));
            }
            let c = Config {
                id: crate::crypto::uuid_v4(),
                alias: alias.clone(),
                entries: config.entries.clone(),
            };
            new_configs.push(alias);
            if !fits(&c.alias) {
                return Err(TOO_LONG.into());
            }
            writes.extend(insert_config(&c, &target.id));
            copy.config = Some(c.id);
        }
        copy.id = crate::crypto::uuid_v4();
        copy.parent = Some(to.to_owned());
        writes.push(insert_exec(&copy, &target.id));
    }
    Ok(())
}

/// `POST flows/{flowAlias}/copy`.
async fn copy_flow(request: &Request, auth: &AdminAuth, target: &Realm, alias: &str) -> Response {
    let body = match bind_map(request, true) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(data) = body else {
        return internal_error(&super::null_pointer("java.util.Map.get(Object)", "data"));
    };
    let new_name = member(&data, "newName").and_then(jtext);
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if m.flow_by_alias(new_name.as_deref()).is_some() {
        return message(target, 409, "New flow alias name already exists");
    }
    let Some(flow) = m.flow_by_alias(Some(alias)) else {
        return fail(target, 404, "Flow not found");
    };
    let copy = Flow {
        id: crate::crypto::uuid_v4(),
        alias: new_name.clone(),
        description: flow.description.clone(),
        provider_id: flow.provider_id.clone(),
        top_level: flow.top_level,
        built_in: false,
    };
    if !flow_fits(&copy) {
        return internal_error(TOO_LONG);
    }
    let mut writes = vec![insert_flow(&copy, &target.id)];
    if let Err(e) = copy_executions(
        &m,
        target,
        new_name.as_deref(),
        &flow.id,
        &copy.id,
        &mut Vec::new(),
        &mut writes,
    ) {
        return internal_error(&e);
    }
    let ev = event(
        request,
        auth,
        target,
        "AUTH_FLOW",
        Operation::Create,
        &event_path(request, target),
    )
    .representation(map_with_id(&data, &copy.id, true));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    created(request, location_below(request, &copy.id))
}

// ---------------------------------------------------------------------------------------------------------------
// Executions.

/// `(Integer) data.get("priority")`: absent is `None`; anything but an `int`-sized integer is a cast failure.
fn data_priority(data: &[(String, Json)]) -> Result<Option<i64>, ()> {
    let Some((_, v)) = data.iter().rev().find(|(k, _)| k == "priority") else {
        return Ok(None);
    };
    match v {
        Json::Number(n) if !n.contains(['.', 'e', 'E']) => match n.parse::<i32>() {
            Ok(i) => Ok(Some(i64::from(i))),
            Err(_) => Err(()),
        },
        _ => Err(()),
    }
}

/// `(String) data.get(key)`: absent or null is `None`; another type is a cast failure.
fn data_string(data: &[(String, Json)], key: &str) -> Result<Option<String>, ()> {
    match data.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

/// `POST flows/{flowAlias}/executions/flow`.
async fn add_execution_flow(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    parent_alias: &str,
) -> Response {
    let body = match bind_map(request, false) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(parent) = m.flow_by_alias(Some(parent_alias)) else {
        return message(target, 400, "Parent flow doesn't exist");
    };
    if parent.built_in {
        return fail(
            target,
            400,
            "It is illegal to add sub-flow to a built in flow",
        );
    }
    let Some(data) = body else {
        return internal_error("addExecutionFlow: null body");
    };
    let (Ok(alias), Ok(kind), Ok(provider)) = (
        data_string(&data, "alias"),
        data_string(&data, "type"),
        data_string(&data, "provider"),
    ) else {
        return internal_error("addExecutionFlow: ClassCastException");
    };
    let priority = match data_priority(&data) {
        Ok(Some(p)) => p,
        Ok(None) => m.next_priority(&parent.id),
        Err(()) => return internal_error("addExecutionFlow: priority is not an Integer"),
    };
    let Ok(description) = data_string(&data, "description") else {
        return internal_error("addExecutionFlow: ClassCastException");
    };
    if m.flow_by_alias(alias.as_deref()).is_some() {
        return message(target, 409, "New flow alias name already exists");
    }
    let Some(kind) = kind else {
        return internal_error("addExecutionFlow: null type");
    };
    let flow = Flow {
        id: crate::crypto::uuid_v4(),
        alias: alias.clone(),
        description: Some(description.unwrap_or_default()),
        provider_id: Some(kind.clone()),
        top_level: false,
        built_in: false,
    };
    let execution = Exec {
        id: crate::crypto::uuid_v4(),
        authenticator: if kind == "form-flow" { provider } else { None },
        parent: Some(parent.id.clone()),
        requirement: 3,
        priority,
        authenticator_flow: true,
        flow_id: Some(flow.id.clone()),
        config: None,
    };
    if !flow_fits(&flow) {
        return internal_error(TOO_LONG);
    }
    let writes = vec![
        insert_flow(&flow, &target.id),
        insert_exec(&execution, &target.id),
    ];
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION_FLOW",
        Operation::Create,
        &event_path(request, target),
    )
    .representation(map_with_id(&data, &execution.id, false));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    created(
        request,
        location_beside(
            request,
            target,
            parent.alias.as_deref(),
            "executions/flow",
            "flows",
            &flow.id,
        ),
    )
}

/// `POST flows/{flowAlias}/executions/execution`.
async fn add_execution_to_flow(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    parent_alias: &str,
) -> Response {
    let body = match bind_map(request, false) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(parent) = m.flow_by_alias(Some(parent_alias)) else {
        return fail(target, 400, "Parent flow doesn't exist");
    };
    if parent.built_in {
        return fail(
            target,
            400,
            "It is illegal to add execution to a built in flow",
        );
    }
    let Some(data) = body else {
        return internal_error("addExecutionToFlow: null body");
    };
    let Ok(provider) = data_string(&data, "provider") else {
        return internal_error("addExecutionToFlow: ClassCastException");
    };
    let priority = match data_priority(&data) {
        Ok(Some(p)) => p,
        Ok(None) => m.next_priority(&parent.id),
        Err(()) => return internal_error("addExecutionToFlow: priority is not an Integer"),
    };
    let Some(factory) = provider_factory(parent, provider.as_deref()) else {
        return fail(
            target,
            400,
            &format!(
                "No authentication provider found for id: {}",
                provider.as_deref().unwrap_or("null")
            ),
        );
    };
    let execution_provider = provider.as_deref();
    let execution = Exec {
        id: crate::crypto::uuid_v4(),
        authenticator: provider.clone(),
        parent: Some(parent.id.clone()),
        requirement: REQUIREMENTS
            .iter()
            .position(|r| *r == factory.requirement)
            .unwrap_or(3) as i64,
        priority,
        authenticator_flow: false,
        flow_id: None,
        // `checkConfigForDeployedProvider`: a factory with a deployed config shares it.
        config: execution_provider
            .and_then(script_authenticator)
            .map(|s| s.id.clone()),
    };
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION",
        Operation::Create,
        &event_path(request, target),
    )
    .representation(map_with_id(&data, &execution.id, false));
    if let Err(r) = commit(target, vec![insert_exec(&execution, &target.id)], Some(&ev)).await {
        return r;
    }
    created(
        request,
        location_beside(
            request,
            target,
            parent.alias.as_deref(),
            "executions/execution",
            "executions",
            &execution.id,
        ),
    )
}

/// `POST executions`.
async fn add_execution(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind_bean(request, &EXECUTION_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(rep) = body else {
        return internal_error("addExecution: null representation");
    };
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    // `RepresentationToModel.toModel`: `Requirement.valueOf` and the config lookup by alias.
    let Some(requirement) = member(&rep, "requirement")
        .and_then(jtext)
        .and_then(|r| REQUIREMENTS.iter().position(|n| *n == r))
    else {
        return internal_error("addExecution: no such requirement");
    };
    let config = match member(&rep, "authenticatorConfig").and_then(jtext) {
        None => None,
        Some(alias) => match m.config_by_alias(Some(&alias)) {
            Some(c) => Some(c.id.clone()),
            None => return internal_error("addExecution: no authenticator config with that alias"),
        },
    };
    let authenticator_flow = ["authenticatorFlow", "autheticatorFlow"]
        .iter()
        .filter_map(|k| rep.iter().rposition(|(n, _)| n == k).map(|i| (i, *k)))
        .max()
        .and_then(|(i, _)| jbool(&rep[i].1))
        .unwrap_or(false);
    let Some(parent_id) = member(&rep, "parentFlow").and_then(jtext) else {
        return fail(target, 400, "parent flow not set on new execution");
    };
    let Some(parent) = m.flow(&parent_id) else {
        return fail(target, 400, "execution parent flow does not exist");
    };
    if parent.built_in {
        return fail(
            target,
            400,
            "It is illegal to add execution to a built in flow",
        );
    }
    let priority = match member(&rep, "priority").and_then(int_text) {
        Some(p) => p.parse().unwrap_or(0),
        None => m.next_priority(&parent.id),
    };
    let authenticator = member(&rep, "authenticator").and_then(jtext);
    if !authenticator_flow && provider_factory(parent, authenticator.as_deref()).is_none() {
        return fail(
            target,
            400,
            &format!(
                "No authentication provider found for id: {}",
                authenticator.as_deref().unwrap_or("null")
            ),
        );
    }
    let execution = Exec {
        id: member(&rep, "id")
            .and_then(jtext)
            .unwrap_or_else(crate::crypto::uuid_v4),
        // `checkConfigForDeployedProvider`: a factory with a deployed config shares it.
        config: if authenticator_flow {
            config
        } else {
            authenticator
                .as_deref()
                .and_then(script_authenticator)
                .map(|s| s.id.clone())
                .or(config)
        },
        authenticator,
        parent: Some(parent.id.clone()),
        requirement: requirement as i64,
        priority,
        authenticator_flow,
        flow_id: member(&rep, "flowId").and_then(jtext),
    };
    let path = format!("{}/{}", event_path(request, target), execution.id);
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION",
        Operation::Create,
        &path,
    )
    .representation(bean(&rep, EXECUTION_PROPS, &[]));
    if let Err(r) = commit(target, vec![insert_exec(&execution, &target.id)], Some(&ev)).await {
        return r;
    }
    created(request, location_below(request, &execution.id))
}

/// `PUT flows/{flowAlias}/executions`.
async fn update_executions(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    alias: &str,
) -> Response {
    let body = match bind_bean(request, &INFO_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if m.flow_by_alias(Some(alias)).is_none() {
        return fail(target, 404, "flow not found");
    }
    let Some(rep) = body else {
        return internal_error(&super::null_pointer(
            "org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation.getId()",
            "rep",
        ));
    };
    let Some(model) = member(&rep, "id")
        .and_then(jtext)
        .and_then(|id| m.exec(&id))
    else {
        return fail(target, 404, "Illegal execution");
    };
    let mut updated = model.clone();
    let mut changed = false;
    let priority: i64 = member(&rep, "priority")
        .and_then(int_text)
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    if model.priority != priority {
        updated.priority = priority;
        changed = true;
    }
    let requirement = member(&rep, "requirement").and_then(jtext);
    if requirement.as_deref() != Some(model.requirement_name()) {
        let Some(r) = requirement
            .as_deref()
            .and_then(|r| REQUIREMENTS.iter().position(|n| *n == r))
        else {
            return internal_error("updateExecutions: no such requirement");
        };
        updated.requirement = r as i64;
        changed = true;
    }
    let path = event_path(request, target);
    let rep_json = bean(&rep, INFO_PROPS, &[]);
    if changed {
        let ev = event(
            request,
            auth,
            target,
            "AUTH_EXECUTION",
            Operation::Update,
            &path,
        )
        .representation(rep_json);
        if let Err(r) = commit(target, vec![update_exec(&updated)], Some(&ev)).await {
            return r;
        }
        return super::no_content_with(request, Some(target), true);
    }
    if member(&rep, "authenticationFlow").and_then(jbool).is_none() {
        return super::no_content_with(request, Some(target), true);
    }
    let Some(check) = member(&rep, "flowId")
        .and_then(jtext)
        .and_then(|id| m.flow(&id))
    else {
        return fail(target, 404, "Illegal execution");
    };
    let display = member(&rep, "displayName").and_then(jtext);
    let Some(current) = check.alias.as_deref() else {
        return internal_error("updateExecutions: stored flow without alias");
    };
    if m.flow_by_alias(display.as_deref()).is_some() && Some(current) != display.as_deref() {
        return message(target, 409, "Flow alias name already exists");
    }
    let mut description = check.description.clone().unwrap_or_default();
    let wanted = member(&rep, "description").and_then(jtext);
    let new_description = if Some(description.as_str()) != wanted.as_deref() {
        wanted
    } else {
        Some(std::mem::take(&mut description))
    };
    if !fits(&display) || !fits(&new_description) {
        return internal_error(TOO_LONG);
    }
    let write = Write::Update {
        table: "authentication_flow",
        key: vec![("id", json!(check.id))],
        set: vec![
            ("alias", opt_value(&display)),
            ("description", opt_value(&new_description)),
            ("provider_id", opt_value(&check.provider_id)),
            ("built_in", json!(check.built_in)),
            ("top_level", json!(check.top_level)),
        ],
    };
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION",
        Operation::Update,
        &path,
    )
    .representation(rep_json);
    if let Err(r) = commit(target, vec![write], Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `POST executions/{id}/raise-priority` and `lower-priority`.
async fn shift_execution(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    id: &str,
    raise: bool,
) -> Response {
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(model) = m.exec(id) else {
        return fail(target, 404, "Illegal execution");
    };
    let Some(parent_id) = model.parent.as_deref() else {
        return fail(target, 400, "parent flow not set on new execution");
    };
    let Some(parent) = m.flow(parent_id) else {
        return fail(target, 400, "execution parent flow does not exist");
    };
    if parent.built_in {
        return fail(
            target,
            400,
            "It is illegal to modify execution in a built in flow",
        );
    }
    let executions = m.executions(&parent.id);
    let i = executions
        .iter()
        .position(|e| e.id == model.id)
        .unwrap_or(executions.len());
    let other = if raise {
        i.checked_sub(1).and_then(|j| executions.get(j))
    } else {
        executions.get(i + 1)
    };
    let Some(other) = other else {
        return super::no_content_with(request, Some(target), true);
    };
    let (mut a, mut b) = ((*other).clone(), model.clone());
    std::mem::swap(&mut a.priority, &mut b.priority);
    let writes = if raise {
        vec![update_exec(&a), update_exec(&b)]
    } else {
        vec![update_exec(&b), update_exec(&a)]
    };
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION",
        Operation::Update,
        &event_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `DELETE executions/{id}`.
async fn remove_execution(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    id: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(model) = m.exec(id) else {
        return fail(target, 404, "Illegal execution");
    };
    let Some(parent) = model.parent.as_deref().and_then(|p| m.flow(p)) else {
        return fail(target, 400, "execution parent flow does not exist");
    };
    if parent.built_in {
        return fail(
            target,
            400,
            "It is illegal to remove execution from a built in flow",
        );
    }
    let mut removal = Removal::default();
    match deep_delete_execution(&m, target, model, &mut removal) {
        Err(DeleteError::BuiltIn) => {
            return fail(
                target,
                400,
                "It is illegal to remove execution from a built in flow",
            );
        }
        Err(DeleteError::InUse) => {
            return internal_error("Cannot remove authentication flow, it is currently in use");
        }
        Ok(()) => {}
    }
    let ev = event(
        request,
        auth,
        target,
        "AUTH_EXECUTION",
        Operation::Delete,
        &event_path(request, target),
    );
    if let Err(r) = commit(target, removal.writes(), Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

// ---------------------------------------------------------------------------------------------------------------
// Authenticator configs.

/// `POST executions/{id}/config`.
async fn new_execution_config(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    id: &str,
) -> Response {
    let body = match bind_bean(request, &CONFIG_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(rep) = body else {
        return internal_error("newExecutionConfig: null representation");
    };
    let alias = member(&rep, "alias").and_then(jtext);
    if alias.as_deref().is_none_or(str::is_empty) {
        return message(
            target,
            409,
            "Failed to create authentication execution configuration with empty alias name",
        );
    }
    if let Some(msg) = reserved(alias.as_deref()) {
        return fail(target, 400, &msg);
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(model) = m.exec(id) else {
        return fail(target, 404, "Illegal execution");
    };
    let previous = model.config.as_deref().and_then(|c| m.config(c));
    if let Some(other) = m.config_by_alias(alias.as_deref())
        && previous.is_none_or(|p| p.id != other.id)
    {
        return message(
            target,
            409,
            &format!(
                "Authentication execution configuration {} already exists",
                alias.as_deref().unwrap_or_default()
            ),
        );
    }
    let mut writes = Vec::new();
    if let Some(p) = previous {
        writes.extend(delete_config(&p.id));
    }
    let config = Config {
        id: member(&rep, "id")
            .and_then(jtext)
            .unwrap_or_else(crate::crypto::uuid_v4),
        alias,
        entries: config_entries(member(&rep, "config")),
    };
    if !fits(&config.alias) {
        return internal_error(TOO_LONG);
    }
    writes.extend(insert_config(&config, &target.id));
    let mut updated = model.clone();
    updated.config = Some(config.id.clone());
    writes.push(update_exec(&updated));
    let ev = event(
        request,
        auth,
        target,
        "AUTHENTICATOR_CONFIG",
        Operation::Create,
        &event_path(request, target),
    )
    .representation(bean(&rep, CONFIG_PROPS, &[("id", json_string(&config.id))]));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    created(request, location_below(request, &config.id))
}

/// `POST config` (deprecated).
async fn create_config(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind_bean(request, &CONFIG_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(rep) = body else {
        return internal_error("createAuthenticatorConfig: null representation");
    };
    let alias = member(&rep, "alias").and_then(jtext);
    if alias.as_deref().is_none_or(str::is_empty) {
        return message(
            target,
            409,
            "Failed to create authentication execution configuration with empty alias name",
        );
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if m.config_by_alias(alias.as_deref()).is_some() {
        return message(
            target,
            409,
            &format!(
                "Authentication execution configuration {} already exists",
                alias.as_deref().unwrap_or_default()
            ),
        );
    }
    if let Some(msg) = reserved(alias.as_deref()) {
        return fail(target, 400, &msg);
    }
    let config = Config {
        id: member(&rep, "id")
            .and_then(jtext)
            .unwrap_or_else(crate::crypto::uuid_v4),
        alias,
        entries: config_entries(member(&rep, "config")),
    };
    let path = format!("{}/{}", event_path(request, target), config.id);
    let ev = event(
        request,
        auth,
        target,
        "AUTHENTICATOR_CONFIG",
        Operation::Create,
        &path,
    )
    .representation(bean(&rep, CONFIG_PROPS, &[]));
    if !fits(&config.alias) {
        return internal_error(TOO_LONG);
    }
    if let Err(r) = commit(target, insert_config(&config, &target.id), Some(&ev)).await {
        return r;
    }
    created(request, location_below(request, &config.id))
}

/// `PUT config/{id}`.
async fn update_config(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let body = match bind_bean(request, &CONFIG_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(rep) = body else {
        return internal_error("updateAuthenticatorConfig: null representation");
    };
    let alias = member(&rep, "alias").and_then(jtext);
    if let Some(msg) = reserved(alias.as_deref()) {
        return fail(target, 400, &msg);
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    if deployed_config(id).is_some() {
        return fail(target, 400, "Authenticator config is read-only");
    }
    let Some(existing) = m.config(id) else {
        return fail(target, 404, "Could not find authenticator config");
    };
    let config = Config {
        id: existing.id.clone(),
        alias: alias.clone(),
        entries: config_entries(member(&rep, "config")),
    };
    if !fits(&config.alias) {
        return internal_error(TOO_LONG);
    }
    let mut writes = vec![
        Write::Update {
            table: "authenticator_config",
            key: vec![("id", json!(config.id))],
            set: vec![("alias", opt_value(&alias))],
        },
        Write::Delete {
            table: "authenticator_config_entry",
            key: vec![("authenticator_id", json!(config.id))],
        },
    ];
    writes.extend(insert_config(&config, &target.id).into_iter().skip(1));
    let ev = event(
        request,
        auth,
        target,
        "AUTHENTICATOR_CONFIG",
        Operation::Update,
        &event_path(request, target),
    )
    .representation(bean(&rep, CONFIG_PROPS, &[]));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `DELETE config/{id}`: executions referring to it lose the reference first.
async fn remove_config(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let m = match Model::load(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let Some(config) = m.config(id) else {
        return fail(target, 404, "Could not find authenticator config");
    };
    let mut writes = Vec::new();
    for f in &m.flows {
        for e in m.executions(&f.id) {
            if e.config.as_deref() == Some(id) {
                let mut updated = e.clone();
                updated.config = None;
                writes.push(update_exec(&updated));
            }
        }
    }
    writes.extend(delete_config(&config.id));
    let ev = event(
        request,
        auth,
        target,
        "AUTHENTICATOR_CONFIG",
        Operation::Delete,
        &event_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

// ---------------------------------------------------------------------------------------------------------------
// `FlowUtil` (keycloak-tests-utils-shared 26.5.3) for the run-on-server lambdas: model operations over a
// realm's flows, without an admin request.

/// `clearAuthenticationFlow(flowId)`: every execution of the flow removed, a sub-flow's own executions and the
/// sub-flow first, and each execution's config.
fn clear_flow(m: &Model, flow_id: &str, out: &mut Removal) {
    for e in m.executions(flow_id) {
        if e.authenticator_flow
            && let Some(sub) = &e.flow_id
        {
            clear_flow(m, sub, out);
            out.flows.push(sub.clone());
        }
        if let Some(c) = &e.config
            && !out.configs.contains(c)
        {
            out.configs.push(c.clone());
        }
        out.executions.push(e.id.clone());
    }
}

/// `FlowUtil.inCurrentRealm(session).copyBrowserFlow(newAlias)`: the realm's browser binding moved back to `browser`
/// when it names `newAlias`, a flow of that alias cleared and removed, then `copyFlow("browser", newAlias)`
/// (`AuthenticationManagementResource.copyFlow`: sub-flows and configs renamed with the new alias as prefix).
/// `None` when the realm holds no `browser` flow (the helper's `FlowUtilException`).
pub(crate) async fn flow_util_copy_browser_flow(
    target: &Realm,
    new_alias: &str,
) -> Result<Option<()>, String> {
    flow_util_copy_flow(target, "browser", new_alias, Some("browser_flow")).await
}

/// `FlowUtil.copyFlow(original, newAlias)`, preceded (`binding`: the realm column of `copyResetCredentialsFlow`,
/// `copyDirectGrantFlow`, `copyRegistrationFlow`, `copyBrowserFlow`) by `checkAndRestoreDefaultFlow`: a binding that
/// names a flow of the new alias goes back to `original`. `None` when the realm holds no `original` flow.
pub(crate) async fn flow_util_copy_flow(
    target: &Realm,
    original: &str,
    new_alias: &str,
    binding: Option<&'static str>,
) -> Result<Option<()>, String> {
    let m = Model::load(&target.id).await?;
    let mut writes = Vec::new();
    let existing = m.flow_by_alias(Some(new_alias));
    // `checkAndRestoreDefaultFlow` runs before `copyFlow` looks the original up.
    if let (Some(column), Some(flow)) = (binding, existing)
        && target.column_str(column) == Some(flow.id.as_str())
    {
        let Some(original) = m.flow_by_alias(Some(original)) else {
            return Ok(None);
        };
        writes.push(Write::Update {
            table: "realm",
            key: vec![("id", json!(target.id))],
            set: vec![(column, json!(original.id))],
        });
    }
    let Some(original) = m.flow_by_alias(Some(original)) else {
        return Ok(None);
    };
    if let Some(flow) = existing {
        let mut removal = Removal {
            configs: Vec::new(),
            executions: Vec::new(),
            flows: Vec::new(),
        };
        clear_flow(&m, &flow.id, &mut removal);
        removal.flows.push(flow.id.clone());
        writes.extend(removal.writes());
    }
    let copy = Flow {
        id: crate::crypto::uuid_v4(),
        alias: Some(new_alias.to_owned()),
        description: original.description.clone(),
        provider_id: original.provider_id.clone(),
        top_level: original.top_level,
        built_in: false,
    };
    writes.push(insert_flow(&copy, &target.id));
    copy_executions(
        &m,
        target,
        Some(new_alias),
        &original.id,
        &copy.id,
        &mut Vec::new(),
        &mut writes,
    )?;
    store::backend().execute(&writes).await?;
    crate::realm::reload_realms(&[&target.id]).await?;
    Ok(Some(()))
}

/// `FlowUtil.inCurrentRealm(session).selectFlow(alias).inForms(forms -> forms.clear()
/// .addAuthenticatorExecution(requirement, authenticator)).defineAsBrowserFlow()`: the `<alias> forms` sub-flow emptied,
/// one execution added at priority 10, and `alias` bound as the realm's browser flow. `None` when either flow is
/// missing (the helper's `FlowUtilException`).
pub(crate) async fn flow_util_forms_only(
    target: &Realm,
    alias: &str,
    requirement: &str,
    authenticator: &str,
) -> Result<Option<()>, String> {
    let m = Model::load(&target.id).await?;
    let Some(flow) = m.flow_by_alias(Some(alias)) else {
        return Ok(None);
    };
    let Some(forms) = m.flow_by_alias(Some(&format!("{alias} forms"))) else {
        return Ok(None);
    };
    let mut removal = Removal {
        configs: Vec::new(),
        executions: Vec::new(),
        flows: Vec::new(),
    };
    clear_flow(&m, &forms.id, &mut removal);
    let mut writes = removal.writes();
    let exec = Exec {
        id: crate::crypto::uuid_v4(),
        authenticator: Some(authenticator.to_owned()),
        parent: Some(forms.id.clone()),
        requirement: REQUIREMENTS
            .iter()
            .position(|r| *r == requirement)
            .unwrap_or(0) as i64,
        priority: 10,
        authenticator_flow: false,
        flow_id: None,
        config: None,
    };
    writes.push(insert_exec(&exec, &target.id));
    writes.push(Write::Update {
        table: "realm",
        key: vec![("id", json!(target.id))],
        set: vec![("browser_flow", json!(flow.id))],
    });
    store::backend().execute(&writes).await?;
    crate::realm::reload_realms(&[&target.id]).await?;
    Ok(Some(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_authenticator_lists_its_sanitized_name() {
        // `DeployedScriptAuthenticatorFactory.getDisplayType` / `getHelpText` (scenario
        // `script_deployed_authenticators_mappers`, step `config-description`).
        assert_eq!(
            script_listing_member("script-scripts/auth-session.js", "scripts-auth-session-js"),
            r#"{"displayName":"scripts-auth-session-js","description":"scripts-auth-session-js","id":"script-scripts/auth-session.js"}"#
        );
    }
}
