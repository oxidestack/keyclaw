//! The declarative user profile (`DeclarativeUserProfileProvider`, `DefaultAttributes`, `DefaultUserProfile`) in the
//! admin API's `USER_API` context: the realm's `UPConfig`, the metadata it gives each attribute, the normalisation of
//! submitted attributes, and validation with Keycloak's validators and message keys.
//!
//! Java's hash-collection iteration orders are not emulated: the config's `Set`s (Jackson `HashSet`s),
//! `annotations` (a `HashMap` after `clone()`), the attribute map (a `HashMap`, which orders validation) and validator
//! configs (`HashMap`s) keep insertion order; the comparison rules declare the set-valued fields.

use std::collections::HashMap;

pub mod form;
mod short_dates;

use crate::java::uri::{self as java_uri, java_digit};
use crate::json::{self, Class, Json, Shape};
use crate::realm::Realm;
use crate::users::User;

/// The marker of a `ModelDuplicateException` thrown while validating (several users with one email).
pub const MODEL_DUPLICATE: &str = "keyclaw.model-duplicate";
pub const COMPONENT_TYPE: &str = "org.keycloak.userprofile.UserProfileProvider";
pub const PROVIDER_ID: &str = "declarative-user-profile";
pub const CONFIG_KEY: &str = "kc.user.profile.config";
const DEFAULT_CONFIG: &str = include_str!("oidc/keycloak-default-user-profile.json");

pub const USERNAME: &str = "username";
pub const EMAIL: &str = "email";
pub const FIRST_NAME: &str = "firstName";
pub const LAST_NAME: &str = "lastName";
pub const LOCALE: &str = "locale";
const EMAIL_PENDING: &str = "kc.email.pending";
const TERMS_AND_CONDITIONS: &str = "terms_and_conditions";
const READ_ONLY_ATTRIBUTE_KEY: &str = "kc.read.only";
/// `DEFAULT_ADMIN_READ_ONLY_ATTRIBUTES`.
const ADMIN_READ_ONLY: [&str; 6] = [
    "KERBEROS_PRINCIPAL",
    "LDAP_ID",
    "LDAP_ENTRY_DN",
    "CREATED_TIMESTAMP",
    "createTimestamp",
    "modifyTimestamp",
];

/// `DEFAULT_READ_ONLY_ATTRIBUTES`: the read-only patterns of the non-admin contexts (`ACCOUNT` here).
const READ_ONLY: [&str; 12] = [
    "KERBEROS_PRINCIPAL",
    "LDAP_ID",
    "LDAP_ENTRY_DN",
    "CREATED_TIMESTAMP",
    "createTimestamp",
    "modifyTimestamp",
    "userCertificate",
    "saml.persistent.name.id.for.*",
    "ENABLED",
    "EMAIL_VERIFIED",
    "disabledReason",
    EMAIL_PENDING,
];

/// `read-only-attributes` of the `declarative-user-profile` provider, set by [`init`] at server start.
static READ_ONLY_CONFIGURED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// `admin-read-only-attributes` of the `declarative-user-profile` provider (`Config.Scope.getArray`), set by
/// [`init`] at server start.
static ADMIN_READ_ONLY_CONFIGURED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The testsuite's `CustomUserProfileProviderFactory.ID`.
pub const CUSTOM_PROVIDER_ID: &str = "custom-user-profile";

/// The default `UserProfileProvider` (`--spi-user-profile--provider`), set by [`init`] at server start.
static ACTIVE_PROVIDER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The id of the user profile provider `session.getProvider(UserProfileProvider.class)` answers: the configured
/// default, `declarative-user-profile` otherwise. Its components are the only ones it reads and writes
/// (`DeclarativeUserProfileProvider.getComponentModel` filters by its provider id).
pub fn active_provider_id() -> &'static str {
    ACTIVE_PROVIDER.get().map_or(PROVIDER_ID, String::as_str)
}

/// `DeclarativeUserProfileProviderFactory.init`: reads the provider options keyclaw honours.
pub fn init(config: &crate::config::Config) {
    if let Some(id) = config
        .value("spi-user-profile--provider")
        .or_else(|| config.value("spi-user-profile-provider"))
        .map(|v| v.trim().to_owned())
        .filter(|v| v == CUSTOM_PROVIDER_ID)
    {
        let _ = ACTIVE_PROVIDER.set(id);
    }
    let names = |option: &str| -> Vec<String> {
        config
            .value(&format!(
                "spi-user-profile--declarative-user-profile--{option}"
            ))
            .or_else(|| {
                config.value(&format!(
                    "spi-user-profile-declarative-user-profile-{option}"
                ))
            })
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let _ = ADMIN_READ_ONLY_CONFIGURED.set(names("admin-read-only-attributes"));
    let _ = READ_ONLY_CONFIGURED.set(names("read-only-attributes"));
}

fn configured_admin_read_only() -> &'static [String] {
    ADMIN_READ_ONLY_CONFIGURED.get().map_or(&[], Vec::as_slice)
}

fn configured_read_only() -> &'static [String] {
    READ_ONLY_CONFIGURED.get().map_or(&[], Vec::as_slice)
}

/// `getRegexPatternString`: `(?i:^quoted$)`, or a prefix match when the configured name ends with `*`
/// (ASCII case folding, as `(?i)` without `UNICODE_CASE`).
fn read_only_match(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => {
            name.len() >= prefix.len()
                && name.is_char_boundary(prefix.len())
                && name[..prefix.len()].eq_ignore_ascii_case(prefix)
        }
        None => pattern.eq_ignore_ascii_case(name),
    }
}

/// An insertion-ordered string-keyed map (Java's `HashMap` iteration order is not part of the contract): `insert` of
/// an existing key keeps its place.
#[derive(Debug, Clone)]
pub struct LinkedMap<V> {
    entries: Vec<(String, V)>,
}

impl<V> Default for LinkedMap<V> {
    fn default() -> Self {
        LinkedMap {
            entries: Vec::new(),
        }
    }
}

impl<V> LinkedMap<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Kept for call sites written against a sized map; the size does not matter here.
    pub fn sized_for(_len: usize) -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: String, value: V) {
        match self.entries.iter_mut().find(|(k, _)| *k == key) {
            Some(e) => e.1 = value,
            None => self.entries.push((key, value)),
        }
    }

    pub fn get(&self, key: &String) -> Option<&V> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &String) -> Option<&mut V> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &String) -> bool {
        self.get(key).is_some()
    }

    pub fn remove(&mut self, key: &String) -> Option<V> {
        let i = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(i).1)
    }

    pub fn into_vec(self) -> Vec<(String, V)> {
        self.entries
    }
}

/// Strings without duplicates, first occurrence kept.
pub fn distinct<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.iter().any(|o| o == i) {
            out.push(i.to_owned());
        }
    }
    out
}

/// `UserProfileUtil.isRootAttribute`.
pub fn is_root(name: &str) -> bool {
    matches!(name, USERNAME | EMAIL | FIRST_NAME | LAST_NAME | LOCALE)
}

// ---------------------------------------------------------------------------------------------------------------
// UPConfig
// ---------------------------------------------------------------------------------------------------------------

static STRINGS: Shape = Shape::List(&Shape::Str);

pub static UP_CONFIG: Class = Class {
    name: "UPConfig",
    properties: &[
        ("attributes", Shape::List(&Shape::Class(&UP_ATTRIBUTE))),
        ("groups", Shape::List(&Shape::Class(&UP_GROUP))),
        ("unmanagedAttributePolicy", Shape::Str),
    ],
};

static UP_ATTRIBUTE: Class = Class {
    name: "UPAttribute",
    properties: &[
        ("name", Shape::Str),
        ("displayName", Shape::Str),
        ("validations", Shape::Map(&Shape::Map(&Shape::Any))),
        ("annotations", Shape::Map(&Shape::Any)),
        ("required", Shape::Class(&UP_REQUIRED)),
        ("permissions", Shape::Class(&UP_PERMISSIONS)),
        ("selector", Shape::Class(&UP_SELECTOR)),
        ("group", Shape::Str),
        ("multivalued", Shape::Bool),
        ("defaultValue", Shape::Str),
    ],
};

static UP_REQUIRED: Class = Class {
    name: "UPAttributeRequired",
    properties: &[
        ("roles", STRINGS),
        ("scopes", STRINGS),
        ("always", Shape::Bool),
    ],
};

static UP_PERMISSIONS: Class = Class {
    name: "UPAttributePermissions",
    properties: &[("view", STRINGS), ("edit", STRINGS), ("empty", Shape::Bool)],
};

static UP_SELECTOR: Class = Class {
    name: "UPAttributeSelector",
    properties: &[("scopes", STRINGS)],
};

static UP_GROUP: Class = Class {
    name: "UPGroup",
    properties: &[
        ("name", Shape::Str),
        ("displayHeader", Shape::Str),
        ("displayDescription", Shape::Str),
        ("annotations", Shape::Map(&Shape::Any)),
    ],
};

/// `UnmanagedAttributePolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmanaged {
    Enabled,
    AdminView,
    AdminEdit,
}

impl Unmanaged {
    fn name(self) -> &'static str {
        match self {
            Unmanaged::Enabled => "ENABLED",
            Unmanaged::AdminView => "ADMIN_VIEW",
            Unmanaged::AdminEdit => "ADMIN_EDIT",
        }
    }
}

/// A `Set<String>`: the values without duplicates (scalars as Jackson's `StringCollectionDeserializer` coerces them;
/// a `null` element is not kept, [`has_null`] tells).
fn set(v: &Json) -> Option<Vec<String>> {
    match v {
        Json::Array(items) => {
            let texts: Vec<String> = items.iter().filter_map(text).collect();
            Some(distinct(texts.iter().map(String::as_str)))
        }
        _ => None,
    }
}

/// Whether a `Set<String>` value holds a `null` element.
fn has_null(v: &Json) -> bool {
    matches!(v, Json::Array(items) if items.contains(&Json::Null))
}

fn text(v: &Json) -> Option<String> {
    match v {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn members(v: &Json) -> Option<Vec<(String, Json)>> {
    v.members().map(<[_]>::to_vec)
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Required {
    pub roles: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
}

impl Required {
    fn is_always(&self) -> bool {
        self.roles.as_ref().is_none_or(Vec::is_empty)
            && self.scopes.as_ref().is_none_or(Vec::is_empty)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Permissions {
    pub view: Option<Vec<String>>,
    pub edit: Option<Vec<String>>,
}

impl Permissions {
    fn is_empty(&self) -> bool {
        self.view.as_ref().is_none_or(Vec::is_empty) && self.edit.as_ref().is_none_or(Vec::is_empty)
    }
}

/// A validator configuration: `Map<String, Object>` (`null` kept).
pub type ValidatorConfig = Option<Vec<(String, Json)>>;

#[derive(Debug, Clone, PartialEq)]
pub struct Attribute {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub validations: Option<Vec<(String, ValidatorConfig)>>,
    pub annotations: Option<Vec<(String, Json)>>,
    pub required: Option<Required>,
    pub permissions: Option<Permissions>,
    /// `selector.scopes` (`Some(None)`: a selector without scopes).
    pub selector: Option<Option<Vec<String>>>,
    pub group: Option<String>,
    pub multivalued: bool,
    pub default_value: Option<String>,
    /// The `Set<String>`s (`"permissions.view"`, `"required.scopes"`, ... as `UPConfigUtils` names them) that hold a
    /// `null` element.
    pub null_sets: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: Option<String>,
    pub display_header: Option<String>,
    pub display_description: Option<String>,
    pub annotations: Option<Vec<(String, Json)>>,
}

/// `UPConfig`.
#[derive(Debug, Clone)]
pub struct Config {
    pub attributes: Option<Vec<Attribute>>,
    pub groups: Option<Vec<Group>>,
    pub unmanaged: Option<Unmanaged>,
}

/// JSON values compared as Java's `equals` on Jackson's types: maps ignore order, numbers by value.
fn json_equal(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Number(x), Json::Number(y)) => {
            x == y
                || (x.parse::<f64>().ok() == y.parse::<f64>().ok()
                    && x.contains('.') == y.contains('.'))
        }
        (Json::Object(x), Json::Object(y)) => map_equal(x, y),
        (Json::Array(x), Json::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| json_equal(a, b))
        }
        _ => a == b,
    }
}

fn map_equal(x: &[(String, Json)], y: &[(String, Json)]) -> bool {
    x.len() == y.len()
        && x.iter()
            .all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && json_equal(v, v2)))
}

fn opt_map_equal(x: &Option<Vec<(String, Json)>>, y: &Option<Vec<(String, Json)>>) -> bool {
    match (x, y) {
        (None, None) => true,
        (Some(a), Some(b)) => map_equal(a, b),
        _ => false,
    }
}

fn validations_equal(
    x: &Option<Vec<(String, ValidatorConfig)>>,
    y: &Option<Vec<(String, ValidatorConfig)>>,
) -> bool {
    match (x, y) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.iter().any(|(k2, v2)| k == k2 && opt_map_equal(v, v2)))
        }
        _ => false,
    }
}

impl PartialEq for Config {
    /// `UPConfig.equals`.
    fn eq(&self, other: &Self) -> bool {
        let attrs_equal = match (&self.attributes, &other.attributes) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.len() == b.len()
                    && a.iter().zip(b).all(|(x, y)| {
                        x.name == y.name
                            && x.display_name == y.display_name
                            && x.group == y.group
                            && validations_equal(&x.validations, &y.validations)
                            && opt_map_equal(&x.annotations, &y.annotations)
                            && x.required == y.required
                            && x.permissions == y.permissions
                            && x.selector == y.selector
                            && x.multivalued == y.multivalued
                            && x.default_value == y.default_value
                    })
            }
            _ => false,
        };
        let groups = |c: &Config| c.groups.clone().unwrap_or_default();
        let (g1, g2) = (groups(self), groups(other));
        attrs_equal
            && g1.len() == g2.len()
            && g1.iter().zip(&g2).all(|(x, y)| {
                x.name == y.name
                    && x.display_header == y.display_header
                    && x.display_description == y.display_description
                    && opt_map_equal(&x.annotations, &y.annotations)
            })
            && self.unmanaged == other.unmanaged
    }
}

/// Why a `PUT users/profile` body is refused before validation.
#[derive(Debug)]
pub enum ConfigError {
    Bind(json::BindError, &'static str),
}

impl Config {
    /// The bound `UPConfig` (`JsonSerialization.readValue`); `Err` with the binding failure.
    pub fn bind(body: &[u8]) -> Result<Config, ConfigError> {
        if let Some(config) = std::str::from_utf8(body).ok().and_then(Config::read) {
            return Ok(config);
        }
        let root = json::bind(body, &UP_CONFIG).map_err(|(e, c)| ConfigError::Bind(e, c))?;
        Config::from_json(&root).ok_or(ConfigError::Bind(json::BindError::Mapping, "UPConfig"))
    }

    /// A stored or default configuration text.
    pub fn parse(text: &str) -> Option<Config> {
        Config::read(text).or_else(|| Config::from_json(&json::parse(text)?))
    }

    /// `UPConfigUtils.parseConfig` of a text Jackson binds (`up_config`): its coercions, the content after the root
    /// value not read, lone surrogates kept.
    fn read(text: &str) -> Option<Config> {
        let normalized = crate::admin::components::up_config::normalized(text)?;
        Config::from_json(&json::parse(&normalized)?)
    }

    pub fn default_config() -> Config {
        Config::parse(DEFAULT_CONFIG).expect("default user profile")
    }

    fn from_json(root: &Json) -> Option<Config> {
        let mut config = Config {
            attributes: None,
            groups: None,
            unmanaged: None,
        };
        for (k, v) in root.members()? {
            match k.as_str() {
                "attributes" => {
                    config.attributes = match v {
                        Json::Array(items) => Some(
                            items
                                .iter()
                                .map(Attribute::from_json)
                                .collect::<Option<Vec<_>>>()?,
                        ),
                        _ => None,
                    }
                }
                "groups" => {
                    config.groups = match v {
                        Json::Array(items) => Some(
                            items
                                .iter()
                                .map(|g| {
                                    let mut group = Group {
                                        name: None,
                                        display_header: None,
                                        display_description: None,
                                        annotations: None,
                                    };
                                    match g {
                                        Json::Null => return Some(group),
                                        // `UPGroup(String name)`.
                                        Json::String(name) => {
                                            group.name = Some(name.clone());
                                            return Some(group);
                                        }
                                        _ => {}
                                    }
                                    for (k, v) in g.members()? {
                                        match k.as_str() {
                                            "name" => group.name = text(v),
                                            "displayHeader" => group.display_header = text(v),
                                            "displayDescription" => {
                                                group.display_description = text(v)
                                            }
                                            "annotations" => group.annotations = members(v),
                                            _ => {}
                                        }
                                    }
                                    Some(group)
                                })
                                .collect::<Option<Vec<_>>>()?,
                        ),
                        _ => None,
                    }
                }
                // `EnumDeserializer`: the name, trimmed, or the declaration index (a number or a string of digits).
                "unmanagedAttributePolicy" => {
                    let policy = |s: &str| match s {
                        "ENABLED" | "0" => Some(Unmanaged::Enabled),
                        "ADMIN_VIEW" | "1" => Some(Unmanaged::AdminView),
                        "ADMIN_EDIT" | "2" => Some(Unmanaged::AdminEdit),
                        _ => None,
                    };
                    config.unmanaged = match v {
                        Json::Null => None,
                        Json::String(s) if s.is_empty() => None,
                        Json::String(s) => Some(policy(s.trim_matches(|c: char| c <= ' '))?),
                        Json::Number(n) => Some(policy(n)?),
                        _ => return None,
                    }
                }
                _ => {}
            }
        }
        Some(config)
    }

    /// The configuration as `JsonSerialization` writes it. `cloned`: as `getConfiguration()` returns it (a `clone()`,
    /// whose `annotations` are re-hashed into `HashMap`s) in a response (a lone surrogate escaped); otherwise as bound
    /// from the request, the text `writeValueAsString` gives and Keycloak stores (a lone surrogate encoded as `?`).
    pub fn to_json(&self, cloned: bool) -> String {
        if !cloned && self.has_lone_surrogates() {
            return self.encoded().to_json(false);
        }
        let mut out = String::from("{");
        let mut first = true;
        let mut field = |out: &mut String, name: &str, value: String| {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&json_string(name));
            out.push(':');
            out.push_str(&value);
        };
        if let Some(attributes) = &self.attributes {
            let items: Vec<String> = attributes.iter().map(|a| a.to_json(cloned)).collect();
            field(&mut out, "attributes", format!("[{}]", items.join(",")));
        }
        let groups: Vec<String> = self
            .groups
            .iter()
            .flatten()
            .map(|g| g.to_json(cloned))
            .collect();
        field(&mut out, "groups", format!("[{}]", groups.join(",")));
        if let Some(policy) = self.unmanaged {
            field(
                &mut out,
                "unmanagedAttributePolicy",
                json_string(policy.name()),
            );
        }
        out.push('}');
        out
    }

    /// Whether a text of the configuration holds a lone surrogate.
    fn has_lone_surrogates(&self) -> bool {
        let mut found = false;
        self.clone().map_texts(&mut |s| {
            found |= s.chars().any(|c| lone_surrogate(c).is_some());
        });
        found
    }

    /// The configuration with each text as `String.getBytes(UTF_8)` encodes it: a lone surrogate becomes `?`.
    fn encoded(&self) -> Config {
        let mut c = self.clone();
        c.map_texts(&mut |s| *s = java_encoded(s));
        c
    }

    /// Applies `f` to every text of the configuration (names, keys, values).
    fn map_texts(&mut self, f: &mut impl FnMut(&mut String)) {
        fn json(v: &mut Json, f: &mut impl FnMut(&mut String)) {
            match v {
                Json::String(s) => f(s),
                Json::Array(items) => items.iter_mut().for_each(|i| json(i, f)),
                Json::Object(m) => members(m, f),
                _ => {}
            }
        }
        fn members(m: &mut [(String, Json)], f: &mut impl FnMut(&mut String)) {
            for (k, v) in m {
                f(k);
                json(v, f);
            }
        }
        for a in self.attributes.iter_mut().flatten() {
            a.name.iter_mut().for_each(&mut *f);
            a.display_name.iter_mut().for_each(&mut *f);
            a.group.iter_mut().for_each(&mut *f);
            a.default_value.iter_mut().for_each(&mut *f);
            for (id, config) in a.validations.iter_mut().flatten() {
                f(id);
                if let Some(c) = config {
                    members(c, f);
                }
            }
            if let Some(m) = &mut a.annotations {
                members(m, f);
            }
            if let Some(r) = &mut a.required {
                r.roles.iter_mut().flatten().for_each(&mut *f);
                r.scopes.iter_mut().flatten().for_each(&mut *f);
            }
            if let Some(p) = &mut a.permissions {
                p.view.iter_mut().flatten().for_each(&mut *f);
                p.edit.iter_mut().flatten().for_each(&mut *f);
            }
            if let Some(Some(scopes)) = &mut a.selector {
                scopes.iter_mut().for_each(&mut *f);
            }
        }
        for g in self.groups.iter_mut().flatten() {
            g.name.iter_mut().for_each(&mut *f);
            g.display_header.iter_mut().for_each(&mut *f);
            g.display_description.iter_mut().for_each(&mut *f);
            if let Some(m) = &mut g.annotations {
                members(m, f);
            }
        }
    }

    pub fn attribute(&self, name: &str) -> Option<&Attribute> {
        self.attributes
            .iter()
            .flatten()
            .find(|a| a.name.as_deref() == Some(name))
    }

    /// The configuration a realm uses: its stored component's, or the default.
    pub fn of(realm: &Realm) -> Config {
        realm
            .user_profile_config
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .and_then(Config::parse)
            .unwrap_or_else(Config::default_for_provider)
    }

    /// The configuration of a provider with no stored one: the default, which the testsuite's
    /// `CustomUserProfileProvider` constructor first clears of `required` on first name, last name and email.
    fn default_for_provider() -> Config {
        let mut config = Config::default_config();
        if active_provider_id() == CUSTOM_PROVIDER_ID {
            for a in config.attributes.iter_mut().flatten() {
                if matches!(a.name.as_deref(), Some("firstName" | "lastName" | "email")) {
                    a.required = None;
                }
            }
        }
        config
    }

    /// `UPConfigUtils.validate`: the error messages in Keycloak's order, as Keycloak's error response encodes them (a
    /// lone surrogate as `?`).
    pub fn validate(&self, realm: &Realm) -> Vec<String> {
        self.validation_errors(realm)
            .iter()
            .map(|m| java_encoded(m))
            .collect()
    }

    /// [`Config::validate`] with lone surrogates kept.
    pub fn validation_errors(&self, realm: &Realm) -> Vec<String> {
        let mut errors = Vec::new();
        let groups: Vec<Option<String>> = self
            .groups
            .iter()
            .flatten()
            .map(|g| g.name.clone())
            .collect();
        if let Some(attributes) = &self.attributes {
            let mut seen: Vec<String> = Vec::new();
            for a in attributes {
                let name = a.name.clone().unwrap_or_default();
                let shown = a.name.clone().unwrap_or_else(|| "null".into());
                if name.trim().is_empty() {
                    errors.push("Attribute configuration without 'name' is not allowed".to_owned());
                } else if seen.contains(&name) {
                    errors.push(format!(
                        "Attribute configuration already exists with 'name':'{name}'"
                    ));
                } else {
                    seen.push(name.clone());
                    if !valid_attribute_name(&name) {
                        errors.push(format!(
                            "Invalid attribute name (only letters, numbers and '.' '_' '-' special characters allowed): {name}'"
                        ));
                    }
                }
                if let Some(validations) = &a.validations {
                    for (id, config) in validations {
                        if id.trim().is_empty() {
                            errors.push(format!(
                                "Validation without validator id is defined for attribute '{shown}'"
                            ));
                        } else if !validator_exists(id) {
                            errors.push(format!(
                                "Validator '{id}' defined for attribute '{shown}' doesn't exist"
                            ));
                        } else if let Some(problem) = config_problems(id, config) {
                            errors.push(format!(
                                "Validator '{id}' defined for attribute '{shown}' has incorrect configuration: {problem}"
                            ));
                        }
                    }
                    // `validateDefaultValue`.
                    if let Some(default) = &a.default_value {
                        if is_root(&name) {
                            errors.push(format!(
                                "Default value not supported for attribute '{shown}'"
                            ));
                        } else {
                            for (id, config) in validations {
                                if default_value_invalid(realm, &shown, default, id, config) {
                                    errors.push(format!(
                                        "Default value for attribute '{shown}' is invalid"
                                    ));
                                }
                            }
                        }
                    }
                }
                // A `null` role is the first a `HashSet` iterates.
                let roles = |set: &Option<Vec<String>>, field: &str, errors: &mut Vec<String>| {
                    if a.null_sets.contains(&field) {
                        errors.push(format!(
                            "'{field}' configuration for attribute '{shown}' contains unsupported role 'null'"
                        ));
                    }
                    for r in set.iter().flatten() {
                        if r != "admin" && r != "user" {
                            errors.push(format!(
                                "'{field}' configuration for attribute '{shown}' contains unsupported role '{r}'"
                            ));
                        }
                    }
                };
                let scopes = |set: &Option<Vec<String>>, field: &str, errors: &mut Vec<String>| {
                    if a.null_sets.contains(&field) {
                        errors.push(format!(
                            "'{field}' configuration for attribute '{shown}' contains unsupported scope 'null'"
                        ));
                    }
                    for s in set.iter().flatten() {
                        if realm.client_scope_by_name(s).is_none() {
                            errors.push(format!(
                                "'{field}' configuration for attribute '{shown}' contains unsupported scope '{s}'"
                            ));
                        }
                    }
                };
                if let Some(p) = &a.permissions {
                    roles(&p.view, "permissions.view", &mut errors);
                    roles(&p.edit, "permissions.edit", &mut errors);
                }
                if let Some(r) = &a.required {
                    roles(&r.roles, "required.roles", &mut errors);
                    scopes(&r.scopes, "required.scopes", &mut errors);
                }
                if let Some(s) = &a.selector {
                    scopes(s, "selector.scopes", &mut errors);
                }
                if let Some(g) = &a.group
                    && !groups.contains(&Some(g.clone()))
                {
                    errors.push(format!(
                        "Attribute '{shown}' references unknown group '{g}'"
                    ));
                }
                if let Some(annotations) = &a.annotations {
                    for (k, v) in annotations {
                        if k == "inputOptions" && !matches!(v, Json::Array(_)) {
                            errors.push(format!(
                                "Annotation 'inputOptions' configured for attribute '{shown}' must be an array of values!'"
                            ));
                        }
                        if k == "inputOptionLabels" && !matches!(v, Json::Object(_)) {
                            errors.push(format!(
                                "Annotation 'inputOptionLabels' configured for attribute '{shown}' must be an object!'"
                            ));
                        }
                    }
                }
            }
            for root in [USERNAME, EMAIL] {
                if !attributes.iter().any(|a| a.name.as_deref() == Some(root)) {
                    errors.push(format!("The attribute '{root}' can not be removed"));
                }
            }
        }
        let unnamed = self
            .groups
            .iter()
            .flatten()
            .filter(|g| g.name.is_none())
            .count();
        if unnamed > 0 {
            errors.push(format!(
                "Name is mandatory for groups, found {unnamed} group(s) without name."
            ));
        }
        errors
    }
}

/// `Validators.validator(session, id).validate(defaultValue, attributeName, ValidatorConfig.configFromMap(config))`
/// is not valid: the validator over the one value, with its configured map only (no `ignore.empty.value`). An id
/// that names no validator has its own configuration error already; Keycloak's lookup answers `null` there and the
/// call throws, so it is not run.
fn default_value_invalid(
    realm: &Realm,
    name: &str,
    default: &str,
    id: &str,
    config: &ValidatorConfig,
) -> bool {
    if id.trim().is_empty() || !validator_exists(id) {
        return false;
    }
    let probe = Profile::from_metadata(
        realm,
        Context::UserApi,
        Config::default_config(),
        Vec::new(),
        None,
        Vec::new(),
    );
    let validator = Validator {
        id: id.to_owned(),
        config: config.clone().unwrap_or_default(),
    };
    let lookup = Lookup {
        by_username: HashMap::new(),
        by_email: HashMap::new(),
        user_storage_failure: None,
        thrown: Default::default(),
        organization: None,
    };
    let metadata = Metadata::base(name, 0, Vec::new());
    !probe
        .run(&validator, name, &[default.to_owned()], &metadata, &lookup)
        .is_empty()
}

/// `ATTRIBUTE_NAME_PATTERN`: `[a-zA-Z0-9\._\-]+`.
fn valid_attribute_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The validator ids Keycloak 26.5.3 registers (`Validators.validator(session, id) != null`).
const VALIDATORS: &[&str] = &[
    "length",
    "email",
    "pattern",
    "options",
    "multivalued",
    "integer",
    "double",
    "uri",
    "local-date",
    "iso-date",
    "not-empty",
    "not-blank",
    "person-name-prohibited-characters",
    "username-prohibited-characters",
    "up-username-not-idn-homograph",
    "up-username-has-value",
    "up-duplicate-username",
    "up-username-mutation",
    "up-duplicate-email",
    "up-email-exists-as-username",
    "up-blank-attribute-value",
    "up-attribute-required-by-metadata-value",
    "up-immutable-attribute",
    "up-readonly-attribute-unchanged",
    "up-brokering-federated-username-has-value",
    "up-registration-email-as-username-username-value",
    "up-registration-email-as-username-email-value",
    "up-registration-username-exists",
    "up-organization-member",
];

/// `Validators.validator(session, id) != null`: the built-in ids, and the ones a deployed JAR registers.
fn validator_exists(id: &str) -> bool {
    // `dummyOptions` is the testsuite providers' `DummyOptionsValidator`, which validates nothing and takes no
    // configuration.
    VALIDATORS.contains(&id)
        || (id == "dummyOptions"
            && crate::providers::enabled(crate::providers::Known::TestsuiteProviders))
}

/// A validator configuration value as `ValidatorConfig` reads it: what its `getInt`, `getLong`, `getDouble` and
/// `getBoolean` see. `List` and `Other` carry the value's `String.valueOf`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CfgVal {
    Null,
    Bool(bool),
    /// A `Number` as written (an `Integer`, or what Jackson bound from a JSON number).
    Number(String),
    Str(String),
    List(String),
    Other(String),
}

impl CfgVal {
    /// A value Jackson bound from JSON.
    fn from_json(v: &Json) -> CfgVal {
        match v {
            Json::Null => CfgVal::Null,
            Json::Bool(b) => CfgVal::Bool(*b),
            Json::Number(n) => CfgVal::Number(n.clone()),
            Json::String(s) => CfgVal::Str(s.clone()),
            Json::Array(_) => CfgVal::List(java_object_string(v)),
            Json::Object(_) => CfgVal::Other(java_object_string(v)),
        }
    }

    /// `ValidatorConfig.getInt`: a Number (`intValue()`), or a String through `Integer.valueOf`.
    fn int(&self) -> Option<i64> {
        match self {
            CfgVal::Number(n) => n
                .parse::<i32>()
                .ok()
                .map(i64::from)
                .or_else(|| n.parse::<f64>().ok().map(|d| d as i32 as i64)),
            // `Integer.valueOf`: Unicode decimal digits, as `Long.valueOf`, within int range.
            CfgVal::Str(s) => java_parse_long(s).filter(|n| i32::try_from(*n).is_ok()),
            _ => None,
        }
    }

    /// `ValidatorConfig.getBoolean`: a Boolean, or a String through `Boolean.parseBoolean`.
    fn boolean(&self) -> Option<bool> {
        match self {
            CfgVal::Bool(b) => Some(*b),
            CfgVal::Str(s) => Some(s.eq_ignore_ascii_case("true")),
            _ => None,
        }
    }

    /// `ValidatorConfig.getLong`: a Number as `longValue()`, a String through `Long.valueOf`.
    fn long(&self) -> Option<i64> {
        match self {
            CfgVal::Number(n) => n
                .parse::<i128>()
                .map(|i| i as i64)
                .ok()
                .or_else(|| n.parse::<f64>().ok().map(|d| d as i64)),
            CfgVal::Str(s) => java_parse_long(s),
            _ => None,
        }
    }

    /// `ValidatorConfig.getDouble`: a Number as `doubleValue()`, a String through `Double.parseDouble`.
    fn double(&self) -> Option<f64> {
        match self {
            CfgVal::Number(n) => n.parse::<f64>().ok(),
            CfgVal::Str(s) => java_parse_double(s),
            _ => None,
        }
    }

    /// `String.valueOf(object)`.
    pub(crate) fn java_string(&self) -> String {
        match self {
            CfgVal::Null => "null".into(),
            CfgVal::Bool(b) => b.to_string(),
            CfgVal::Number(s) | CfgVal::Str(s) | CfgVal::List(s) | CfgVal::Other(s) => s.clone(),
        }
    }
}

/// A `ValidationError` message parameter of a configuration error.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Param {
    /// The configuration value under this key.
    Config(&'static str),
    Text(String),
}

/// A `ValidationError` of `Validator.validateConfig` (the validator id is the caller's).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ValidatorConfigError {
    pub hint: &'static str,
    pub message: &'static str,
    pub params: Vec<Param>,
}

const MISSING: &str = "error-validator-config-missing-value";
const INVALID: &str = "error-validator-config-invalid-value";
const INVALID_NUMBER: &str = "error-validator-config-invalid-number-value";
const INVALID_BOOLEAN: &str = "error-validator-config-invalid-boolean-value";

/// `Validator.validateConfig` of the built-in validator `id` over the configuration `get` reads (an absent or empty
/// configuration reads nothing), `Ok` for an id without checks. Errors are in the order of a `LinkedHashSet`; where
/// Keycloak collects them in a `HashSet` (`multivalued`) the order is not contract and `min` goes first.
pub(crate) fn validate_config(
    id: &str,
    get: &dyn Fn(&str) -> Option<CfgVal>,
) -> Vec<ValidatorConfigError> {
    let mut errors: Vec<ValidatorConfigError> = Vec::new();
    let mut error = |hint: &'static str, message: &'static str, params: Vec<Param>| {
        let e = ValidatorConfigError {
            hint,
            message,
            params,
        };
        if !errors.contains(&e) {
            errors.push(e);
        }
    };
    match id {
        "length" => {
            let (min, max) = (get("min"), get("max"));
            let trim_bad = get("trim-disabled").filter(|v| v.boolean().is_none());
            if trim_bad.is_some() {
                error(
                    "trim-disabled",
                    INVALID_BOOLEAN,
                    vec![Param::Config("trim-disabled")],
                );
            }
            if min.is_none() && max.is_none() {
                error("min", MISSING, vec![]);
                error("max", MISSING, vec![]);
            } else {
                let mut bad = false;
                for (key, v) in [("min", &min), ("max", &max)] {
                    if v.as_ref().is_some_and(|v| v.int().is_none()) {
                        error(key, INVALID_NUMBER, vec![Param::Config(key)]);
                        bad = true;
                    }
                }
                if !bad
                    && trim_bad.is_none()
                    && let (Some(lo), Some(hi)) = (
                        min.as_ref().and_then(CfgVal::int),
                        max.as_ref().and_then(CfgVal::int),
                    )
                    && lo > hi
                {
                    error("max", INVALID, vec![]);
                }
            }
        }
        // `EmailValidator.validateConfig`: `max-local-length`, when present, a positive `getInt`.
        "email" => {
            if get("max-local-length").is_some_and(|v| v.int().is_none_or(|n| n <= 0)) {
                error(
                    "max-local-length",
                    INVALID_NUMBER,
                    vec![Param::Config("max-local-length")],
                );
            }
        }
        "options" => match get("options") {
            Some(CfgVal::List(_)) => {}
            Some(_) => error(
                "options",
                INVALID,
                vec![Param::Text("must be list of values".into())],
            ),
            None => error("options", MISSING, vec![]),
        },
        // `MultiValueValidator.validateConfig`.
        "multivalued" => {
            let (min, max) = (get("min"), get("max"));
            let (lo, hi) = (
                min.as_ref().and_then(CfgVal::long),
                max.as_ref().and_then(CfgVal::long),
            );
            if lo.is_none() && min.is_some() {
                error("min", INVALID_NUMBER, vec![]);
            }
            match hi {
                None => error(
                    "max",
                    if max.is_some() {
                        INVALID_NUMBER
                    } else {
                        MISSING
                    },
                    vec![],
                ),
                Some(hi) if lo.is_some_and(|lo| lo > hi) => error("max", INVALID, vec![]),
                Some(_) => {}
            }
        }
        // `AbstractNumberValidator.validateConfig`: `min` / `max` through `getLong` / `getDouble`, then `max > min`.
        "integer" | "double" => {
            let (min, max) = (get("min"), get("max"));
            let parse = |v: &CfgVal| -> Option<f64> {
                if id == "integer" {
                    v.long().map(|l| l as f64)
                } else {
                    v.double()
                }
            };
            let mut bad = false;
            for (key, v) in [("min", &min), ("max", &max)] {
                if v.as_ref().is_some_and(|v| parse(v).is_none()) {
                    error(key, INVALID_NUMBER, vec![Param::Config(key)]);
                    bad = true;
                }
            }
            if !bad && let (Some(lo), Some(hi)) = (&min, &max) {
                let greater = if id == "integer" {
                    hi.long() > lo.long()
                } else {
                    parse(hi).zip(parse(lo)).is_some_and(|(h, l)| h > l)
                };
                if !greater {
                    error("max", INVALID, vec![]);
                }
            }
        }
        "pattern" => match get("pattern") {
            None => error("pattern", MISSING, vec![]),
            Some(CfgVal::Str(p)) => {
                // `Pattern.compile`'s `PatternSyntaxException.getMessage()` (`java::pattern::check`).
                if let Err(e) = crate::java::pattern::check(&p) {
                    let message = e.message(&p);
                    error(
                        "pattern",
                        INVALID,
                        vec![Param::Config("pattern"), Param::Text(message)],
                    );
                }
            }
            Some(_) => error("pattern", INVALID, vec![Param::Config("pattern")]),
        },
        _ => {}
    }
    errors
}

/// `Validator.validateConfig` for a user profile configuration; `None` when valid, otherwise each
/// `ValidationError.toString()` followed by `", "`, as `UPConfigUtils` concatenates them.
fn config_problems(id: &str, config: &ValidatorConfig) -> Option<String> {
    let entries: &[(String, Json)] = config.as_deref().unwrap_or(&[]);
    let get = |k: &str| {
        entries
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| CfgVal::from_json(v))
    };
    let errors = validate_config(id, &get);
    (!errors.is_empty()).then(|| {
        errors
            .iter()
            .map(|e| {
                let params: Vec<String> = e
                    .params
                    .iter()
                    .map(|p| match p {
                        Param::Config(key) => get(key).map_or_else(|| "null".into(), |v| v.java_string()),
                        Param::Text(t) => t.clone(),
                    })
                    .collect();
                format!(
                    "ValidationError{{validatorId='{id}', inputHint='{}', message='{}', messageParameters=[{}]}}, ",
                    e.hint,
                    e.message,
                    params.join(", ")
                )
            })
            .collect()
    })
}

/// `Long.valueOf(String)`: an optional sign and Unicode decimal digits, nothing else (no trimming).
pub(crate) fn java_parse_long(s: &str) -> Option<i64> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let (negative, digits) = match units.first() {
        Some(c) if *c == u16::from(b'-') => (true, &units[1..]),
        Some(c) if *c == u16::from(b'+') => (false, &units[1..]),
        _ => (false, &units[..]),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    for c in digits {
        value = value * 10 + i128::from(java_digit(*c)?);
        if value > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    i64::try_from(if negative { -value } else { value }).ok()
}

/// `ValidatorConfig.getLong`: a JSON number as `Number.longValue()`, a string through `Long.valueOf`.
fn java_config_long(v: &Json) -> Option<i64> {
    match v {
        Json::Number(n) => n
            .parse::<i128>()
            .map(|i| i as i64)
            .ok()
            .or_else(|| n.parse::<f64>().ok().map(|d| d as i64)),
        Json::String(s) => java_parse_long(s),
        _ => None,
    }
}

/// `String.valueOf(object)` for a value Jackson bound from JSON (strings bare, numbers and booleans as written).
fn java_object_string(v: &Json) -> String {
    match v {
        Json::Null => "null".into(),
        Json::String(s) => s.clone(),
        other => {
            let mut out = String::new();
            other.write(&mut out);
            out
        }
    }
}

/// The first stand-in character for a lone surrogate (`U+D800`..`U+DFFF`, which a Java `String` holds and a Rust
/// `str` cannot): `U+10F800`..`U+10FFFF`, the last 2048 code points of plane 16 (private use). A configuration text
/// that holds those characters themselves is one keyclaw does not read (`up_config`).
const LONE_SURROGATES: u32 = 0x10F800;

/// The stand-in character of the lone surrogate `unit`.
pub fn lone_surrogate_char(unit: u16) -> char {
    char::from_u32(LONE_SURROGATES + u32::from(unit) - 0xD800).unwrap_or('\u{FFFD}')
}

/// The lone surrogate `c` stands in for.
pub fn lone_surrogate(c: char) -> Option<u16> {
    let c = u32::from(c);
    (c >= LONE_SURROGATES).then(|| (c - LONE_SURROGATES + 0xD800) as u16)
}

/// `s` as `String.getBytes(UTF_8)` encodes it: a lone surrogate becomes `?`.
pub fn java_encoded(s: &str) -> String {
    s.chars()
        .map(|c| if lone_surrogate(c).is_some() { '?' } else { c })
        .collect()
}

/// A JSON string as Jackson writes it; a lone surrogate as an escape (`\uD800`).
pub fn json_string(s: &str) -> String {
    if !s.chars().any(|c| lone_surrogate(c).is_some()) {
        return crate::json::json_string(s);
    }
    let mut out = String::from("\"");
    for piece in s.split_inclusive(|c| lone_surrogate(c).is_some()) {
        let mut chars = piece.chars();
        let last = chars.next_back();
        let unit = last.and_then(lone_surrogate);
        let plain = if unit.is_some() {
            chars.as_str()
        } else {
            piece
        };
        let quoted = crate::json::json_string(plain);
        out.push_str(&quoted[1..quoted.len() - 1]);
        if let Some(unit) = unit {
            out.push_str(&format!("\\u{unit:04X}"));
        }
    }
    out.push('"');
    out
}

/// A JSON value as Jackson writes it; a lone surrogate in a string as an escape (`\uD800`).
pub fn json_text(v: &Json) -> String {
    let mut out = String::new();
    write_json(&mut out, v);
    out
}

/// [`Json::write`] with strings as [`json_string`] writes them.
fn write_json(out: &mut String, v: &Json) {
    match v {
        Json::String(s) => out.push_str(&json_string(s)),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(out, item);
            }
            out.push(']');
        }
        Json::Object(m) => write_members(out, m),
        other => other.write(out),
    }
}

fn write_members(out: &mut String, members: &[(String, Json)]) {
    out.push('{');
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_string(k));
        out.push(':');
        write_json(out, v);
    }
    out.push('}');
}

/// A copy of `members` (`new HashMap<>(map)` in Keycloak; key order is not part of the contract).
fn rehashed(members: &[(String, Json)]) -> Vec<(String, Json)> {
    let mut map = LinkedMap::sized_for(members.len());
    for (k, v) in members {
        map.insert(k.clone(), v.clone());
    }
    map.into_vec()
}

fn string_array(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|s| json_string(s)).collect();
    format!("[{}]", items.join(","))
}

impl Attribute {
    fn from_json(v: &Json) -> Option<Attribute> {
        let mut a = Attribute {
            name: None,
            display_name: None,
            validations: None,
            annotations: None,
            required: None,
            permissions: None,
            selector: None,
            group: None,
            multivalued: false,
            default_value: None,
            null_sets: Vec::new(),
        };
        match v {
            Json::Null => return Some(a),
            // `UPAttribute(String name)`: the name trimmed, as `setName` trims it.
            Json::String(name) => {
                a.name = Some(name.trim_matches(|c: char| c <= ' ').to_owned());
                return Some(a);
            }
            _ => {}
        }
        for (k, v) in v.members()? {
            match k.as_str() {
                // `UPAttribute.setName`: `name.trim()`.
                "name" => a.name = text(v).map(|n| n.trim_matches(|c: char| c <= ' ').to_owned()),
                "displayName" => a.display_name = text(v),
                // Null entries of a validator's configuration are not kept (the oracle stores and checks `{}` for
                // `{"min": null}`).
                "validations" => {
                    a.validations = v.members().map(|m| {
                        m.iter()
                            .map(|(id, c)| {
                                let config = members(c).map(|entries| {
                                    entries
                                        .into_iter()
                                        .filter(|(_, v)| !matches!(v, Json::Null))
                                        .collect()
                                });
                                (id.clone(), config)
                            })
                            .collect()
                    })
                }
                "annotations" => a.annotations = members(v),
                "required" => {
                    a.required = v.members().map(|m| {
                        let mut r = Required::default();
                        for (k, v) in m {
                            match k.as_str() {
                                "roles" => {
                                    r.roles = set(v);
                                    a.null_sets.retain(|f| *f != "required.roles");
                                    if has_null(v) {
                                        a.null_sets.push("required.roles");
                                    }
                                }
                                "scopes" => {
                                    r.scopes = set(v);
                                    a.null_sets.retain(|f| *f != "required.scopes");
                                    if has_null(v) {
                                        a.null_sets.push("required.scopes");
                                    }
                                }
                                _ => {}
                            }
                        }
                        r
                    })
                }
                "permissions" => {
                    a.permissions = v.members().map(|m| {
                        let mut p = Permissions {
                            view: Some(Vec::new()),
                            edit: Some(Vec::new()),
                        };
                        for (k, v) in m {
                            let field = match k.as_str() {
                                "view" => {
                                    p.view = set(v);
                                    "permissions.view"
                                }
                                "edit" => {
                                    p.edit = set(v);
                                    "permissions.edit"
                                }
                                _ => continue,
                            };
                            a.null_sets.retain(|f| *f != field);
                            if has_null(v) {
                                a.null_sets.push(field);
                            }
                        }
                        p
                    })
                }
                "selector" => {
                    a.null_sets.retain(|f| *f != "selector.scopes");
                    a.selector = v.members().map(|m| {
                        let scopes = m.iter().rev().find(|(k, _)| k == "scopes").map(|(_, v)| v);
                        if scopes.is_some_and(has_null) {
                            a.null_sets.push("selector.scopes");
                        }
                        scopes.and_then(set)
                    })
                }
                "group" => a.group = text(v),
                "multivalued" => {
                    a.multivalued = match v {
                        Json::Bool(b) => *b,
                        Json::Number(n) => n != "0",
                        Json::String(s) => s.trim().eq_ignore_ascii_case("true"),
                        _ => false,
                    }
                }
                "defaultValue" => a.default_value = text(v),
                _ => {}
            }
        }
        Some(a)
    }

    fn to_json(&self, cloned: bool) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut put =
            |name: &str, value: String| parts.push(format!("{}:{}", json_string(name), value));
        if let Some(n) = &self.name {
            put("name", json_string(n));
        }
        if let Some(d) = &self.display_name {
            put("displayName", json_string(d));
        }
        if let Some(v) = &self.validations {
            let mut out = String::from("{");
            for (i, (id, config)) in v.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(id));
                out.push(':');
                match config {
                    Some(c) => write_members(&mut out, c),
                    None => out.push_str("null"),
                }
            }
            out.push('}');
            put("validations", out);
        }
        if let Some(a) = &self.annotations {
            let mut out = String::new();
            write_members(&mut out, &if cloned { rehashed(a) } else { a.clone() });
            put("annotations", out);
        }
        if let Some(r) = &self.required {
            let mut fields = Vec::new();
            if let Some(roles) = &r.roles {
                fields.push(format!("\"roles\":{}", string_array(roles)));
            }
            if let Some(scopes) = &r.scopes {
                fields.push(format!("\"scopes\":{}", string_array(scopes)));
            }
            put("required", format!("{{{}}}", fields.join(",")));
        }
        if let Some(p) = &self.permissions {
            let mut fields = Vec::new();
            if let Some(view) = &p.view {
                fields.push(format!("\"view\":{}", string_array(view)));
            }
            if let Some(edit) = &p.edit {
                fields.push(format!("\"edit\":{}", string_array(edit)));
            }
            put("permissions", format!("{{{}}}", fields.join(",")));
        }
        if let Some(s) = &self.selector {
            put(
                "selector",
                match s {
                    Some(scopes) => format!("{{\"scopes\":{}}}", string_array(scopes)),
                    None => "{}".into(),
                },
            );
        }
        if let Some(g) = &self.group {
            put("group", json_string(g));
        }
        put("multivalued", self.multivalued.to_string());
        if let Some(d) = &self.default_value {
            put("defaultValue", json_string(d));
        }
        format!("{{{}}}", parts.join(","))
    }
}

impl Group {
    fn to_json(&self, cloned: bool) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(n) = &self.name {
            parts.push(format!("\"name\":{}", json_string(n)));
        }
        if let Some(h) = &self.display_header {
            parts.push(format!("\"displayHeader\":{}", json_string(h)));
        }
        if let Some(d) = &self.display_description {
            parts.push(format!("\"displayDescription\":{}", json_string(d)));
        }
        if let Some(a) = &self.annotations {
            let mut out = String::new();
            write_members(&mut out, &if cloned { rehashed(a) } else { a.clone() });
            parts.push(format!("\"annotations\":{out}"));
        }
        format!("{{{}}}", parts.join(","))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Metadata (`UserProfileMetadata` for `USER_API`, decorated by the realm's configuration)
// ---------------------------------------------------------------------------------------------------------------

/// One validator with its configuration (`AttributeValidatorMetadata`); the config is a `HashMap` in iteration
/// order.
#[derive(Debug, Clone)]
pub struct Validator {
    pub id: String,
    pub config: Vec<(String, Json)>,
}

impl Validator {
    fn new(id: &str) -> Validator {
        Validator {
            id: id.into(),
            config: Vec::new(),
        }
    }

    fn get(&self, key: &str) -> Option<&Json> {
        self.config.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn get_text(&self, key: &str) -> Option<String> {
        self.get(key).and_then(text)
    }

    /// `ValidatorConfig.getString(key)`: a `String` value that is not blank (`getStringOrDefault`'s default
    /// otherwise).
    fn get_string(&self, key: &str) -> Option<String> {
        match self.get(key) {
            Some(Json::String(s)) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    fn get_int(&self, key: &str) -> Option<i64> {
        self.get_text(key).and_then(|t| t.trim().parse().ok())
    }

    fn get_bool(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| match v {
            Json::Bool(b) => *b,
            Json::String(s) => s.eq_ignore_ascii_case("true"),
            _ => false,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requirement {
    Never,
    /// Required unless the user is a service account.
    UnlessServiceAccount,
    /// `UsernameRequiredPredicate`: `!registrationEmailAsUsername`.
    Username,
    /// `EmailRequiredPredicate`: the configured requirement, or `registrationEmailAsUsername`.
    Email(bool),
    /// No predicate set: `required == null` counts as required.
    Unset,
}

/// `UserProfileContext`: the contexts keyclaw builds profiles in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// `USER_API`: the admin API (an admin context).
    UserApi,
    /// `ACCOUNT`: the account REST API, for the user themselves (`createAccountProfile`).
    Account,
    /// `REGISTRATION`: the registration form (`createRegistrationUserCreationProfile`), no user yet.
    Registration,
    /// `UPDATE_PROFILE`: the user themselves during an authentication flow, the `UPDATE_PROFILE` and `VERIFY_PROFILE`
    /// required actions (`createDefaultProfile(UPDATE_PROFILE)`: username and email only, no `locale`).
    UpdateProfile,
    /// `UPDATE_EMAIL`: the `UPDATE_EMAIL` required action and its action token (`createDefaultProfile(UPDATE_EMAIL)`;
    /// of the configured attributes only `email` is supported).
    UpdateEmail,
    /// `IDP_REVIEW`: the first broker login's review of the brokered identity (`createBrokeringProfile`): the
    /// username and email only, each with its brokering validator, no duplicate checks.
    IdpReview,
}

impl Context {
    /// `UserProfileContext.canBeAuthFlowContext`: every context but the admin API and the account.
    fn auth_flow(self) -> bool {
        !matches!(self, Context::UserApi | Context::Account)
    }

    /// `UserProfileContext.isRoleForContext`: the configuration role naming this context.
    fn role(self) -> &'static str {
        match self {
            Context::UserApi => "admin",
            Context::Account
            | Context::Registration
            | Context::UpdateProfile
            | Context::UpdateEmail
            | Context::IdpReview => "user",
        }
    }
}

/// Who may read or write an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Always,
    Never,
    /// `editUsernameCondition` (USER_API).
    EditUsername,
    /// `editEmailCondition` outside `USER_API`. With the update-email flow off a user whose email is the username,
    /// with username edits off, cannot change it; with it on the email is not editable in `UPDATE_PROFILE` (unless
    /// the user has none yet) and `ACCOUNT`.
    EditEmail,
    /// `readEmailCondition` in `UPDATE_PROFILE`: with the update-email flow on, shown only while unset and
    /// editable; with it off, hidden when it is the username and username edits are off.
    ReadEmail,
    /// `isUpdateEmailFeatureEnabled` (`kc.email.pending`): a value, and the update-email flow on.
    EmailPending,
    /// Realm internationalization enabled.
    Internationalization,
    /// The Terms and Conditions required action enabled.
    TermsAndConditions,
}

/// `AttributeMetadata`.
#[derive(Debug, Clone)]
pub struct Metadata {
    pub name: String,
    pub display_name: Option<String>,
    pub gui_order: i32,
    pub validators: Vec<Validator>,
    required: Requirement,
    /// `required.scopes` of an attribute required in an authentication flow: `requestedScopePredicate`.
    required_scopes: Option<Vec<String>>,
    /// `selector.scopes` of a non-built-in attribute in an authentication-flow context: it is selected only when
    /// one of these scopes is requested (`DeclarativeUserProfileProvider`'s `requestedScopePredicate` selector).
    selector_scopes: Option<Vec<String>>,
    write: Vec<Access>,
    read: Vec<Access>,
    pub annotations: Option<Vec<(String, Json)>>,
    pub group: Option<String>,
    pub multivalued: bool,
    pub default_value: Option<String>,
}

impl Metadata {
    fn base(name: &str, gui_order: i32, validators: Vec<Validator>) -> Metadata {
        Metadata {
            name: name.into(),
            display_name: None,
            gui_order,
            validators,
            required: Requirement::Unset,
            required_scopes: None,
            selector_scopes: None,
            write: Vec::new(),
            read: Vec::new(),
            annotations: None,
            group: None,
            multivalued: false,
            default_value: None,
        }
    }
}

/// The user profile of one request in the `USER_API` context: the realm's metadata, the submitted (or stored)
/// attributes, and the user being changed (`None` while creating).
pub struct Profile<'a> {
    realm: &'a Realm,
    pub context: Context,
    config: Config,
    pub metadata: Vec<Metadata>,
    user: Option<&'a User>,
    /// The normalised attributes, in insertion order (Keycloak's `HashMap` order is not contract).
    pub attributes: Vec<(String, Vec<String>)>,
    pub unmanaged: Vec<(String, Vec<String>)>,
    /// The names of the client scopes requested in the authentication flow (`requestedScopePredicate`).
    requested_scopes: Vec<String>,
    /// The attributes as submitted, before normalisation: [`Profile::with_requested_scopes`] normalises them again
    /// over the selected metadata.
    raw_attributes: Vec<(String, Vec<Option<String>>)>,
    /// The request's `Cookie` and `Accept-Language` headers, which `KeycloakContext.resolveLocale` reads
    /// (`local-date`); empty without a request.
    locale_headers: Vec<(String, String)>,
    /// The login flow's locale inputs (the authentication session's notes, the request's cookie and header):
    /// `DefaultLocaleSelectorProvider` resolves `local-date`'s locale from them, the profile's user supplying the
    /// `locale` attribute.
    locale_inputs: Option<crate::theme::messages::locale::LocaleInputs>,
}

/// `ValidationException.Error`: attribute, message key, parameters (JSON values).
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationError {
    pub attribute: String,
    pub message: String,
    pub params: Vec<Json>,
}

fn string(s: &str) -> Json {
    Json::String(s.into())
}

fn number(n: i64) -> Json {
    Json::Number(n.to_string())
}

/// `ValidatorConfig.builder().config(map)` with extra entries: a `HashMap`, here in insertion order.
fn validator_config(entries: Vec<(String, Json)>) -> Vec<(String, Json)> {
    let mut map = LinkedMap::new();
    for (k, v) in entries {
        map.insert(k, v);
    }
    map.into_vec()
}

fn user_attribute_values(user: &User, name: &str) -> Vec<String> {
    user.attribute_values(name).into_iter().flatten().collect()
}

/// `UserModel.getAttributes()`: the stored attributes, then the root attributes from the columns, in a `HashMap`.
pub fn user_attributes(user: &User) -> Vec<(String, Vec<String>)> {
    let mut map: LinkedMap<Vec<String>> = LinkedMap::new();
    for (name, value) in &user.attributes {
        match map.get_mut(name) {
            Some(values) => values.push(value.clone()),
            None => {
                map.insert(name.clone(), vec![value.clone()]);
            }
        }
    }
    // `UserAdapter.getAttributes()` always adds the four root attributes (a `null` value when unset).
    let roots = [
        (FIRST_NAME, user.first_name.clone()),
        (LAST_NAME, user.last_name.clone()),
        (EMAIL, user.email.clone()),
        (USERNAME, Some(user.username.clone())),
    ];
    for (name, value) in roots {
        map.insert(name.to_owned(), value.into_iter().collect());
    }
    map.into_vec()
}

impl<'a> Profile<'a> {
    /// The realm the profile was created in.
    pub fn realm(&self) -> &'a Realm {
        self.realm
    }

    /// `UserProfileProvider.create(USER_API, attributes, user)`.
    pub fn new(
        realm: &'a Realm,
        user: Option<&'a User>,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        Profile::with_config(realm, Config::of(realm), user, attributes)
    }

    pub fn with_config(
        realm: &'a Realm,
        config: Config,
        user: Option<&'a User>,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let metadata = metadata(realm, &config, Context::UserApi);
        Profile::from_metadata(realm, Context::UserApi, config, metadata, user, attributes)
    }

    /// `UserProfileProvider.create(ACCOUNT, attributes, user)`, with the linked user storage provider's decoration as
    /// [`Profile::decorated`] adds it (readable in admin contexts only, so never shown here).
    pub fn account(
        realm: &'a Realm,
        user: &'a User,
        attributes: Vec<(String, Vec<Option<String>>)>,
        storage: Option<&str>,
    ) -> Result<Profile<'a>, String> {
        let config = Config::of(realm);
        let mut metadata = metadata(realm, &config, Context::Account);
        if let Some(provider) = storage
            && user.federation_link.is_some()
        {
            let mut added = storage_metadata(realm, user, &config, &mut metadata, provider)?;
            // `UserProfileUtil.ONLY_ADMIN_CONDITION` is both the read and the write condition of a mapper attribute
            // (`createAttributeMetadata`): neither holds in ACCOUNT, so the stored value is kept on an update.
            for m in &mut added {
                m.read = vec![Access::Never];
                m.write = vec![Access::Never];
            }
            metadata.extend(added);
        }
        Ok(Profile::from_metadata(
            realm,
            Context::Account,
            config,
            metadata,
            Some(user),
            attributes,
        ))
    }

    /// `UserProfileProvider.create(REGISTRATION, attributes)`: the registration form's profile, no user yet.
    pub fn registration(
        realm: &'a Realm,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let config = Config::of(realm);
        let metadata = metadata(realm, &config, Context::Registration);
        Profile::from_metadata(
            realm,
            Context::Registration,
            config,
            metadata,
            None,
            attributes,
        )
    }

    /// `UserProfileProvider.create(IDP_REVIEW, attributes)`: the first broker login review of the brokered identity
    /// (`IdpReviewProfileAuthenticator`, `IdpReviewProfileBean`). The delegate user upstream passes to the review's
    /// update has no federation link and its own attributes are the brokered context's, so no user is needed here.
    pub fn idp_review(
        realm: &'a Realm,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let config = Config::of(realm);
        let metadata = metadata(realm, &config, Context::IdpReview);
        Profile::from_metadata(
            realm,
            Context::IdpReview,
            config,
            metadata,
            None,
            attributes,
        )
    }

    /// `UserProfileProvider.create(UPDATE_PROFILE, attributes, user)`: the profile the `UPDATE_PROFILE` and
    /// `VERIFY_PROFILE` required actions validate and update; `attributes` are the posted form, or the user's own
    /// (`create(UPDATE_PROFILE, user)`, [`user_attributes`]).
    pub fn update_profile(
        realm: &'a Realm,
        user: &'a User,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let config = Config::of(realm);
        let mut metadata = metadata(realm, &config, Context::UpdateProfile);
        decorate_login(realm, user, &config, &mut metadata);
        Profile::from_metadata(
            realm,
            Context::UpdateProfile,
            config,
            metadata,
            Some(user),
            attributes,
        )
    }

    /// `UserProfileProvider.create(UPDATE_EMAIL, attributes, user)`: the profile the `UPDATE_EMAIL` required action
    /// and the update-email action token validate and update (`UpdateEmail.validateEmailUpdate`: the username and the
    /// new email), or the user's own attributes for the `EmailBean`.
    pub fn update_email(
        realm: &'a Realm,
        user: &'a User,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let config = Config::of(realm);
        let mut metadata = metadata(realm, &config, Context::UpdateEmail);
        decorate_login(realm, user, &config, &mut metadata);
        Profile::from_metadata(
            realm,
            Context::UpdateEmail,
            config,
            metadata,
            Some(user),
            attributes,
        )
    }

    /// [`Profile::new`] for a user whose federation link names an enabled user storage provider of factory
    /// `storage` (`DefaultAttributes.getUserStorageProviderMetadata`): the provider's `UserProfileDecorator` adds
    /// its attributes to the metadata. `Err` is the uncaught exception Keycloak answers 500 with.
    pub fn decorated(
        realm: &'a Realm,
        user: &'a User,
        attributes: Vec<(String, Vec<Option<String>>)>,
        storage: Option<&str>,
    ) -> Result<Profile<'a>, String> {
        let config = Config::of(realm);
        let mut metadata = metadata(realm, &config, Context::UserApi);
        if let Some(provider) = storage
            && user.federation_link.is_some()
        {
            let added = storage_metadata(realm, user, &config, &mut metadata, provider)?;
            metadata.extend(added);
        }
        Ok(Profile::from_metadata(
            realm,
            Context::UserApi,
            config,
            metadata,
            Some(user),
            attributes,
        ))
    }

    fn from_metadata(
        realm: &'a Realm,
        context: Context,
        config: Config,
        metadata: Vec<Metadata>,
        user: Option<&'a User>,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Profile<'a> {
        let mut profile = Profile {
            realm,
            context,
            config,
            metadata,
            user,
            attributes: Vec::new(),
            unmanaged: Vec::new(),
            requested_scopes: Vec::new(),
            raw_attributes: attributes.clone(),
            locale_headers: Vec::new(),
            locale_inputs: None,
        };
        profile.attributes = profile.normalize(attributes);
        profile
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The client scopes requested in the authentication flow, by name: what `required.scopes` conditions test
    /// (`DeclarativeUserProfileProvider.requestedScopePredicate`).
    ///
    /// `selector.scopes` is evaluated here: `DefaultAttributes.configureMetadata` keeps only the selected attributes,
    /// so an attribute whose selector scopes are not requested leaves the metadata, and the attributes are
    /// normalised again over what is left. A profile built without this call keeps every attribute.
    pub fn with_requested_scopes(mut self, scopes: Vec<String>) -> Profile<'a> {
        self.requested_scopes = scopes;
        let requested = &self.requested_scopes;
        let before = self.metadata.len();
        self.metadata.retain(|m| {
            m.selector_scopes
                .as_ref()
                .is_none_or(|s| requested.iter().any(|r| s.contains(r)))
        });
        if self.metadata.len() != before {
            let raw = self.raw_attributes.clone();
            self.attributes = self.normalize(raw);
        }
        self
    }

    /// The request the profile validates for: its `KEYCLOAK_LOCALE` cookie and `Accept-Language` header resolve the
    /// locale of the `local-date` validator (`KeycloakContext.resolveLocale`).
    pub fn with_request(mut self, request: &crate::http1::Request) -> Profile<'a> {
        self.locale_headers = ["Cookie", "Accept-Language"]
            .into_iter()
            .flat_map(|name| {
                request
                    .headers
                    .iter()
                    .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
                    .map(move |(_, v)| (name.to_owned(), v.clone()))
            })
            .collect();
        self
    }

    /// The login flow's locale inputs for `local-date` (`browser::locale_inputs`): the tab's `locale_user_requested`
    /// note and `ui_locales` client note, the cookie and the header; the user's `locale` attribute is the profile's
    /// own user's.
    pub fn with_locale_inputs(
        mut self,
        inputs: crate::theme::messages::locale::LocaleInputs,
    ) -> Profile<'a> {
        self.locale_inputs = Some(inputs);
        self
    }

    fn meta(&self, name: &str) -> Option<&Metadata> {
        self.metadata.iter().find(|m| m.name == name)
    }

    fn email_as_username(&self) -> bool {
        self.realm.column_bool("reg_email_as_username")
    }

    fn access(&self, access: Access) -> bool {
        match access {
            Access::Always => true,
            Access::Never => false,
            Access::EditUsername => {
                // `editUsernameCondition` / `readUsernameCondition`: REGISTRATION and IDP_REVIEW whatever the user.
                if self.user.is_none()
                    || matches!(self.context, Context::Registration | Context::IdpReview)
                {
                    !self.email_as_username()
                } else if self.email_as_username() {
                    false
                } else {
                    self.realm.column_bool("edit_username_allowed")
                }
            }
            Access::EditEmail => {
                if matches!(self.context, Context::Registration | Context::UserApi) {
                    return true;
                }
                if update_email_enabled(self.realm) {
                    if self.context == Context::UpdateProfile
                        && let Some(user) = self.user
                    {
                        if user.email.as_deref().is_none_or(|e| e.trim().is_empty()) {
                            // The email can be set through UPDATE_PROFILE while the user has none.
                            return true;
                        }
                        if self.get(EMAIL).is_empty() {
                            return false;
                        }
                    }
                    return !matches!(self.context, Context::UpdateProfile | Context::Account);
                }
                self.user.is_none()
                    || !(self.email_as_username()
                        && !self.realm.column_bool("edit_username_allowed"))
            }
            Access::ReadEmail => {
                if update_email_enabled(self.realm) {
                    if self.context == Context::UpdateProfile
                        && self.get(EMAIL).is_empty()
                        && self.meta(EMAIL).is_some_and(|m| self.can_edit(m))
                    {
                        return true;
                    }
                    return self.context != Context::UpdateProfile;
                }
                if self.context == Context::UpdateProfile && self.email_as_username() {
                    return self.realm.column_bool("edit_username_allowed");
                }
                true
            }
            Access::EmailPending => {
                !self.get(EMAIL_PENDING).is_empty() && update_email_enabled(self.realm)
            }
            Access::Internationalization => self.realm.column_bool("internationalization_enabled"),
            Access::TermsAndConditions => self
                .realm
                .required_actions
                .iter()
                .any(|a| a.alias == "TERMS_AND_CONDITIONS" && a.enabled),
        }
    }

    fn can_edit(&self, m: &Metadata) -> bool {
        m.write.iter().all(|a| self.access(*a))
    }

    fn can_view(&self, m: &Metadata) -> bool {
        m.read.iter().all(|a| self.access(*a))
    }

    fn service_account(&self) -> bool {
        self.user
            .is_some_and(|u| u.service_account_client_link.is_some())
    }

    fn metadata_required(&self, m: &Metadata) -> bool {
        if let Some(scopes) = &m.required_scopes
            && !self.requested_scopes.iter().any(|r| scopes.contains(r))
        {
            return false;
        }
        match m.required {
            Requirement::Never => false,
            Requirement::Unset => true,
            Requirement::UnlessServiceAccount => !self.service_account(),
            Requirement::Username => !self.email_as_username(),
            Requirement::Email(configured) => {
                !self.service_account() && (configured || self.email_as_username())
            }
        }
    }

    fn policy(&self) -> Option<Unmanaged> {
        self.config.unmanaged
    }

    /// `isAllowUnmanagedAttribute`: any policy in an admin context, `ENABLED` only elsewhere.
    fn allow_unmanaged(&self) -> bool {
        // `ServiceAccountAttributes.isAllowUnmanagedAttribute`: the admin API only, whatever the policy.
        if self.service_account() {
            return self.context == Context::UserApi;
        }
        match self.context {
            Context::UserApi => self.policy().is_some(),
            Context::Account
            | Context::Registration
            | Context::UpdateProfile
            | Context::UpdateEmail
            | Context::IdpReview => self.policy() == Some(Unmanaged::Enabled),
        }
    }

    fn allow_edit_unmanaged(&self) -> bool {
        if self.service_account() {
            return self.context == Context::UserApi;
        }
        match self.context {
            Context::UserApi => matches!(
                self.policy(),
                Some(Unmanaged::Enabled | Unmanaged::AdminEdit)
            ),
            Context::Account
            | Context::Registration
            | Context::UpdateProfile
            | Context::UpdateEmail
            | Context::IdpReview => self.policy() == Some(Unmanaged::Enabled),
        }
    }

    fn is_managed(&self, name: &str) -> bool {
        self.meta(strip_prefix(name)).is_some()
    }

    /// `isReadOnlyInternalAttribute`: the context's read-only patterns, built-in and configured (the admin ones in
    /// `USER_API`, `DEFAULT_READ_ONLY_ATTRIBUTES` and `read-only-attributes` elsewhere).
    fn internal_read_only(&self, name: &str) -> bool {
        let (builtin, configured): (&[&str], &[String]) = match self.context {
            Context::UserApi => (&ADMIN_READ_ONLY, configured_admin_read_only()),
            Context::Account
            | Context::Registration
            | Context::UpdateProfile
            | Context::UpdateEmail
            | Context::IdpReview => (&READ_ONLY, configured_read_only()),
        };
        builtin.iter().any(|p| read_only_match(p, name))
            || configured.iter().any(|p| read_only_match(p, name))
    }

    /// `DefaultAttributes.isReadOnlyInternalAttribute`: the `kc.read.only` metadata's
    /// `up-readonly-attribute-unchanged` validator over the profile's own value (`createAttribute`: no entry is an
    /// empty list), so a matching attribute is read-only only while its first value differs from the stored one.
    fn internal_read_only_changed(&self, name: &str) -> bool {
        if !self.internal_read_only(name) {
            return false;
        }
        let existing = self.user.and_then(|u| u.first_attribute(name));
        let value = self.get(name).first();
        let unchanged = match (&existing, value) {
            (None, None) => true,
            (Some(e), Some(v)) => e == v,
            (None, Some(v)) => v.trim().is_empty(),
            (Some(_), None) => false,
        };
        !unchanged
    }

    /// `DefaultAttributes.isSupportedAttribute`: managed, or `isReadOnlyInternalAttribute`, which is
    /// value-dependent. It runs during normalisation, while the profile's own map is still empty, so an internal
    /// attribute is supported only when the user has a stored value (`isUnchanged(existing, null)` fails).
    fn is_supported(&self, name: &str) -> bool {
        if name == READ_ONLY_ATTRIBUTE_KEY {
            return false;
        }
        self.is_managed(name) || self.internal_read_only_changed(name)
    }

    /// `Attributes.isReadOnly`.
    pub fn is_read_only(&self, name: &str) -> bool {
        if self.readable_or_writable_during_registration(name) {
            return false;
        }
        if let Some(m) = self.meta(name)
            && !self.can_edit(m)
        {
            return true;
        }
        if self.internal_read_only_changed(name) {
            return true;
        }
        if !self.is_managed(name) {
            return !self.allow_edit_unmanaged();
        }
        self.meta(name).is_none()
    }

    /// `isReadableOrWritableDuringRegistration`: in REGISTRATION a required `username`, or a required `email` when the
    /// email is the username, is neither unreadable nor read-only (registration is not possible otherwise).
    fn readable_or_writable_during_registration(&self, name: &str) -> bool {
        if self.context != Context::Registration || !self.is_required(name) {
            return false;
        }
        match name {
            EMAIL => self.email_as_username(),
            USERNAME => true,
            _ => false,
        }
    }

    /// `Attributes.isRequired`.
    pub fn is_required(&self, name: &str) -> bool {
        self.meta(name).is_some_and(|m| self.metadata_required(m))
    }

    fn normalize_values(&self, name: &str, values: Vec<Option<String>>) -> Vec<String> {
        let mut values: Vec<Option<String>> = values;
        if values.is_empty()
            && let Some(d) = self.meta(name).and_then(|m| m.default_value.clone())
        {
            values = vec![Some(d)];
        }
        let federated = self.user.is_some_and(|u| u.federation_link.is_some());
        values
            .into_iter()
            .flatten()
            .map(|v| {
                if (name == USERNAME && !federated) || name == EMAIL {
                    java_lower(&v)
                } else {
                    v
                }
            })
            .collect()
    }

    fn normalize(
        &mut self,
        attributes: Vec<(String, Vec<Option<String>>)>,
    ) -> Vec<(String, Vec<String>)> {
        let mut new: LinkedMap<Vec<String>> = LinkedMap::new();
        let mut unmanaged: LinkedMap<Vec<String>> = LinkedMap::new();
        for (name, values) in attributes {
            if !self.is_supported(&name) {
                if !self.is_managed(&name) && self.allow_unmanaged() {
                    let n = strip_prefix(&name).to_owned();
                    let v = self.normalize_values(&n, values);
                    unmanaged.insert(n, v);
                }
                continue;
            }
            let n = strip_prefix(&name).to_owned();
            let v = self.normalize_values(&n, values);
            new.insert(n, v);
        }
        // `metadataByAttribute` is a `HashMap`.
        let mut by_name: LinkedMap<usize> = LinkedMap::new();
        for (i, m) in self.metadata.iter().enumerate() {
            by_name.insert(m.name.clone(), i);
        }
        for (name, i) in by_name.into_vec() {
            if !self.is_supported(&name) || new.contains_key(&name) {
                continue;
            }
            let m = &self.metadata[i];
            let mut values: Vec<Option<String>> = Vec::new();
            if let Some(user) = self.user
                && !self.can_edit(m)
            {
                values = user_attributes(user)
                    .into_iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.into_iter().map(Some).collect())
                    .unwrap_or_default();
            }
            let v = self.normalize_values(&name, values);
            new.insert(name, v);
        }
        if let Some(user) = self.user {
            let empty = new.get(&USERNAME.to_owned()).is_none_or(Vec::is_empty);
            if empty && self.is_read_only(USERNAME) {
                new.insert(USERNAME.to_owned(), vec![user.username.clone()]);
            }
        }
        let email = new.get(&EMAIL.to_owned()).cloned().unwrap_or_default();
        if !email.is_empty() && self.email_as_username() {
            // `ServiceAccountAttributes.setUserName`: a service account's username is never set from its email.
            let sets_username = !self.service_account();
            if sets_username {
                new.insert(USERNAME.to_owned(), email.clone());
            }
            if let Some(user) = self.user
                && self.is_read_only(EMAIL)
            {
                let e: Vec<String> = user.email.iter().cloned().collect();
                new.insert(EMAIL.to_owned(), e.clone());
                if sets_username {
                    new.insert(USERNAME.to_owned(), e);
                }
            }
        }
        let unmanaged = unmanaged.into_vec();
        if self.allow_unmanaged() {
            for (k, v) in &unmanaged {
                new.insert(k.clone(), v.clone());
            }
        }
        self.unmanaged = unmanaged;
        // `DefaultAttributes extends HashMap`: `putAll` of the normalised map into an empty one sizes the table.
        hash_copy(new.into_vec())
    }

    pub fn get(&self, name: &str) -> &[String] {
        self.attributes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[])
    }

    fn unmanaged_metadata(&self, name: &str) -> Metadata {
        let mut m = Metadata::base(name, i32::MAX, Vec::new());
        let edit = self.allow_edit_unmanaged();
        let view = edit
            || (self.context == Context::UserApi && self.policy() == Some(Unmanaged::AdminView));
        m.write = vec![if edit { Access::Always } else { Access::Never }];
        m.read = vec![if view { Access::Always } else { Access::Never }];
        m
    }

    /// `Attributes.getMetadata`.
    fn metadata_of(&self, name: &str) -> Option<Metadata> {
        if self.unmanaged.iter().any(|(n, _)| n == name) {
            return Some(self.unmanaged_metadata(name));
        }
        self.meta(name).cloned()
    }

    /// `Attributes.getReadable`: names whose metadata allows viewing, in the attributes' order.
    pub fn readable(&self) -> Vec<(String, Vec<String>)> {
        hash_copy(self.attributes.clone())
            .into_iter()
            .filter(|(name, _)| {
                self.metadata_of(name).is_some_and(|m| {
                    self.readable_or_writable_during_registration(name) || self.can_view(&m)
                })
            })
            .collect()
    }

    /// `Attributes.nameSet`: the names of the profile's attributes, in the map's order.
    pub fn attribute_names(&self) -> Vec<String> {
        self.attributes.iter().map(|(n, _)| n.clone()).collect()
    }

    /// `AttributeMetadata.getAttributeDisplayName` of the managed attribute `name` (the name itself when no display
    /// name is set); `None` for an attribute without metadata.
    pub fn display_name_of(&self, name: &str) -> Option<String> {
        let m = self.meta(name)?;
        Some(
            m.display_name
                .clone()
                .filter(|d| !d.trim().is_empty())
                .unwrap_or_else(|| m.name.clone()),
        )
    }

    /// `Attributes.getWritable`.
    pub fn writable(&self) -> Vec<(String, Vec<String>)> {
        self.attributes
            .iter()
            .filter(|(name, _)| {
                (name == USERNAME && self.email_as_username()) || !self.is_read_only(name)
            })
            .cloned()
            .collect()
    }

    /// `UserProfile.validate()`: every attribute in the map's order, each through its metadata's validators, the
    /// read-only pattern, and the default length check.
    pub fn validate(&self, users: &Lookup) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        for (name, values) in &self.attributes {
            errors.extend(self.attribute_errors(name, values, users));
        }
        // `ValidationException`: errors grouped by message key (a `HashMap` in Keycloak), each group in validation
        // order.
        let mut grouped: LinkedMap<Vec<ValidationError>> = LinkedMap::new();
        for e in errors {
            match grouped.get_mut(&e.message) {
                Some(list) => list.push(e),
                None => {
                    grouped.insert(e.message.clone(), vec![e]);
                }
            }
        }
        grouped
            .into_vec()
            .into_iter()
            .flat_map(|(_, v)| v)
            .collect()
    }

    /// `Attributes.validate(name, listeners)`: the errors of one attribute (its value in the profile, none when the
    /// profile does not hold it) through its metadata's validators, the read-only pattern and the default length
    /// check; `validate(name)` answers whether this is empty.
    pub fn validate_attribute(&self, name: &str, users: &Lookup) -> Vec<ValidationError> {
        let values = self.get(name).to_vec();
        self.attribute_errors(name, &values, users)
    }

    fn attribute_errors(
        &self,
        name: &str,
        values: &[String],
        users: &Lookup,
    ) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        {
            let mut metas: Vec<Metadata> = self.meta(name).cloned().into_iter().collect();
            if name == EMAIL
                && users.organization.is_some()
                && let Some(m) = metas.first_mut()
            {
                // `DeclarativeUserProfileProviderFactory.addContextualProfileMetadata`: last in the email's list.
                m.validators
                    .push(Validator::new("organization-member-validator"));
            }
            let mut read_only = Metadata::base(
                READ_ONLY_ATTRIBUTE_KEY,
                1000,
                vec![Validator::new("up-readonly-attribute-unchanged")],
            );
            read_only.write = vec![Access::Always];
            metas.push(read_only);
            if !metas
                .iter()
                .any(|m| m.validators.iter().any(|v| v.id == "length"))
            {
                let mut m = Metadata::base(name, -1, Vec::new());
                m.validators.push(Validator {
                    id: "length".into(),
                    config: validator_config(vec![
                        ("min".into(), string("0")),
                        ("max".into(), string("2048")),
                    ]),
                });
                metas.push(m);
            }
            for m in &metas {
                for v in &m.validators {
                    let found = self.run(v, name, values, m, users);
                    if found.is_empty() {
                        continue;
                    }
                    if let Some(user) = self.user
                        && !self.can_edit(m)
                    {
                        let current: Vec<String> = user_attribute_values(user, name)
                            .into_iter()
                            .filter(|v| !v.trim().is_empty())
                            .collect();
                        let new: Vec<String> = values
                            .iter()
                            .filter(|v| !v.trim().is_empty())
                            .cloned()
                            .collect();
                        if collection_equals(&current, &new) {
                            continue;
                        }
                    }
                    errors.extend(found);
                }
            }
        }
        errors
    }

    /// One validator over one attribute's values.
    fn run(
        &self,
        v: &Validator,
        name: &str,
        values: &[String],
        m: &Metadata,
        users: &Lookup,
    ) -> Vec<ValidationError> {
        let err = |message: &str, params: Vec<Json>| {
            let mut all = vec![string(name)];
            all.extend(params);
            ValidationError {
                attribute: name.into(),
                message: message.into(),
                params: all,
            }
        };
        let first = values.first().map(String::as_str);
        let blank = |s: Option<&str>| s.is_none_or(|s| s.trim().is_empty());
        let ignore_empty = v.get_bool("ignore.empty.value");
        // `AbstractSimpleValidator`: each value of the collection.
        // `ValidationContext` keeps its errors in a `LinkedHashSet`: equal errors for several values count once.
        let each = |f: &dyn Fn(&str) -> Option<ValidationError>| -> Vec<ValidationError> {
            let mut out: Vec<ValidationError> = Vec::new();
            for e in values
                .iter()
                .filter(|s| !(ignore_empty && s.is_empty()))
                .filter_map(|s| f(s))
            {
                if !out.contains(&e) {
                    out.push(e);
                }
            }
            out
        };
        let user_id = self.user.map(|u| u.id.as_str());
        let other = |found: Option<&str>| found.is_some_and(|id| Some(id) != user_id);
        match v.id.as_str() {
            // `BrokeringFederatedUsernameHasValueValidator`.
            "up-brokering-federated-username-has-value" => {
                if !self.email_as_username() && blank(first) {
                    vec![err("missingUsernameMessage", vec![])]
                } else {
                    vec![]
                }
            }
            "up-username-has-value" => {
                if blank(first) {
                    vec![err("missingUsernameMessage", vec![])]
                } else {
                    vec![]
                }
            }
            // `UsernameMutationValidator`: a changed username while the realm does not allow editing it, unless the
            // realm takes the email as the username and the value is the profile's email.
            "up-username-mutation" => {
                let Some(value) = first.filter(|s| !s.trim().is_empty()) else {
                    return vec![];
                };
                let Some(user) = self.user else {
                    return vec![];
                };
                let lower = value.to_lowercase();
                if self.realm.column_bool("edit_username_allowed") || lower == user.username {
                    return vec![];
                }
                if self.realm.column_bool("reg_email_as_username")
                    && self.get(EMAIL).first().is_some_and(|e| *e == lower)
                {
                    return vec![];
                }
                vec![err("readOnlyUsernameMessage", vec![])]
            }
            "up-duplicate-username" => {
                let Some(value) = first.filter(|s| !s.trim().is_empty()) else {
                    return vec![];
                };
                if other(users.by_username(value).as_deref()) {
                    return vec![err("usernameExistsMessage", vec![])];
                }
                let lower = value.to_lowercase();
                if self.realm.column_bool("login_with_email_allowed")
                    && lower.find('@').is_some_and(|i| i > 0)
                    && users.email_duplicated(&lower)
                {
                    return vec![err(MODEL_DUPLICATE, vec![])];
                }
                if self.realm.column_bool("login_with_email_allowed")
                    && lower.find('@').is_some_and(|i| i > 0)
                    && other(users.by_email(&lower).as_deref())
                {
                    return vec![err("usernameExistsMessage", vec![])];
                }
                vec![]
            }
            "up-duplicate-email" => {
                let Some(value) = first.filter(|s| !s.trim().is_empty()) else {
                    return vec![];
                };
                let unchanged = self.user.is_some_and(|u| u.email.as_deref() == Some(value));
                if self.realm.column_bool("duplicate_emails_allowed") || unchanged {
                    return vec![];
                }
                if users.email_duplicated(value) {
                    return vec![err(MODEL_DUPLICATE, vec![])];
                }
                let by_email = users.by_email(value);
                if other(by_email.as_deref()) {
                    return vec![err("emailExistsMessage", vec![])];
                }
                if by_email.is_none()
                    && self.realm.column_bool("login_with_email_allowed")
                    && other(users.by_username(value).as_deref())
                {
                    return vec![err("emailExistsMessage", vec![])];
                }
                vec![]
            }
            // `BlankAttributeValidator`: a required attribute whose first value is blank (`fail-on-null` also when
            // it has none).
            "up-blank-attribute-value" => {
                let fail_on_null = v.get_bool("fail-on-null");
                if (values.is_empty() && !fail_on_null) || !self.metadata_required(m) {
                    return vec![];
                }
                if (fail_on_null || first.is_some()) && blank(first) {
                    let message = v
                        .get_string("error-message")
                        .unwrap_or_else(|| "error-user-attribute-required".into());
                    return vec![err(&message, vec![])];
                }
                vec![]
            }
            // `RegistrationUsernameExistsValidator`.
            "up-registration-username-exists" => {
                if self.email_as_username() {
                    return vec![];
                }
                match first {
                    Some(value) if users.by_username(value).is_some() => {
                        vec![err("usernameExistsMessage", vec![])]
                    }
                    _ => vec![],
                }
            }
            // `RegistrationEmailAsUsernameUsernameValueValidator`.
            "up-registration-email-as-username-username-value" => {
                if self.email_as_username() && first.is_some() && blank(first) {
                    vec![err("missingUsernameMessage", vec![])]
                } else {
                    vec![]
                }
            }
            // `RegistrationEmailAsUsernameEmailValueValidator`.
            "up-registration-email-as-username-email-value" => match first {
                Some(value)
                    if self.email_as_username() && !blank(first) && !valid_email(value, 64) =>
                {
                    vec![err("invalidEmailMessage", vec![])]
                }
                _ => vec![],
            },
            "up-email-exists-as-username" => {
                let Some(value) = first.filter(|s| !s.trim().is_empty()) else {
                    return vec![];
                };
                if !self.realm.column_bool("duplicate_emails_allowed")
                    && self.email_as_username()
                    && self.user.is_some()
                    && other(users.by_email(value).as_deref())
                {
                    return vec![err("usernameExistsMessage", vec![])];
                }
                vec![]
            }
            "up-attribute-required-by-metadata-value" => {
                if !self.metadata_required(m) || !self.can_edit(m) {
                    return vec![];
                }
                if values.is_empty() || values.iter().any(|s| s.trim().is_empty()) {
                    vec![err("error-user-attribute-required", vec![])]
                } else {
                    vec![]
                }
            }
            "up-immutable-attribute" => {
                let Some(user) = self.user else {
                    return vec![];
                };
                let mut current = user_attribute_values(user, name);
                if user.federation_link.is_none() && name == USERNAME {
                    current = current.iter().map(|s| s.to_lowercase()).collect();
                }
                if collection_equals(&current, values) || self.can_edit(m) {
                    return vec![];
                }
                if current.is_empty() && values.iter().all(|s| s.trim().is_empty()) {
                    return vec![];
                }
                if current.is_empty()
                    && m.default_value
                        .as_ref()
                        .is_some_and(|d| values.len() == 1 && values[0] == *d)
                {
                    return vec![];
                }
                if self.email_as_username() {
                    if name == EMAIL {
                        return vec![];
                    }
                    if name == USERNAME && collection_equals(values, self.get(EMAIL)) {
                        return vec![];
                    }
                }
                vec![err("error-user-attribute-read-only", vec![])]
            }
            "up-readonly-attribute-unchanged" => {
                if !self.internal_read_only(name) {
                    return vec![];
                }
                let existing = self.user.and_then(|u| u.first_attribute(name));
                let value = first.map(str::to_owned);
                let unchanged = match (&existing, &value) {
                    (None, None) => true,
                    (Some(e), Some(v)) => e == v,
                    (None, Some(v)) => v.trim().is_empty(),
                    (Some(_), None) => false,
                };
                if unchanged {
                    vec![]
                } else {
                    vec![ValidationError {
                        attribute: name.into(),
                        message: "updateReadOnlyAttributesRejectedMessage".into(),
                        params: vec![string(name)],
                    }]
                }
            }
            "multivalued" => {
                let min = v
                    .get_int("min")
                    .unwrap_or(if self.metadata_required(m) { 1 } else { 0 });
                let max = v.get_int("max");
                let count = values.iter().filter(|s| !s.trim().is_empty()).count() as i64;
                if count == 0 && self.metadata_required(m) {
                    return vec![];
                }
                let ok = count >= min && max.is_none_or(|x| count <= x);
                if ok {
                    vec![]
                } else {
                    vec![err(
                        "error-invalid-multivalued-size",
                        vec![number(min), max.map_or(Json::Null, number)],
                    )]
                }
            }
            "length" => each(&|s| {
                let min = v.get_int("min");
                let max = v.get_int("max");
                let s = if v.get_bool("trim-disabled") {
                    s
                } else {
                    s.trim()
                };
                let len = s.encode_utf16().count() as i64;
                let message = match (min.is_some(), max.is_some()) {
                    (_, false) => "error-invalid-length-too-short",
                    (false, true) => "error-invalid-length-too-long",
                    _ => "error-invalid-length",
                };
                let params = vec![
                    min.map_or(Json::Null, number),
                    max.map_or(Json::Null, number),
                ];
                if min.is_some_and(|m| len < m) || max.is_some_and(|m| len > m) {
                    Some(err(message, params))
                } else {
                    None
                }
            }),
            // `OrganizationMemberValidator`: the caller resolved the organization and the expected domains.
            "organization-member-validator" => {
                let Some(org) = users.organization.as_ref() else {
                    return vec![];
                };
                if name != EMAIL {
                    return vec![];
                }
                each(&|s| {
                    if s.trim().is_empty() {
                        return Some(err("Email not set", vec![]));
                    }
                    if !valid_email(s, 64) || org.expected_domains.is_empty() {
                        return None;
                    }
                    let domain = &s[s.find('@').map_or(0, |i| i + 1)..];
                    (!org.expected_domains.iter().any(|d| d == domain)).then(|| {
                        err(
                            "Email domain does not match any domain from the organization",
                            vec![],
                        )
                    })
                })
            }
            // `EmailValidator.doValidate`: the format, then, when the realm has an SMTP configuration without
            // `allowutf8`, an ASCII local part.
            "email" => each(&|s| {
                let max = v.get_int("max-local-length").unwrap_or(64);
                if !valid_email(s, max as usize) {
                    return Some(err("error-invalid-email", vec![string(s)]));
                }
                let smtp = &self.realm.rows.smtp;
                let utf8 = smtp.is_empty()
                    || smtp
                        .iter()
                        .any(|(k, v)| k == "allowutf8" && v.as_deref() == Some("true"));
                match s.rfind('@') {
                    Some(at) if !utf8 && !s[..at].is_ascii() => {
                        Some(err("error-non-ascii-local-part-email", vec![]))
                    }
                    _ => None,
                }
            }),
            "person-name-prohibited-characters" => each(&|s| {
                let message = v
                    .get_string("error-message")
                    .unwrap_or_else(|| "error-person-name-invalid-character".into());
                (!person_name_ok(s)).then(|| err(&message, vec![]))
            }),
            "username-prohibited-characters" => {
                if self.email_as_username() {
                    return vec![];
                }
                each(&|s| {
                    let message = v
                        .get_string("error-message")
                        .unwrap_or_else(|| "error-username-invalid-character".into());
                    (!username_chars_ok(s)).then(|| err(&message, vec![]))
                })
            }
            "up-username-not-idn-homograph" => {
                let Some(value) = first.filter(|s| !s.trim().is_empty()) else {
                    return vec![];
                };
                if username_script_ok(value) {
                    return vec![];
                }
                let message = v
                    .get_string("error-message")
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| "error-username-invalid-character".into());
                vec![err(&message, vec![])]
            }
            // `PatternValidator`: `Matcher.matches()`; the error carries the configured pattern.
            "pattern" => {
                let Some(source) = v.get_text("pattern") else {
                    return vec![];
                };
                let Ok(pattern) = java_pattern(&source) else {
                    return vec![];
                };
                let message = v
                    .get_string("error-message")
                    .unwrap_or_else(|| "error-pattern-no-match".into());
                each(&|s| {
                    (!pattern.is_match(s).unwrap_or(false))
                        .then(|| err(&message, vec![string(&source)]))
                })
            }
            "options" => each(&|s| {
                let allowed: Vec<String> = match v.get("options") {
                    Some(Json::Array(items)) => items.iter().filter_map(text).collect(),
                    _ => Vec::new(),
                };
                (!allowed.iter().any(|a| a == s)).then(|| err("error-invalid-value", vec![]))
            }),
            "not-blank" => {
                if values.is_empty() || values.iter().any(|s| s.trim().is_empty()) {
                    vec![err("error-invalid-blank", vec![])]
                } else {
                    vec![]
                }
            }
            "not-empty" => {
                if values.is_empty() {
                    vec![err("error-empty", vec![])]
                } else {
                    vec![]
                }
            }
            // `IntegerValidator`: `Long.valueOf(value)` (no trimming), `min` / `max` through `ValidatorConfig.getLong`;
            // the message picked by which keys are present (`selectRangeErrorMessage`).
            "integer" => each(&|s| {
                let Some(n) = java_parse_long(s) else {
                    return Some(err("error-invalid-number", vec![]));
                };
                let min = v.get("min").and_then(java_config_long);
                let max = v.get("max").and_then(java_config_long);
                if min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m) {
                    let message = if v.get("max").is_none() {
                        "error-number-out-of-range-too-small"
                    } else if v.get("min").is_none() {
                        "error-number-out-of-range-too-big"
                    } else {
                        "error-number-out-of-range"
                    };
                    return Some(err(
                        message,
                        vec![
                            min.map_or(Json::Null, number),
                            max.map_or(Json::Null, number),
                        ],
                    ));
                }
                None
            }),
            // `DoubleValidator` (`AbstractNumberValidator`): blank values skipped when `ignore.empty.value`; `min` /
            // `max` read with `ValidatorConfig.getDouble` and echoed as Java doubles.
            "double" => values
                .iter()
                .filter(|s| !(ignore_empty && s.trim().is_empty()))
                .filter_map(|s| {
                    let Some(n) = java_parse_double(s) else {
                        return Some(err("error-invalid-number", vec![]));
                    };
                    let min = v.get_text("min").and_then(|t| java_parse_double(&t));
                    let max = v.get_text("max").and_then(|t| java_parse_double(&t));
                    if min.is_some_and(|m| m > n) || max.is_some_and(|m| n > m) {
                        let message = if v.get("max").is_none() {
                            "error-number-out-of-range-too-small"
                        } else if v.get("min").is_none() {
                            "error-number-out-of-range-too-big"
                        } else {
                            "error-number-out-of-range"
                        };
                        let param = |d: Option<f64>| {
                            d.map_or(Json::Null, |d| Json::Number(java_double_string(d)))
                        };
                        return Some(err(message, vec![param(min), param(max)]));
                    }
                    None
                })
                .collect(),
            // `IsoDateValidator`: `DateTimeFormatter.ISO_LOCAL_DATE` (strict), empty values always skipped.
            "iso-date" => values
                .iter()
                .filter(|s| !s.is_empty())
                .filter(|s| !iso_local_date(s))
                .map(|s| err("error-invalid-date", vec![string(s)]))
                .collect(),
            // `UriValidator`: empty values skipped; `new URI(value)`, the scheme among `allowedSchemes`, a fragment
            // only when `allowFragment`, then `toURL()` when `requireValidUrl` and nothing failed before.
            "uri" => {
                let allowed: Vec<String> = match v.get("allowedSchemes") {
                    Some(Json::Array(items)) => items
                        .iter()
                        .filter_map(|i| match i {
                            Json::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => vec!["http".into(), "https".into()],
                };
                let flag = |key: &str| match v.get(key) {
                    Some(Json::Bool(b)) => *b,
                    Some(Json::String(s)) => s.eq_ignore_ascii_case("true"),
                    _ => true,
                };
                let (allow_fragment, require_valid_url) =
                    (flag("allowFragment"), flag("requireValidUrl"));
                let mut out: Vec<ValidationError> = Vec::new();
                for s in values.iter().filter(|s| !s.is_empty()) {
                    let mut found = Vec::new();
                    match java_uri::parse(s) {
                        Err(message) => {
                            found.push(err("error-invalid-uri", vec![string(s), string(&message)]))
                        }
                        Ok(uri) => {
                            if let Some(scheme) =
                                uri.scheme.as_ref().filter(|sc| !allowed.contains(sc))
                            {
                                found.push(err(
                                    "error-invalid-uri-scheme",
                                    vec![string(s), string(scheme)],
                                ));
                            }
                            if let Some(fragment) =
                                uri.fragment.as_ref().filter(|_| !allow_fragment)
                            {
                                found.push(err(
                                    "error-invalid-uri-fragment",
                                    vec![string(s), string(&java_uri::decode(fragment))],
                                ));
                            }
                            if require_valid_url
                                && found.is_empty()
                                && let Some(message) = java_uri::to_url_problem(s, &uri)
                            {
                                found.push(err(
                                    "error-invalid-uri",
                                    vec![string(s), string(&message)],
                                ));
                            }
                        }
                    }
                    for e in found {
                        if !out.contains(&e) {
                            out.push(e);
                        }
                    }
                }
                out
            }
            // `LocalDateValidator`: empty values skipped; the short date format of the resolved locale, which is
            // `Locale.ENGLISH` unless the realm has internationalization enabled (`short_date_locale`).
            "local-date" => {
                let format = ShortDateFormat::for_tag(&short_date_locale(
                    self.realm,
                    self.user,
                    &self.locale_headers,
                    self.locale_inputs.as_ref(),
                ));
                let mut out: Vec<ValidationError> = Vec::new();
                for s in values.iter().filter(|s| !s.is_empty()) {
                    if !java_short_date(s, &format) {
                        let e = err("error-invalid-date", vec![]);
                        if !out.contains(&e) {
                            out.push(e);
                        }
                    }
                }
                out
            }
            _ => vec![],
        }
    }
}

/// `Double.valueOf(String)`: surrounding characters up to U+0020 trimmed, an optional `d`/`f` suffix, `NaN` and
/// `Infinity` spelled as Java spells them, hexadecimal floating-point literals (`0x1.8p3`) as [`java_hex_double`].
pub(crate) fn java_parse_double(s: &str) -> Option<f64> {
    let t = s.trim_matches(|c: char| c <= ' ');
    match t.strip_prefix(['+', '-']).unwrap_or(t) {
        "NaN" => return Some(f64::NAN),
        "Infinity" => {
            return Some(if t.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        _ => {}
    }
    let t = t.strip_suffix(['d', 'D', 'f', 'F']).unwrap_or(t);
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        let d = java_hex_double(hex)?;
        return Some(if t.starts_with('-') { -d } else { d });
    }
    let ok = !digits.is_empty()
        && digits
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
        && digits.chars().any(|c| c.is_ascii_digit());
    if !ok {
        return None;
    }
    t.parse::<f64>().ok()
}

/// `FloatingDecimal.parseHexString` after the `0x`: hex digits with at most one `.` (at least one digit), a mandatory
/// binary exponent `p`/`P` with an optional sign and decimal digits; the value rounded half-even to a `double`
/// (subnormals included, overflow to infinity).
fn java_hex_double(s: &str) -> Option<f64> {
    let (mantissa, exponent) = s.split_once(['p', 'P'])?;
    let exp_digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
    if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Saturated: anything beyond this magnitude is zero or infinity whatever the mantissa.
    let mut exp: i64 = exp_digits
        .bytes()
        .fold(0i64, |a, b| (a * 10 + i64::from(b - b'0')).min(1 << 40));
    if exponent.starts_with('-') {
        exp = -exp;
    }
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if int_part.len() + frac_part.len() == 0
        || !int_part
            .bytes()
            .chain(frac_part.bytes())
            .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    // The first 30 significant hex digits (120 bits) exactly, the rest as a sticky bit.
    let mut m: u128 = 0;
    let mut kept = 0usize;
    let mut sticky = false;
    let mut e2 = exp;
    for (i, b) in int_part.bytes().chain(frac_part.bytes()).enumerate() {
        let d = (b as char).to_digit(16).unwrap_or(0) as u128;
        let fractional = i >= int_part.len();
        if m == 0 && d == 0 {
            if fractional {
                e2 -= 4;
            }
            continue;
        }
        if kept < 30 {
            m = m << 4 | d;
            kept += 1;
            if fractional {
                e2 -= 4;
            }
        } else {
            sticky |= d != 0;
            if !fractional {
                e2 += 4;
            }
        }
    }
    if m == 0 {
        return Some(0.0);
    }
    // value = (m + sticky) * 2^e2; keep 53 bits, the last at no less than 2^-1074.
    let top = 127 - i64::from(m.leading_zeros()) + e2;
    if top > 1023 {
        return Some(f64::INFINITY);
    }
    let lsb = (top - 52).max(-1074);
    let shift = lsb - e2;
    let q: u128 = if shift <= 0 {
        m << (-shift)
    } else if shift > 128 {
        0
    } else {
        let q = if shift == 128 { 0 } else { m >> shift };
        let rem = if shift == 128 {
            m
        } else {
            m & ((1u128 << shift) - 1)
        };
        let half = 1u128 << (shift - 1);
        let up = rem > half || (rem == half && (sticky || q & 1 == 1));
        q + u128::from(up)
    };
    let half_lsb = lsb / 2;
    let d = q as f64 * 2f64.powi(half_lsb as i32) * 2f64.powi((lsb - half_lsb) as i32);
    Some(d)
}

/// `Double.toString(double)` (how Jackson writes a `Double`): plain notation with at least one fraction digit for
/// magnitudes in [10^-3, 10^7), computerized scientific notation (`1.0E10`) otherwise.
fn java_double_string(d: f64) -> String {
    if d.is_nan() {
        return "NaN".into();
    }
    if d.is_infinite() {
        return if d > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    let a = d.abs();
    if a == 0.0 || (1e-3..1e7).contains(&a) {
        let s = format!("{d:?}");
        return if s.contains('.') { s } else { format!("{s}.0") };
    }
    // `{:e}` gives the shortest digits as `d.dddde<exp>`.
    let s = format!("{d:e}");
    let (mantissa, exp) = s.split_once('e').expect("exponent");
    let mantissa = if mantissa.contains('.') {
        mantissa.to_string()
    } else {
        format!("{mantissa}.0")
    };
    format!("{mantissa}E{exp}")
}

/// `DateTimeFormatter.ISO_LOCAL_DATE` with `ResolverStyle.STRICT`: `uuuu-MM-dd`, a year of exactly four digits or a
/// signed one of up to ten (`+` required beyond four), and a day that exists in that month.
pub(crate) fn iso_local_date(s: &str) -> bool {
    let rest = s.strip_prefix('-').unwrap_or(s);
    let Some((y, md)) = rest.split_once('-') else {
        return false;
    };
    let negative = s.starts_with('-');
    let (plus, ydigits) = match y.strip_prefix('+') {
        Some(d) => (true, d),
        None => (false, y),
    };
    if negative && plus
        || !ydigits.bytes().all(|b| b.is_ascii_digit())
        || ydigits.len() < 4
        || ydigits.len() > 10
    {
        return false;
    }
    if ydigits.len() == 4 && plus || ydigits.len() > 4 && !plus && !negative {
        return false;
    }
    let Ok(mut year) = ydigits.parse::<i64>() else {
        return false;
    };
    if negative {
        year = -year;
    }
    if year.abs() > 999_999_999 {
        return false;
    }
    let b = md.as_bytes();
    if b.len() != 5 || b[2] != b'-' || ![b[0], b[1], b[3], b[4]].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let month = ((b[0] - b'0') * 10 + (b[1] - b'0')) as u32;
    let day = ((b[3] - b'0') * 10 + (b[4] - b'0')) as u32;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// `LocalDateValidator.doValidate` outside a profile (the old suite's `ValidatorTest`): `text` parses as a short date
/// of the locale `KeycloakContext.resolveLocale(user)` resolves for `request` in `realm`.
pub(crate) fn local_date_valid(
    realm: &Realm,
    user: Option<&User>,
    request: &crate::http1::Request,
    text: &str,
) -> bool {
    let tag = short_date_locale(realm, user, &request.headers, None);
    java_short_date(text, &ShortDateFormat::for_tag(&tag))
}

/// `DateFormat.getDateInstance(DateFormat.SHORT, Locale.ENGLISH)` (`M/d/yy`) as [`java_short_date`] reads it.
fn java_short_date_en(text: &str) -> bool {
    java_short_date(text, &ShortDateFormat::for_tag("en"))
}

/// One element of a `SimpleDateFormat` short date pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShortDateField {
    Month,
    Day,
    Year,
    /// A literal UTF-16 unit the text must repeat exactly.
    Literal(u16),
}

/// `DateFormat.getDateInstance(DateFormat.SHORT, locale)` of the oracle's JVM, as far as `parse` reads it: the
/// pattern's fields, the exponent separator of the locale's `DecimalFormatSymbols`, the calendar (`th-TH` alone is
/// Buddhist). The data is [`short_dates::SHORT_DATES`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShortDateFormat {
    fields: Vec<ShortDateField>,
    exponent: Vec<u16>,
    buddhist: bool,
}

impl ShortDateFormat {
    /// The format of the language tag (`Locale.forLanguageTag`): the language and region, the script and variants
    /// ignored; the `lang-REGION` entry when the data has one, else the language's, else the root locale's.
    fn for_tag(tag: &str) -> ShortDateFormat {
        let mut parts = tag.split(['-', '_']);
        let language = match parts.next().unwrap_or("").to_ascii_lowercase().as_str() {
            "iw" => "he".to_owned(),
            "in" => "id".to_owned(),
            "ji" => "yi".to_owned(),
            other => other.to_owned(),
        };
        let region = parts
            .find(|p| {
                (p.len() == 2 && p.bytes().all(|b| b.is_ascii_alphabetic()))
                    || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
            })
            .map(str::to_ascii_uppercase);
        let find = |key: &str| short_dates::SHORT_DATES.iter().find(|(k, _, _)| *k == key);
        let entry = region
            .as_ref()
            .and_then(|r| find(&format!("{language}-{r}")))
            .or_else(|| find(&language));
        // The root locale: `y-MM-dd`, exponent `E`.
        let (pattern, exponent) = entry.map_or(("y-MM-dd", "E"), |(_, p, e)| (*p, *e));
        let mut fields = Vec::new();
        let mut quoted = false;
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    fields.push(ShortDateField::Literal(u16::from(b'\'')));
                } else {
                    quoted = !quoted;
                }
                continue;
            }
            if quoted {
                let mut buf = [0u16; 2];
                fields.extend(
                    c.encode_utf16(&mut buf)
                        .iter()
                        .map(|u| ShortDateField::Literal(*u)),
                );
                continue;
            }
            match c {
                'M' | 'd' | 'y' => {
                    let field = match c {
                        'M' => ShortDateField::Month,
                        'd' => ShortDateField::Day,
                        _ => ShortDateField::Year,
                    };
                    // `MM`, `dd`, `yy` read as `M`, `d`, `y` (no abutting numeric fields in any short pattern).
                    if fields.last() != Some(&field) {
                        fields.push(field);
                    }
                }
                other => {
                    let mut buf = [0u16; 2];
                    fields.extend(
                        other
                            .encode_utf16(&mut buf)
                            .iter()
                            .map(|u| ShortDateField::Literal(*u)),
                    );
                }
            }
        }
        ShortDateFormat {
            fields,
            exponent: exponent.encode_utf16().collect(),
            buddhist: region.as_deref() == Some("TH") && language == "th",
        }
    }
}

/// `LocalDateValidator`'s `KeycloakContext.resolveLocale(user)` as a language tag: `en` without internationalization,
/// else the existing user's `locale` attribute, the request's `KEYCLOAK_LOCALE` cookie and `Accept-Language` (each when
/// it matches a supported locale), else the realm's default locale.
fn short_date_locale(
    realm: &Realm,
    user: Option<&User>,
    headers: &[(String, String)],
    login_flow: Option<&crate::theme::messages::locale::LocaleInputs>,
) -> String {
    if let Some(inputs) = login_flow {
        // The authentication session is the context's: its notes come first (`DefaultLocaleSelectorProvider`).
        use crate::theme::messages::locale;
        let mut inputs = inputs.clone();
        inputs.user_attribute = user.and_then(|u| u.first_attribute("locale"));
        let i18n = locale::RealmI18n {
            internationalization_enabled: realm.column_bool("internationalization_enabled"),
            default_locale: realm.default_locale().map(str::to_owned),
            supported_locales: realm.supported_locales(),
        };
        return locale::resolve(&i18n, &inputs).to_language_tag();
    }
    let request = crate::http1::Request {
        method: String::new(),
        target: String::new(),
        headers: headers.to_vec(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    // A user to be created has no `locale` attribute yet: the default user stands for it.
    let none = User::default();
    crate::admin::console::resolve_locale(realm, user.unwrap_or(&none), &request)
}

/// `format.setLenient(false); format.parse(text)`: whether it parses. Each number is read as `DecimalFormat` reads it
/// (sign, Unicode digits, the locale's exponent, `intValue()`); trailing text is ignored; the calendar is
/// `GregorianCalendar` (Julian before 15 October 1582), or `BuddhistCalendar` (years 543 ahead) for `th-TH`.
fn java_short_date(text: &str, format: &ShortDateFormat) -> bool {
    let s: Vec<u16> = text.encode_utf16().collect();
    let mut p = 0;
    let (mut month, mut day, mut year) = (None, None, None);
    for field in &format.fields {
        match field {
            ShortDateField::Literal(unit) => {
                if s.get(p) != Some(unit) {
                    return false;
                }
                p += 1;
            }
            ShortDateField::Month => {
                month = short_date_number(&s, &mut p, false, format);
                if month.is_none() {
                    return false;
                }
            }
            ShortDateField::Day => {
                day = short_date_number(&s, &mut p, false, format);
                if day.is_none() {
                    return false;
                }
            }
            ShortDateField::Year => {
                year = short_date_number(&s, &mut p, true, format);
                if year.is_none() {
                    return false;
                }
            }
        }
    }
    let (Some(month), Some(day), Some(year)) = (month, day, year) else {
        return false;
    };
    let year = i64::from(year) - if format.buddhist { 543 } else { 0 };
    valid_gregorian_calendar_date(year, i64::from(month), i64::from(day))
}

/// One numeric field of [`java_short_date`]: spaces and tabs skipped (`subParse`), then `DecimalFormat.parse` with
/// `parseIntegerOnly` and no grouping, `Number.intValue()`. For the year, exactly two digits are a two-digit year
/// (`SimpleDateFormat`'s default century: 80 years before now to 20 after).
fn short_date_number(
    s: &[u16],
    p: &mut usize,
    year: bool,
    format: &ShortDateFormat,
) -> Option<i32> {
    while s
        .get(*p)
        .is_some_and(|c| *c == u16::from(b' ') || *c == u16::from(b'\t'))
    {
        *p += 1;
    }
    let actual_start = *p;
    let mut i = *p;
    let negative = s.get(i) == Some(&u16::from(b'-'));
    if negative {
        i += 1;
    }
    let mut digits = String::new();
    while let Some(d) = s.get(i).and_then(|c| java_digit(*c)) {
        digits.push(char::from_digit(d, 10).expect("digit"));
        i += 1;
    }
    if digits.is_empty() {
        return None;
    }
    let mut exponent: i64 = 0;
    if s[i..].starts_with(&format.exponent) {
        let mut j = i + format.exponent.len();
        let exp_negative = s.get(j) == Some(&u16::from(b'-'));
        if exp_negative {
            j += 1;
        }
        let mut exp_digits = String::new();
        while let Some(d) = s.get(j).and_then(|c| java_digit(*c)) {
            exp_digits.push(char::from_digit(d, 10).expect("digit"));
            j += 1;
        }
        if let Ok(e) = exp_digits.parse::<i64>() {
            exponent = if exp_negative { -e } else { e };
            i = j;
        }
    }
    *p = i;
    let value = decimal_format_int_value(negative, &digits, exponent);
    if year
        && i - actual_start == 2
        && java_digit(s[actual_start]).is_some()
        && java_digit(s[actual_start + 1]).is_some()
    {
        let century_start = chrono_now_year() + if format.buddhist { 543 } else { 0 } - 80;
        let ambiguous = century_start % 100;
        return Some(value + (century_start / 100) * 100 + if value < ambiguous { 100 } else { 0 });
    }
    Some(value)
}

/// The current year (UTC), for `SimpleDateFormat`'s default century.
fn chrono_now_year() -> i32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    crate::crypto::civil(secs).year as i32
}

/// `DecimalFormat`'s result (`Long` when the value is integral and fits, `Double` otherwise) as `intValue()`.
fn decimal_format_int_value(negative: bool, digits: &str, exponent: i64) -> i32 {
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return 0;
    }
    let significant = digits.trim_end_matches('0');
    let decimal_at = digits.len() as i64 + exponent;
    if decimal_at >= significant.len() as i64 && decimal_at <= 19 {
        let zeros = (decimal_at - significant.len() as i64) as usize;
        let text = format!(
            "{}{significant}{}",
            if negative { "-" } else { "" },
            "0".repeat(zeros)
        );
        if let Ok(v) = text.parse::<i64>() {
            return v as i32;
        }
    }
    let text = format!("{}{digits}e{exponent}", if negative { "-" } else { "" });
    text.parse::<f64>().map_or(0, |d| d as i32)
}

/// Whether a non-lenient `GregorianCalendar` (default cutover, UTC) accepts the year, month (1-based) and day of an
/// AD date.
fn valid_gregorian_calendar_date(year: i64, month: i64, day: i64) -> bool {
    if !(1..=292_278_994).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    if year == 292_278_994 && (month > 8 || month == 8 && day > 17) {
        return false;
    }
    let leap = if year < 1582 {
        year % 4 == 0
    } else {
        year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
    };
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if year == 1582 && month == 10 && (5..=14).contains(&day) {
        return false;
    }
    day <= days
}

/// `new HashMap<>(map)`: a copy (key order is not part of the contract).
pub fn hash_copy<V>(entries: Vec<(String, V)>) -> Vec<(String, V)> {
    let mut map = LinkedMap::sized_for(entries.len());
    for (k, v) in entries {
        map.insert(k, v);
    }
    map.into_vec()
}

/// `CollectionUtil.collectionEquals`: same size and same elements with the same counts.
pub(crate) fn collection_equals(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for s in a {
        *counts.entry(s).or_default() += 1;
    }
    for s in b {
        *counts.entry(s).or_default() -= 1;
    }
    counts.values().all(|c| *c == 0)
}

fn strip_prefix(name: &str) -> &str {
    name.strip_prefix("user.attributes.").unwrap_or(name)
}

/// `String.toLowerCase()` (default locale, as `toLowerCaseSafe`).
pub fn java_lower(s: &str) -> String {
    s.to_lowercase()
}

/// Java's `\p{Cntrl}`: ASCII control characters.
fn cntrl(c: char) -> bool {
    (c as u32) < 0x20 || c as u32 == 0x7f
}

/// Java's `\v`: vertical whitespace.
fn vertical(c: char) -> bool {
    matches!(
        c,
        '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// Java's `\h`: horizontal whitespace.
fn horizontal(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\u{A0}' | '\u{1680}' | '\u{180e}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `PersonNameProhibitedCharactersValidator.PATTERN`.
fn person_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            !(matches!(
                c,
                '<' | '>'
                    | '&'
                    | '"'
                    | '$'
                    | '%'
                    | '!'
                    | '#'
                    | '?'
                    | '§'
                    | ';'
                    | '*'
                    | '~'
                    | '/'
                    | '\\'
                    | '|'
                    | '^'
                    | '='
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '('
                    | ')'
            ) || vertical(c)
                || cntrl(c))
        })
}

/// `UsernameProhibitedCharactersValidator.PATTERN`.
fn username_chars_ok(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            !(matches!(
                c,
                '<' | '>'
                    | '&'
                    | '"'
                    | '\''
                    | '$'
                    | '%'
                    | '!'
                    | '#'
                    | '?'
                    | '§'
                    | ','
                    | ';'
                    | ':'
                    | '*'
                    | '~'
                    | '/'
                    | '\\'
                    | '|'
                    | '^'
                    | '='
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '('
                    | ')'
                    | '`'
            ) || matches!(c, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r')
                || vertical(c)
                || horizontal(c)
                || cntrl(c))
        })
}

/// `Validation.isUsernameValid`: `^[\p{IsLatin}|\p{IsCommon}]+$` (scripts, not script extensions, as in Java).
fn username_script_ok(s: &str) -> bool {
    static USERNAME: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        java_pattern(r"^[\p{IsLatin}|\p{IsCommon}]+$").expect("USERNAME_PATTERN compiles")
    });
    USERNAME.is_match(s).unwrap_or(false)
}

/// `Pattern.compile(pattern)` for `Matcher.matches()`: the whole input must match. Java-only property names are
/// rewritten to the engine's: `\p{IsX}` (script, category or binary property) to `\p{X}`, and the POSIX classes
/// `\p{Lower}` ... `\p{XDigit}` (US-ASCII in Java) to ASCII classes. Anything the engine rejects is an error.
fn java_pattern(pattern: &str) -> Result<fancy_regex::Regex, String> {
    const POSIX: &[(&str, &str)] = &[
        ("Lower", "lower"),
        ("Upper", "upper"),
        ("ASCII", "ascii"),
        ("Alpha", "alpha"),
        ("Digit", "digit"),
        ("Alnum", "alnum"),
        ("Punct", "punct"),
        ("Graph", "graph"),
        ("Print", "print"),
        ("Blank", "blank"),
        ("Cntrl", "cntrl"),
        ("XDigit", "xdigit"),
        ("Space", "space"),
    ];
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut class_depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            if matches!(n, 'p' | 'P') && chars.get(i + 2) == Some(&'{') {
                if let Some(len) = chars[i + 3..].iter().position(|&c| c == '}') {
                    let name: String = chars[i + 3..i + 3 + len].iter().collect();
                    let negated = n == 'P';
                    if let Some((_, posix)) = POSIX.iter().find(|(java, _)| *java == name) {
                        let item = format!("[:{}{posix}:]", if negated { "^" } else { "" });
                        if class_depth > 0 {
                            out.push_str(&item);
                        } else {
                            out.push_str(&format!("[{item}]"));
                        }
                    } else {
                        let name = name.strip_prefix("Is").unwrap_or(&name);
                        out.push_str(&format!("\\{n}{{{name}}}"));
                    }
                    i += 4 + len;
                    continue;
                }
            }
            out.push(c);
            out.push(n);
            i += 2;
            continue;
        }
        match c {
            '[' => class_depth += 1,
            ']' if class_depth > 0 => class_depth -= 1,
            _ => {}
        }
        out.push(c);
        i += 1;
    }
    fancy_regex::Regex::new(&format!("\\A(?:{out})\\z")).map_err(|e| match e {
        // `PatternSyntaxException.getMessage()` (Java reports an unclosed group at the end of the pattern; no caret
        // line when the index is the pattern's length). Other syntax errors keep the engine's text.
        fancy_regex::Error::ParseError(_, fancy_regex::ParseError::UnclosedOpenParen) => {
            format!(
                "Unclosed group near index {}\n{pattern}",
                pattern.encode_utf16().count()
            )
        }
        other => other.to_string(),
    })
}

/// `LOCAL_PART_ATOM`: `[a-z0-9!#$%&'*+/=?^_`{|}~\u0080-￿-]` (case-insensitive).
fn local_atom(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || "!#$%&'*+/=?^_`{|}~-".contains(c)
        || ('\u{80}'..='\u{FFFF}').contains(&c)
}

/// `LOCAL_PART_INSIDE_QUOTES_ATOM` without the escapes.
fn quoted_atom(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || "!#$%&'*.(),<>[]:;  @+/=?^_`{|}~-".contains(c)
        || ('\u{80}'..='\u{FFFF}').contains(&c)
}

/// `LOCAL_PART_PATTERN`: dot-separated atoms or quoted strings.
fn valid_local_part(local: &str) -> bool {
    let chars: Vec<char> = local.chars().collect();
    let mut i = 0;
    loop {
        if chars.get(i) == Some(&'"') {
            i += 1;
            let start = i;
            loop {
                match chars.get(i) {
                    Some('"') => break,
                    Some('\\') if matches!(chars.get(i + 1), Some('\\' | '"')) => i += 2,
                    Some(c) if quoted_atom(*c) => i += 1,
                    _ => return false,
                }
            }
            if i == start {
                return false;
            }
            i += 1;
        } else {
            let start = i;
            while chars.get(i).is_some_and(|c| local_atom(*c)) {
                i += 1;
            }
            if i == start {
                return false;
            }
        }
        match chars.get(i) {
            None => return true,
            Some('.') => i += 1,
            _ => return false,
        }
    }
}

/// `DOMAIN`: labels of `[a-z\u0080-￿0-9!#$%&'*+/=?^`{|}~]` with inner dashes, dot-separated; or `[a.b.c.d]`.
fn valid_domain(domain: &str) -> bool {
    if let Some(ip) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        let parts: Vec<&str> = ip.split('.').collect();
        return parts.len() == 4
            && parts
                .iter()
                .all(|p| (1..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_digit()));
    }
    let label_char = |c: char| {
        c.is_ascii_alphanumeric()
            || "!#$%&'*+/=?^`{|}~".contains(c)
            || ('\u{80}'..='\u{FFFF}').contains(&c)
    };
    !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.chars().all(|c| c == '-' || label_char(c))
                && label.chars().next_back().is_some_and(label_char)
                && label.chars().next().is_some_and(label_char)
        })
}

/// `EmailValidationUtil.isValidEmail`.
pub fn valid_email(value: &str, max_local: usize) -> bool {
    let Some(at) = value.rfind('@') else {
        return false;
    };
    let (local, domain) = (&value[..at], &value[at + 1..]);
    if local.encode_utf16().count() > max_local || !valid_local_part(local) {
        return false;
    }
    !domain.ends_with('.') && domain.len() <= 255 && valid_domain(domain)
}

/// The user lookups the duplicate validators need: ids of the realm's users by username or email.
pub struct Lookup {
    pub by_username: HashMap<String, String>,
    /// Email to ids (several when duplicates are allowed).
    pub by_email: HashMap<String, Vec<String>>,
    /// The `ModelException` message an enabled user storage provider's `getUserByUsername` throws when the local
    /// store has no such user (`UserStorageManager.tryResolveFederatedUser`): Kerberos without a reachable KDC,
    /// "Kerberos unreachable". `None` when no provider is consulted or none throws.
    pub user_storage_failure: Option<String>,
    /// The exception a lookup threw during validation: `UserProfile.validate()` stops there and the caller answers
    /// it (`catch (ModelException)`), whatever the validators found.
    pub thrown: std::cell::RefCell<Option<String>>,
    /// `OrganizationMemberValidator` input, resolved by the caller (the validator needs the organization of the
    /// user or of the brokered login): `None` when the validator is skipped (no organization resolves, or the user is
    /// not a member outside `IDP_REVIEW`).
    pub organization: Option<OrganizationMember>,
}

/// What `OrganizationMemberValidator.validateEmailDomain` expects of the email once an organization resolved.
#[derive(Clone, Debug, Default)]
pub struct OrganizationMember {
    /// The email domains the member's email may have; empty: no domain check (no domain set, an unmanaged user, or
    /// a broker of another organization).
    pub expected_domains: Vec<String>,
}

impl Lookup {
    /// The lookups over the realm's `user_entity` rows (no user storage provider consulted).
    pub fn of_users(users: &crate::store::Rows) -> Lookup {
        let mut l = Lookup {
            by_username: HashMap::new(),
            by_email: HashMap::new(),
            user_storage_failure: None,
            thrown: Default::default(),
            organization: None,
        };
        for r in users.iter() {
            let id = r.str("id").to_owned();
            l.by_username
                .insert(r.str("username").to_lowercase(), id.clone());
            if let Some(e) = r.opt("email") {
                l.by_email.entry(e.to_lowercase()).or_default().push(id);
            }
        }
        l
    }

    /// `UserStorageManager.getUserByUsername`: the local store first, then the enabled providers.
    fn by_username(&self, username: &str) -> Option<String> {
        let found = self.by_username.get(&username.to_lowercase()).cloned();
        if found.is_none()
            && let Some(e) = &self.user_storage_failure
        {
            self.thrown.borrow_mut().get_or_insert_with(|| e.clone());
        }
        found
    }

    /// The exception a lookup threw while validating, if any.
    pub fn thrown(&self) -> Option<String> {
        self.thrown.borrow().clone()
    }

    /// `getUserByEmail` throws `ModelDuplicateException` when several users share the email.
    fn email_duplicated(&self, email: &str) -> bool {
        self.by_email
            .get(&email.to_lowercase())
            .is_some_and(|ids| ids.len() > 1)
    }

    fn by_email(&self, email: &str) -> Option<String> {
        self.by_email
            .get(&email.to_lowercase())
            .and_then(|ids| ids.first().cloned())
    }
}

/// The `USER_API` metadata of a realm with configuration `config` (`createUserResourceValidation`, then
/// `createUserDefinedProfileDecorator`), in `guiOrder` order.
fn metadata(realm: &Realm, config: &Config, context: Context) -> Vec<Metadata> {
    let _ = realm;
    let default = Config::default_config();
    let registration = context == Context::Registration;
    let update_profile = context == Context::UpdateProfile;
    let update_email = context == Context::UpdateEmail;
    let idp_review = context == Context::IdpReview;
    // `createDefaultProfile` for the self-service contexts (ACCOUNT, REGISTRATION, UPDATE_PROFILE, UPDATE_EMAIL).
    let account = context == Context::Account || registration || update_profile || update_email;
    // `createUserResourceValidation` (USER_API) or `createDefaultProfile` (ACCOUNT, through `createAccountProfile`;
    // REGISTRATION, through `createRegistrationUserCreationProfile`, which adds its own validators).
    let mut username_validators = if idp_review {
        // `createBrokeringProfile`: the username's only built-in validator.
        vec![Validator::new("up-brokering-federated-username-has-value")]
    } else {
        vec![
            Validator::new("up-username-has-value"),
            Validator::new("up-duplicate-username"),
        ]
    };
    if account {
        username_validators.push(Validator::new("up-username-mutation"));
    }
    if registration {
        username_validators.extend([
            Validator::new("up-registration-email-as-username-username-value"),
            Validator::new("up-registration-username-exists"),
            Validator::new("up-username-has-value"),
        ]);
    }
    let mut username = Metadata::base(USERNAME, -2, username_validators);
    username.write.push(Access::EditUsername);
    if registration || update_profile || idp_review {
        // `readUsernameCondition`: `!registrationEmailAsUsername` in REGISTRATION (the same as editing with no user);
        // in UPDATE_PROFILE `!registrationEmailAsUsername && editUsernameAllowed`, the same as editing with a user.
        username.read.push(Access::EditUsername);
    }
    if update_email {
        // `readUsernameCondition`: never in UPDATE_EMAIL.
        username.read.push(Access::Never);
    }
    username.display_name = Some("${username}".into());
    let mut email_validators = Vec::new();
    if idp_review {
        // `createBrokeringProfile`: a blank or missing email fails (`fail-on-null`), nothing else is built in.
        email_validators.push(Validator {
            id: "up-blank-attribute-value".into(),
            config: vec![
                ("error-message".into(), string("missingEmailMessage")),
                ("fail-on-null".into(), Json::Bool(true)),
            ],
        });
    } else if account {
        email_validators.push(Validator {
            id: "up-blank-attribute-value".into(),
            config: vec![
                ("error-message".into(), string("missingEmailMessage")),
                ("fail-on-null".into(), Json::Bool(false)),
            ],
        });
    }
    if !idp_review {
        email_validators.extend([
            Validator::new("up-duplicate-email"),
            Validator::new("up-email-exists-as-username"),
            Validator {
                id: "email".into(),
                config: vec![("ignore.empty.value".into(), Json::Bool(true))],
            },
        ]);
    }
    if registration {
        email_validators.push(Validator::new(
            "up-registration-email-as-username-email-value",
        ));
    }
    let mut email = Metadata::base(EMAIL, -1, email_validators);
    if registration {
        // `editEmailCondition` and `readEmailCondition`: always in REGISTRATION; the annotation decorator as in
        // ACCOUNT.
        email.write.push(Access::Always);
        email.annotations = Some(Vec::new());
    } else if account {
        // `editEmailCondition` / `readEmailCondition`; `getEmailAnnotationDecorator` answers the configured
        // annotations, or an empty map, with the update-email flow off.
        email.write.push(Access::EditEmail);
        if update_profile {
            // `readEmailCondition`, which in ACCOUNT and UPDATE_EMAIL always answers true.
            email.read.push(Access::ReadEmail);
        }
        email.annotations = Some(Vec::new());
    } else {
        email.write.push(Access::Always);
    }
    email.display_name = Some("${email}".into());
    let mut locale = Metadata::base(LOCALE, -1, Vec::new());
    locale.write.push(Access::Internationalization);
    locale.read.push(Access::Internationalization);
    locale.required = Requirement::Never;
    let mut pending = Metadata::base(EMAIL_PENDING, -1, Vec::new());
    // `isUpdateEmailFeatureEnabled`: the UPDATE_EMAIL required action enabled (disabled by default).
    pending.write.push(Access::EmailPending);
    pending.read.push(Access::EmailPending);
    pending.display_name = Some("${emailPendingVerification}".into());
    pending.required = Requirement::Never;
    let mut terms = Metadata::base(TERMS_AND_CONDITIONS, -1, Vec::new());
    terms.write.push(Access::Never);
    terms.read.push(Access::TermsAndConditions);
    terms.display_name = Some("${termsAndConditionsUserAttribute}".into());
    terms.required = Requirement::Never;
    // `createBrokeringProfile` has the username and the email only, the email without conditions or annotation
    // decorator (the `else` arm above).
    let mut list = if update_profile || update_email || idp_review {
        vec![username, email]
    } else if account {
        vec![username, email, locale]
    } else {
        vec![username, email, locale, pending, terms]
    };

    // Built-in validators of the default configuration give way to the realm's own.
    for m in list
        .iter_mut()
        .filter(|m| m.name == USERNAME || m.name == EMAIL)
    {
        if let Some(ids) = default
            .attribute(&m.name)
            .and_then(|a| a.validations.as_ref())
        {
            for (id, _) in ids {
                m.validators.retain(|v| v.id != *id);
            }
        }
        // `DeclarativeUserProfileProviderFactory` decorates each context's base metadata with the default
        // configuration once (`configureUserProfile` at `init`); only the default's `validations` give way above, so
        // the `AttributeRequiredByMetadataValidator` its `required` adds stays on the built-in attribute whatever the
        // realm configures: an email without `required` is still checked against `EmailRequiredPredicate` (required
        // while the email is the username).
        if default
            .attribute(&m.name)
            .is_some_and(|a| a.required.is_some())
        {
            m.validators
                .push(Validator::new("up-attribute-required-by-metadata-value"));
        }
    }

    let Some(attributes) = &config.attributes else {
        return list;
    };
    let mut gui_order = 0;
    for a in attributes {
        let Some(name) = a.name.clone() else { continue };
        // `UserProfileContext.isAttributeSupported`: UPDATE_EMAIL supports `email` only.
        if update_email && name != EMAIL {
            continue;
        }
        let mut validators: Vec<Validator> = a
            .validations
            .iter()
            .flatten()
            .map(|(id, c)| {
                // `ValidatorConfig.builder().config(map)`: `putAll` into an empty `HashMap` sizes it for the map,
                // then `config(IGNORE_EMPTY_VALUE, true)`.
                let entries = c.clone().unwrap_or_default();
                let mut map = LinkedMap::sized_for(entries.len());
                for (k, v) in entries {
                    map.insert(k, v);
                }
                map.insert("ignore.empty.value".to_owned(), Json::Bool(true));
                Validator {
                    id: id.clone(),
                    config: map.into_vec(),
                }
            })
            .collect();
        if a.required.is_some() {
            validators.push(Validator::new("up-attribute-required-by-metadata-value"));
        }
        let mut required = Requirement::Never;
        let mut required_scopes = None;
        if let Some(rc) = &a.required {
            let scopes = rc.scopes.as_ref().filter(|s| !s.is_empty());
            if rc.is_always() || rc.roles.iter().flatten().any(|r| r == context.role()) {
                required = match scopes {
                    // Scopes apply in the authentication-flow contexts only (every one but `USER_API`).
                    Some(s) if context != Context::UserApi => {
                        required_scopes = Some(s.clone());
                        Requirement::UnlessServiceAccount
                    }
                    Some(_) => Requirement::Never,
                    None => Requirement::UnlessServiceAccount,
                };
            } else if let Some(s) = scopes
                && context != Context::UserApi
            {
                required_scopes = Some(s.clone());
                required = Requirement::UnlessServiceAccount;
            }
        }
        let selector_scopes = a
            .selector
            .as_ref()
            .and_then(|s| s.as_ref())
            .filter(|s| !s.is_empty() && name != USERNAME && name != EMAIL && context.auth_flow())
            .cloned();
        let mut write = Access::Never;
        let mut read = Access::Never;
        if let Some(p) = &a.permissions {
            let edit = p.edit.clone().unwrap_or_default();
            if !edit.is_empty() {
                write = if edit.iter().any(|r| r == context.role()) {
                    Access::Always
                } else {
                    Access::Never
                };
            }
            let view = p.view.clone().unwrap_or_default();
            read = if view.is_empty() {
                write
            } else if view.iter().any(|r| r == context.role()) || write == Access::Always {
                Access::Always
            } else {
                Access::Never
            };
        }
        gui_order += 1;
        validators.push(Validator::new("up-immutable-attribute"));
        if !a.multivalued && !validators.iter().any(|v| v.id == "multivalued") {
            validators.push(Validator {
                id: "multivalued".into(),
                config: vec![("max".into(), string("1"))],
            });
        }
        let group = a.group.clone().filter(|g| {
            config
                .groups
                .iter()
                .flatten()
                .any(|x| x.name.as_deref() == Some(g.as_str()))
        });
        if name == USERNAME || name == EMAIL {
            if a.permissions.as_ref().is_none_or(Permissions::is_empty) {
                write = Access::Always;
                read = Access::Always;
            }
            if name == USERNAME {
                required = Requirement::Username;
            } else {
                required = Requirement::Email(required == Requirement::UnlessServiceAccount);
            }
            let m = list
                .iter_mut()
                .find(|m| m.name == name)
                .expect("built-in attribute");
            if let Some(ann) = &a.annotations {
                m.annotations
                    .get_or_insert_with(Vec::new)
                    .extend(ann.iter().cloned());
            }
            if a.display_name.is_some() {
                m.display_name = a.display_name.clone();
            }
            m.gui_order = gui_order;
            m.group = group;
            m.read.push(read);
            m.write.push(write);
            // `AttributeMetadata.addValidators`: a validator of the same id (`AttributeValidatorMetadata.equals`)
            // already there gives way to the new one.
            m.validators
                .retain(|v| !validators.iter().any(|n| n.id == v.id));
            m.validators.extend(validators);
            m.required = required;
            m.required_scopes = required_scopes;
            m.selector_scopes = selector_scopes;
            m.default_value = a.default_value.clone();
            m.multivalued = a.multivalued;
        } else {
            let mut m = Metadata::base(&name, gui_order, validators);
            m.write = vec![write];
            m.read = vec![read];
            m.required = required;
            m.required_scopes = required_scopes;
            m.selector_scopes = selector_scopes;
            m.annotations = a.annotations.clone();
            m.display_name = a.display_name.clone();
            m.group = group;
            m.default_value = a.default_value.clone();
            m.multivalued = a.multivalued;
            match list.iter().position(|x| x.name == name) {
                Some(i) => list[i] = m,
                None => list.push(m),
            }
        }
    }
    list
}

/// `UpdateEmail.isEnabled(realm)`: the `update-email` feature on and the realm's `UPDATE_EMAIL` required action
/// enabled.
pub fn update_email_enabled(realm: &Realm) -> bool {
    crate::realm::features::enabled("update-email")
        && realm
            .required_actions
            .iter()
            .any(|a| a.alias == "UPDATE_EMAIL" && a.enabled)
}

/// `getEmailAnnotationDecorator` (`AttributeMetadata.getAnnotations(context)`, which the metadata representation
/// reads; the login forms read the raw annotations): with the update-email flow on and the configured email editable
/// by users (and not the username with username edits off), `kc.required.action.supported` joins the email's
/// annotations.
fn email_annotations(
    realm: &Realm,
    config: &Config,
    raw: Option<&Vec<(String, Json)>>,
) -> Option<Vec<(String, Json)>> {
    let decorated = || -> Option<Vec<(String, Json)>> {
        if !update_email_enabled(realm) {
            return None;
        }
        let permissions = config.attribute(EMAIL)?.permissions.as_ref()?;
        let writable = permissions.edit.iter().flatten().any(|r| r == "user");
        let email_username_locked = realm.column_bool("reg_email_as_username")
            && !realm.column_bool("edit_username_allowed");
        if email_username_locked || !writable {
            return None;
        }
        let mut annotations = raw.cloned().unwrap_or_default();
        annotations.retain(|(k, _)| k != "kc.required.action.supported");
        annotations.push(("kc.required.action.supported".into(), Json::Bool(true)));
        Some(annotations)
    };
    decorated().or_else(|| raw.cloned())
}

/// `KerberosConstants.KERBEROS_PRINCIPAL`.
pub const KERBEROS_PRINCIPAL: &str = "KERBEROS_PRINCIPAL";
/// `UserProfileUtil.USER_METADATA_GROUP`.
const USER_METADATA_GROUP: &str = "user-metadata";

/// `UserStorageManager.decorateUserProfile` for the login-flow contexts (`UPDATE_PROFILE`, `UPDATE_EMAIL`), which
/// run for every `UserProfileProvider.create(ctx, ..., user)`: the enabled user storage provider the user's
/// federation link names (the realm's components, as [`Profile::account`] resolves them) decorates the metadata, its
/// added attributes admin-only as in the account context. A decoration `Err` (a configuration that already defines
/// `KERBEROS_PRINCIPAL`) leaves the profile undecorated here: these constructors cannot answer the 500.
fn decorate_login(realm: &Realm, user: &User, config: &Config, metadata: &mut Vec<Metadata>) {
    let Some(link) = user.federation_link.as_deref() else {
        return;
    };
    let Some(provider) = realm.components.iter().find(|c| {
        c.id == link
            && c.provider_type.as_deref() == Some("org.keycloak.storage.UserStorageProvider")
            && c.config
                .iter()
                .find(|(k, _)| k == "enabled")
                .and_then(|(_, v)| v.first())
                .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }) else {
        return;
    };
    let Some(factory) = provider.provider_id.as_deref() else {
        return;
    };
    if let Ok(mut added) = storage_metadata(realm, user, config, metadata, factory) {
        for m in &mut added {
            m.read = vec![Access::Never];
        }
        metadata.extend(added);
    }
}

/// `UserStorageManager.decorateUserProfile`: the attributes the `UserProfileDecorator` of user storage factory
/// `provider` adds to `metadata` for its users. `kerberos` (`KerberosFederationProvider.decorateUserProfile`) adds
/// `KERBEROS_PRINCIPAL` through `UserProfileUtil.createAttributeMetadata`: readable in the admin context
/// (`ONLY_ADMIN_CONDITION`; every profile here is `USER_API`), never writable, never required, no validators, in the
/// `user-metadata` group when the configuration has one, ordered after every attribute (`guiOrder` = the number of
/// distinct names). When the configuration already defines the attribute, `createAttributeMetadata` answers `null`
/// and `Collectors.toMap` throws on it. `ldap` ([`ldap_metadata`]) adds its mappers' and metadata attributes.
/// Factories without a decorator (or without one here yet: `sssd`) add nothing.
fn storage_metadata(
    realm: &Realm,
    user: &User,
    config: &Config,
    metadata: &mut [Metadata],
    provider: &str,
) -> Result<Vec<Metadata>, String> {
    if provider == crate::ldap::PROVIDER_ID {
        return Ok(ldap_metadata(realm, user, config, metadata));
    }
    if provider != "kerberos" {
        return Ok(Vec::new());
    }
    if metadata.iter().any(|m| m.name == KERBEROS_PRINCIPAL) {
        return Err("Uncaught server error: java.lang.NullPointerException".into());
    }
    let distinct = distinct(metadata.iter().map(|m| m.name.as_str())).len();
    let mut m = Metadata::base(
        KERBEROS_PRINCIPAL,
        i32::try_from(distinct).unwrap_or(i32::MAX),
        Vec::new(),
    );
    m.read = vec![Access::Always];
    m.write = vec![Access::Never];
    m.required = Requirement::Never;
    m.group = config
        .groups
        .iter()
        .flatten()
        .any(|g| g.name.as_deref() == Some(USER_METADATA_GROUP))
        .then(|| USER_METADATA_GROUP.to_owned());
    Ok(vec![m])
}

/// `LDAPStorageProvider.decorateUserProfile`: each mapper attribute the profile lacks (readable and writable in
/// admin contexts, no group), then `LDAP_ENTRY_DN` / `LDAP_ID` (admin-readable, never writable, the `user-metadata`
/// group), ordered after every attribute; a `READ_ONLY` provider makes every attribute but `locale` read-only.
fn ldap_metadata(
    realm: &Realm,
    user: &User,
    config: &Config,
    metadata: &mut [Metadata],
) -> Vec<Metadata> {
    let Some((mapped, meta, read_only)) = user
        .federation_link
        .as_deref()
        .and_then(|l| crate::ldap::profile_decoration(realm, l))
    else {
        return Vec::new();
    };
    let mut gui_order =
        i32::try_from(distinct(metadata.iter().map(|m| m.name.as_str())).len()).unwrap_or(i32::MAX);
    let mut added: Vec<Metadata> = Vec::new();
    let defined = |name: &str, added: &[Metadata], metadata: &[Metadata]| {
        metadata.iter().chain(added.iter()).any(|m| m.name == name)
    };
    for name in mapped {
        if defined(&name, &added, metadata) {
            gui_order += 1;
            continue;
        }
        let mut m = Metadata::base(&name, gui_order, Vec::new());
        gui_order += 1;
        m.read = vec![Access::Always];
        m.write = vec![Access::Always];
        m.required = Requirement::Never;
        added.push(m);
    }
    let group = config
        .groups
        .iter()
        .flatten()
        .any(|g| g.name.as_deref() == Some(USER_METADATA_GROUP))
        .then(|| USER_METADATA_GROUP.to_owned());
    for name in meta {
        if defined(name, &added, metadata) {
            continue;
        }
        let mut m = Metadata::base(name, gui_order, Vec::new());
        gui_order += 1;
        m.read = vec![Access::Always];
        m.write = vec![Access::Never];
        m.required = Requirement::Never;
        m.group = group.clone();
        added.push(m);
    }
    if read_only {
        for m in metadata.iter_mut().chain(added.iter_mut()) {
            if m.name != "locale" {
                m.write.push(Access::Never);
            }
        }
    }
    added
}

/// Validators shown in metadata: the ones that are `ConfiguredProvider`s.
fn shown_validator(id: &str) -> bool {
    matches!(
        id,
        "length"
            | "email"
            | "pattern"
            | "options"
            | "multivalued"
            | "integer"
            | "double"
            | "uri"
            | "local-date"
            | "iso-date"
            | "person-name-prohibited-characters"
            | "username-prohibited-characters"
            | "up-username-not-idn-homograph"
    )
}

/// `AttributeChangeListener.onChange(name, user, oldValue)`: an attribute `DefaultUserProfile.updateInternal` wrote,
/// with its values before the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub name: String,
    pub previous: Vec<String>,
}

/// `AttributeGroupMetadata` of an attribute's group.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupMetadata {
    pub name: String,
    pub display_header: Option<String>,
    pub display_description: Option<String>,
    pub annotations: Option<Vec<(String, Json)>>,
}

impl<'a> Profile<'a> {
    /// `UserProfileProvider.create(context, attributes, user)` for any context, with the decorations the per-context
    /// constructors add: the user storage provider of the user's federation link (the realm's enabled component,
    /// [`decorate_login`]'s lookup) decorates the metadata, readable in `USER_API` only. `requested_scopes`: the
    /// names of the authentication session's requested client scopes ([`form::requested_scope_names`]), none without
    /// one (`requestedScopePredicate` is then false).
    pub fn create(
        realm: &'a Realm,
        context: Context,
        user: Option<&'a User>,
        attributes: Vec<(String, Vec<Option<String>>)>,
        requested_scopes: Vec<String>,
    ) -> Profile<'a> {
        let config = Config::of(realm);
        let mut metadata = metadata(realm, &config, context);
        if let Some(user) = user {
            if context == Context::UserApi {
                if let Some(factory) = storage_factory(realm, user)
                    && let Ok(added) =
                        storage_metadata(realm, user, &config, &mut metadata, &factory)
                {
                    metadata.extend(added);
                }
            } else {
                decorate_login(realm, user, &config, &mut metadata);
            }
        }
        Profile::from_metadata(realm, context, config, metadata, user, attributes)
            .with_requested_scopes(requested_scopes)
    }

    /// Whether the profile's metadata (not the unmanaged attributes') names the attribute
    /// (`UserProfileMetadata.getAttribute(name)` non-empty).
    pub fn has_metadata(&self, name: &str) -> bool {
        self.meta(name).is_some()
    }

    /// `Attributes.contains(name)`.
    pub fn contains(&self, name: &str) -> bool {
        self.attributes.iter().any(|(n, _)| n == name)
    }

    /// `Attributes.getFirst(name)`: the first value, `None` for no value.
    pub fn first(&self, name: &str) -> Option<&str> {
        self.get(name).first().map(String::as_str)
    }

    /// `Attributes.getUnmanagedAttributes()`.
    pub fn unmanaged_attributes(&self) -> &[(String, Vec<String>)] {
        &self.unmanaged
    }

    /// `Attributes.getAnnotations(name)`: the metadata's annotations as the context decorates them (the email's
    /// update-email decorator outside `USER_API`); empty for an attribute without metadata.
    pub fn annotations_of(&self, name: &str) -> Option<Vec<(String, Json)>> {
        let Some(m) = self.metadata_of(name) else {
            return Some(Vec::new());
        };
        if m.name == EMAIL && !matches!(self.context, Context::UserApi | Context::IdpReview) {
            email_annotations(self.realm, &self.config, m.annotations.as_ref())
        } else {
            m.annotations
        }
    }

    /// `Attributes.getMetadata(name).getAttributeGroupMetadata()`: the configured group the attribute names.
    pub fn group_of(&self, name: &str) -> Option<GroupMetadata> {
        let group = self.metadata_of(name)?.group?;
        let g = self
            .config
            .groups
            .iter()
            .flatten()
            .find(|g| g.name.as_deref() == Some(group.as_str()))?;
        Some(GroupMetadata {
            name: group,
            display_header: g.display_header.clone(),
            display_description: g.display_description.clone(),
            annotations: g.annotations.clone(),
        })
    }

    /// `DefaultUserProfile.updateInternal(user, removeAttributes, listeners)` over `user` (the model the profile was
    /// created for, or the one `create()` added): the writable attributes by name, each changed one written as
    /// `UserAdapter.setAttribute` / `removeAttribute` write it (a blank value list removes it), a changed email no
    /// longer verified in the contexts that reset it; with `remove_attributes`, the user's attributes the profile does
    /// not hold, unless read-only, removed. `auth_session`: the session has an authentication session (a pending
    /// `UPDATE_EMAIL` then keeps the email). Answers the listener calls, in order.
    pub fn update_user(
        &self,
        user: &mut User,
        remove_attributes: bool,
        auth_session: bool,
    ) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut writable = self.writable();
        writable.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        for (name, updated) in writable {
            let current: Vec<String> = user.attribute_values(&name).into_iter().flatten().collect();
            if collection_equals(&current, &updated) {
                continue;
            }
            // `isIgnoreAttributeUpdate`.
            if !is_root(&name) && !remove_attributes && updated.is_empty() {
                continue;
            }
            if name == EMAIL
                && auth_session
                && user.required_actions.iter().any(|a| a == "UPDATE_EMAIL")
            {
                continue;
            }
            if updated.iter().all(|v| v.trim().is_empty()) {
                remove_user_attribute(user, &name);
            } else {
                let kept: Vec<String> = updated
                    .into_iter()
                    .filter(|v| !v.trim().is_empty())
                    .collect();
                set_user_attribute(user, &name, kept);
            }
            // `UserProfileContext.isResetEmailVerified`.
            if name == EMAIL
                && !matches!(
                    self.context,
                    Context::UserApi | Context::Registration | Context::IdpReview
                )
            {
                user.email_verified = false;
            }
            changes.push(Change {
                name,
                previous: current,
            });
        }
        if remove_attributes {
            let held = self.attribute_names();
            for (name, _) in user_attributes(user) {
                if held.contains(&name) || self.is_read_only(&name) {
                    continue;
                }
                let current: Vec<String> =
                    user.attribute_values(&name).into_iter().flatten().collect();
                match name.as_str() {
                    FIRST_NAME => user.first_name = None,
                    LAST_NAME => user.last_name = None,
                    LOCALE => user.attributes.retain(|(n, _)| n != LOCALE),
                    USERNAME | EMAIL => {}
                    _ => user.attributes.retain(|(n, _)| *n != name),
                }
                changes.push(Change {
                    name,
                    previous: current,
                });
            }
        }
        changes
    }

    /// `DefaultUserProfile.create()`'s user factory: `UserProvider.addUser(realm, username)` with the profile's
    /// username, or its email when it has none (`JpaUserProvider.addUser`: a new id, the username lower-cased,
    /// disabled, created now, the realm's enabled default required actions). The caller then runs
    /// [`Profile::update_user`] over it without removing attributes. Default roles and groups are the store's business
    /// and are not modelled on [`User`].
    pub fn new_user(&self) -> User {
        let username = self
            .first(USERNAME)
            .or_else(|| self.first(EMAIL))
            .map(java_lower)
            .unwrap_or_default();
        User {
            id: crate::crypto::uuid_v4(),
            realm_id: self.realm.id.clone(),
            username,
            created_timestamp: Some(crate::clock::system_millis()),
            required_actions: self
                .realm
                .required_actions
                .iter()
                .filter(|a| a.enabled && a.default_action)
                .map(|a| a.alias.clone())
                .collect(),
            ..User::default()
        }
    }
}

/// `UserModel.setAttribute(name, values)` (`UserAdapter`): a root attribute through its setter (the first value), any
/// other replaced by the values.
pub(crate) fn set_user_attribute(user: &mut User, name: &str, values: Vec<String>) {
    let first = values.first().cloned();
    match name {
        FIRST_NAME => user.first_name = first,
        LAST_NAME => user.last_name = first,
        EMAIL => set_user_email(user, first),
        USERNAME => {
            if let Some(u) = first {
                user.username = java_lower(&u);
            }
        }
        _ => {
            user.attributes.retain(|(n, _)| n != name);
            user.attributes
                .extend(values.into_iter().map(|v| (name.to_owned(), v)));
        }
    }
}

/// `UserAdapter.setEmail`: blank is no email, lower-cased.
fn set_user_email(user: &mut User, email: Option<String>) {
    user.email = email
        .filter(|e| !e.trim().is_empty())
        .map(|e| java_lower(&e));
}

/// `UserModel.removeAttribute(name)` (`UserAdapter`): the stored values, or a root attribute's column set to null.
pub(crate) fn remove_user_attribute(user: &mut User, name: &str) {
    if user.attributes.iter().any(|(n, _)| n == name) {
        user.attributes.retain(|(n, _)| n != name);
        return;
    }
    match name {
        FIRST_NAME => user.first_name = None,
        LAST_NAME => user.last_name = None,
        EMAIL => set_user_email(user, None),
        _ => {}
    }
}

/// The factory of the enabled user storage provider the user's federation link names, as [`decorate_login`]
/// resolves it.
fn storage_factory(realm: &Realm, user: &User) -> Option<String> {
    let link = user.federation_link.as_deref()?;
    realm
        .components
        .iter()
        .find(|c| {
            c.id == link
                && c.provider_type.as_deref() == Some("org.keycloak.storage.UserStorageProvider")
                && c.config
                    .iter()
                    .find(|(k, _)| k == "enabled")
                    .and_then(|(_, v)| v.first())
                    .is_none_or(|v| v.eq_ignore_ascii_case("true"))
        })?
        .provider_id
        .clone()
}

impl Profile<'_> {
    /// `UserProfileUtil.createUserProfileMetadata`: the readable managed attributes by `guiOrder`, then the groups.
    pub fn metadata_json(&self) -> String {
        let readable = self.readable();
        let mut metas: Vec<Metadata> = readable
            .iter()
            .filter_map(|(n, _)| self.metadata_of(n))
            .filter(|m| !self.unmanaged.iter().any(|(n, _)| *n == m.name))
            .collect();
        metas.sort_by_key(|m| m.gui_order);
        let attributes: Vec<String> = metas.iter().map(|m| self.attribute_metadata(m)).collect();
        let groups: Vec<String> = self
            .config
            .groups
            .iter()
            .flatten()
            .map(|g| g.to_json(false))
            .collect();
        format!(
            "{{\"attributes\":[{}],\"groups\":[{}]}}",
            attributes.join(","),
            groups.join(",")
        )
    }

    fn attribute_metadata(&self, m: &Metadata) -> String {
        let mut parts = vec![format!("\"name\":{}", json_string(&m.name))];
        // `getAttributeDisplayName`: the name when no display name is set.
        let display = m
            .display_name
            .clone()
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| m.name.clone());
        parts.push(format!("\"displayName\":{}", json_string(&display)));
        parts.push(format!("\"required\":{}", self.is_required(&m.name)));
        parts.push(format!("\"readOnly\":{}", self.is_read_only(&m.name)));
        // The email's annotation decorator of the self-service contexts (`createDefaultProfile`).
        let annotations =
            if m.name == EMAIL && !matches!(self.context, Context::UserApi | Context::IdpReview) {
                email_annotations(self.realm, &self.config, m.annotations.as_ref())
            } else {
                m.annotations.clone()
            };
        if let Some(a) = &annotations {
            let mut out = String::new();
            write_members(&mut out, &rehashed(a));
            parts.push(format!("\"annotations\":{out}"));
        }
        // `Collectors.toMap`: a `HashMap` by validator id.
        let mut validators: LinkedMap<Vec<(String, Json)>> = LinkedMap::new();
        for v in m.validators.iter().filter(|v| shown_validator(&v.id)) {
            validators.insert(v.id.clone(), v.config.clone());
        }
        let mut out = String::from("{");
        for (i, (id, config)) in validators.into_vec().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_string(id));
            out.push(':');
            write_members(&mut out, config);
        }
        out.push('}');
        parts.push(format!("\"validators\":{out}"));
        if let Some(g) = &m.group {
            parts.push(format!("\"group\":{}", json_string(g)));
        }
        parts.push(format!("\"multivalued\":{}", m.multivalued));
        if let Some(d) = &m.default_value {
            parts.push(format!("\"defaultValue\":{}", json_string(d)));
        }
        format!("{{{}}}", parts.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inputs of the legacy suite's `BuiltinValidatorsTest.testDoubleValidator` and `ValidatorTest.testIsoDateValidator`
    /// (`testsuite/integration-arquillian`), plus Java's own `Double.valueOf` and strict `ISO_LOCAL_DATE` edges.
    #[test]
    fn double_and_iso_date_values_parse_as_java_does() {
        for ok in [
            "10",
            "3.14",
            "   3.14   ",
            " 10.5 ",
            "-1e3",
            "1.5d",
            "NaN",
            "-Infinity",
            ".5",
        ] {
            assert!(java_parse_double(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            " ",
            "a",
            "true",
            "abc",
            "inf",
            "nan",
            "1,5",
            "0x10",
            "0xp1",
            "0x1p",
            "0x1.2.3p1",
            "0x1p1.5",
        ] {
            assert!(java_parse_double(bad).is_none(), "{bad}");
        }
        // `Double.parseDouble` of hexadecimal literals on the oracle's JVM (raw bits); 20 000 random literals agreed
        // with that JVM before the table was frozen.
        let hex: &[(&str, Option<u64>)] = &[
            ("0x1p0", Some(0x3ff0000000000000)),
            ("0x1.8p1", Some(0x4008000000000000)),
            ("-0x1p-1074", Some(0x8000000000000001)),
            ("0x1p-1075", Some(0x0)),
            ("0x1.8p-1075", Some(0x1)),
            ("0x1.0000000000001p-1075", Some(0x1)),
            ("0x0.0000000000001p-1022", Some(0x1)),
            ("0x1.fffffffffffffp1023", Some(0x7fefffffffffffff)),
            ("0x1.fffffffffffff8p1023", Some(0x7ff0000000000000)),
            ("0x1.fffffffffffff7ffffffp1023", Some(0x7fefffffffffffff)),
            ("0x1p1024", Some(0x7ff0000000000000)),
            ("0x.8p1", Some(0x3ff0000000000000)),
            ("0x8.p1", Some(0x4030000000000000)),
            ("0X1P1D", Some(0x4000000000000000)),
            ("0x1p1f", Some(0x4000000000000000)),
            (" 0x1p3 ", Some(0x4020000000000000)),
            ("0x1p+3", Some(0x4020000000000000)),
            ("0x1p99999999999999", Some(0x7ff0000000000000)),
            ("0x1p-99999999999999", Some(0x0)),
            ("0x0p0", Some(0x0)),
            ("0x00000.000p5", Some(0x0)),
            ("0x1.00000000000008p0", Some(0x3ff0000000000000)),
            ("0x1.00000000000018p0", Some(0x3ff0000000000002)),
            (
                "0x1.000000000000080000000000000000001p0",
                Some(0x3ff0000000000001),
            ),
            (
                "0x123456789abcdef0123456789abcdefp-3",
                Some(0x47423456789abcdf),
            ),
            ("0x.p1", None),
            ("0xp1", None),
            ("0x1p", None),
            ("0x1", None),
            ("0x1.2.3p1", None),
            ("0x1p1.5", None),
            ("0x1p1d1", None),
            ("0x1pd", None),
            ("+0x1p1", Some(0x4000000000000000)),
            ("0x-1p1", None),
            ("0x1p-1022", Some(0x10000000000000)),
            ("0x1p-1023", Some(0x8000000000000)),
            ("0x0.fffffffffffff8p-1022", Some(0x10000000000000)),
        ];
        for (s, bits) in hex {
            assert_eq!(java_parse_double(s).map(f64::to_bits), *bits, "{s}");
        }
        assert_eq!(java_double_string(1.0), "1.0");
        assert_eq!(java_double_string(-2.5), "-2.5");
        assert_eq!(java_double_string(1e10), "1.0E10");
        assert_eq!(java_double_string(1.5e-5), "1.5E-5");
        for ok in [
            "2021-12-13",
            "2021-01-01",
            "2024-02-29",
            "+12345-01-01",
            "-0001-12-31",
        ] {
            assert!(iso_local_date(ok), "{ok}");
        }
        for bad in [
            "2023-02-29",
            "2021-13-01",
            "2021-1-01",
            "21-01-01",
            "12345-01-01",
            "+2021-01-01",
            "2021-01-01T00:00",
            "01/01/2021",
        ] {
            assert!(!iso_local_date(bad), "{bad}");
        }
    }

    #[test]
    fn the_default_configuration_round_trips_as_the_oracle_serialises_it() {
        let c = Config::default_config();
        assert_eq!(
            c.to_json(true),
            r#"{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}"#
        );
        assert_eq!(c, Config::parse(&c.to_json(false)).unwrap());
    }

    #[test]
    fn config_validation_lists_keycloaks_messages_in_order() {
        let tables = crate::realm::seed::master_realm(None, &Default::default()).unwrap();
        let realm = Realm::from_tables(&tables, "master").unwrap();
        let c = Config::bind(br#"{"attributes":[{"name":"username"},{"name":"email"},{"name":"bad name","validations":{"nope":{}},"permissions":{"view":["x"],"edit":["user","admin"]},"required":{"roles":["y"],"scopes":["zz"]},"group":"g"},{"name":"username"},{"name":""}],"groups":[{}]}"#).unwrap();
        assert_eq!(
            format!("[{}]", c.validate(&realm).join(", ")),
            "[Invalid attribute name (only letters, numbers and '.' '_' '-' special characters allowed): bad name', Validator 'nope' defined for attribute 'bad name' doesn't exist, 'permissions.view' configuration for attribute 'bad name' contains unsupported role 'x', 'required.roles' configuration for attribute 'bad name' contains unsupported role 'y', 'required.scopes' configuration for attribute 'bad name' contains unsupported scope 'zz', Attribute 'bad name' references unknown group 'g', Attribute configuration already exists with 'name':'username', Attribute configuration without 'name' is not allowed, Name is mandatory for groups, found 1 group(s) without name.]"
        );
        let c = Config::bind(br#"{"attributes":[]}"#).unwrap();
        assert_eq!(
            c.validate(&realm),
            [
                "The attribute 'username' can not be removed",
                "The attribute 'email' can not be removed"
            ]
        );
        assert!(matches!(
            Config::bind(br#"{"attributes":[{"name":"username","foo":1}]}"#),
            Err(ConfigError::Bind(
                json::BindError::Unrecognized { column: 42, .. },
                "UPAttribute"
            ))
        ));
    }

    #[test]
    fn validators_follow_keycloaks_patterns() {
        assert!(valid_email("alice@example.com", 64));
        assert!(!valid_email("bad", 64));
        assert!(!valid_email("a@b.", 64));
        assert!(person_name_ok("Jean-Luc O'Neil"));
        assert!(!person_name_ok("<a>"));
        assert!(username_chars_ok("alice.b-c_d@e"));
        assert!(!username_chars_ok("a b"));
        assert!(username_script_ok("alice"));
        assert!(!username_script_ok("аlice"));
        assert!(username_script_ok("jos\u{e9}-1|2@x.org"));
        assert!(!username_script_ok("\u{3b1}lpha"));
        assert!(!username_script_ok("\u{5f20}"));
        assert!(!username_script_ok(""));
    }

    #[test]
    fn read_only_patterns_match_as_get_regex_pattern_string() {
        assert!(read_only_match("LDAP_ID", "LDap_Id"));
        assert!(!read_only_match("LDAP_ID", "LDAP_ID2"));
        assert!(read_only_match(
            "saml.persistent.name.id.for.*",
            "SAML.persistent.name.id.for.foo"
        ));
        assert!(read_only_match("deny*", "deny"));
        assert!(!read_only_match("deny*", "den"));
    }

    #[test]
    fn java_patterns_match_the_whole_value() {
        let m = |p: &str, v: &str| java_pattern(p).unwrap().is_match(v).unwrap();
        assert!(m("[a-z]+", "abc"));
        assert!(!m("[a-z]+", "abc1"));
        assert!(!m("b", "abc"));
        assert!(m("a|ab", "ab"));
        assert!(m(r"^(?=.*\d)[a-z0-9]+$", "ab1"));
        assert!(!m(r"^(?=.*\d)[a-z0-9]+$", "ab"));
        assert!(m(r"(a)\1", "aa"));
        assert!(m(r"\p{Lower}+", "abc"));
        assert!(!m(r"\p{Lower}+", "\u{e9}"));
        assert!(m(r"[\p{Upper}\d]+", "A1"));
        assert!(m(r"\p{IsLatin}+", "\u{e9}a"));
        assert!(m(r"\P{IsLatin}", "1"));
        assert!(java_pattern("(abc").is_err());
    }
}

/// Answers of `DateFormat.getDateInstance(SHORT, Locale.ENGLISH)` from the Java 21 runtime of the oracle image
/// (`quay.io/keycloak/keycloak:26.5.3`), recorded 2026-10-04 (dispatch item 012-2; a further 5000 random dates agreed
/// when this was written). The `new URI` table moved to `java::uri`.
#[cfg(test)]
mod short_date_tests {
    use super::*;

    const SHORT_DATES: &[(&str, bool)] = &[
        ("1/1/20", true),
        ("12/31/99", true),
        ("13/1/20", false),
        ("0/1/20", false),
        ("2/29/20", true),
        ("2/29/21", false),
        ("2/29/00", true),
        ("2/30/20", false),
        ("1/32/20", false),
        ("1/31/2020", true),
        ("01/01/2020", true),
        ("1/1/0", false),
        ("1/1/00", true),
        ("1/1/-5", false),
        ("-1/1/20", false),
        ("1/1", false),
        ("1/1/", false),
        ("1/1/20abc", true),
        ("1/1/2020/x", true),
        (" 1/1/20", true),
        ("1/ 1/20", true),
        ("1/1/ 20", true),
        ("1 /1/20", false),
        ("\t1/1/20", true),
        ("1.5/1/20", false),
        ("1/1/20.5", true),
        ("1E1/1/20", true),
        ("+1/1/20", false),
        ("10/10/1582", false),
        ("10/4/1582", true),
        ("10/15/1582", true),
        ("2/29/1500", true),
        ("2/29/1700", false),
        ("1/1/292278994", true),
        ("1/1/292278995", false),
        ("1/1/99999999999", false),
        ("2020-01-01", false),
        ("1-1-20", false),
        ("abc", false),
        ("١/1/20", true),
        ("1/1/٢٠", true),
        ("1/1/1", true),
        ("1/1/5", true),
        ("1/1/0005", true),
        ("00001/1/20", true),
        ("1/1/20 ", true),
        ("/1/20", false),
        ("1//20", false),
        ("1/1/１２", true),
        ("1/1/46", true),
        ("1/1/45", true),
        ("2/29/2100", false),
        ("2/29/2000", true),
        ("1,000/1/20", false),
        ("9999999999/1/20", false),
        ("4294967297/1/20", true),
    ];

    #[test]
    fn short_dates_follow_the_locale() {
        let on = |tag: &str, text: &str| java_short_date(text, &ShortDateFormat::for_tag(tag));
        assert!(on("de", "13.12.21") && !on("de", "12/13/21"));
        assert!(on("ja", "2021/12/13") && on("fa", "2021/12/13"));
        assert!(on("hu", "2021. 12. 13.") && !on("hu", "2021. 12. 13"));
        assert!(on("ar", "13\u{200f}/12\u{200f}/2021") && !on("ar", "13/12/2021"));
        assert!(on("bg", "13.12.21\u{202f}\u{433}.") && !on("bg", "13.12.21"));
        assert!(on("lt", "2\u{d7}10^3-1-1") && !on("lt", "2E3-1-1"));
        // Buddhist calendar for `th-TH` only: 2564 BE is not a leap year, 2563 BE is.
        assert!(!on("th-TH", "29/2/2564") && on("th-TH", "29/2/2563"));
        assert!(on("th", "29/2/2564") && !on("th", "29/2/2563"));
        // An unknown language is the root locale; a region falls back to its language.
        assert!(on("xx", "2021-12-13") && on("de-CH", "13.12.21") && on("en-GB", "13/12/2021"));
        assert_eq!(
            ShortDateFormat::for_tag("iw"),
            ShortDateFormat::for_tag("he")
        );
    }

    #[test]
    fn short_dates_parse_as_java_date_format_does() {
        for (input, expected) in SHORT_DATES {
            assert_eq!(java_short_date_en(input), *expected, "{input:?}");
        }
    }
}
