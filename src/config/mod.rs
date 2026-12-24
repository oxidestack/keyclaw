//! Keycloak's configuration model: every server option (`options.tsv`, generated from Appendix A of
//! the wire-contract research notes and cross-checked against the oracle's `--help-all`), the config sources
//! with their ordinals (CLI 600, `KC_*` env 500, `keycloak.conf` / `--config-file` 475, persisted build 200,
//! `application.properties` profile defaults, the `config-keystore` 100, option defaults 0), SmallRye's `${...}`
//! expressions, and the value validation messages.

use std::collections::BTreeMap;
use std::sync::OnceLock;

pub mod caches;
pub mod keystore;
pub mod properties;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Int,
    Long,
    Double,
    String,
    File,
    List,
    Enum,
}

#[derive(Debug)]
pub struct OptionDef {
    /// The key as declared, wildcards included (`log-level-<category>`).
    pub key: String,
    pub category: String,
    pub kind: Kind,
    pub default: Option<String>,
    pub expected: Vec<String>,
    pub strict: bool,
    pub build_time: bool,
    pub hidden: bool,
    pub deprecated: bool,
    pub param_label: String,
    /// Declaration order of the option's mapper within Keycloak's mapper groupings.
    pub order: usize,
}

/// `OptionCategory` declaration order.
pub const CATEGORY_ORDER: &[&str] = &[
    "CACHE",
    "CONFIG",
    "DATABASE",
    "DATABASE_DATASOURCES",
    "TRANSACTION",
    "FEATURE",
    "HOSTNAME_V2",
    "HOSTNAME_V1",
    "HTTP",
    "HTTP_ACCESS_LOG",
    "HEALTH",
    "MANAGEMENT",
    "METRICS",
    "PROXY",
    "VAULT",
    "LOGGING",
    "TELEMETRY",
    "TRACING",
    "EVENTS",
    "TRUSTSTORE",
    "SECURITY",
    "EXPORT",
    "IMPORT",
    "OPENAPI",
    "BOOTSTRAP_ADMIN",
    "GENERAL",
];

impl OptionDef {
    /// Where picocli lists the option among a command's options: by category, run-time before build-time, then
    /// mapper declaration order.
    pub fn picocli_rank(&self) -> (usize, bool, usize) {
        let cat = CATEGORY_ORDER
            .iter()
            .position(|c| *c == self.category)
            .unwrap_or(CATEGORY_ORDER.len());
        (cat, self.build_time, self.order)
    }

    /// `log-level-` for `log-level-<category>`.
    pub fn wildcard_prefix(&self) -> Option<&str> {
        self.key.find('<').map(|i| &self.key[..i])
    }

    pub fn case_insensitive(&self) -> bool {
        matches!(
            self.key.as_str(),
            "log-level-<category>"
                | "log-console-level"
                | "log-file-level"
                | "log-syslog-level"
                | "telemetry-logs-level"
        )
    }
}

static REGISTRY: OnceLock<Vec<OptionDef>> = OnceLock::new();
static MAPPER_ORDER: OnceLock<std::collections::HashMap<&'static str, usize>> = OnceLock::new();

/// A non-wildcard option's position in the oracle's `PropertyMappers.getMappers()` order (`mapper_order.txt`), the
/// order `Picocli.validateConfig` walks; options unknown to it sort last.
pub fn mapper_rank(key: &str) -> usize {
    MAPPER_ORDER
        .get_or_init(|| {
            include_str!("mapper_order.txt")
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .enumerate()
                .map(|(i, k)| (k, i))
                .collect()
        })
        .get(key)
        .copied()
        .unwrap_or(usize::MAX)
}

pub fn options() -> &'static [OptionDef] {
    REGISTRY.get_or_init(|| {
        include_str!("options.tsv")
            .lines()
            .filter(|l| !l.is_empty())
            .map(|line| {
                let f: Vec<&str> = line.split('\t').collect();
                let kind = match f[2] {
                    "bool" => Kind::Bool,
                    "int" => Kind::Int,
                    "long" => Kind::Long,
                    "double" => Kind::Double,
                    "list" => Kind::List,
                    "enum" => Kind::Enum,
                    "file" => Kind::File,
                    _ => Kind::String,
                };
                OptionDef {
                    key: f[0].to_owned(),
                    category: f[1].to_owned(),
                    kind,
                    default: Some(f[3]).filter(|d| !d.is_empty()).map(str::to_owned),
                    expected: f[4]
                        .split(';')
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    strict: f[5] == "strict",
                    build_time: f[6] == "build",
                    hidden: f[7] == "hidden",
                    deprecated: f[8] == "deprecated",
                    param_label: f
                        .get(9)
                        .copied()
                        .filter(|l| !l.is_empty())
                        .unwrap_or("value")
                        .to_owned(),
                    order: f.get(10).and_then(|o| o.parse().ok()).unwrap_or(usize::MAX),
                }
            })
            .collect()
    })
}

/// An option resolved for a concrete key: the declaration, and the wildcard value if any.
#[derive(Debug, Clone, Copy)]
pub struct Mapper {
    pub def: &'static OptionDef,
}

fn valid_wildcard_value(v: &str) -> bool {
    !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "[]$-._".contains(c))
}

/// The mapper for an option key without the `kc.` prefix (`http-port`, `log-level-org.keycloak`).
pub fn mapper(key: &str) -> Option<Mapper> {
    let all = options();
    if let Some(def) = all.iter().find(|d| d.key == key) {
        return Some(Mapper { def });
    }
    all.iter()
        .filter_map(|d| {
            let prefix = d.wildcard_prefix()?;
            let rest = key.strip_prefix(prefix)?;
            valid_wildcard_value(rest).then_some((prefix.len(), d))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, def)| Mapper { def })
}

/// The mapper for a CLI key (`--http-port`).
pub fn mapper_by_cli_key(cli: &str) -> Option<Mapper> {
    cli.strip_prefix("--").and_then(mapper)
}

pub fn is_masked(key: &str) -> bool {
    matches!(
        key,
        "bootstrap-admin-client-secret"
            | "bootstrap-admin-password"
            | "cache-embedded-mtls-key-store-password"
            | "cache-embedded-mtls-trust-store-password"
            | "cache-remote-password"
            | "config-keystore-password"
            | "db-password"
            | "https-key-store-password"
            | "https-trust-store-password"
            | "https-management-key-store-password"
            | "tracing-headers"
    ) || key.starts_with("tracing-header-")
        || key.starts_with("db-password-")
}

pub const MASK: &str = "*******";

/// `KC_` + the key with every non-alphanumeric character replaced by `_`, upper-cased.
pub fn env_var_format(key: &str) -> String {
    let body: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("KC_{body}")
}

/// Build-time SPI keys end in `-provider`, `-enabled` or `-provider-default`.
pub fn is_spi_build_time(key: &str) -> bool {
    key.starts_with("spi-")
        && (key.ends_with("-provider")
            || key.ends_with("-enabled")
            || key.ends_with("-provider-default"))
}

/// The options of `DatabasePropertyMappers.getDatabasePropertyMappers` (`DatabasePropertyMappers.java:36-114`, in that
/// order) that have no `-<datasource>` counterpart in `DatabaseOptions.Datasources`.
const DATABASE_OPTIONS_WITHOUT_DATASOURCE: [&str; 4] = [
    "db-postgres-target-server-type",
    "db-pool-max-lifetime",
    "db-enabled-<datasource>",
    "db-url-path",
];

/// `DatabasePropertyMappers.Datasources.appendDatasourceMappers` (`DatabasePropertyMappers.java:246-256`) builds a
/// datasource mapper for each database mapper while the runtime configuration's mappers are set up, and says so at
/// DEBUG for each one it skips. Upstream also runs it twice during the augmentation of a build; those
/// records are the augmentation's, not ported (`docs/divergences.md`).
pub fn log_datasource_mappers() {
    for key in DATABASE_OPTIONS_WITHOUT_DATASOURCE {
        crate::logging::log_lazy(
            crate::logging::Level::Debug,
            "org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers",
            "main",
            1,
            || format!("No datasource option found for '{key}'"),
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Cli,
    Env,
    /// `keycloak.conf`, or the `--config-file` file, by file name.
    File(String),
    Persisted,
    /// The `config-keystore` PKCS12 store's entries (SmallRye's `KeyStoreConfigSource`, ordinal 100).
    Keystore,
    /// `application.properties` profile defaults.
    Classpath,
    SysProp,
    /// The option's declared default.
    Default,
}

impl Source {
    /// The name show-config prints.
    pub fn display(&self) -> String {
        match self {
            Source::Cli => "CLI".into(),
            Source::Env => "ENV".into(),
            Source::File(name) => name.clone(),
            Source::Persisted => "Persisted".into(),
            Source::Keystore => "config-keystore".into(),
            Source::Classpath => "classpath application.properties".into(),
            Source::SysProp => "SysPropConfigSource".into(),
            Source::Default => "default".into(),
        }
    }

    pub fn is_user(&self) -> bool {
        matches!(self, Source::Cli | Source::Env | Source::File(_))
    }
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub value: String,
    pub source: Source,
}

/// Everything the options are read from, for one JVM run.
#[derive(Debug, Default, Clone)]
pub struct Config {
    /// `kc.` keys from the CLI, last occurrence wins.
    pub cli: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub file: Option<(String, BTreeMap<String, String>)>,
    pub persisted: BTreeMap<String, String>,
    /// Whether the persisted source takes part (a `build` validates without it).
    pub use_persisted: bool,
    /// `config-keystore` entries ([`keystore::load`]).
    pub keystore: BTreeMap<String, String>,
    pub profile: String,
    pub system_properties: BTreeMap<String, String>,
    /// The raw process environment, for `${VAR}` expressions.
    pub process_env: BTreeMap<String, String>,
}

impl Config {
    pub fn home(&self) -> String {
        self.system_properties
            .get("kc.home.dir")
            .cloned()
            .unwrap_or_else(|| "/opt/keycloak/bin/..".into())
    }

    /// The `%profile` defaults of `application.properties`.
    fn classpath(&self, key: &str) -> Option<String> {
        let profile = match self.profile.as_str() {
            "dev" => &[
                ("kc.db", "dev-file"),
                ("kc.http-enabled", "true"),
                ("kc.hostname-strict", "false"),
                ("kc.cache", "local"),
                ("kc.spi-theme--cache-themes", "false"),
                ("kc.spi-theme--cache-templates", "false"),
                ("kc.spi-theme--static-max-age", "-1"),
            ][..],
            "nonserver" => &[
                ("kc.http-enabled", "true"),
                ("kc.hostname-strict", "false"),
                ("kc.cache", "local"),
                (
                    "kc.spi-connections-jpa--quarkus--migration-strategy",
                    "validate",
                ),
                ("kc.spi-connections-jpa--quarkus--initialize-empty", "true"),
            ][..],
            _ => &[][..],
        };
        if let Some((_, v)) = profile.iter().find(|(k, _)| *k == key) {
            return Some((*v).to_owned());
        }
        match key {
            "kc.log-console-output" => Some("default".into()),
            "kc.log-file" => Some(format!("{}/data/log/keycloak.log", self.home())),
            _ => None,
        }
    }

    /// The raw value of a `kc.` key with its source, before expression expansion, from the highest-ordinal source.
    pub fn raw(&self, key: &str) -> Option<Resolved> {
        if let Some(v) = self.cli.get(key) {
            return Some(Resolved {
                value: v.clone(),
                source: Source::Cli,
            });
        }
        if let Some(v) = self.env.get(key) {
            return Some(Resolved {
                value: v.clone(),
                source: Source::Env,
            });
        }
        if let Some((name, map)) = &self.file {
            if let Some(v) = map.get(key) {
                return Some(Resolved {
                    value: v.clone(),
                    source: Source::File(name.clone()),
                });
            }
        }
        if let Some(v) = self
            .system_properties
            .get(key)
            .filter(|_| key.starts_with("kc.") && key != "kc.home.dir")
        {
            return Some(Resolved {
                value: v.clone(),
                source: Source::SysProp,
            });
        }
        if let Some(v) = self.classpath(key) {
            return Some(Resolved {
                value: v,
                source: Source::Classpath,
            });
        }
        if self.use_persisted {
            if let Some(v) = self.persisted.get(key) {
                return Some(Resolved {
                    value: v.clone(),
                    source: Source::Persisted,
                });
            }
        }
        if let Some(v) = self.keystore.get(key) {
            return Some(Resolved {
                value: v.clone(),
                source: Source::Keystore,
            });
        }
        if key == "kc.version" {
            return Some(Resolved {
                value: "26.5.3".into(),
                source: Source::SysProp,
            });
        }
        let option = key.strip_prefix("kc.")?;
        let m = mapper(option)?;
        m.def.default.clone().map(|value| Resolved {
            value,
            source: Source::Default,
        })
    }

    /// The expanded value of an option (key without `kc.`), with its source.
    pub fn get(&self, option: &str) -> Result<Option<Resolved>, String> {
        let key = format!("kc.{option}");
        match self.raw(&key) {
            None => Ok(None),
            Some(r) => {
                let value = self.expand(&r.value, &key, 0)?;
                Ok(Some(Resolved {
                    value,
                    source: r.source,
                }))
            }
        }
    }

    /// What an SPI sees for the property a first-class option maps to (`PropertyMapper.getConfigValue` on the `to`
    /// key): the option's own value or default when it has one, else the value set under the `to` key itself, else
    /// under that key's legacy form (`--` as `-`). `--spi-hostname-v2-hostname=x` reaches the hostname provider only
    /// while `hostname` is unset; `--spi-truststore-file-hostname-verification-policy=ANY` never does, as
    /// `tls-hostname-verifier` defaults to `DEFAULT`.
    pub fn mapped_value(&self, option: &str) -> Option<String> {
        if let Some(v) = self.value(option) {
            return Some(v);
        }
        let (_, to, _) = SECOND_CLASS.iter().find(|(from, _, _)| *from == option)?;
        self.value(to)
            .or_else(|| self.value(&to.replace("--", "-")))
    }

    /// The expanded value, or `None` when unset or unexpandable.
    pub fn value(&self, option: &str) -> Option<String> {
        self.get(option).ok().flatten().map(|r| r.value)
    }

    pub fn flag(&self, option: &str) -> bool {
        self.value(option)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    /// SmallRye expressions: `${name}`, `${name:default}`, nested, with `\$` and `$$` escapes. Names resolve to
    /// system properties, environment variables (also by their env-var form) and other config keys.
    pub fn expand(&self, value: &str, key: &str, depth: usize) -> Result<String, String> {
        if depth > 32 || !value.contains('$') {
            return Ok(value.to_owned());
        }
        let chars: Vec<char> = value.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '\\' && chars.get(i + 1) == Some(&'$') {
                out.push('$');
                i += 2;
                continue;
            }
            if c == '$' && chars.get(i + 1) == Some(&'$') && chars.get(i + 2) == Some(&'{') {
                // `$${` is an escaped expression.
                out.push('$');
                i += 2;
                continue;
            }
            if c == '$' && chars.get(i + 1) == Some(&'{') {
                let mut level = 1;
                let mut j = i + 2;
                while j < chars.len() && level > 0 {
                    match chars[j] {
                        '{' => level += 1,
                        '}' => level -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                if level != 0 {
                    out.extend(&chars[i..]);
                    break;
                }
                let inner: String = chars[i + 2..j - 1].iter().collect();
                let (name, default) = split_default(&inner);
                let name = self.expand(&name, key, depth + 1)?;
                match self.lookup(&name, depth) {
                    Some(v) => out.push_str(&v),
                    None => match default {
                        Some(d) => out.push_str(&self.expand(&d, key, depth + 1)?),
                        None => {
                            return Err(format!("Could not expand value {name} in property {key}"));
                        }
                    },
                }
                i = j;
                continue;
            }
            out.push(c);
            i += 1;
        }
        Ok(out)
    }

    fn lookup(&self, name: &str, depth: usize) -> Option<String> {
        if let Some(v) = self.system_properties.get(name) {
            return Some(v.clone());
        }
        if name == "file.separator" {
            return Some("/".into());
        }
        if let Some(v) = self.process_env.get(name) {
            return Some(v.clone());
        }
        let env_form: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        if let Some(v) = self.process_env.get(&env_form) {
            return Some(v.clone());
        }
        if name.starts_with("kc.") {
            let r = self.raw(name)?;
            return self.expand(&r.value, name, depth + 1).ok();
        }
        None
    }
}

fn split_default(inner: &str) -> (String, Option<String>) {
    let mut level = 0;
    for (i, c) in inner.char_indices() {
        match c {
            '{' => level += 1,
            '}' => level -= 1,
            ':' if level == 0 => return (inner[..i].to_owned(), Some(inner[i + 1..].to_owned())),
            _ => {}
        }
    }
    (inner.to_owned(), None)
}

/// The `KC_*` environment as Keycloak's env source maps it: `KC_` stripped, lower-cased, `_` to `-` (so `__` to
/// `--`), `KCKEY_<SUFFIX>` naming the key explicitly, and `log-level-<category>` turning `_` into `.`.
pub fn env_source(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in env {
        let Some(base) = name.strip_prefix("KC_") else {
            continue;
        };
        let key = match env.get(&format!("KCKEY_{base}")) {
            Some(explicit) => format!("kc.{explicit}"),
            None => {
                let conventional = base.to_lowercase().replace('_', "-");
                match mapper(&conventional) {
                    Some(m) if m.def.key == "log-level-<category>" => {
                        format!(
                            "kc.log-level-{}",
                            base["LOG_LEVEL_".len()..].to_lowercase().replace('_', ".")
                        )
                    }
                    _ => format!("kc.{conventional}"),
                }
            }
        };
        out.insert(key, value.clone());
    }
    out
}

/// What a value is checked against; the message names the option as the user spelled it in that source.
pub fn option_and_source(key: &str, source: &Source) -> String {
    match source {
        Source::Cli => format!("'--{key}'"),
        Source::Env => format!("'{}'", env_var_format(key)),
        other => format!("'kc.{key}' in {}", other.display()),
    }
}

/// `PropertyMapper.validateValues`: whitespace in list items, type conversion, expected values.
pub fn validate_value(
    m: &Mapper,
    key: &str,
    value: &str,
    source: &Source,
    config: &Config,
) -> Result<(), String> {
    let def = m.def;
    let who = option_and_source(key, source);
    let multi = def.kind == Kind::List;
    let items: Vec<&str> = if multi {
        java_split(value)
    } else {
        vec![value]
    };
    let mut errors: Vec<String> = Vec::new();
    for v in items {
        if multi && v.trim() != v {
            errors.push(format!(
                "Invalid value for multivalued option {who}: list value '{v}' should not have leading nor trailing whitespace"
            ));
            continue;
        }
        let typed = matches!(def.kind, Kind::Int | Kind::Long | Kind::Double);
        if typed && def.expected.is_empty() {
            if v.is_empty() {
                errors.push(format!("Invalid empty value for option {who}"));
                continue;
            }
            let ok = match def.kind {
                Kind::Int => java_int(v, i32::MIN as i64, i32::MAX as i64),
                Kind::Long => java_int(v, i64::MIN, i64::MAX),
                _ => java_parse_double(v).is_some(),
            };
            if !ok {
                let what = match def.kind {
                    Kind::Int => "an integer",
                    Kind::Long => "a long",
                    _ => "a double",
                };
                errors.push(format!(
                    "Invalid value for option {who}: Expected {what} value, got \"{v}\""
                ));
                continue;
            }
        }
        // Mappers built with `.validator(...)`: the validator replaces the expected-values check.
        if let Some(custom) = custom_validator(&def.key) {
            if let Err(e) = custom(v, config) {
                if e.starts_with(ILLEGAL_ARGUMENT) {
                    return Err(e);
                }
                errors.push(e);
            }
            continue;
        }
        // `CachingPropertyMappers`: `cache-remote-host` keeps its default validator and adds `addValidateEnabled`.
        if def.key == "cache-remote-host" && !remote_infinispan(config) {
            errors.push(format!(
                "cache-remote-host available only when {MULTI_SITE_FEATURE_SET}"
            ));
            continue;
        }
        if def.key == "log-level" {
            if let Err(e) = validate_log_level(v) {
                errors.push(e);
            }
            continue;
        }
        if def.key == "log-level-<category>" {
            if !is_jboss_level(v) {
                errors.push(format!(
                    "Invalid log level: {v}. Possible values are: warn, trace, debug, error, fatal, info."
                ));
            }
            continue;
        }
        // `FeaturePropertyMappers`: `features` and `feature-<name>` have validators; `features-disabled` only its
        // expected values.
        if def.key == "features" {
            if let Err(e) = validate_enabled_feature(v) {
                errors.push(e);
            }
            continue;
        }
        if def.key == "feature-<name>" {
            let feature = key.strip_prefix("feature-").unwrap_or(key);
            if let Err(e) = validate_single_feature(feature, v) {
                errors.push(e);
            }
            continue;
        }
        // `ProxyPropertyMappers.validateAddress`.
        if def.key == "proxy-trusted-addresses" {
            if crate::hostname::Cidr::parse(v).is_none() {
                errors.push(format!(
                    "{v} is not a valid IP address (IPv4 or IPv6) nor valid CIDR notation."
                ));
            }
            continue;
        }
        if !def.expected.is_empty() && def.strict {
            let matches = def.expected.iter().any(|e| e == v)
                || (def.case_insensitive()
                    && def.expected.iter().any(|e| e.eq_ignore_ascii_case(v)));
            if !matches {
                errors.push(format!(
                    "Invalid value for option {who}: {v}. Expected values are{}: {}",
                    if def.case_insensitive() {
                        " (case insensitive)"
                    } else {
                        ""
                    },
                    def.expected.join(", ")
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(".\n"))
    }
}

/// Java's `String.split(",")`: trailing empty strings removed.
pub fn java_split(value: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = value.split(',').collect();
    while parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts == [""] && !value.is_empty() {
        parts.clear();
    }
    parts
}

/// SmallRye's integer converter: `Integer.valueOf` on the trimmed value.
fn java_int(v: &str, min: i64, max: i64) -> bool {
    let t = v.trim();
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && t.parse::<i128>()
            .is_ok_and(|n| n >= min as i128 && n <= max as i128)
}

/// `LogContext.getLevelForName` on the upper-cased name: JBoss and `java.util.logging` level names.
fn is_jboss_level(v: &str) -> bool {
    matches!(
        v.to_uppercase().as_str(),
        "OFF"
            | "FATAL"
            | "ERROR"
            | "WARN"
            | "WARNING"
            | "INFO"
            | "CONFIG"
            | "FINE"
            | "FINER"
            | "FINEST"
            | "DEBUG"
            | "TRACE"
            | "ALL"
            | "SEVERE"
    )
}

/// `LoggingPropertyMappers.validateLogLevel`: `level` or `category:level`.
fn validate_log_level(v: &str) -> Result<(), String> {
    let format_error = || {
        format!(
            "Invalid log category format: {v}. The format is 'category:level' such as 'org.keycloak:debug'."
        )
    };
    let parts: Vec<&str> = v.split(':').collect();
    let level = match parts.as_slice() {
        [level] => level,
        [category, level] => {
            if !valid_wildcard_value(category) {
                return Err(format!("logging category '{category}' is not valid"));
            }
            level
        }
        _ => return Err(format_error()),
    };
    if is_jboss_level(level) {
        Ok(())
    } else {
        Err(format_error())
    }
}

/// Java's `List.toString`.
fn java_list<T: std::fmt::Display>(items: &[T]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    format!("[{}]", items.join(", "))
}

/// `FeatureOptions.getFeatureValues(false, includeProfiles)`.
fn disableable_feature_values(include_profiles: bool) -> Vec<String> {
    let mut all = crate::realm::features::disableable_names();
    if include_profiles {
        all.push("preview".into());
    }
    all.sort();
    all
}

/// `FeaturePropertyMappers.validateFeatureVersions`.
fn validate_feature_versions(feature: &str, version: &str) -> Result<(), String> {
    let versions: Vec<u32> = crate::realm::features::versions(feature)
        .iter()
        .map(|&i| crate::realm::features::catalogue()[i].version)
        .collect();
    if versions.iter().any(|v| Some(*v) == version.parse().ok()) {
        return Ok(());
    }
    Err(format!(
        "Feature '{feature}' has an unrecognized feature version, it should be one of {}",
        java_list(&versions)
    ))
}

/// `FeaturePropertyMappers.validateEnabledFeature`: an entry of `features`.
fn validate_enabled_feature(v: &str) -> Result<(), String> {
    if !crate::realm::features::versions(v).is_empty() || v == "preview" {
        return Ok(());
    }
    // `([^:]+):v(\d+)`, matched whole.
    let versioned = v.split_once(":v").filter(|(name, version)| {
        !name.is_empty()
            && !name.contains(':')
            && !version.is_empty()
            && version.bytes().all(|b| b.is_ascii_digit())
    });
    match versioned {
        Some((name, version)) => validate_feature_versions(name, version),
        None if v.contains(':') => Err(format!(
            "{v} has an invalid format for enabling a feature, expected format is feature:v{{version}}, e.g. docker:v1"
        )),
        None => Err(format!(
            "'{v}' is an unrecognized feature, it should be one of {}",
            java_list(&disableable_feature_values(true))
        )),
    }
}

/// `FeaturePropertyMappers.validateSingleFeature`: `feature-<feature>=<value>`.
fn validate_single_feature(feature: &str, value: &str) -> Result<(), String> {
    if crate::realm::features::versions(feature).is_empty() {
        return Err(format!(
            "'{feature}' is an unrecognized feature, it should be one of {}",
            java_list(&disableable_feature_values(false))
        ));
    }
    // `^v(\d+)$`.
    match value.strip_prefix('v') {
        Some(version) if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) => {
            validate_feature_versions(feature, version)
        }
        _ if value == "enabled" || value == "disabled" => Ok(()),
        _ => Err(format!(
            "Wrong value for feature '{feature}': {value}. You can specify either 'enabled', 'disabled', or specific version (lowercase) that will be enabled"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `mapper_order.txt` covers every non-wildcard option, so an upstream bump that adds one fails here.
    #[test]
    fn every_exact_option_has_a_mapper_rank() {
        let missing: Vec<&str> = options()
            .iter()
            .filter(|d| d.wildcard_prefix().is_none() && mapper_rank(&d.key) == usize::MAX)
            .map(|d| d.key.as_str())
            .collect();
        assert!(missing.is_empty(), "not in mapper_order.txt: {missing:?}");
    }

    #[test]
    fn wildcards_and_exact_keys_resolve() {
        assert_eq!(mapper("http-port").unwrap().def.key, "http-port");
        assert_eq!(mapper("log-level").unwrap().def.key, "log-level");
        assert_eq!(
            mapper("log-level-org.keycloak").unwrap().def.key,
            "log-level-<category>"
        );
        assert_eq!(
            mapper("db-url-host-ds1").unwrap().def.key,
            "db-url-host-<datasource>"
        );
        assert!(mapper("nosuch").is_none());
        assert!(mapper("log-level-").is_none());
    }

    #[test]
    fn env_names_map_as_keycloak_does() {
        let env: BTreeMap<String, String> = [
            ("KC_DB_URL_HOST", "h"),
            ("KC_SPI_KEYS__RSA_GENERATED__KEY_SIZE", "1024"),
            ("KC_LOG_LEVEL_ORG_KEYCLOAK_EVENTS", "debug"),
            ("KC_MYKEY", "debug"),
            ("KCKEY_MYKEY", "log-level-org.foo_bar"),
            ("PATH", "/bin"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let m = env_source(&env);
        assert_eq!(m["kc.db-url-host"], "h");
        assert_eq!(m["kc.spi-keys--rsa-generated--key-size"], "1024");
        assert_eq!(m["kc.log-level-org.keycloak.events"], "debug");
        assert_eq!(m["kc.log-level-org.foo_bar"], "debug");
        assert_eq!(m.len(), 4);
    }

    #[test]
    fn values_are_validated_with_keycloak_messages() {
        let port = mapper("http-port").unwrap();
        assert_eq!(
            validate_value(&port, "http-port", "abc", &Source::Cli, &Config::default())
                .unwrap_err(),
            "Invalid value for option '--http-port': Expected an integer value, got \"abc\""
        );
        let health = mapper("health-enabled").unwrap();
        assert_eq!(
            validate_value(
                &health,
                "health-enabled",
                "maybe",
                &Source::Env,
                &Config::default()
            )
            .unwrap_err(),
            "Invalid value for option 'KC_HEALTH_ENABLED': maybe. Expected values are: true, false"
        );
        let db = mapper("db").unwrap();
        assert_eq!(
            validate_value(
                &db,
                "db",
                "x",
                &Source::File("keycloak.conf".into()),
                &Config::default()
            )
            .unwrap_err(),
            "Invalid value for option 'kc.db' in keycloak.conf: x. Expected values are: dev-file, dev-mem, mariadb, mssql, mysql, oracle, postgres, tidb"
        );
    }

    #[test]
    fn expressions_expand() {
        let mut c = Config::default();
        c.process_env.insert("MYPORT".into(), "7001".into());
        assert_eq!(c.expand("${MYPORT:7000}", "kc.x", 0).unwrap(), "7001");
        assert_eq!(c.expand("${NOPE:7000}", "kc.x", 0).unwrap(), "7000");
        assert_eq!(c.expand("a\\${b}", "kc.x", 0).unwrap(), "a${b}");
        assert!(c.expand("${NOPE}", "kc.x", 0).is_err());
    }

    #[test]
    fn durations_keep_the_fraction_below_a_millisecond_for_the_zero_check() {
        assert_eq!(parse_duration_nanos("PT0.0001S"), Some(100_000));
        assert_eq!(parse_duration("PT0.0001S"), Some(0));
        assert_eq!(parse_duration_nanos("PT0S"), Some(0));
        assert_eq!(parse_duration_nanos("1500ms"), Some(1_500_000_000));
        assert_eq!(parse_duration("PT-0.0015S"), Some(-1));
        assert_eq!(parse_duration("-PT0.0015S"), Some(-1));
        assert_eq!(parse_duration("2s"), Some(2000));
        let interval = mapper("telemetry-metrics-interval").unwrap();
        let accepts = |v: &str| {
            validate_value(
                &interval,
                "telemetry-metrics-interval",
                v,
                &Source::Cli,
                &Config::default(),
            )
        };
        assert!(accepts("PT0.0001S").is_ok());
        assert!(accepts("PT0S").is_err());
        assert!(accepts("PT-0.0001S").is_err());
    }
}

fn list_contains(config: &Config, option: &str, item: &str) -> bool {
    config.value(option).is_some_and(|v| {
        v.split(',')
            .any(|x| x.trim() == item || x.trim().starts_with(&format!("{item}:")))
    })
}

/// `Profile.isFeatureEnabled` on the configuration's profile (any version of `name`).
fn feature(config: &Config, name: &str) -> bool {
    crate::realm::features::configure(config).is_ok_and(|p| p.enabled_version(name).is_some())
}

/// `PropertyMapper.isEnabled` for the options whose mapper is conditional, with the `enabledWhen` text Keycloak
/// prints (`Available only when ...`). Options not listed are always enabled.
pub fn enabled_when(key: &str) -> Option<(&'static str, fn(&Config) -> bool)> {
    fn metrics(c: &Config) -> bool {
        c.flag("metrics-enabled")
    }
    fn ispn(c: &Config) -> bool {
        c.value("cache").is_none_or(|v| v == "ispn")
    }
    fn console(c: &Config) -> bool {
        c.value("log")
            .is_none_or(|v| v.split(',').any(|h| h == "console"))
    }
    fn file(c: &Config) -> bool {
        list_contains(c, "log", "file")
    }
    fn syslog(c: &Config) -> bool {
        list_contains(c, "log", "syslog")
    }
    fn tracing(c: &Config) -> bool {
        c.flag("tracing-enabled")
    }
    fn telemetry_any(c: &Config) -> bool {
        c.flag("telemetry-logs-enabled") || c.flag("telemetry-metrics-enabled") || tracing(c)
    }
    Some(match key {
        "cache-embedded-mtls-enabled" => ("a TCP based cache-stack is used", ispn),
        "cache-embedded-mtls-key-store-file"
        | "cache-embedded-mtls-key-store-password"
        | "cache-embedded-mtls-rotation-interval-days"
        | "cache-embedded-mtls-trust-store-file"
        | "cache-embedded-mtls-trust-store-password" => {
            ("property 'cache-embedded-mtls-enabled' is enabled", |c| {
                ispn(c)
                    && c.value("cache-embedded-mtls-enabled")
                        .is_none_or(|v| v == "true")
            })
        }
        "cache-embedded-network-bind-address"
        | "cache-embedded-network-bind-port"
        | "cache-embedded-network-external-address"
        | "cache-embedded-network-external-port" => {
            ("Infinispan clustered embedded is enabled", ispn)
        }
        "cache-metrics-histograms-enabled"
        | "http-metrics-histograms-enabled"
        | "http-metrics-slos" => ("metrics are enabled", metrics),
        "cache-remote-backup-sites"
        | "cache-remote-password"
        | "cache-remote-port"
        | "cache-remote-tls-enabled"
        | "cache-remote-username" => ("remote host is set", |c| {
            c.value("cache-remote-host").is_some()
        }),
        "cache-stack" => ("'cache' type is set to 'ispn'", ispn),
        "event-metrics-user-enabled" => (
            "metrics are enabled and feature user-event-metrics is enabled",
            |c| metrics(c) && feature(c, "user-event-metrics"),
        ),
        "event-metrics-user-events" | "event-metrics-user-tags" => {
            ("user event metrics are enabled", |c| {
                c.flag("event-metrics-user-enabled")
            })
        }
        "http-access-log-exclude" | "http-access-log-pattern" => {
            ("HTTP Access log is enabled", |c| {
                c.flag("http-access-log-enabled")
            })
        }
        "http-management-health-enabled" => ("health is enabled", |c| c.flag("health-enabled")),
        "log-console-async" | "log-console-color" | "log-console-format" | "log-console-level"
        | "log-console-output" => ("Console log handler is activated", console),
        "hostname"
        | "hostname-admin"
        | "hostname-backchannel-dynamic"
        | "hostname-debug"
        | "hostname-strict" => ("hostname:v2 feature is enabled", |c| feature(c, "hostname")),
        "https-management-cipher-suites"
        | "https-management-protocols"
        | "https-management-certificates-reload-period"
        | "https-management-certificate-file"
        | "https-management-certificate-key-file"
        | "https-management-key-store-file"
        | "https-management-key-store-password" => ("http-management-scheme is inherited", |c| {
            c.value("http-management-scheme")
                .is_none_or(|v| v != "http")
        }),
        "tracing-enabled" => ("'opentelemetry' feature is enabled", |c| {
            feature(c, "opentelemetry")
        }),
        "log-console-async-queue-length" => (
            "Console log handler is activated and asynchronous logging is enabled",
            |c| console(c) && c.flag("log-console-async"),
        ),
        "log-console-include-mdc" => ("Console log handler and MDC logging are activated", |c| {
            console(c) && c.flag("log-mdc-enabled")
        }),
        "log-console-include-trace" => ("Console log handler and Tracing is activated", |c| {
            console(c) && tracing(c)
        }),
        "log-console-json-format" => (
            "Console log handler is activated and output is set to 'json'",
            |c| console(c) && c.value("log-console-output").is_some_and(|v| v == "json"),
        ),
        "log-file" | "log-file-async" | "log-file-format" | "log-file-level"
        | "log-file-output" => ("File log handler is activated", file),
        "log-file-async-queue-length" => (
            "File log handler is activated and asynchronous logging is enabled",
            |c| file(c) && c.flag("log-file-async"),
        ),
        "log-file-include-mdc" => ("File log handler and MDC logging are activated", |c| {
            file(c) && c.flag("log-mdc-enabled")
        }),
        "log-file-include-trace" => ("File log handler and Tracing is activated", |c| {
            file(c) && tracing(c)
        }),
        "log-file-json-format" => (
            "File log handler is activated and output is set to 'json'",
            |c| file(c) && c.value("log-file-output").is_some_and(|v| v == "json"),
        ),
        "log-mdc-enabled" => ("log-mdc preview feature is enabled", |c| {
            feature(c, "log-mdc")
        }),
        "log-mdc-keys" => ("MDC logging is enabled", |c| c.flag("log-mdc-enabled")),
        "log-syslog-app-name"
        | "log-syslog-async"
        | "log-syslog-counting-framing"
        | "log-syslog-endpoint"
        | "log-syslog-format"
        | "log-syslog-level"
        | "log-syslog-max-length"
        | "log-syslog-output"
        | "log-syslog-protocol"
        | "log-syslog-type" => ("Syslog is activated", syslog),
        "log-syslog-async-queue-length" => (
            "Syslog is activated and asynchronous logging is enabled",
            |c| syslog(c) && c.flag("log-syslog-async"),
        ),
        "log-syslog-include-mdc" => ("Syslog handler and MDC logging are activated", |c| {
            syslog(c) && c.flag("log-mdc-enabled")
        }),
        "log-syslog-include-trace" => ("Syslog handler and Tracing is activated", |c| {
            syslog(c) && tracing(c)
        }),
        "log-syslog-json-format" => ("Syslog is activated and output is set to 'json'", |c| {
            syslog(c) && c.value("log-syslog-output").is_some_and(|v| v == "json")
        }),
        "openapi-enabled" => ("OpenAPI feature is enabled", |c| feature(c, "openapi")),
        "openapi-ui-enabled" => ("OpenAPI Endpoint is enabled", |c| c.flag("openapi-enabled")),
        "telemetry-endpoint"
        | "telemetry-protocol"
        | "telemetry-resource-attributes"
        | "telemetry-service-name" => (
            "any of available OpenTelemetry components (Logs, Metrics, Traces) is turned on",
            telemetry_any,
        ),
        "telemetry-logs-enabled" => ("feature 'opentelemetry-logs:v1' is enabled", |c| {
            feature(c, "opentelemetry-logs")
        }),
        "telemetry-logs-endpoint" | "telemetry-logs-level" | "telemetry-logs-protocol" => (
            "Telemetry Logs functionality ('telemetry-logs-enabled') is enabled",
            |c| c.flag("telemetry-logs-enabled"),
        ),
        "telemetry-metrics-enabled" => (
            "metrics and feature 'opentelemetry-metrics:v1' are enabled",
            |c| metrics(c) && feature(c, "opentelemetry-metrics"),
        ),
        "telemetry-metrics-endpoint"
        | "telemetry-metrics-interval"
        | "telemetry-metrics-protocol" => (
            "metrics ('metrics-enabled') and Telemetry Metrics functionality ('telemetry-metrics-enabled') are enabled",
            |c| metrics(c) && c.flag("telemetry-metrics-enabled"),
        ),
        "tracing-compression"
        | "tracing-endpoint"
        | "tracing-header-<header>"
        | "tracing-jdbc-enabled"
        | "tracing-protocol"
        | "tracing-resource-attributes"
        | "tracing-sampler-ratio"
        | "tracing-sampler-type"
        | "tracing-service-name" => ("Tracing is enabled", tracing),
        "tracing-infinispan-enabled" => ("tracing and embedded Infinispan is enabled", |c| {
            tracing(c) && ispn(c)
        }),
        _ => return None,
    })
}

pub fn is_enabled(def: &OptionDef, config: &Config) -> bool {
    enabled_when(&def.key).is_none_or(|(_, f)| f(config))
}

/// When a mapper with a second-class key is enabled, beyond its option's `enabled_when`: the export and import mappers
/// depend on the command and on the exporter or importer in use (`ExportPropertyMappers`, `ImportPropertyMappers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondClassWhen {
    Always,
    /// `c instanceof Export` / `c instanceof Import`.
    Command(&'static str),
    /// `isSingleFileProvider` of the export or import kind.
    SingleFile(&'static str),
    /// `isDirProvider` (`!isSingleFileProvider`) of the export or import kind.
    Dir(&'static str),
}

/// Every non-wildcard mapper whose `to` is a `kc.` key, as `(from option, to key without "kc.", condition)`, in
/// mapper registration order. No wildcard mapper maps to a `kc.` key.
const SECOND_CLASS: &[(&str, &str, SecondClassWhen)] = {
    use SecondClassWhen::*;
    &[
        // CachingPropertyMappers
        ("cache-stack", "spi-cache--embedded--default-stack", Always),
        (
            "cache-config-file",
            "spi-cache-embedded--default--config-file",
            Always,
        ),
        (
            "cache-config-mutate",
            "spi-cache-embedded--default--config-mutate",
            Always,
        ),
        (
            "cache-embedded-mtls-enabled",
            "spi-jgroups-mtls--default--enabled",
            Always,
        ),
        (
            "cache-embedded-mtls-key-store-file",
            "spi-jgroups-mtls--default--keystore-file",
            Always,
        ),
        (
            "cache-embedded-mtls-key-store-password",
            "spi-jgroups-mtls--default--keystore-password",
            Always,
        ),
        (
            "cache-embedded-mtls-trust-store-file",
            "spi-jgroups-mtls--default--truststore-file",
            Always,
        ),
        (
            "cache-embedded-mtls-trust-store-password",
            "spi-jgroups-mtls--default--truststore-password",
            Always,
        ),
        (
            "cache-embedded-mtls-rotation-interval-days",
            "spi-jgroups-mtls--default--rotation",
            Always,
        ),
        (
            "cache-embedded-network-bind-address",
            "spi-cache-embedded--default--network-bind-address",
            Always,
        ),
        (
            "cache-embedded-network-bind-port",
            "spi-cache-embedded--default--network-bind-port",
            Always,
        ),
        (
            "cache-embedded-network-external-address",
            "spi-cache-embedded--default--network-external-address",
            Always,
        ),
        (
            "cache-embedded-network-external-port",
            "spi-cache-embedded--default--network-external-port",
            Always,
        ),
        (
            "cache-remote-host",
            "spi-cache-remote--default--hostname",
            Always,
        ),
        (
            "cache-remote-port",
            "spi-cache-remote--default--port",
            Always,
        ),
        (
            "cache-remote-tls-enabled",
            "spi-cache-remote--default--tls-enabled",
            Always,
        ),
        (
            "cache-remote-username",
            "spi-cache-remote--default--username",
            Always,
        ),
        (
            "cache-remote-password",
            "spi-cache-remote--default--password",
            Always,
        ),
        (
            "cache-metrics-histograms-enabled",
            "spi-cache-embedded--default--metrics-histograms-enabled",
            Always,
        ),
        (
            "cache-remote-backup-sites",
            "spi-cache-remote--default--backup-sites",
            Always,
        ),
        // HostnameV2PropertyMappers
        ("hostname", "spi-hostname--v2--hostname", Always),
        ("hostname-admin", "spi-hostname--v2--hostname-admin", Always),
        (
            "hostname-backchannel-dynamic",
            "spi-hostname--v2--hostname-backchannel-dynamic",
            Always,
        ),
        (
            "hostname-strict",
            "spi-hostname--v2--hostname-strict",
            Always,
        ),
        // VaultPropertyMappers
        ("vault-dir", "spi-vault--file--dir", Always),
        ("vault-file", "spi-vault--keystore--file", Always),
        ("vault-pass", "spi-vault--keystore--pass", Always),
        ("vault-type", "spi-vault--keystore--type", Always),
        // LoggingPropertyMappers
        (
            "log-mdc-enabled",
            "spi-mapped-diagnostic-context--default--enabled",
            Always,
        ),
        (
            "log-mdc-keys",
            "spi-mapped-diagnostic-context--default--mdc-keys",
            Always,
        ),
        // TracingPropertyMappers
        (
            "tracing-infinispan-enabled",
            "spi-cache-embedded--default--tracing-enabled",
            Always,
        ),
        // EventPropertyMappers
        (
            "event-metrics-user-enabled",
            "spi-events-listener--micrometer-user-event-metrics--enabled",
            Always,
        ),
        (
            "event-metrics-user-tags",
            "spi-events-listener--micrometer-user-event-metrics--tags",
            Always,
        ),
        (
            "event-metrics-user-events",
            "spi-events-listener--micrometer-user-event-metrics--events",
            Always,
        ),
        // TruststorePropertyMappers
        (
            "tls-hostname-verifier",
            "spi-truststore--file--hostname-verification-policy",
            Always,
        ),
        // ExportPropertyMappers
        ("exporter", "spi-export--exporter", Always),
        ("file", "spi-export--single-file--file", Command("export")),
        ("dir", "spi-export--dir--dir", Command("export")),
        (
            "realm",
            "spi-export--single-file--realm-name",
            SingleFile("export"),
        ),
        ("realm", "spi-export--dir--realm-name", Dir("export")),
        ("users", "spi-export--dir--users-export-strategy", Always),
        (
            "users-per-file",
            "spi-export--dir--users-per-file",
            Dir("export"),
        ),
        // ImportPropertyMappers
        ("importer", "spi-import--importer", Always),
        ("file", "spi-import--single-file--file", Command("import")),
        ("dir", "spi-import--dir--dir", Command("import")),
        (
            "override",
            "spi-import--single-file--strategy",
            SingleFile("import"),
        ),
        ("override", "spi-import--dir--strategy", Dir("import")),
    ]
};

/// `PropertyMappers.MappersConfig.handleMapper`: a mapper is also found under its `to` key and, for a `kc.spi` one,
/// under the legacy form with every `--` turned into `-`. For such a second-class key (without `kc.`), the first-class
/// option it belongs to and when that mapper is enabled; `CachingPropertyMappers.maxCountOpt` maps
/// `cache-embedded-<cache>-max-count` to `spi-cache-embedded--default--<cache>-max-count`.
pub fn second_class(key: &str) -> Option<(&'static OptionDef, SecondClassWhen)> {
    let matches = |to: &str| key == to || key == to.replace("--", "-");
    let (from, when) = SECOND_CLASS
        .iter()
        .find(|(_, to, _)| matches(to))
        .map(|(from, _, when)| ((*from).to_owned(), *when))
        .or_else(|| {
            options()
                .iter()
                .filter_map(|d| d.key.strip_prefix("cache-embedded-"))
                .filter(|rest| rest.ends_with("-max-count"))
                .find(|rest| matches(&format!("spi-cache-embedded--default--{rest}")))
                .map(|rest| (format!("cache-embedded-{rest}"), SecondClassWhen::Always))
        })?;
    let def = options().iter().find(|d| d.key == from)?;
    Some((def, when))
}

/// The DEPRECATED warning line for an option in use, if it or its value is deprecated.
pub fn deprecation(key: &str, value: &str) -> Option<String> {
    let values = |deprecated: &[&str], note: &str| -> Option<String> {
        let used: Vec<&str> = value
            .split(',')
            .filter(|v| deprecated.contains(v))
            .collect();
        (!used.is_empty()).then(|| format!("\t- {key}={}: {note}", used.join(",")))
    };
    match key {
        "legacy-observability-interface" | "http-accept-non-normalized-paths" => {
            Some(format!("\t- {key}"))
        }
        "tracing-resource-attributes" => Some(format!(
            "\t- {key}: Resource attributes are not directly related to Tracing and you should use the Telemetry option which takes precedence. Use telemetry-resource-attributes."
        )),
        "tracing-service-name" => Some(format!(
            "\t- {key}: Service name is not directly related to Tracing and you should use the Telemetry option which takes precedence. Use telemetry-service-name."
        )),
        "cache-stack" => values(
            &[
                "azure",
                "ec2",
                "google",
                "jdbc-ping-udp",
                "kubernetes",
                "tcp",
                "udp",
            ],
            "Use 'jdbc-ping' instead by leaving it unset.",
        ),
        "event-metrics-user-events" => values(
            &["remove_totp", "update_totp", "update_password"],
            "Use `remove_credential` instead of `remove_totp`, and `update_credential` instead of `update_totp` and `update_password`.",
        ),
        "tls-hostname-verifier" => values(
            &["STRICT", "WILDCARD"],
            "STRICT and WILDCARD have been deprecated, use DEFAULT instead.",
        ),
        _ => None,
    }
}

const MULTI_SITE_FEATURE_SET: &str = "feature 'multi-site' or 'clusterless' is set";

/// `InfinispanUtils.isRemoteInfinispan`: multi-site or clusterless.
pub fn remote_infinispan(config: &Config) -> bool {
    feature(config, "multi-site") || feature(config, "clusterless")
}

/// `MultiSiteUtils.isMultiSiteEnabled`: the `multi-site` feature.
pub fn multi_site(config: &Config) -> bool {
    feature(config, "multi-site")
}

/// `PropertyMapper.isRequired` with its `requiredWhen` text; `cache-remote-host` is the only required option.
pub fn required_when(key: &str, config: &Config) -> Option<&'static str> {
    (key == "cache-remote-host" && remote_infinispan(config)).then_some(MULTI_SITE_FEATURE_SET)
}

type Validator = fn(&str, &Config) -> Result<(), String>;

/// The validators set with `PropertyMapper.Builder.validator`, which replace the expected-values check.
fn custom_validator(key: &str) -> Option<Validator> {
    Some(match key {
        "tracing-endpoint"
        | "telemetry-endpoint"
        | "telemetry-logs-endpoint"
        | "telemetry-metrics-endpoint" => |v, _| validate_endpoint(v),
        "tracing-sampler-ratio" => |v, _| validate_ratio(v),
        "telemetry-metrics-interval" => |v, _| match parse_duration_nanos(v) {
            // `DurationConverter.parseDuration` returns null for a blank value and `validateDuration` calls
            // `isNegative()` on it: an unchecked NullPointerException, so the command fails with exit 1.
            None if v.trim().is_empty() => Err(format!(
                "{ILLEGAL_ARGUMENT}Cannot invoke \"java.time.Duration.isNegative()\" because \"duration\" is null"
            )),
            Some(d) if d > 0 => Ok(()),
            _ => Err("Duration specified via 'telemetry-metrics-interval' is invalid.".into()),
        },
        "log-syslog-max-length" => |v, _| validate_memory_size(v),
        "cache-config-file" => |v, c| {
            let path = std::path::Path::new(&c.home())
                .join("conf")
                .join(v.trim_start_matches('/'));
            if path.exists() {
                Ok(())
            } else {
                Err(format!(
                    "Cache config file '{v}' does not exist in the conf directory"
                ))
            }
        },
        "cache-embedded-mtls-key-store-file" => |v, c| {
            check_valid_keystore(
                v,
                c,
                "cache-embedded-mtls-key-store-file",
                "cache-embedded-mtls-key-store-password",
            )
        },
        "cache-embedded-mtls-trust-store-file" => |v, c| {
            check_valid_keystore(
                v,
                c,
                "cache-embedded-mtls-trust-store-file",
                "cache-embedded-mtls-trust-store-password",
            )
        },
        "cache-embedded-mtls-key-store-password" => |_, c| {
            check_option_present(
                c,
                "cache-embedded-mtls-key-store-password",
                "cache-embedded-mtls-key-store-file",
            )
        },
        "cache-embedded-mtls-trust-store-password" => |_, c| {
            check_option_present(
                c,
                "cache-embedded-mtls-trust-store-password",
                "cache-embedded-mtls-trust-store-file",
            )
        },
        "cache-embedded-mtls-rotation-interval-days" => |v, _| {
            let v = v.trim();
            if v.is_empty() {
                return Err(
                    "Option 'cache-embedded-mtls-rotation-interval-days' must not be empty.".into(),
                );
            }
            match v.parse::<i32>() {
                Ok(n) if n > 0 => Ok(()),
                _ => Err("JGroups MTLS certificate rotation in 'cache-embedded-mtls-rotation-interval-days' option must positive.".into()),
            }
        },
        "cache-remote-username" => {
            |_, c| caching_option_present(c, "cache-remote-username", "cache-remote-password")
        }
        "cache-remote-password" => {
            |_, c| caching_option_present(c, "cache-remote-password", "cache-remote-username")
        }
        // The proxy-headers conflict is checked by the caller; the expected values are not.
        "proxy-protocol-enabled" => |_, _| Ok(()),
        _ => return None,
    })
}

/// `Configuration.getOptionalKcValue(...).isPresent()`.
fn kc_value_present(config: &Config, option: &str) -> bool {
    config.value(option).is_some()
}

/// `CachingPropertyMappers.checkOptionPresent`.
fn check_option_present(config: &Config, option: &str, required: &str) -> Result<(), String> {
    if kc_value_present(config, required) {
        Ok(())
    } else {
        Err(format!(
            "The option '{option}' requires '{required}' to be enabled."
        ))
    }
}

/// `CachingPropertyMappers.checkValidKeystore`: the password must be set and the file must exist.
fn check_valid_keystore(
    store: &str,
    config: &Config,
    option: &str,
    required: &str,
) -> Result<(), String> {
    check_option_present(config, option, required)?;
    if std::path::Path::new(store).exists() {
        Ok(())
    } else {
        Err(format!(
            "{ILLEGAL_ARGUMENT}The '{option}' file '{store}' does not exist."
        ))
    }
}

/// `CachingPropertyMappers.validateCachingOptionIsPresent`.
fn caching_option_present(config: &Config, set: &str, required: &str) -> Result<(), String> {
    if kc_value_present(config, required) {
        Ok(())
    } else {
        Err(format!(
            "The option '{required}' is required when '{set}' is set."
        ))
    }
}

/// `TelemetryPropertyMappers.validateEndpoint`: `new URL(value).toURI()` must succeed.
fn validate_endpoint(v: &str) -> Result<(), String> {
    if v.trim().is_empty() {
        return Err("Specified Endpoint URL must not be empty.".into());
    }
    if java_url_to_uri(v) {
        Ok(())
    } else {
        Err("Specified Endpoint URL is invalid.".into())
    }
}

/// `new URL(v).toURI()` succeeds: the JDK's `URL` parser with the protocol handlers `http`, `https`, `ftp`, `file`,
/// `mailto`, `jar` and `jrt`, then `URI`'s parser on `URL.toExternalForm()`.
fn java_url_to_uri(v: &str) -> bool {
    java_url_external_form(v).is_some_and(|form| java_uri_valid(&form))
}

/// `java.net.URL(String)` (`URLStreamHandler.parseURL` without a context): the external form, `None` when it throws.
fn java_url_external_form(spec: &str) -> Option<String> {
    let spec = spec.trim_matches(|c: char| c <= ' ');
    let colon = spec.find(':')?;
    let protocol = &spec[..colon];
    let mut chars = protocol.chars();
    if !chars.next()?.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let lower = protocol.to_ascii_lowercase();
    let rest = &spec[colon + 1..];
    if !matches!(
        lower.as_str(),
        "http" | "https" | "ftp" | "file" | "mailto" | "jar" | "jrt"
    ) {
        return None;
    }
    if lower == "jar" {
        // `sun.net.www.protocol.jar.Handler`: the part before the last `!/` is itself a URL.
        let (inner, _) = rest.rsplit_once("!/")?;
        let inner = inner.split_once('#').map_or(inner, |(a, _)| a);
        java_url_external_form(inner)?;
    }
    let (body, reference) = match rest.split_once('#') {
        Some((b, r)) => (b, Some(r)),
        None => (rest, None),
    };
    let (authority, path_and_query) = if let Some(after) = body.strip_prefix("//") {
        let end = after
            .find('/')
            .or_else(|| after.find('?'))
            .unwrap_or(after.len());
        (Some(&after[..end]), &after[end..])
    } else {
        (None, body)
    };
    if let Some(a) = authority {
        java_url_authority_ok(a)?;
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let mut form = format!("{lower}:");
    if let Some(a) = authority.filter(|a| !a.is_empty()) {
        form.push_str("//");
        form.push_str(a);
    }
    form.push_str(path);
    if let Some(q) = query {
        form.push('?');
        form.push_str(q);
    }
    if let Some(r) = reference {
        form.push('#');
        form.push_str(r);
    }
    Some(form)
}

/// The host and port parsing of `URLStreamHandler.parseURL`: a port that is not an `int` or is below -1 throws.
fn java_url_authority_ok(authority: &str) -> Option<()> {
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let port = if host.starts_with('[') {
        let close = host.find(']')?;
        let after = &host[close + 1..];
        match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return None,
        }
    } else {
        host.split_once(':').map(|(_, p)| p)
    };
    if let Some(p) = port.filter(|p| !p.is_empty()) {
        let digits = p.strip_prefix(['+', '-']).unwrap_or(p);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.parse::<i32>().ok()? < -1 {
            return None;
        }
    }
    Some(())
}

/// `new URI(s)` succeeds (RFC 2396 with the JDK's additions: `[` `]` in a query, fragment or opaque part, IPv6
/// literals and "other" characters that are neither control nor space characters).
fn java_uri_valid(s: &str) -> bool {
    let Some((scheme, ssp)) = s.split_once(':') else {
        return false;
    };
    let mut sc = scheme.chars();
    if !sc.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !sc.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return false;
    }
    let (ssp, fragment) = match ssp.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (ssp, None),
    };
    if ssp.is_empty() {
        return false;
    }
    if fragment.is_some_and(|f| !uri_chars(f, |c| uri_reserved(c) || uri_unreserved(c))) {
        return false;
    }
    let uric = |c: char| uri_reserved(c) || uri_unreserved(c);
    let Some(hier) = ssp.strip_prefix('/') else {
        return uri_chars(ssp, uric);
    };
    let (authority, rest) = match hier.strip_prefix('/') {
        Some(after) => {
            let end = after.find(['/', '?']).unwrap_or(after.len());
            (Some(&after[..end]), &after[end..])
        }
        None => (None, ssp),
    };
    if let Some(a) = authority {
        if a.is_empty() || !uri_authority_ok(a) {
            return false;
        }
    }
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    uri_chars(path, |c| uri_unreserved(c) || ":@&=+$,/;".contains(c))
        && query.is_none_or(|q| uri_chars(q, uric))
}

fn uri_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-!.~'()*".contains(c)
}

fn uri_reserved(c: char) -> bool {
    ";/?:@&=+$,[]".contains(c)
}

/// Every character is allowed by `ok`, is an escape (`%` and two hex digits) or an "other" character.
fn uri_chars(s: &str, ok: impl Fn(char) -> bool) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    for c in s.chars() {
        if c == '%' {
            if !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            {
                return false;
            }
        } else if c.is_ascii() {
            if !ok(c) {
                return false;
            }
        } else if c.is_control() || c.is_whitespace() {
            return false;
        }
        i += c.len_utf8();
    }
    true
}

/// `URI.Parser.parseAuthority`: a server-based authority with a bracketed IPv6 host, else a registry-based one.
fn uri_authority_ok(a: &str) -> bool {
    let reg = |c: char| uri_unreserved(c) || "$,;:@&=+".contains(c);
    if !a.contains('[') {
        return uri_chars(a, reg);
    }
    let host = a.rsplit_once('@').map_or(a, |(_, h)| h);
    if let Some((user, _)) = a.rsplit_once('@') {
        if !uri_chars(user, |c| reg(c) && c != '@') {
            return false;
        }
    }
    let Some(inner) = host.strip_prefix('[') else {
        return false;
    };
    let Some((addr, after)) = inner.split_once(']') else {
        return false;
    };
    let port_ok = after.is_empty()
        || after
            .strip_prefix(':')
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()));
    port_ok && !addr.is_empty() && java_ipv6_ok(addr)
}

/// An IPv6 literal with the optional `%<scope id>` the JDK's parser accepts (alphanumerics, `_`, `.`, `-`).
fn java_ipv6_ok(addr: &str) -> bool {
    let (ip, zone) = match addr.split_once('%') {
        Some((ip, z)) => (ip, Some(z)),
        None => (addr, None),
    };
    zone.is_none_or(|z| {
        !z.is_empty()
            && z.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    }) && ip.parse::<std::net::Ipv6Addr>().is_ok()
}

/// `TracingPropertyMappers.validateRatio`.
fn validate_ratio(v: &str) -> Result<(), String> {
    if v.trim().is_empty() {
        return Err("Ratio in 'tracing-sampler-ratio' option must not be empty.".into());
    }
    match java_parse_double(v) {
        Some(r) if !(r < 0.0 || r > 1.0) => Ok(()),
        _ => Err(
            "Ratio in 'tracing-sampler-ratio' option must be a double value in interval [0,1]."
                .into(),
        ),
    }
}

/// `Double.parseDouble` (`FloatingDecimal.readJavaFormatString`): surrounding characters up to U+0020 are trimmed,
/// then an optional sign and `NaN`, `Infinity`, a decimal or a hexadecimal floating point literal, each with an
/// optional `f`/`F`/`d`/`D` type suffix.
pub fn java_parse_double(v: &str) -> Option<f64> {
    let t = v.trim_matches(|c: char| c <= ' ');
    let (neg, body) = match t.as_bytes().first()? {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let value = match body {
        "NaN" => f64::NAN,
        "Infinity" => f64::INFINITY,
        _ => {
            let digits = body.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(body);
            if body.starts_with("0x") || body.starts_with("0X") {
                java_hex_double(&digits[2..])?
            } else {
                java_decimal_double(digits)?
            }
        }
    };
    Some(if neg { -value } else { value })
}

fn java_decimal_double(s: &str) -> Option<f64> {
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if !(int.bytes().all(|b| b.is_ascii_digit()) && frac.bytes().all(|b| b.is_ascii_digit()))
        || (int.is_empty() && frac.is_empty())
    {
        return None;
    }
    if let Some(e) = exp {
        let d = e.strip_prefix(['+', '-']).unwrap_or(e);
        if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    // Rust's parser accepts the same shapes once the pieces are checked (`5.`, `.5`, `1e-400` included).
    s.parse::<f64>().ok()
}

/// The part after `0x`: `hex* [. hex*] p [+-] digits`, at least one hex digit; the exponent is mandatory.
fn java_hex_double(s: &str) -> Option<f64> {
    let (mantissa, exp) = s.split_once(['p', 'P'])?;
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if !(int.bytes().all(|b| b.is_ascii_hexdigit()) && frac.bytes().all(|b| b.is_ascii_hexdigit()))
        || (int.is_empty() && frac.is_empty())
    {
        return None;
    }
    let d = exp.strip_prefix(['+', '-']).unwrap_or(exp);
    if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let exp: i64 = exp.parse().unwrap_or(if exp.starts_with('-') {
        -100_000
    } else {
        100_000
    });
    let mut value = 0f64;
    let mut scale = 0i64;
    for (i, c) in int.chars().chain(frac.chars()).enumerate() {
        let digit = f64::from(c.to_digit(16)?);
        if i < 30 {
            value = value * 16.0 + digit;
            if i >= int.len() {
                scale -= 4;
            }
        } else if i < int.len() {
            scale += 4;
        }
    }
    if value == 0.0 {
        return Some(0.0);
    }
    let e = (exp + scale).clamp(-5_000, 5_000) as i32;
    // `powi` on 2.0 is exact until it overflows or underflows, in which case the ratio is out of range anyway.
    Some(value * 2f64.powi(e))
}

/// Quarkus' `MemorySizeConverter` accepts the value.
pub fn memory_size_valid(v: &str) -> bool {
    validate_memory_size(v).is_ok()
}

/// `LoggingPropertyMappers.validateSyslogMaxLength`: Quarkus' `MemorySizeConverter`.
fn validate_memory_size(v: &str) -> Result<(), String> {
    let t = v.trim();
    let digits = t.trim_end_matches(|c: char| "BbKkMmGgTtPpEeZzYy".contains(c));
    let ok = t.is_empty()
        || (!digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && t.len() - digits.len() <= 1);
    if ok {
        Ok(())
    } else {
        Err(format!(
            "Invalid value for option '--log-syslog-max-length': value {t} not in correct format (regular expression): [0-9]+[BbKkMmGgTtPpEeZzYy]?"
        ))
    }
}

/// Quarkus' `DurationConverter.parseDuration`, in milliseconds: plain digits are seconds, `<n>ms`, `<n>d`, `<n>h`,
/// `<n>m`, `<n>s` sequences, else an ISO-8601 `Duration`. `None` when it cannot be parsed.
pub fn parse_duration(v: &str) -> Option<i128> {
    parse_duration_nanos(v).map(|n| n / 1_000_000)
}

/// [`parse_duration`] in nanoseconds: `java.time.Duration` keeps the fraction of a second to the nanosecond, and
/// the zero check of `validateDuration` must see it (`PT0.0001S` is not zero).
pub fn parse_duration_nanos(v: &str) -> Option<i128> {
    use std::sync::LazyLock;
    static DIGITS: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"^[-+]?\d+$").unwrap());
    static MILLIS: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"^[-+]?\d+(?i:ms)$").unwrap());
    static DIGITS_AND_UNIT: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"^(?:[-+]?\d+(?:\.\d+)?(?i:[hms]))+$").unwrap());
    static DAYS: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"^[-+]?\d+(?i:d)$").unwrap());
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    if DIGITS.is_match(v).unwrap_or(false) {
        return v.parse::<i64>().ok().map(|s| s as i128 * 1_000_000_000);
    }
    if MILLIS.is_match(v).unwrap_or(false) {
        return v[..v.len() - 2]
            .parse::<i64>()
            .ok()
            .map(|ms| i128::from(ms) * 1_000_000);
    }
    if DIGITS_AND_UNIT.is_match(v).unwrap_or(false) {
        return iso_duration(&format!("PT{v}"));
    }
    if DAYS.is_match(v).unwrap_or(false) {
        return iso_duration(&format!("P{v}"));
    }
    iso_duration(v)
}

/// `java.time.Duration.parse` in nanoseconds.
fn iso_duration(v: &str) -> Option<i128> {
    use std::sync::LazyLock;
    static ISO: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"(?i)^([-+]?)P(?:([-+]?[0-9]+)D)?(T(?:([-+]?[0-9]+)H)?(?:([-+]?[0-9]+)M)?(?:([-+]?[0-9]+)(?:[.,]([0-9]{0,9}))?S)?)?$").unwrap()
    });
    let c = ISO.captures(v).ok()??;
    let num = |i: usize| {
        c.get(i)
            .map(|m| m.as_str().parse::<i64>().ok().map(i128::from))
    };
    let (d, h, m, s) = (num(2), num(4), num(5), num(6));
    if c.get(3)
        .is_some_and(|t| t.as_str().eq_ignore_ascii_case("T"))
    {
        return None;
    }
    if d.is_none() && h.is_none() && m.is_none() && s.is_none() {
        return None;
    }
    let get = |x: Option<Option<i128>>| -> Option<i128> { x.map_or(Some(0), |v| v) };
    let secs = get(d)? * 86_400 + get(h)? * 3_600 + get(m)? * 60 + get(s)?;
    let mut nanos = secs * 1_000_000_000;
    if let Some(frac) = c.get(7) {
        let f = format!("{:0<9}", frac.as_str());
        let n: i128 = f[..9].parse().unwrap_or(0);
        let negative_seconds = c.get(6).is_some_and(|m| m.as_str().starts_with('-'));
        nanos += if negative_seconds { -n } else { n };
    }
    if &c[1] == "-" {
        nanos = -nanos;
    }
    Some(nanos)
}

/// Prefixes a validator message that Keycloak raises as an `IllegalArgumentException` rather than a
/// `PropertyException`: it escapes `validateValues` and fails the command as an execution error (exit 1).
pub const ILLEGAL_ARGUMENT: &str = "\u{1}";

static BOUND_PORTS: std::sync::OnceLock<Vec<(&'static str, u16)>> = std::sync::OnceLock::new();

/// Registered once by the server when its listeners are up: the ports they actually bound, by role (`http`, `https`,
/// `management`), for a request handler that calls its own server back (the old suite's CIBA channel).
pub fn register_bound_ports(bound: Vec<(&'static str, u16)>) {
    let _ = BOUND_PORTS.set(bound);
}

/// The port the `role` listener bound, `None` before the server is up or without that listener.
pub fn bound_port(role: &str) -> Option<u16> {
    BOUND_PORTS
        .get()?
        .iter()
        .find_map(|(r, p)| (*r == role).then_some(*p))
}
