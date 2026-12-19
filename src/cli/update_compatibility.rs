//! `kc.sh update-compatibility check|metadata` (`UpdateCompatibilityCheck`, `UpdateCompatibilityMetadata`,
//! `AbstractUpdatesCommand`): the compatibility metadata providers (`CompatibilityMetadataProvider` and its six
//! implementations), the metadata print and file, and the check of a stored file against the current configuration,
//! with upstream's texts and exit codes (`CompatibilityResult.ExitCode`: 0 rolling, 3 recreate; 4 when no version of
//! the `rolling-updates` feature is enabled). The auto-build and `Picocli.validateConfig` around them are
//! `crate::commands`'.
//!
//! The metadata maps are Java `HashMap`s upstream; keyclaw prints and writes them in key order, and checks a
//! provider's attributes and a file's features in key order, so of several incompatible features the first in key
//! order is reported.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::config::{self, Config};
use crate::realm::features::{self, Profile};

/// `CompatibilityResult.ExitCode.ROLLING`.
pub const ROLLING: i32 = 0;
/// `CompatibilityResult.ExitCode.RECREATE`.
pub const RECREATE: i32 = 3;
/// `AbstractAutoBuildCommand.FEATURE_DISABLED_EXIT_CODE`.
pub const FEATURE_DISABLED: i32 = 4;

/// `UpdateCompatibilityCheck.INPUT_OPTION_NAME` and `UpdateCompatibilityMetadata.OUTPUT_OPTION_NAME`.
pub const FILE_OPTION: &str = "--file";

/// `org.infinispan.commons.util.Version.getVersion()` and `org.jgroups.Version.printVersion()` of the 26.5.3
/// distribution: the embedded cache's metadata, which upstream's `UpdateCommandDistTest` compares with its own
/// classpath's.
const INFINISPAN_VERSION: &str = "15.0.19.Final";
const JGROUPS_VERSION: &str = "5.3.16";

/// `Version.VERSION`.
const KEYCLOAK_VERSION: &str = "26.5.3";

/// The feature `AbstractUpdatesCommand` requires in any version.
const ROLLING_UPDATES: &str = "rolling-updates";

pub type Metadata = BTreeMap<String, BTreeMap<String, String>>;

/// `AbstractUpdatesCommand.callCommand`'s feature gate: the error line when no version of `rolling-updates` is enabled.
pub fn feature_disabled(profile: &Profile) -> Option<String> {
    profile.enabled_version(ROLLING_UPDATES).is_none().then(|| {
        format!(
            "Unable to use this command. None of the versions of the feature '{ROLLING_UPDATES}' is enabled."
        )
    })
}

/// `AbstractUpdatesCommand.printPreviewWarning`: `rolling-updates:v2` is a preview feature.
pub fn preview_warning(profile: &Profile) -> Option<String> {
    let v2 = features::catalogue()
        .iter()
        .find(|f| f.name == "ROLLING_UPDATES_V2")?;
    (profile.is_enabled(&v2.name) && matches!(v2.kind.as_str(), "PREVIEW" | "EXPERIMENTAL")).then(|| {
        format!(
            "Warning! This command is '{}' and is not recommended for use in production. It may change or be removed at a future release.",
            v2.kind
        )
    })
}

/// `File.getAbsolutePath`: a relative path is resolved against the working directory, nothing is normalised.
fn absolute(path: &str) -> String {
    let p = Path::new(path);
    if p.is_absolute() {
        return path.to_owned();
    }
    std::env::current_dir()
        .map(|d| d.join(p).to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_owned())
}

/// `AbstractUpdatesCommand.validateFileIsNotDirectory`.
fn not_directory(path: &str) -> Result<(), String> {
    if Path::new(path).is_dir() {
        return Err(format!(
            "Incorrect argument {FILE_OPTION}. Path '{}' is not a valid file.",
            absolute(path)
        ));
    }
    Ok(())
}

/// `UpdateCompatibilityCheck.validateFileParameter`; the error is a `PropertyException` message.
pub fn validate_check_file(file: Option<&str>) -> Result<String, String> {
    let file = file
        .filter(|f| !f.trim().is_empty())
        .ok_or_else(|| format!("Missing required argument: {FILE_OPTION}"))?;
    if !Path::new(file).exists() {
        return Err(format!(
            "Incorrect argument {FILE_OPTION}. Path '{}' not found",
            absolute(file)
        ));
    }
    not_directory(file)?;
    Ok(file.to_owned())
}

/// `UpdateCompatibilityMetadata.validateFileParameter`: the parent directory is created.
pub fn validate_metadata_file(file: Option<&str>) -> Result<Option<String>, String> {
    let Some(file) = file.filter(|f| !f.trim().is_empty()) else {
        return Ok(None);
    };
    if let Some(parent) = Path::new(file)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        if !parent.exists() && std::fs::create_dir_all(parent).is_err() {
            return Err(format!(
                "Incorrect argument {FILE_OPTION}. Unable to create parent directory: {}",
                absolute(&parent.to_string_lossy())
            ));
        }
    }
    not_directory(file)?;
    Ok(Some(file.to_owned()))
}

/// `UpdateCompatibilityMetadata.executeAction`: `Metadata:` and the pretty-printed metadata on stdout, then the
/// compact JSON in the file. Returns the exit code, or the `PropertyException` message.
pub fn metadata(config: &Config, profile: &Profile, file: Option<&str>) -> Result<i32, String> {
    let metadata: Metadata = Provider::ALL
        .iter()
        .map(|p| (p.id().to_owned(), p.metadata(config, profile)))
        .filter(|(_, m)| !m.is_empty())
        .collect();
    let value = serde_json::to_value(&metadata).unwrap_or(Value::Null);
    println!("Metadata:\n{}", crate::exportimport::pretty(&value));
    if let Some(file) = file {
        let compact = serde_json::to_string(&metadata).unwrap_or_default();
        std::fs::write(file, compact)
            .map_err(|_| format!("Unable to write file '{}'", absolute(file)))?;
    }
    Ok(ROLLING)
}

/// `UpdateCompatibilityCheck.executeAction`: every provider id of the file and of the server in order, a
/// `Provider is compatible.` line per compatible one, the first incompatibility's message on stderr and its exit code.
pub fn check(config: &Config, profile: &Profile, file: &str) -> Result<i32, String> {
    let info = read(file)?;
    let mut ids: BTreeSet<&str> = info.keys().map(String::as_str).collect();
    ids.extend(Provider::ALL.iter().map(|p| p.id()));
    for id in ids {
        let Some(provider) = Provider::ALL.iter().find(|p| p.id() == id) else {
            eprintln!("[{id}] Provider not found. Rolling Update is not available.");
            return Ok(RECREATE);
        };
        let other = info.get(id).cloned().unwrap_or_default();
        let result = provider.is_compatible(&other, config, profile);
        if let Outcome::Compatible(id) = &result {
            println!("[{id}] Provider is compatible.");
            continue;
        }
        eprintln!("{}", result.error_message());
        return Ok(RECREATE);
    }
    println!("[OK] Rolling Update is available.");
    Ok(ROLLING)
}

/// `UpdateCompatibilityCheck.readServerInfo`: Jackson reads a `Map<String, Map<String, String>>`, a number or
/// boolean as its text.
fn read(file: &str) -> Result<Metadata, String> {
    let unreadable = || format!("Unable to read file '{}'", absolute(file));
    let text = std::fs::read_to_string(file).map_err(|_| unreadable())?;
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&text) else {
        return Err(unreadable());
    };
    let mut out = Metadata::new();
    for (id, members) in root {
        let Value::Object(members) = members else {
            return Err(unreadable());
        };
        let mut map = BTreeMap::new();
        for (k, v) in members {
            let v = match v {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => return Err(unreadable()),
            };
            map.insert(k, v);
        }
        out.insert(id, map);
    }
    Ok(out)
}

/// A `CompatibilityResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `ProviderCompatibleResult`.
    Compatible(String),
    /// `ProviderIncompatibleResult`.
    Incompatible {
        id: String,
        attribute: String,
        previous: Option<String>,
        current: Option<String>,
    },
    /// `AggregatedCompatibilityResult`: its results in attribute order (a `HashSet` upstream).
    Aggregated(Vec<Outcome>),
}

impl Outcome {
    fn incompatible(
        id: &str,
        attribute: &str,
        previous: Option<&str>,
        current: Option<&str>,
    ) -> Outcome {
        Outcome::Incompatible {
            id: id.to_owned(),
            attribute: attribute.to_owned(),
            previous: previous.map(str::to_owned),
            current: current.map(str::to_owned),
        }
    }

    /// `errorMessage()`: the aggregated one prints each result's `Optional` with `toString()`, as upstream does.
    pub fn error_message(&self) -> String {
        match self {
            Outcome::Compatible(_) => String::new(),
            Outcome::Incompatible {
                id,
                attribute,
                previous,
                current,
            } => format!(
                "[{id}] Rolling Update is not available. '{id}.{attribute}' is incompatible: {} -> {}.",
                previous.as_deref().unwrap_or("null"),
                current.as_deref().unwrap_or("null")
            ),
            Outcome::Aggregated(results) => {
                let mut s = String::from("Aggregated incompatible results:\n");
                for r in results {
                    s.push_str(&format!("Optional[{}]\n", r.error_message()));
                }
                s
            }
        }
    }

    /// `incompatibleAttributes()`.
    fn incompatible_attributes(&self) -> BTreeSet<String> {
        match self {
            Outcome::Compatible(_) => BTreeSet::new(),
            Outcome::Incompatible { attribute, .. } => BTreeSet::from([attribute.clone()]),
            Outcome::Aggregated(results) => results
                .iter()
                .flat_map(Outcome::incompatible_attributes)
                .collect(),
        }
    }
}

/// `org.keycloak.compatibility.Util.isCompatible`: every key of either map in order, compared as strings.
fn equal_comparison(
    id: &str,
    old: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Outcome {
    let keys: BTreeSet<&String> = old.keys().chain(current.keys()).collect();
    let mut found: Vec<Outcome> = keys
        .into_iter()
        .filter(|k| old.get(*k) != current.get(*k))
        .map(|k| {
            Outcome::incompatible(
                id,
                k,
                old.get(k).map(String::as_str),
                current.get(k).map(String::as_str),
            )
        })
        .collect();
    match found.len() {
        0 => Outcome::Compatible(id.to_owned()),
        1 => found.remove(0),
        _ => Outcome::Aggregated(found),
    }
}

/// The `CompatibilityMetadataProvider`s the distribution loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    /// `KeycloakCompatibilityMetadataProvider`.
    Keycloak,
    /// `FeatureCompatibilityMetadataProvider`.
    Feature,
    /// `DatabaseCompatibilityMetadataProvider`.
    Database,
    /// `CachingEmbeddedMetadataProvider`.
    CacheEmbedded,
    /// `CachingRemoteMetadataProvider`.
    CacheRemote,
    /// `JGroupsCertificatesMetadataProvider`.
    JGroupsMtls,
}

impl Provider {
    const ALL: [Provider; 6] = [
        Provider::Keycloak,
        Provider::Feature,
        Provider::Database,
        Provider::CacheEmbedded,
        Provider::CacheRemote,
        Provider::JGroupsMtls,
    ];

    fn id(self) -> &'static str {
        match self {
            Provider::Keycloak => "keycloak",
            Provider::Feature => "feature-compatibility",
            Provider::Database => "database",
            Provider::CacheEmbedded => "cacheEmbedded",
            Provider::CacheRemote => "cacheRemote",
            Provider::JGroupsMtls => "jgroupsMtls",
        }
    }

    fn metadata(self, config: &Config, profile: &Profile) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        let embedded = !config::remote_infinispan(config);
        match self {
            Provider::Keycloak => {
                m.insert("version".into(), KEYCLOAK_VERSION.into());
            }
            Provider::Feature => m = feature_metadata(profile),
            Provider::Database => m = database_metadata(config),
            Provider::CacheEmbedded if embedded => {
                m.insert("version".into(), INFINISPAN_VERSION.into());
                m.insert("jgroupsVersion".into(), JGROUPS_VERSION.into());
                if let Some(file) = embedded_config_file(config) {
                    m.insert("configFile".into(), file);
                }
                if let Some(stack) = config.mapped_value("cache-stack") {
                    m.insert("stack".into(), stack);
                }
            }
            Provider::CacheRemote if !embedded => {
                for (key, option) in [
                    ("hostname", "cache-remote-host"),
                    ("port", "cache-remote-port"),
                ] {
                    if let Some(v) = config.mapped_value(option) {
                        m.insert(key.into(), v);
                    }
                }
            }
            Provider::JGroupsMtls if embedded => {
                // The mapper of `cache-embedded-mtls-enabled` is disabled unless the cache is `ispn`: then only the
                // SPI property itself reaches the provider.
                let enabled = if config::enabled_when("cache-embedded-mtls-enabled")
                    .is_none_or(|(_, enabled)| enabled(config))
                {
                    config.mapped_value("cache-embedded-mtls-enabled")
                } else {
                    config.value("spi-jgroups-mtls--default--enabled")
                };
                if let Some(v) = enabled {
                    m.insert("enabled".into(), v);
                }
            }
            Provider::CacheEmbedded | Provider::CacheRemote | Provider::JGroupsMtls => {}
        }
        m
    }

    fn is_compatible(
        self,
        other: &BTreeMap<String, String>,
        config: &Config,
        profile: &Profile,
    ) -> Outcome {
        let current = self.metadata(config, profile);
        match self {
            Provider::Keycloak => keycloak_compatible(other, &current, profile),
            Provider::Feature => feature_compatible(other, &current),
            _ => equal_comparison(self.id(), other, &current),
        }
    }
}

/// `CachingPropertyMappers`' `cache-config-file`: the option resolved under `conf/`, else mapped from `cache`
/// (`local` names `cache-local.xml` as it is, `ispn` the resolved `cache-ispn.xml`).
fn embedded_config_file(config: &Config) -> Option<String> {
    let resolve = |file: &str| {
        // `Paths.get(home, "conf", file)`: an absolute `file` stays under `conf/`.
        PathBuf::from(config.home())
            .join("conf")
            .join(file.trim_start_matches('/'))
            .to_string_lossy()
            .into_owned()
    };
    if let Some(file) = config.value("cache-config-file") {
        return Some(resolve(&file));
    }
    match config.value("cache").as_deref() {
        Some("local") => Some("cache-local.xml".into()),
        Some("ispn") | None => Some(resolve("cache-ispn.xml")),
        Some(_) => config.value("spi-cache-embedded--default--config-file"),
    }
}

/// `DatabaseCompatibilityMetadataProvider.metadata`: `db`, `db-schema` when set, and the `db-url-*` options when set
/// while `db-url` is not set to a literal (`getValue` and `getRawValue` differ: unset, or an expression).
fn database_metadata(config: &Config) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Some(db) = config.value("db") {
        m.insert("db".into(), db);
    }
    let mut optional = |key: &str, m: &mut BTreeMap<String, String>| {
        if let Some(v) = config.value(key) {
            m.insert(key.into(), v);
        }
    };
    optional("db-schema", &mut m);
    let literal_url = config.raw("kc.db-url").is_some_and(|r| {
        config
            .expand(&r.value, "kc.db-url", 0)
            .is_ok_and(|v| v == r.value)
    });
    if !literal_url {
        for key in ["db-url-host", "db-url-port", "db-url-database"] {
            optional(key, &mut m);
        }
    }
    m
}

/// `Profile.FeatureUpdatePolicy` of a `Profile.Feature`.
fn update_policy(name: &str) -> &'static str {
    match name {
        "LOGIN_V2" | "LOGIN_V1" | "PASSKEYS_CONDITIONAL_UI_AUTHENTICATOR" => "ROLLING_NO_UPGRADE",
        "MULTI_SITE" | "CLUSTERLESS" | "PERSISTENT_USER_SESSIONS" => "SHUTDOWN",
        _ => "ROLLING",
    }
}

/// `FeatureCompatibilityMetadataProvider.Feature`, as Jackson writes and reads the record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FeatureState {
    enabled: bool,
    version: i64,
    update_policy: Option<String>,
}

impl FeatureState {
    fn to_json(&self) -> String {
        format!(
            "{{\"enabled\":{},\"version\":{},\"updatePolicy\":{}}}",
            self.enabled,
            self.version,
            self.update_policy
                .as_deref()
                .map_or("null".to_owned(), |p| format!("\"{p}\""))
        )
    }

    /// Missing properties read as the record's defaults; a text that is not a JSON object reads as a disabled
    /// version 0 (upstream fails with an `IllegalStateException` there).
    fn from_json(json: &str) -> FeatureState {
        let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
        FeatureState {
            enabled: v["enabled"].as_bool().unwrap_or(false),
            version: v["version"].as_i64().unwrap_or(0),
            update_policy: v["updatePolicy"].as_str().map(str::to_owned),
        }
    }

    fn policy(&self) -> &str {
        self.update_policy.as_deref().unwrap_or("")
    }
}

/// `FeatureCompatibilityMetadataProvider.metadata`: per unversioned key, its versions in `Profile` order, keeping
/// the latest enabled one, or the most recent when none is.
fn feature_metadata(profile: &Profile) -> BTreeMap<String, String> {
    let all = features::catalogue();
    let mut m: BTreeMap<String, FeatureState> = BTreeMap::new();
    for key in features::unversioned_names() {
        for i in features::versions(&key) {
            let f = &all[i];
            let state = FeatureState {
                enabled: profile.enabled.get(i).copied().unwrap_or(false),
                version: i64::from(f.version),
                update_policy: Some(update_policy(&f.name).to_owned()),
            };
            match m.get(&key) {
                Some(existing) if existing.enabled && state.version <= existing.version => {}
                _ => {
                    m.insert(key.clone(), state);
                }
            }
        }
    }
    m.into_iter().map(|(k, v)| (k, v.to_json())).collect()
}

/// `FeatureCompatibilityMetadataProvider.isCompatible`.
fn feature_compatible(
    other: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Outcome {
    const ID: &str = "feature-compatibility";
    for (key, other_json) in other {
        let previous = FeatureState::from_json(other_json);
        let Some(json) = current.get(key) else {
            if previous.enabled && previous.policy() == "SHUTDOWN" {
                return Outcome::incompatible(ID, key, Some(other_json), None);
            }
            continue;
        };
        let feature = FeatureState::from_json(json);
        if feature.version != previous.version && feature.policy() == "ROLLING_NO_UPGRADE" {
            return Outcome::incompatible(ID, key, Some(other_json), Some(json));
        }
        if feature.enabled != previous.enabled && feature.policy() == "SHUTDOWN" {
            return Outcome::incompatible(ID, key, Some(other_json), Some(json));
        }
    }
    for (key, json) in current.iter().filter(|(k, _)| !other.contains_key(*k)) {
        let feature = FeatureState::from_json(json);
        if feature.enabled && feature.policy() == "SHUTDOWN" {
            return Outcome::incompatible(ID, key, None, Some(json));
        }
    }
    Outcome::Compatible(ID.to_owned())
}

/// `ModelVersion(String)`: the part before the first `-`, then major, minor and micro until one does not parse.
fn model_version(version: &str) -> (i64, i64, i64) {
    let base = version.split('-').next().unwrap_or_default();
    let mut parts = [0i64; 3];
    for (slot, part) in parts.iter_mut().zip(base.split('.')) {
        match part.parse() {
            Ok(n) => *slot = n,
            Err(_) => break,
        }
    }
    (parts[0], parts[1], parts[2])
}

/// `KeycloakCompatibilityMetadataProvider.isCompatible`: equal versions, or with `rolling-updates:v2` an older or the
/// same micro release of the same major and minor.
fn keycloak_compatible(
    other: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
    profile: &Profile,
) -> Outcome {
    let equal = equal_comparison("keycloak", other, current);
    if matches!(equal, Outcome::Compatible(_)) || !profile.is_enabled("ROLLING_UPDATES_V2") {
        return equal;
    }
    let Some(other_version) = other.get("version") else {
        return equal;
    };
    if equal.incompatible_attributes() != BTreeSet::from(["version".to_owned()]) {
        return equal;
    }
    let (o_major, o_minor, o_micro) = model_version(other_version);
    let (major, minor, micro) = model_version(KEYCLOAK_VERSION);
    if (major, minor) != (o_major, o_minor) || micro < o_micro {
        return equal;
    }
    Outcome::Compatible("keycloak".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn an_aggregated_result_prints_each_optional() {
        let r = equal_comparison(
            "cacheEmbedded",
            &map(&[]),
            &map(&[("configFile", "/c.xml"), ("version", "15.0.19.Final")]),
        );
        assert_eq!(
            r.error_message(),
            "Aggregated incompatible results:\n\
             Optional[[cacheEmbedded] Rolling Update is not available. 'cacheEmbedded.configFile' is incompatible: null -> /c.xml.]\n\
             Optional[[cacheEmbedded] Rolling Update is not available. 'cacheEmbedded.version' is incompatible: null -> 15.0.19.Final.]\n"
        );
    }

    #[test]
    fn model_versions_parse_as_upstream() {
        assert_eq!(model_version("26.5.3"), (26, 5, 3));
        assert_eq!(model_version("26.5.3-SNAPSHOT"), (26, 5, 3));
        assert_eq!(model_version("0.0.0.Final"), (0, 0, 0));
        assert_eq!(model_version("26.x.1"), (26, 0, 0));
    }

    #[test]
    fn the_default_profile_keeps_the_latest_version_of_a_feature() {
        let m = feature_metadata(&Profile::defaults());
        // `rolling-updates:v1` is enabled, `v2` (preview) is not; the later version replaces an enabled one.
        assert_eq!(
            m["rolling-updates"],
            r#"{"enabled":false,"version":2,"updatePolicy":"ROLLING"}"#
        );
        assert_eq!(
            m["login"],
            r#"{"enabled":true,"version":2,"updatePolicy":"ROLLING_NO_UPGRADE"}"#
        );
        assert_eq!(
            m["persistent-user-sessions"],
            r#"{"enabled":true,"version":1,"updatePolicy":"SHUTDOWN"}"#
        );
        // The oracle's `feature-compatibility` lists 56 unversioned keys.
        assert_eq!(m.len(), 56);
    }

    #[test]
    fn a_shutdown_feature_switched_is_incompatible() {
        let current = map(&[(
            "persistent-user-sessions",
            r#"{"enabled":true,"version":1,"updatePolicy":"SHUTDOWN"}"#,
        )]);
        let other = map(&[(
            "persistent-user-sessions",
            r#"{"enabled":false,"version":1,"updatePolicy":"SHUTDOWN"}"#,
        )]);
        assert!(matches!(
            feature_compatible(&other, &current),
            Outcome::Incompatible { .. }
        ));
        assert_eq!(
            feature_compatible(&current, &current),
            Outcome::Compatible("feature-compatibility".into())
        );
        // Missing from the old metadata and enabled with SHUTDOWN: incompatible.
        assert!(matches!(
            feature_compatible(&map(&[]), &current),
            Outcome::Incompatible { .. }
        ));
    }
}
