//! The server's feature profile (`Profile`): the oracle's feature catalogue, `Profile.configure` over the
//! `feature-<name>` options (`QuarkusSingleProfileConfigResolver`) and `features` / `features-disabled`
//! (`QuarkusProfileConfigResolver`), resolved once per process. The startup checks (`ProfileException`), the run-time
//! feature checks and the server info `profileInfo` / `features` all read this one resolution, which only the old suite's
//! testing feature endpoints change at run time ([`set_enabled`]). The password blacklists folder is read with it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde_json::Value;

use crate::config::Config;

/// The oracle's `features` on the default profile: the catalogue (name, label, type, dependencies), in
/// `Profile.Feature` declaration order.
pub const CATALOGUE_JSON: &str = include_str!("../admin/golden/serverinfo_features.json");

/// `Profile.Feature.Type`, in priority order.
const TYPES: [&str; 6] = [
    "DEFAULT",
    "DISABLED_BY_DEFAULT",
    "DEPRECATED",
    "PREVIEW",
    "PREVIEW_DISABLED_BY_DEFAULT",
    "EXPERIMENTAL",
];

/// `Profile.ESSENTIAL_FEATURES`: unversioned keys that cannot be disabled.
const ESSENTIAL: [&str; 1] = ["hostname"];

/// One `Profile.Feature`.
pub struct Feature {
    /// The enum name (`ADMIN_FINE_GRAINED_AUTHZ_V2`).
    pub name: String,
    pub label: String,
    /// `Profile.Feature.Type` name.
    pub kind: String,
    /// The enum names of the features this one depends on.
    pub dependencies: Vec<String>,
    pub version: u32,
    /// `getUnversionedKey` (`admin-fine-grained-authz`).
    pub unversioned: String,
}

impl Feature {
    /// `getKey`: the enum name in lower case with dashes (`admin-fine-grained-authz-v2`).
    pub fn key(&self) -> String {
        key_of(&self.name)
    }

    /// `getVersionedKey` (`admin-fine-grained-authz:v2`).
    pub fn versioned_key(&self) -> String {
        format!("{}:v{}", self.unversioned, self.version)
    }

    fn priority(&self) -> usize {
        TYPES
            .iter()
            .position(|t| *t == self.kind)
            .unwrap_or(TYPES.len())
    }
}

fn key_of(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// Every `Profile.Feature`, in declaration order.
pub fn catalogue() -> &'static [Feature] {
    static CATALOGUE: OnceLock<Vec<Feature>> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        let list: Vec<Value> = serde_json::from_str(CATALOGUE_JSON).expect("feature catalogue");
        list.iter()
            .map(|f| {
                let name = f["name"].as_str().unwrap_or_default().to_owned();
                let key = key_of(&name);
                // `Feature(...)`: a name ending in `_V<version>` has the unversioned key without it.
                let (unversioned, version) = match key.rsplit_once("-v") {
                    Some((base, v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                        (base.to_owned(), v.parse().unwrap_or(1))
                    }
                    _ => (key.clone(), 1),
                };
                Feature {
                    label: f["label"].as_str().unwrap_or_default().to_owned(),
                    kind: f["type"].as_str().unwrap_or_default().to_owned(),
                    dependencies: f["dependencies"]
                        .as_array()
                        .map(|d| {
                            d.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default(),
                    name,
                    version,
                    unversioned,
                }
            })
            .collect()
    })
}

/// `Profile.getFeatureVersions`: the catalogue indexes of one unversioned key, highest priority first (type order,
/// then the higher version). Empty for an unknown key.
pub fn versions(unversioned: &str) -> Vec<usize> {
    let all = catalogue();
    let mut group: Vec<usize> = (0..all.len())
        .filter(|&i| all[i].unversioned == unversioned)
        .collect();
    group.sort_by_key(|&i| (all[i].priority(), std::cmp::Reverse(all[i].version)));
    group
}

/// `Profile.getAllUnversionedFeatureNames`, sorted.
pub fn unversioned_names() -> Vec<String> {
    let set: BTreeSet<&str> = catalogue().iter().map(|f| f.unversioned.as_str()).collect();
    set.into_iter().map(str::to_owned).collect()
}

/// `Profile.getDisableableUnversionedFeatureNames`, sorted.
pub fn disableable_names() -> Vec<String> {
    unversioned_names()
        .into_iter()
        .filter(|f| !ESSENTIAL.contains(&f.as_str()))
        .collect()
}

/// `ProfileConfigResolver.FeatureConfig`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FeatureConfig {
    Enabled,
    Disabled,
    Unconfigured,
}

impl FeatureConfig {
    fn name(self) -> &'static str {
        match self {
            FeatureConfig::Enabled => "enabled",
            FeatureConfig::Disabled => "disabled",
            FeatureConfig::Unconfigured => "unconfigured",
        }
    }
}

/// The two resolvers `Environment.getCurrentOrCreateFeatureProfile` configures the profile with, in order.
#[derive(Debug, Clone, Default)]
pub struct Resolvers {
    /// `QuarkusSingleProfileConfigResolver`: `feature-<name>` as `name` / `name:vN` → enabled (`true`), disabled
    /// (`false`), or neither (`None`, any other value).
    pub single: BTreeMap<String, Option<bool>>,
    /// `CommaSeparatedListProfileConfigResolver`: the raw `features` value.
    pub features: Option<String>,
    /// The raw `features-disabled` value.
    pub disabled: Option<String>,
}

impl Resolvers {
    /// The resolvers over a configuration: every `kc.feature-<name>` property, `kc.features`, `kc.features-disabled`.
    pub fn from_config(config: &Config) -> Resolvers {
        let mut names: BTreeSet<String> = BTreeSet::new();
        names.extend(config.cli.keys().cloned());
        names.extend(config.env.keys().cloned());
        if let Some((_, map)) = &config.file {
            names.extend(map.keys().cloned());
        }
        names.extend(config.system_properties.keys().cloned());
        if config.use_persisted {
            names.extend(config.persisted.keys().cloned());
        }
        let mut single = BTreeMap::new();
        for name in names {
            let Some(feature) = name.strip_prefix("kc.feature-") else {
                continue;
            };
            let Some(value) = config.value(&format!("feature-{feature}")) else {
                continue;
            };
            if value.starts_with('v') {
                single.insert(format!("{feature}:{value}"), Some(true));
            } else {
                let state = match value.as_str() {
                    "enabled" => Some(true),
                    "disabled" => Some(false),
                    _ => None,
                };
                single.insert(feature.to_owned(), state);
            }
        }
        Resolvers {
            single,
            features: config.value("features"),
            disabled: config.value("features-disabled"),
        }
    }

    fn list(value: &Option<String>) -> Option<BTreeSet<&str>> {
        // `new HashSet<>(Arrays.asList(value.split(",")))`: entries are not trimmed.
        value
            .as_deref()
            .map(|v| crate::config::java_split(v).into_iter().collect())
    }

    /// `ProfileConfigResolver.getProfileName`, first non-null: only the comma-separated lists name `preview`.
    fn preview(&self) -> bool {
        Self::list(&self.features).is_some_and(|l| l.contains("preview"))
    }

    /// `Profile.getFeatureConfig`: the first resolver with an opinion.
    fn config(&self, feature: &str) -> Result<FeatureConfig, String> {
        match self.single.get(feature) {
            Some(Some(true)) => return Ok(FeatureConfig::Enabled),
            Some(Some(false)) => return Ok(FeatureConfig::Disabled),
            _ => {}
        }
        let (on, off) = (Self::list(&self.features), Self::list(&self.disabled));
        let enabled = on.as_ref().is_some_and(|l| l.contains(feature));
        let disabled = off.as_ref().is_some_and(|l| l.contains(feature));
        if enabled {
            if disabled {
                return Err(format!(
                    "{feature} is in both the enabled and disabled feature lists."
                ));
            }
            return Ok(FeatureConfig::Enabled);
        }
        Ok(if disabled {
            FeatureConfig::Disabled
        } else {
            FeatureConfig::Unconfigured
        })
    }
}

/// A configured profile: its name and each catalogue feature's state, in catalogue order.
#[derive(Debug, Clone)]
pub struct Profile {
    pub preview: bool,
    pub enabled: Vec<bool>,
}

impl Profile {
    /// `Profile.defaults`.
    pub fn defaults() -> Profile {
        Profile::configure(&Resolvers::default()).expect("the default profile resolves")
    }

    /// `Profile.configure`; the error is the `ProfileException` message.
    pub fn configure(resolvers: &Resolvers) -> Result<Profile, String> {
        let preview = resolvers.preview();
        let all = catalogue();
        let mut enabled = vec![false; all.len()];
        for key in unversioned_names() {
            let group = versions(&key);
            let unversioned = resolvers.config(&key)?;
            let mut chosen = None;
            if unversioned == FeatureConfig::Enabled {
                chosen = Some(group[0]);
            } else if unversioned == FeatureConfig::Disabled && ESSENTIAL.contains(&key.as_str()) {
                return Err(format!("Feature {key} cannot be disabled."));
            }
            let mut explicit = false;
            for &i in &group {
                let versioned = all[i].versioned_key();
                let configuration = resolvers.config(&versioned)?;
                if configuration != FeatureConfig::Unconfigured
                    && unversioned != FeatureConfig::Unconfigured
                {
                    return Err(format!(
                        "Versioned feature {versioned} is not expected as {key} is already {}",
                        unversioned.name()
                    ));
                }
                match configuration {
                    FeatureConfig::Enabled => {
                        if explicit {
                            let first = chosen
                                .map(|c: usize| all[c].versioned_key())
                                .unwrap_or_default();
                            return Err(format!(
                                "Multiple versions of the same feature {first}, {versioned} should not be enabled."
                            ));
                        }
                        chosen = Some(i);
                        explicit = true;
                    }
                    FeatureConfig::Disabled => {
                        return Err(format!(
                            "Feature {versioned} should not be disabled using a versioned key."
                        ));
                    }
                    FeatureConfig::Unconfigured => {
                        let by_default = match all[i].kind.as_str() {
                            "DEFAULT" => true,
                            "PREVIEW" => preview,
                            _ => false,
                        };
                        if unversioned == FeatureConfig::Unconfigured
                            && chosen.is_none()
                            && by_default
                        {
                            chosen = Some(i);
                        }
                    }
                }
            }
            if let Some(i) = chosen {
                enabled[i] = true;
            }
        }
        // `verifyConfig`.
        for (i, f) in all.iter().enumerate() {
            if !enabled[i] {
                continue;
            }
            for d in &f.dependencies {
                let on = all
                    .iter()
                    .position(|x| &x.name == d)
                    .is_some_and(|j| enabled[j]);
                if !on {
                    return Err(format!(
                        "Feature {} depends on disabled feature {}",
                        f.key(),
                        key_of(d)
                    ));
                }
            }
        }
        Ok(Profile { preview, enabled })
    }

    /// `Profile.isFeatureEnabled` by enum name (`LOGIN_V1`).
    pub fn is_enabled(&self, name: &str) -> bool {
        catalogue()
            .iter()
            .position(|f| f.name == name)
            .is_some_and(|i| self.enabled[i])
    }

    /// The enabled version of an unversioned key (`login` → `Some(2)`), if any.
    pub fn enabled_version(&self, unversioned: &str) -> Option<u32> {
        let all = catalogue();
        (0..all.len())
            .find(|&i| self.enabled[i] && all[i].unversioned == unversioned)
            .map(|i| all[i].version)
    }
}

/// `Profile.logUnsupportedFeatures` (`KeycloakApplication.startup`, first): one line per type group with an enabled
/// feature, preview (`PREVIEW` and `PREVIEW_DISABLED_BY_DEFAULT`) at INFO, experimental and deprecated at WARN; the
/// versioned keys sorted and joined with `", "`.
pub fn log_unsupported_features(profile: &Profile) {
    for (level, message) in unsupported_features(profile) {
        crate::logging::log(&unsupported_features_record(level, &message));
    }
}

/// The records of [`log_unsupported_features`], as level and message, in its order: what `build` logs at build time
/// (`PropertyMappers.sanitizeDisabledMappers` for a command that does not start).
pub fn unsupported_features(profile: &Profile) -> Vec<(crate::logging::Level, String)> {
    [
        (
            "Preview",
            &["PREVIEW", "PREVIEW_DISABLED_BY_DEFAULT"][..],
            crate::logging::Level::Info,
        ),
        (
            "Experimental",
            &["EXPERIMENTAL"][..],
            crate::logging::Level::Warn,
        ),
        (
            "Deprecated",
            &["DEPRECATED"][..],
            crate::logging::Level::Warn,
        ),
    ]
    .into_iter()
    .filter_map(|(label, kinds, level)| {
        unsupported_features_line(profile, label, kinds).map(|m| (level, m))
    })
    .collect()
}

/// One `org.keycloak.common.Profile` record on the main thread.
pub fn unsupported_features_record(
    level: crate::logging::Level,
    message: &str,
) -> crate::logging::Record<'_> {
    crate::logging::Record {
        level,
        category: "org.keycloak.common.Profile",
        logger_class: "org.jboss.logging.Logger",
        thread: "main",
        thread_id: 1,
        message,
    }
}

/// `DefaultClientTypeManagerFactory.getGlobalClientTypes`: with the `client-types` feature, the first
/// client model built in the process (`JpaRealmProvider` / `RealmCacheSession.toClientModel`) loads the global client
/// types once and logs it. At startup that is the master realm's admin clients: created by
/// `ApplianceBootstrap.createMasterRealm` on a fresh database, read through `isNewInstall`'s cached realm
/// (`getMasterAdminClient`) on an existing one; in both before the session's realm fills the MDC.
pub fn log_global_client_types_loaded() {
    static LOADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if enabled("client-types") && !LOADED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::logging::info(
            "org.keycloak.services.clienttype.DefaultClientTypeManagerFactory",
            "main",
            "Loading global client types",
        );
    }
}

/// The `"{0} features enabled: {1}"` message of one type group, if any feature of it is enabled.
fn unsupported_features_line(profile: &Profile, label: &str, kinds: &[&str]) -> Option<String> {
    let all = catalogue();
    let mut keys: Vec<String> = (0..all.len())
        .filter(|&i| profile.enabled[i] && kinds.contains(&all[i].kind.as_str()))
        .map(|i| all[i].versioned_key())
        .collect();
    if keys.is_empty() {
        return None;
    }
    keys.sort();
    Some(format!("{label} features enabled: {}", keys.join(", ")))
}

#[derive(Debug)]
struct Features {
    /// `Profile.CURRENT`: replaced at run time only by the old suite's testing feature endpoints (`Profile.init` in
    /// `TestingResourceProvider.updateFeature`).
    profile: std::sync::RwLock<Profile>,
    /// The profile the server started with: `set_enabled` changes only the run-time one.
    startup: Profile,
    blacklists: Option<std::path::PathBuf>,
    blacklist_fpp: f64,
}

static FEATURES: OnceLock<Features> = OnceLock::new();

/// The configuration's profile (`Environment.getCurrentOrCreateFeatureProfile`), or the `ProfileException` message
/// a startup prints.
pub fn configure(config: &Config) -> Result<Profile, String> {
    Profile::configure(&Resolvers::from_config(config))
}

/// Resolves the profile for the run time; called when the realms are bootstrapped. A configuration that does not
/// resolve never gets here (the startup checks reject it), so it falls back to the defaults.
pub fn init(config: &Config) {
    // `FileBasedPasswordBlacklist.detectBlacklistsBasePath`: the system property, the SPI option, or
    // `<data dir>/password-blacklists/` (`QuarkusBlacklistPasswordPolicyProviderFactory`).
    let blacklists = config
        .system_properties
        .get("keycloak.password.blacklists.path")
        .cloned()
        .or_else(|| config.value("spi-password-policy--password-blacklist--blacklists-path"))
        .unwrap_or_else(|| format!("{}/data/password-blacklists/", config.home()));
    let fpp = config
        .value("spi-password-policy--password-blacklist--false-positive-probability")
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(crate::credential::password_blacklist::DEFAULT_FALSE_POSITIVE_PROBABILITY);
    let profile = configure(config).unwrap_or_else(|_| Profile::defaults());
    let _ = FEATURES.set(Features {
        startup: profile.clone(),
        profile: std::sync::RwLock::new(profile),
        blacklists: Some(blacklists.into()),
        blacklist_fpp: fpp,
    });
}

/// The run-time profile (`Profile.getInstance`); the defaults before [`init`].
pub fn profile() -> Profile {
    with_profile(Profile::clone)
}

fn with_profile<T>(f: impl FnOnce(&Profile) -> T) -> T {
    static DEFAULTS: OnceLock<Profile> = OnceLock::new();
    match FEATURES.get() {
        Some(x) => f(&x
            .profile
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)),
        None => f(DEFAULTS.get_or_init(Profile::defaults)),
    }
}

/// `Profile.init(current.getName(), updatedFeatures)`: the catalogue features at `indexes` set to `on` in the run-time
/// profile, without `verifyConfig` (the old suite's `TestingResourceProvider.updateFeature`). Before [`init`] the
/// defaults are installed first.
pub fn set_enabled(indexes: &[usize], on: bool) {
    let features = FEATURES.get_or_init(|| Features {
        startup: Profile::defaults(),
        profile: std::sync::RwLock::new(Profile::defaults()),
        blacklists: None,
        blacklist_fpp: crate::credential::password_blacklist::DEFAULT_FALSE_POSITIVE_PROBABILITY,
    });
    let mut profile = features
        .profile
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for &i in indexes {
        if let Some(state) = profile.enabled.get_mut(i) {
            *state = on;
        }
    }
}

/// The password blacklists folder (`BlacklistPasswordPolicyProviderFactory`), once the realms are bootstrapped.
pub fn password_blacklists() -> Option<std::path::PathBuf> {
    FEATURES.get().and_then(|f| f.blacklists.clone())
}

/// The password blacklists' false-positive probability (`falsePositiveProbability` of the `password-blacklist`
/// provider; unparsable falls back to the default, as `getFalsePositiveProbability`).
pub fn password_blacklist_fpp() -> f64 {
    FEATURES.get().map_or(
        crate::credential::password_blacklist::DEFAULT_FALSE_POSITIVE_PROBABILITY,
        |f| f.blacklist_fpp,
    )
}

/// Whether any version of the feature with the unversioned key `name` is on (`Profile.isFeatureEnabled` for a
/// single-version feature, `isAnyVersionOfFeatureEnabled` otherwise).
pub fn enabled(name: &str) -> bool {
    with_profile(|p| p.enabled_version(name).is_some())
}

/// Whether the feature was on when the server started (`Profile.init` at run time, as the old suite's
/// `@DisableFeature(skipRestart = true)` does, changes [`enabled`] only): the provider factories an
/// `EnvironmentDependentProviderFactory` drops at startup are not loaded at all, and those undeployed later leave their
/// SPI listed.
pub fn enabled_at_startup(name: &str) -> bool {
    match FEATURES.get() {
        Some(x) => x.startup.enabled_version(name).is_some(),
        None => Profile::defaults().enabled_version(name).is_some(),
    }
}

/// [`enabled`] for a feature that is on by default (`client-policies`, `dpop`): the profile decides both alike.
pub fn default_enabled(name: &str) -> bool {
    enabled(name)
}

/// Whether exactly version `version` of the feature `name` is on (`Profile.isFeatureEnabled(ADMIN_FINE_GRAINED_AUTHZ)`
/// is `enabled_version("admin-fine-grained-authz", 1)`).
pub fn enabled_version(name: &str, version: u32) -> bool {
    with_profile(|p| p.enabled_version(name) == Some(version))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(features: Option<&str>, disabled: Option<&str>) -> Resolvers {
        Resolvers {
            features: features.map(str::to_owned),
            disabled: disabled.map(str::to_owned),
            ..Default::default()
        }
    }

    fn configure(features: Option<&str>, disabled: Option<&str>) -> Result<Profile, String> {
        Profile::configure(&lists(features, disabled))
    }

    #[test]
    fn features_follow_profile_configure() {
        let p = configure(Some("preview"), None).unwrap();
        assert!(p.preview);
        assert!(p.is_enabled("TOKEN_EXCHANGE") && p.is_enabled("SPIFFE"));
        assert!(!p.is_enabled("DB_TIDB"));
        let p = configure(Some("login:v1,token-exchange"), Some("impersonation")).unwrap();
        assert!(p.is_enabled("LOGIN_V1") && !p.is_enabled("LOGIN_V2"));
        assert!(p.is_enabled("TOKEN_EXCHANGE"));
        assert!(!p.is_enabled("IMPERSONATION"));
        let p = configure(Some("admin-fine-grained-authz:v1"), None).unwrap();
        assert!(
            p.is_enabled("ADMIN_FINE_GRAINED_AUTHZ")
                && !p.is_enabled("ADMIN_FINE_GRAINED_AUTHZ_V2")
        );
        let p = configure(Some("admin-fine-grained-authz:v2"), None).unwrap();
        assert_eq!(p.enabled_version("admin-fine-grained-authz"), Some(2));
        let p = configure(Some("admin-fine-grained-authz"), None).unwrap();
        assert_eq!(p.enabled_version("admin-fine-grained-authz"), Some(2));
        let p = configure(None, Some("login")).unwrap();
        assert!(!p.is_enabled("LOGIN_V1") && !p.is_enabled("LOGIN_V2"));
        let p = configure(Some("instagram-broker"), None).unwrap();
        assert!(p.is_enabled("INSTAGRAM_BROKER"));
        assert!(
            !configure(Some("preview"), None)
                .unwrap()
                .is_enabled("INSTAGRAM_BROKER")
        );
    }

    #[test]
    fn profile_exceptions_are_the_oracles() {
        let err = |f: Option<&str>, d: Option<&str>| configure(f, d).unwrap_err();
        assert_eq!(
            err(Some("login:v1,login:v2"), None),
            "Multiple versions of the same feature login:v2, login:v1 should not be enabled."
        );
        assert_eq!(
            err(Some("login,login:v1"), None),
            "Versioned feature login:v1 is not expected as login is already enabled"
        );
        assert_eq!(
            err(Some("docker"), Some("docker")),
            "docker is in both the enabled and disabled feature lists."
        );
        assert_eq!(
            err(None, Some("login:v1")),
            "Feature login:v1 should not be disabled using a versioned key."
        );
        assert_eq!(
            err(None, Some("hostname")),
            "Feature hostname cannot be disabled."
        );
        assert_eq!(
            err(None, Some("authorization")),
            "Feature admin-fine-grained-authz-v2 depends on disabled feature authorization"
        );
        let single = Resolvers {
            single: [("login".to_owned(), Some(false))].into_iter().collect(),
            ..lists(Some("login:v1"), None)
        };
        assert_eq!(
            Profile::configure(&single).unwrap_err(),
            "Versioned feature login:v1 is not expected as login is already disabled"
        );
    }

    #[test]
    fn unsupported_features_lines() {
        let p = configure(Some("jwt-authorization-grant"), None).unwrap();
        assert_eq!(
            unsupported_features_line(&p, "Preview", &["PREVIEW", "PREVIEW_DISABLED_BY_DEFAULT"])
                .as_deref(),
            Some("Preview features enabled: jwt-authorization-grant:v1")
        );
        assert_eq!(
            unsupported_features_line(&p, "Experimental", &["EXPERIMENTAL"]),
            None
        );
        let d = Profile::defaults();
        for kinds in [
            &["PREVIEW", "PREVIEW_DISABLED_BY_DEFAULT"][..],
            &["EXPERIMENTAL"][..],
            &["DEPRECATED"][..],
        ] {
            assert_eq!(unsupported_features_line(&d, "X", kinds), None);
        }
    }

    #[test]
    fn versions_are_in_priority_order() {
        let v: Vec<u32> = versions("login")
            .iter()
            .map(|&i| catalogue()[i].version)
            .collect();
        assert_eq!(v, [2, 1]);
        assert!(versions("nosuch").is_empty());
    }

    /// The `features` option's expected values (`FeatureOptions.getFeatureValues(true)`) name the catalogue's
    /// unversioned keys and versions. (Their version order is the enum's declaration order, which the catalogue, in
    /// the server info's order, does not carry; versions are compared as sets.)
    #[test]
    fn catalogue_matches_the_features_option() {
        let def = crate::config::options()
            .iter()
            .find(|d| d.key == "features")
            .unwrap();
        let normalise = |e: &str| -> String {
            match e.split_once("[:") {
                Some((k, vs)) => {
                    let mut vs: Vec<&str> = vs.trim_end_matches(']').split(',').collect();
                    vs.sort();
                    format!("{k}[:{}]", vs.join(","))
                }
                None => e.to_owned(),
            }
        };
        let mut ours: Vec<String> = unversioned_names()
            .iter()
            .map(|k| {
                let mut vs: Vec<String> = versions(k)
                    .iter()
                    .map(|&i| format!("v{}", catalogue()[i].version))
                    .collect();
                vs.sort();
                format!("{k}[:{}]", vs.join(","))
            })
            .collect();
        ours.push("preview".into());
        ours.sort();
        let theirs: Vec<String> = def.expected.iter().map(|e| normalise(e)).collect();
        assert_eq!(ours, theirs);
    }
}
