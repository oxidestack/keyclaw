//! The level decision of every record ("Log categories and libraries keycloak-rs does not have"): `log-level`
//! and `log-level-<category>` as Keycloak parses them (`LoggingPropertyMappers`), compiled into `tracing-subscriber`
//! `EnvFilter` directives (`info,org.keycloak:debug` -> `info,org.keycloak.=debug`), with `RUST_LOG`'s directives after
//! them (so they win for the same target). A record's category is its target.
//!
//! A Java category matches its dotted descendants only, while an `EnvFilter` target matches any target it is a string
//! prefix of. Keycloak's categories are compiled with a trailing `.` and a record's category is asked with one, so
//! `org.keycloak` covers `org.keycloak.events` but not `org.keycloakx`, as on Keycloak. `RUST_LOG` directives are taken
//! as written (the Rust way: plain prefixes).

use tracing::Metadata;
use tracing::callsite::{Callsite, Identifier};
use tracing::field::FieldSet;
use tracing::metadata::Kind;
use tracing::subscriber::{Interest, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::{Layered, SubscriberExt};
use tracing_subscriber::registry::Registry;

use super::Level;
use crate::config::Config;

/// The compiled level settings: an `EnvFilter` on an otherwise empty registry, asked per record.
pub(super) struct Filter {
    subscriber: Layered<EnvFilter, Registry>,
    directives: String,
}

impl Filter {
    /// The filter of `directives` (`EnvFilter` syntax); invalid directives are ignored with `EnvFilter`'s own
    /// warning on stderr.
    pub(super) fn new(directives: &str) -> Filter {
        let filter = EnvFilter::builder().parse_lossy(directives);
        Filter {
            subscriber: Registry::default().with(filter),
            directives: directives.to_owned(),
        }
    }

    /// The filter `config`'s `log-level` options and the process's `RUST_LOG` compile to.
    pub(super) fn of(config: &Config) -> Filter {
        Filter::new(&with_rust_log(
            &directives(config),
            std::env::var("RUST_LOG").ok().as_deref(),
        ))
    }

    /// Whether a record of `level` on `category` passes: `Logger.isLoggable` on Keycloak.
    pub(super) fn enabled(&self, level: Level, category: &str) -> bool {
        let Some(level) = tracing_level(level) else {
            return false;
        };
        let target = format!("{category}.");
        let metadata = Metadata::new(
            "record",
            &target,
            level,
            None,
            None,
            None,
            FieldSet::new(&[], Identifier(&RECORD_CALLSITE)),
            Kind::EVENT,
        );
        self.subscriber.enabled(&metadata)
    }
}

impl std::fmt::Debug for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Filter").field(&self.directives).finish()
    }
}

/// The callsite the per-record metadata names; it is never registered, the filter is only asked.
struct RecordCallsite;

impl Callsite for RecordCallsite {
    fn set_interest(&self, _: Interest) {}

    fn metadata(&self) -> &Metadata<'_> {
        static METADATA: Metadata<'static> = Metadata::new(
            "record",
            "org.keycloak",
            tracing::Level::INFO,
            None,
            None,
            None,
            FieldSet::new(&[], Identifier(&RECORD_CALLSITE)),
            Kind::EVENT,
        );
        &METADATA
    }
}

static RECORD_CALLSITE: RecordCallsite = RecordCallsite;

/// The `tracing` level of a record of `level` (`None`: never logged). `FATAL` records are `ERROR` events.
pub(super) fn tracing_level(level: Level) -> Option<tracing::Level> {
    Some(match level {
        Level::Off => return None,
        Level::All | Level::Trace => tracing::Level::TRACE,
        Level::Debug => tracing::Level::DEBUG,
        Level::Info => tracing::Level::INFO,
        Level::Warn => tracing::Level::WARN,
        Level::Error | Level::Fatal => tracing::Level::ERROR,
    })
}

/// A handler's level (`log-console-level`, `log-file-level`, `log-syslog-level`, a named console's `.level`) as its
/// layer's level filter, the same threshold as [`threshold`].
pub(super) fn handler_filter(level: Level) -> tracing_subscriber::filter::LevelFilter {
    threshold(level)
        .parse()
        .unwrap_or(tracing_subscriber::filter::LevelFilter::OFF)
}

/// Whether a record of `level` passes a handler filtered at `handler`.
pub(super) fn handler_passes(
    handler: tracing_subscriber::filter::LevelFilter,
    level: Level,
) -> bool {
    tracing_level(level).is_some_and(|l| handler >= l)
}

/// A Java level as a threshold directive. `FATAL` lets no record keycloak-rs logs through (it logs none at `FATAL`;
/// `tracing` has no level above `ERROR`), so it is `off`.
fn threshold(level: Level) -> &'static str {
    match level {
        Level::All | Level::Trace => "trace",
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warn",
        Level::Error => "error",
        Level::Fatal | Level::Off => "off",
    }
}

/// `directives` merged with the `RUST_LOG` value, which wins for a target both name: a `RUST_LOG` directive for
/// target `t` (or the bare level, for the root) replaces the options' `t.` (or root) directive; the rest of `RUST_LOG`
/// is added as written.
fn with_rust_log(directives: &str, rust_log: Option<&str>) -> String {
    let extra: Vec<&str> = rust_log
        .map(split_directives)
        .unwrap_or_default()
        .into_iter()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect();
    let target = |d: &str| -> Option<String> {
        if d.contains(['[', '{']) {
            return None;
        }
        Some(d.split_once('=').map_or("", |(t, _)| t).to_owned())
    };
    let is_level = |d: &str| d.parse::<tracing_subscriber::filter::LevelFilter>().is_ok();
    let overridden: Vec<String> = extra
        .iter()
        .filter_map(|d| {
            if is_level(d) {
                Some(String::new())
            } else {
                target(d)
            }
        })
        .collect();
    let mut out: Vec<&str> = split_directives(directives)
        .into_iter()
        .filter(|d| {
            let ours = if is_level(d) {
                String::new()
            } else {
                target(d).map_or_else(String::new, |t| t.trim_end_matches('.').to_owned())
            };
            !overridden.contains(&ours)
        })
        .collect();
    out.extend(extra);
    out.join(",")
}

/// `EnvFilter` directives split at the commas outside a span's `[...]`.
fn split_directives(directives: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (i, c) in directives.char_indices() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&directives[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&directives[start..]);
    out
}

/// The root level and the category levels as the log manager gets them (`LoggingPropertyMappers`): `log-level` is
/// `level` or `category:level` items, the first item for the root or a category winning; every `log-level-<category>`
/// set in a source (CLI, `KC_LOG_LEVEL_<CATEGORY>`, the conf file, a `kc.` system property) adds its category and
/// takes precedence over the same category in `log-level`.
pub(super) fn levels(config: &Config) -> (Level, Vec<(String, Level)>) {
    let mut root = None;
    let mut categories: Vec<(String, Level)> = Vec::new();
    for part in config
        .value("log-level")
        .unwrap_or_else(|| "info".into())
        .split(',')
    {
        match part.split_once(':') {
            Some((cat, lvl)) => {
                if let Some(l) = Level::parse(lvl)
                    && !categories.iter().any(|(c, _)| c == cat)
                {
                    categories.push((cat.to_owned(), l));
                }
            }
            None => {
                if root.is_none() {
                    root = Level::parse(part);
                }
            }
        }
    }
    for category in configured_categories(config) {
        let Some(level) = config
            .value(&format!("log-level-{category}"))
            .and_then(|v| Level::parse(&v))
        else {
            continue;
        };
        match categories.iter_mut().find(|(c, _)| *c == category) {
            Some(entry) => entry.1 = level,
            None => categories.push((category, level)),
        }
    }
    (root.unwrap_or(Level::Info), categories)
}

/// The categories of the `log-level-<category>` keys any source sets.
fn configured_categories(config: &Config) -> Vec<String> {
    const PREFIX: &str = "kc.log-level-";
    let file = config.file.iter().flat_map(|(_, map)| map.keys());
    let mut out: Vec<String> = config
        .cli
        .keys()
        .chain(config.env.keys())
        .chain(file)
        .chain(config.system_properties.keys())
        .filter_map(|k| k.strip_prefix(PREFIX))
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The Java categories operators set for a library keycloak-rs replaces, and the `tracing` targets (crate targets,
/// as written: plain prefixes) they set instead. the log-semantics rule's category list.
pub const ALIASES: &[(&str, &[&str])] = &[
    // Hibernate's SQL statement log: keycloak-rs's PostgreSQL statements go through tokio-postgres, which logs each at
    // DEBUG ("executing statement ...", `query.rs`, `simple_query.rs`) through the `log` crate, routed to the handlers
    // by `log_bridge`. The dev-file store (h2-rs) logs its statements under `keyclaw.storage.sql` ([`SQL_TARGET`]).
    (
        "org.hibernate.SQL",
        &[
            "tokio_postgres::query",
            "tokio_postgres::simple_query",
            SQL_TARGET,
        ],
    ),
    // Liquibase's own category: the migration summary (`UPDATE SUMMARY`, Liquibase's DEBUG) is logged by the storage
    // layer under [`MIGRATION_TARGET`], so `--log-level=liquibase:debug` selects it as on Keycloak.
    ("liquibase", &[MIGRATION_TARGET]),
    // JGroups' transport: the crate's warning of a refused inbound connection (`JGRP000006`), through `log`.
    (
        "org.jgroups.protocols.TCP",
        &["jgroups::transport::tcp::server"],
    ),
];

/// The target the storage layer logs the migration summary under (`storage::MIGRATION`).
pub const MIGRATION_TARGET: &str = "keyclaw.storage.migration";

/// The target the storage layer logs a statement of the dev-file store under (`logging::sql_statement`).
pub const SQL_TARGET: &str = "keyclaw.storage.sql";

/// The Java category a `log` target is the Rust-side name of ([`ALIASES`]); records of such a target are printed
/// under that category.
pub(super) fn alias_of(target: &str) -> Option<&'static str> {
    ALIASES
        .iter()
        .find(|(_, targets)| targets.contains(&target))
        .map(|(alias, _)| *alias)
}

/// The Java library namespaces keycloak-rs has no library for: a category under one of them is accepted and ignored,
/// with one startup warning ([`ignored_categories`]), unless it covers a record keycloak-rs ports ([`PORTED_LIBRARY`]).
pub const ABSENT_LIBRARIES: &[&str] = &[
    "org.hibernate",
    "liquibase",
    "io.quarkus",
    "io.opentelemetry",
    "io.agroal",
    "com.arjuna",
    "io.vertx",
    "io.netty",
    "io.smallrye",
    "org.jboss",
    "org.postgresql",
];

/// The categories under [`ABSENT_LIBRARIES`] keycloak-rs logs records under itself (ported upstream records whose
/// text an operator or an upstream test reads): their levels apply.
pub const PORTED_LIBRARY: &[&str] = &[
    "io.quarkus",
    "io.quarkus.deployment.QuarkusAugmentor",
    "io.quarkus.vertx.http.runtime.QuarkusErrorHandler",
    "io.quarkus.vertx.http.runtime.attribute.ExchangeAttributeParser",
    "org.hibernate.orm.jdbc.batch",
    "org.hibernate.orm.jdbc.error",
];

/// `category` is `ancestor` or one of its dotted descendants.
fn within(category: &str, ancestor: &str) -> bool {
    category
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// The configured categories (in `config`'s order) that name a library keycloak-rs does not have: under an
/// [`ABSENT_LIBRARIES`] namespace, not an [`ALIASES`] entry, covering no [`PORTED_LIBRARY`] category and under none
/// but the bare root of one (`io.quarkus` records are only `io.quarkus` itself).
pub(super) fn ignored_categories(config: &Config) -> Vec<String> {
    let (_, categories) = levels(config);
    categories
        .into_iter()
        .map(|(c, _)| c)
        .filter(|c| ABSENT_LIBRARIES.iter().any(|lib| within(c, lib)))
        .filter(|c| !ALIASES.iter().any(|(alias, _)| alias == c))
        .filter(|c| {
            !PORTED_LIBRARY
                .iter()
                .any(|ported| within(ported, c) || (*ported != "io.quarkus" && within(c, ported)))
        })
        .collect()
}

/// The startup warning naming a category [`ignored_categories`] returns.
pub(super) fn ignored_warning(category: &str) -> String {
    format!("Log category '{category}' names a library keyclaw does not have; its level is ignored")
}

/// The `EnvFilter` directives of `config`'s level options: the root level, then `<category>.=<level>` per category,
/// an [`ALIASES`] category as its targets.
pub(super) fn directives(config: &Config) -> String {
    let (root, categories) = levels(config);
    compile(root, &categories)
}

pub(super) fn compile(root: Level, categories: &[(String, Level)]) -> String {
    let mut out = threshold(root).to_owned();
    for (category, level) in categories {
        let level = threshold(*level);
        match ALIASES.iter().find(|(alias, _)| alias == category) {
            Some((_, targets)) => {
                for target in *targets {
                    out.push_str(&format!(",{target}={level}"));
                }
            }
            None => out.push_str(&format!(",{category}.={level}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(cli: &[(&str, &str)], env: &[(&str, &str)]) -> Config {
        let mut config = Config::default();
        for (k, v) in cli {
            config.cli.insert(format!("kc.{k}"), (*v).to_owned());
        }
        let env: std::collections::BTreeMap<String, String> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        config.env = crate::config::env_source(&env);
        config
    }

    #[test]
    fn log_level_compiles_to_env_filter_directives() {
        let config = config_with(&[("log-level", "info,org.keycloak:debug")], &[]);
        assert_eq!(directives(&config), "info,org.keycloak.=debug");
        assert_eq!(directives(&Config::default()), "info");
        let config = config_with(
            &[("log-level", "off,org.keycloak:WARN,org.example:fine")],
            &[],
        );
        assert_eq!(
            directives(&config),
            "off,org.keycloak.=warn,org.example.=debug"
        );
    }

    #[test]
    fn an_alias_sets_the_level_of_its_rust_targets() {
        let config = config_with(&[("log-level", "warn,org.hibernate.SQL:debug")], &[]);
        assert_eq!(
            directives(&config),
            "warn,tokio_postgres::query=debug,tokio_postgres::simple_query=debug,keyclaw.storage.sql=debug"
        );
        let f = Filter::new(&directives(&config));
        assert!(f.enabled(Level::Debug, "tokio_postgres::query"));
        assert!(!f.enabled(Level::Debug, "tokio_postgres::connection"));
    }

    #[test]
    fn liquibase_sets_the_level_of_the_migration_target() {
        let config = config_with(
            &[("log-level", "off,org.keycloak:debug,liquibase:debug")],
            &[],
        );
        assert_eq!(
            directives(&config),
            "off,org.keycloak.=debug,keyclaw.storage.migration=debug"
        );
        let f = Filter::new(&directives(&config));
        assert!(f.enabled(Level::Debug, MIGRATION_TARGET));
        assert!(!f.enabled(Level::Debug, "keyclaw.storage.other"));
        assert!(ignored_categories(&config).is_empty());
    }

    #[test]
    fn categories_of_libraries_keyclaw_lacks_are_named_once() {
        let config = config_with(
            &[
                (
                    "log-level",
                    "off,org.keycloak:debug,liquibase:debug,org.hibernate:debug,io.quarkus:warn,liquibase:info",
                ),
                ("log-level-io.opentelemetry", "fine"),
                ("log-level-org.hibernate.SQL", "debug"),
                ("log-level-io.quarkus.arc", "debug"),
                ("log-level-io.quarkus.deployment", "debug"),
                ("log-level-org.example", "debug"),
            ],
            &[],
        );
        let mut ignored = ignored_categories(&config);
        ignored.sort();
        assert_eq!(ignored, ["io.opentelemetry", "io.quarkus.arc"]);
        assert_eq!(
            ignored_warning("liquibase.servicelocator"),
            "Log category 'liquibase.servicelocator' names a library keyclaw does not have; its level is ignored"
        );
    }

    #[test]
    fn log_level_items_set_the_root_and_categories_first_one_winning() {
        let config = config_with(
            &[(
                "log-level",
                "warn,org.keycloak.events:debug,info,org.keycloak.events:info",
            )],
            &[],
        );
        assert_eq!(
            levels(&config),
            (
                Level::Warn,
                vec![("org.keycloak.events".to_owned(), Level::Debug)]
            )
        );
        assert_eq!(levels(&Config::default()), (Level::Info, vec![]));
    }

    #[test]
    fn log_level_category_options_add_categories_and_take_precedence() {
        let config = config_with(
            &[
                ("log-level", "org.keycloak.events:debug,io.quarkus:warn"),
                ("log-level-org.keycloak.events", "info"),
                ("log-level-org.hibernate", "TRACE"),
            ],
            &[("KC_LOG_LEVEL_ORG_KEYCLOAK_SERVICES", "debug")],
        );
        let (root, mut categories) = levels(&config);
        categories.sort();
        assert_eq!(root, Level::Info);
        assert_eq!(
            categories,
            vec![
                ("io.quarkus".to_owned(), Level::Warn),
                ("org.hibernate".to_owned(), Level::Trace),
                ("org.keycloak.events".to_owned(), Level::Info),
                ("org.keycloak.services".to_owned(), Level::Debug),
            ]
        );
        let filter = Filter::new(&directives(&config));
        assert!(!filter.enabled(Level::Debug, "org.keycloak.events"));
        assert!(filter.enabled(Level::Debug, "org.keycloak.services.resources"));
        assert!(!filter.enabled(Level::Info, "io.quarkus"));
    }

    #[test]
    fn the_root_level_applies_without_categories() {
        let f = Filter::new("info");
        assert!(!f.enabled(Level::Debug, "org.keycloak.events"));
        assert!(f.enabled(Level::Info, "org.keycloak.events"));
        assert!(f.enabled(Level::Warn, "org.keycloak.events"));
        assert!(!f.enabled(Level::Off, "org.keycloak.events"));
    }

    #[test]
    fn the_longest_matching_category_decides_at_dot_boundaries() {
        let f = Filter::new(&compile(
            Level::Info,
            &[
                ("org.keycloak".to_owned(), Level::Warn),
                ("org.keycloak.events".to_owned(), Level::Debug),
            ],
        ));
        assert!(f.enabled(Level::Debug, "org.keycloak.events"));
        assert!(f.enabled(Level::Debug, "org.keycloak.events.EventBuilder"));
        assert!(!f.enabled(Level::Trace, "org.keycloak.events"));
        assert!(!f.enabled(Level::Info, "org.keycloak.services"));
        assert!(f.enabled(Level::Warn, "org.keycloak.services"));
        // A category is an ancestor only at a `.` boundary.
        assert!(!f.enabled(Level::Info, "org.keycloak"));
        assert!(f.enabled(Level::Info, "org.keycloakx"));
        assert!(!f.enabled(Level::Debug, "org.keycloak.eventsx"));
    }

    #[test]
    fn an_off_or_fatal_category_passes_none_of_our_records() {
        let f = Filter::new(&compile(
            Level::Debug,
            &[
                ("org.keycloak.events".to_owned(), Level::Off),
                ("org.keycloak.services".to_owned(), Level::Fatal),
            ],
        ));
        assert!(!f.enabled(Level::Fatal, "org.keycloak.events"));
        assert!(!f.enabled(Level::Error, "org.keycloak.services"));
        assert!(f.enabled(Level::Debug, "io.quarkus"));
    }

    #[test]
    fn rust_log_is_honoured_after_the_options() {
        let f = Filter::new(&with_rust_log(
            "info,org.keycloak.events.=debug",
            Some("org.keycloak.events=warn,sqlx=debug"),
        ));
        assert!(!f.enabled(Level::Info, "org.keycloak.events"));
        assert!(f.enabled(Level::Debug, "sqlx::query"));
        assert!(f.enabled(Level::Info, "org.keycloak.services"));
        assert_eq!(with_rust_log("info", Some(" ")), "info");
        assert_eq!(with_rust_log("info", None), "info");
        assert_eq!(
            with_rust_log(
                "info,org.keycloak.=debug",
                Some("warn,h2[conn{a=1,b=2}]=trace")
            ),
            "org.keycloak.=debug,warn,h2[conn{a=1,b=2}]=trace"
        );
    }
}
