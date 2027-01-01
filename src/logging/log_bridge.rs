//! The `log` crate's records of the libraries keycloak-rs uses, routed into the handlers ("Category list").
//!
//! tokio-postgres logs every statement through `log` (`debug!` in `query.rs`/`simple_query.rs`). Nothing in keycloak-rs
//! installs a global `tracing` subscriber (the file and syslog handlers keep a private dispatcher, the console is
//! written by [`super::log`]), so `tracing-log`'s `LogTracer` would hand the records to nobody; this is the `log::Log`
//! that hands them to [`super::log`] instead, and from there to every handler.
//!
//! Only the targets of [`filter::ALIASES`] are taken: they are the Rust-side names of a Java library's category, and the
//! record is printed under that category (`org.hibernate.SQL`), the one upstream's `CLIResult` asserts read
//! (`LoggingDistTest.java:244`, `StartAutoBuildDistTest.java:157`, `:171`; the log-semantics rule's exception). Every other library's
//! `log` records are chatter and are dropped, as Hibernate's and Liquibase's are.

use log::{LevelFilter, Log, Metadata, Record};

use super::{Level, filter};

struct Bridge;

static BRIDGE: Bridge = Bridge;

/// Routes the `log` crate into the handlers; later calls, and a process that already has a `log` logger, keep what is
/// there. The `log` max level starts at `Off`: [`enable_for`] raises it to what the configured levels let through.
pub(super) fn install() {
    if log::set_logger(&BRIDGE).is_ok() {
        log::set_max_level(LevelFilter::Off);
    }
}

/// Raises the `log` max level to the most verbose level the configured filter lets a statement record through, so
/// libraries do not format records nobody reads.
pub(super) fn set_max_level(filter: &filter::Filter) {
    let max = [
        (Level::Trace, LevelFilter::Trace),
        (Level::Debug, LevelFilter::Debug),
        (Level::Info, LevelFilter::Info),
        (Level::Warn, LevelFilter::Warn),
        (Level::Error, LevelFilter::Error),
    ]
    .into_iter()
    .find(|(level, _)| {
        filter::ALIASES
            .iter()
            .flat_map(|(alias, targets)| targets.iter().map(move |t| (*alias, *t)))
            .any(|(alias, target)| passes(filter, *level, alias, target))
    })
    .map_or(LevelFilter::Off, |(_, max)| max);
    log::set_max_level(max);
}

/// Whether a record of `level` from `target`, printed as `alias`, passes: the alias category's own level
/// (`--log-level=org.hibernate:debug`) or the target's (`--log-level=org.hibernate.SQL:debug` compiles to the targets).
fn passes(filter: &filter::Filter, level: Level, alias: &str, target: &str) -> bool {
    // JGroups' module is not a category an operator sets: its records are the Java class's alone, so that a category
    // turned down turns them down.
    filter.enabled(level, alias)
        || (!target.starts_with("jgroups::") && filter.enabled(level, target))
}

/// Logs a statement record of `target` at `level` under its alias category, when [`passes`]; `text` is built only then.
pub(super) fn statement(level: Level, target: &str, text: impl FnOnce() -> String) {
    let Some(alias) = filter::alias_of(target) else {
        return;
    };
    if !passes(&super::logger().filter, level, alias, target) {
        return;
    }
    emit(level, alias, &text());
}

fn emit(level: Level, category: &str, text: &str) {
    let thread = std::thread::current();
    super::write(&super::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: thread.name().unwrap_or("main"),
        thread_id: 1,
        message: message(text),
    });
}

fn level_of(level: log::Level) -> Level {
    match level {
        log::Level::Error => Level::Error,
        log::Level::Warn => Level::Warn,
        log::Level::Info => Level::Info,
        log::Level::Debug => Level::Debug,
        log::Level::Trace => Level::Trace,
    }
}

/// The message a statement record is printed with. tokio-postgres appends the bound parameters
/// (`executing statement s0 with parameters: [...]`); Hibernate's `org.hibernate.SQL` never does (parameters are the
/// separate `org.hibernate.orm.jdbc.bind` category, at `TRACE`), and they carry password hashes and tokens, so they are cut.
fn message(text: &str) -> &str {
    text.split_once(" with parameters:")
        .map_or(text, |(statement, _)| statement)
}

impl Log for Bridge {
    fn enabled(&self, metadata: &Metadata) -> bool {
        let Some(alias) = filter::alias_of(metadata.target()) else {
            return false;
        };
        passes(
            &super::logger().filter,
            level_of(metadata.level()),
            alias,
            metadata.target(),
        )
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let Some(alias) = filter::alias_of(record.target()) else {
            return;
        };
        emit(level_of(record.level()), alias, &record.args().to_string());
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter_of(root: Level, categories: &[(&str, Level)]) -> filter::Filter {
        let categories: Vec<(String, Level)> = categories
            .iter()
            .map(|(c, l)| ((*c).to_owned(), *l))
            .collect();
        filter::Filter::new(&filter::compile(root, &categories))
    }

    #[test]
    fn the_statement_record_is_cut_before_its_parameters() {
        assert_eq!(
            message("executing statement s0 with parameters: [\"hash\", 1]"),
            "executing statement s0"
        );
        assert_eq!(
            message("executing statement batch: select 1"),
            "executing statement batch: select 1"
        );
    }

    #[test]
    fn a_statement_target_is_printed_under_the_alias_category() {
        assert_eq!(
            filter::alias_of("tokio_postgres::query"),
            Some("org.hibernate.SQL")
        );
        assert_eq!(
            filter::alias_of("tokio_postgres::simple_query"),
            Some("org.hibernate.SQL")
        );
        assert_eq!(
            filter::alias_of("keyclaw.storage.sql"),
            Some("org.hibernate.SQL")
        );
        assert_eq!(filter::alias_of("tokio_postgres::connection"), None);
        assert_eq!(filter::alias_of("hyper::proto"), None);
    }

    /// JGroups' warning of a refused connection is a `log` record of the crate's module, printed under the Java
    /// class's category at the default levels (`tests/cluster.rs` reads it from a node).
    #[test]
    fn a_refused_connection_is_printed_under_jgroups_category() {
        let target = "jgroups::transport::tcp::server";
        assert_eq!(filter::alias_of(target), Some("org.jgroups.protocols.TCP"));
        let default = filter_of(Level::Info, &[]);
        assert!(passes(
            &default,
            Level::Warn,
            "org.jgroups.protocols.TCP",
            target
        ));
        assert!(!passes(
            &default,
            Level::Trace,
            "org.jgroups.protocols.TCP",
            target
        ));
        let quiet = filter_of(Level::Info, &[("org.jgroups", Level::Error)]);
        assert!(!passes(
            &quiet,
            Level::Warn,
            "org.jgroups.protocols.TCP",
            target
        ));
    }

    #[test]
    fn the_alias_category_and_its_targets_both_select_the_statement_records() {
        let sql = |f: &filter::Filter, level| {
            passes(f, level, "org.hibernate.SQL", "tokio_postgres::query")
        };
        // `--log-level=org.hibernate.SQL:debug` (StartAutoBuildDistTest.java:157) and `-org.hibernate.SQL=debug` (:171).
        let alias = filter_of(Level::Info, &[("org.hibernate.SQL", Level::Debug)]);
        assert!(sql(&alias, Level::Debug));
        // `--log-level=error,org.keycloak:warn,org.hibernate:debug` (LoggingDistTest.java:244): the namespace.
        let namespace = filter_of(
            Level::Error,
            &[
                ("org.keycloak", Level::Warn),
                ("org.hibernate", Level::Debug),
            ],
        );
        assert!(sql(&namespace, Level::Debug));
        assert!(!sql(&namespace, Level::Trace));
        // Without either, the default root level hides statements (the second run of :157 and :171).
        assert!(!sql(&filter_of(Level::Info, &[]), Level::Debug));
        assert!(!sql(
            &filter_of(Level::Info, &[("org.keycloak", Level::Trace)]),
            Level::Debug
        ));
    }

    #[test]
    fn the_max_level_follows_the_configured_levels() {
        let _guard = MAX_LEVEL.lock().unwrap_or_else(|e| e.into_inner());
        set_max_level(&filter_of(Level::Info, &[]));
        assert_eq!(log::max_level(), LevelFilter::Info);
        set_max_level(&filter_of(
            Level::Info,
            &[("org.hibernate.SQL", Level::Debug)],
        ));
        assert_eq!(log::max_level(), LevelFilter::Debug);
        set_max_level(&filter_of(Level::Off, &[]));
        assert_eq!(log::max_level(), LevelFilter::Off);
    }

    /// `log::set_max_level` is process-wide; the tests that set it take turns.
    static MAX_LEVEL: std::sync::Mutex<()> = std::sync::Mutex::new(());
}
