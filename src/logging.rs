//! Console log lines: the `log-console-format` pattern (`%d{yyyy-MM-dd HH:mm:ss,SSS} %-5p [%c] (%t) %s%e%n` by
//! default) or, with `log-console-output=json`, a JSON line in the `log-console-json-format` layout, plus the named
//! console handlers `conf/quarkus.properties` declares. Of the envelope, what upstream's distribution tests read is
//! rendered on purpose: the padded level before `[<category>`, the MDC map and trace fields
//! the default format gains, `%c{1.}`, the JSON keys `timestamp`/`loggerName`/`level`/`message` and ECS's
//! `@timestamp`/`ecs.version`. The file and syslog handlers are `tracing` layers in [`handlers`], fed the same records.

pub mod access_log;
pub mod event_listener;
mod filter;
mod handlers;
mod log_bridge;

pub use handlers::flush;

use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;

pub const DEFAULT_FORMAT: &str = "%d{yyyy-MM-dd HH:mm:ss,SSS} %-5p [%c] (%t) %s%e%n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    All,
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Off,
}

impl Level {
    fn parse(s: &str) -> Option<Level> {
        Some(match s.to_ascii_lowercase().as_str() {
            "all" => Level::All,
            "trace" => Level::Trace,
            "debug" => Level::Debug,
            "info" => Level::Info,
            "warn" | "warning" => Level::Warn,
            "error" | "severe" => Level::Error,
            // `java.util.logging` names `LogContext.getLevelForName` also accepts, as the thresholds they set: FINEST
            // (300) lets every record through, CONFIG (700) the same records as INFO.
            "finest" => Level::All,
            "finer" => Level::Trace,
            "fine" => Level::Debug,
            "config" => Level::Info,
            "fatal" => Level::Fatal,
            "off" => Level::Off,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Level::All => "ALL",
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Fatal => "FATAL",
            Level::Off => "OFF",
        }
    }
}

pub struct Logger {
    json: Option<JsonFormat>,
    pattern: String,
    console: bool,
    console_level: Level,
    /// `log-level` and `log-level-<category>` compiled to an `EnvFilter` ([`filter`]).
    filter: filter::Filter,
    /// The `log-mdc-keys` Keycloak puts into the mapped diagnostic context, when MDC logging is active.
    mdc_keys: Option<Vec<String>>,
    /// Console handlers `conf/quarkus.properties` declares and adds to the root logger ([`named_consoles`]).
    named_consoles: Vec<NamedConsole>,
}

/// A named console handler from `conf/quarkus.properties`: `quarkus.log.handler.console."<name>".format` and
/// `.level`, listed in `quarkus.log.handlers`.
#[derive(Debug, PartialEq, Eq)]
struct NamedConsole {
    format: String,
    level: Level,
}

/// Quarkus's console format default, which a named console handler without `.format` uses.
const QUARKUS_CONSOLE_FORMAT: &str = "%d{yyyy-MM-dd HH:mm:ss,SSS} %-5p [%c{3.}] (%t) %s%e%n";

/// The named console handlers `<home>/conf/quarkus.properties` adds to the root logger: each name in
/// `quarkus.log.handlers` whose `quarkus.log.handler.console."<name>"` is not disabled (`.enable` / `.enabled`), with
/// its `.format` and `.level`. Upstream's `QuarkusPropertiesDistTest` reads such a handler's literal format
/// `Keycloak is the best` on the console. Only that file declares them: Keycloak ignores `quarkus.*` system
/// properties and `keycloak.conf` entries for them (`QuarkusPropertiesDistTest.java:79`, `:114`).
fn named_consoles(home: &str) -> Vec<NamedConsole> {
    let Ok(text) = std::fs::read_to_string(Path::new(home).join("conf/quarkus.properties")) else {
        return Vec::new();
    };
    let properties: Vec<(String, String)> = text
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .filter_map(|l| {
            let at = l.find(['=', ':'])?;
            Some((
                l[..at].trim().to_owned(),
                l[at + 1..].trim_start().to_owned(),
            ))
        })
        .collect();
    let value = |key: &str| {
        properties
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    value("quarkus.log.handlers")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .filter_map(|name| {
            let key = |suffix: &str| format!("quarkus.log.handler.console.\"{name}\".{suffix}");
            let disabled = [key("enable"), key("enabled")]
                .iter()
                .any(|k| value(k).is_some_and(|v| v.trim().eq_ignore_ascii_case("false")));
            if disabled {
                return None;
            }
            Some(NamedConsole {
                format: value(&key("format"))
                    .unwrap_or(QUARKUS_CONSOLE_FORMAT)
                    .to_owned(),
                level: value(&key("level"))
                    .and_then(|l| Level::parse(l.trim()))
                    .unwrap_or(Level::All),
            })
        })
        .collect()
}

/// The mapped diagnostic context per thread name, in insertion order: `kc.`-prefixed keys and their values.
static MDC: Mutex<Vec<(String, Vec<(String, String)>)>> = Mutex::new(Vec::new());

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Sets the console handler up from the configuration; later calls keep the first setup.
pub fn init(config: &Config) {
    handlers::init(config);
    access_log::init(config);
    let first = LOGGER
        .set(Logger {
            json: json_format(config, "console"),
            pattern: add_tracing_info(
                config,
                "console",
                config
                    .value("log-console-format")
                    .unwrap_or_else(|| DEFAULT_FORMAT.into()),
            ),
            console: console_listed(config),
            console_level: config
                .value("log-console-level")
                .and_then(|l| Level::parse(&l))
                .unwrap_or(Level::All),
            filter: filter::Filter::of(config),
            mdc_keys: mdc_active(config).then(|| {
                config
                    .value("log-mdc-keys")
                    .unwrap_or_default()
                    .split(',')
                    .map(|k| k.trim().to_owned())
                    .filter(|k| !k.is_empty())
                    .collect()
            }),
            named_consoles: named_consoles(&config.home()),
        })
        .is_ok();
    if !first {
        return;
    }
    log_bridge::install();
    log_bridge::set_max_level(&logger().filter);
    for category in filter::ignored_categories(config) {
        log(&Record {
            level: Level::Warn,
            category: CATEGORY,
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: &filter::ignored_warning(&category),
        });
    }
}

/// A statement the dev-file store ran, as Hibernate's `org.hibernate.SQL` category logs it (`DEBUG`, the statement
/// text). `statement` is built only when the configured levels select the category (`LoggingDistTest.java:244`,
/// `StartAutoBuildDistTest.java:157`, `:171`).
pub fn sql_statement(statement: impl FnOnce() -> String) {
    log_bridge::statement(Level::Debug, filter::SQL_TARGET, statement);
}

/// The target of keyclaw's own records about its log configuration (the log-semantics rule's one startup warning per category of a
/// library keyclaw does not have).
pub const CATEGORY: &str = "org.keycloak.logging";

/// Whether `log` lists the console handler (it does by default).
pub fn console_listed(config: &Config) -> bool {
    config
        .value("log")
        .is_none_or(|v| v.split(',').any(|h| h.trim() == "console"))
}

/// `LoggingPropertyMappers.isMdcActive` with the `log-mdc` feature the provider factory checks.
fn mdc_active(config: &Config) -> bool {
    config.flag("log-mdc-enabled")
        && crate::realm::features::configure(config)
            .is_ok_and(|p| p.enabled_version("log-mdc").is_some())
}

/// Whether `key` is one of the `log-mdc-keys` Keycloak puts into the MDC (MDC logging active).
pub fn mdc_wants(key: &str) -> bool {
    logger()
        .mdc_keys
        .as_ref()
        .is_some_and(|keys| keys.iter().any(|k| k == key))
}

tokio::task_local! {
    /// The MDC of the request being served: Keycloak's MDC is the worker thread's, filled while the request's session
    /// works and cleared after it by `ClearMappedDiagnosticContextFilter`; a request here is a task, so the map is
    /// scoped to it ([`with_request_mdc`]).
    static REQUEST_MDC: std::cell::RefCell<Vec<(String, String)>>;
}

tokio::task_local! {
    /// The request's remote host ([`with_request_mdc`]).
    static REMOTE_HOST: Option<String>;
}

tokio::task_local! {
    /// The trace context of the traced request being served (`traceId`, `spanId`, `sampled`), which the tracing
    /// provider computes from the request's span ([`with_trace_mdc`]).
    static TRACE_MDC: Vec<(&'static str, String)>;
}

/// Runs a traced request's handling with `entries` (its span's trace context, Quarkus's `OpenTelemetryUtil.setMDCData`
/// keys) in the MDC of every record it logs.
pub async fn with_trace_mdc<F: std::future::Future>(
    entries: Vec<(&'static str, String)>,
    fut: F,
) -> F::Output {
    TRACE_MDC.scope(entries, fut).await
}

/// The trace context entries of the traced request being served; empty outside one.
pub fn trace_mdc() -> Vec<(&'static str, String)> {
    TRACE_MDC.try_with(Clone::clone).unwrap_or_default()
}

/// Runs `log` (one record's logging) with `entries` as its trace context instead of the request's: the span Keycloak
/// has current where that record is logged, which keyclaw builds only after the request. Empty entries
/// leave the request's as they are.
pub fn with_span_mdc<R>(entries: Vec<(&'static str, String)>, log: impl FnOnce() -> R) -> R {
    if entries.is_empty() {
        return log();
    }
    TRACE_MDC.sync_scope(entries, log)
}

/// Runs one request with its own, initially empty MDC, dropped when it ends
/// (`ClearMappedDiagnosticContextFilter`). Without MDC logging there is nothing to scope: the request runs as is.
///
/// `remote_host` is the request's `ClientConnection.getRemoteHost()`, kept for the code that builds a session of its own
/// ([`request_remote_host`]); it is kept only while MDC logging is on, the only reader being the session's `ipAddress`
/// key.
pub async fn with_request_mdc<F: std::future::Future>(
    remote_host: Option<String>,
    fut: F,
) -> F::Output {
    if logger().mdc_keys.is_none() {
        return fut.await;
    }
    REMOTE_HOST.scope(remote_host, mdc_scope(fut)).await
}

/// The `getRemoteHost()` of the request being served, when MDC logging is on and the request has a known peer.
pub fn request_remote_host() -> Option<String> {
    REMOTE_HOST.try_with(Clone::clone).ok().flatten()
}

/// `fut` with its own, initially empty request MDC.
async fn mdc_scope<F: std::future::Future>(fut: F) -> F::Output {
    REQUEST_MDC
        .scope(std::cell::RefCell::new(Vec::new()), fut)
        .await
}

/// `DefaultMappedDiagnosticContextProviderFactory.putMdc` for the request being served: `kc.<key>` set to `value`,
/// removed for `None`, when `key` is one of `log-mdc-keys`. Outside a request (no [`with_request_mdc`] scope) it does
/// nothing.
pub fn mdc_request_put(key: &str, value: Option<&str>) {
    if !mdc_wants(key) {
        return;
    }
    let _ = REQUEST_MDC.try_with(|mdc| put_entry(&mut mdc.borrow_mut(), key, value));
}

/// `MappedDiagnosticContextUtil`: puts `kc.<key>` into the MDC of `thread` when MDC logging is active and `key` is
/// one of `log-mdc-keys`. Inside a request scope the request's MDC is the thread's.
pub fn mdc_put(thread: &str, key: &str, value: &str) {
    if !mdc_wants(key) {
        return;
    }
    if REQUEST_MDC
        .try_with(|mdc| put_entry(&mut mdc.borrow_mut(), key, Some(value)))
        .is_ok()
    {
        return;
    }
    let mut mdc = MDC.lock().unwrap_or_else(|e| e.into_inner());
    let entries = match mdc.iter().position(|(t, _)| t == thread) {
        Some(i) => &mut mdc[i].1,
        None => {
            mdc.push((thread.to_owned(), Vec::new()));
            &mut mdc.last_mut().expect("just pushed").1
        }
    };
    put_entry(entries, key, Some(value));
}

/// `MappedDiagnosticContextUtil` for a `null` value (`KeycloakContext.setRealm(null)`): removes `kc.<key>` from the
/// MDC of `thread` (the request's inside a request scope).
pub fn mdc_remove(thread: &str, key: &str) {
    if !mdc_wants(key) {
        return;
    }
    if REQUEST_MDC
        .try_with(|mdc| put_entry(&mut mdc.borrow_mut(), key, None))
        .is_ok()
    {
        return;
    }
    let mut mdc = MDC.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = mdc.iter().position(|(t, _)| t == thread) {
        put_entry(&mut mdc[i].1, key, None);
    }
}

/// Sets or removes `kc.<key>`, keeping the entries ordered by name as the log manager prints the map.
fn put_entry(entries: &mut Vec<(String, String)>, key: &str, value: Option<&str>) {
    let name = format!("kc.{key}");
    match (
        entries.binary_search_by(|(k, _)| k.as_str().cmp(&name)),
        value,
    ) {
        (Ok(i), Some(v)) => entries[i].1 = v.to_owned(),
        (Ok(i), None) => {
            entries.remove(i);
        }
        (Err(i), Some(v)) => entries.insert(i, (name, v.to_owned())),
        (Err(_), None) => {}
    }
}

/// The MDC a log line written now on `thread` carries: the request's inside a request scope, else the thread's, with
/// the trace context of a traced request being served (`traceId`, `spanId`, `sampled`,
/// [`with_trace_mdc`]), ordered by name.
fn mdc_of(thread: &str) -> Vec<(String, String)> {
    let mut entries = REQUEST_MDC
        .try_with(|mdc| mdc.borrow().clone())
        .unwrap_or_else(|_| {
            MDC.lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(t, _)| t == thread)
                .map(|(_, entries)| entries.clone())
                .unwrap_or_default()
        });
    let trace = trace_mdc();
    if !trace.is_empty() {
        entries.extend(trace.into_iter().map(|(k, v)| (k.to_owned(), v)));
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    }
    entries
}

fn logger() -> &'static Logger {
    LOGGER.get_or_init(|| Logger {
        json: None,
        pattern: DEFAULT_FORMAT.into(),
        console: true,
        console_level: Level::All,
        filter: filter::Filter::new("info"),
        mdc_keys: None,
        named_consoles: Vec::new(),
    })
}

/// One log record.
pub struct Record<'a> {
    pub level: Level,
    /// The logger (category) name, e.g. `io.quarkus`.
    pub category: &'a str,
    /// The logging facade class the JSON formatter reports, e.g. `org.jboss.logging.Logger`.
    pub logger_class: &'a str,
    pub thread: &'a str,
    pub thread_id: u64,
    pub message: &'a str,
}

pub fn info(category: &str, thread: &str, message: &str) {
    log(&Record {
        level: Level::Info,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread,
        thread_id: if thread == "main" { 1 } else { 0 },
        message,
    });
}

/// A record a request-serving thread writes through jboss-logging (`Logger.warnf`, `Logger.error`): `category` is
/// the class name the upstream `Logger.getLogger(<class>.class)` names, the thread the first worker.
pub fn request_record(level: Level, category: &str, message: &str) {
    log(&Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

impl Logger {
    /// `Logger.isLoggable(level)`: the record passes the compiled level settings for `category` ([`filter`]).
    fn enabled(&self, level: Level, category: &str) -> bool {
        self.filter.enabled(level, category)
    }
}

/// Whether a record of `level` on `category` would be logged: jboss-logging's `Logger.isEnabled(level)`, which
/// callers such as `JBossLoggingEventListenerProvider` ask before building a message. It answers from the category
/// levels and the root level only, as the log manager does: a record that passes them is logged even when no handler
/// prints it, so handler levels must not suppress it. Cheap enough for every request (no allocation).
pub fn enabled(level: Level, category: &str) -> bool {
    logger().enabled(level, category)
}

/// [`log`] for a message built only when [`enabled`] says the record is logged.
pub fn log_lazy(
    level: Level,
    category: &str,
    thread: &str,
    thread_id: u64,
    message: impl FnOnce() -> String,
) {
    if !enabled(level, category) {
        return;
    }
    log(&Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread,
        thread_id,
        message: &message(),
    });
}

pub fn log(record: &Record) {
    if !logger().enabled(record.level, record.category) {
        return;
    }
    write(record);
}

/// `record` to every handler that takes its level, whatever the category levels say: the caller decided.
fn write(record: &Record) {
    let l = logger();
    let console =
        l.console && filter::handler_passes(filter::handler_filter(l.console_level), record.level);
    let named: Vec<&NamedConsole> = l
        .named_consoles
        .iter()
        .filter(|h| filter::handler_passes(filter::handler_filter(h.level), record.level))
        .collect();
    if console || !named.is_empty() {
        let mdc = mdc_of(record.thread);
        let mut out = std::io::stdout().lock();
        if console {
            let line = if let Some(format) = l.json {
                json_line(record, format, &mdc)
            } else {
                pattern_line(&l.pattern, record, &mdc)
            };
            let _ = out.write_all(line.as_bytes());
        }
        for handler in named {
            let _ = out.write_all(pattern_line(&handler.format, record, &mdc).as_bytes());
        }
        let _ = out.flush();
    }
    handlers::emit(record);
}

/// A record of the build (the augmentation), logged by Quarkus' build-time logging rather than the runtime handlers:
/// the console handler (when `console`, i.e. `log` lists it) in the default format with the MDC map or trace fields
/// the options being built (`building`) add, and every named console handler `conf/quarkus.properties` declares
/// (`QuarkusPropertiesDistTest.java:95` reads one during `build`). Never the file or syslog handler, a runtime
/// `log-console-format` or JSON output: the oracle's build lines are the plain default layout on the console only.
/// The record honours the root and category levels being built (`log-level`, `log-level-<category>`): under
/// `--log-level=off,org.keycloak:debug` the oracle prints no augmentation line (`LoggingDistTest.java:111`'s run).
pub fn build_time(building: &Config, console: bool, record: &Record) {
    if !build_time_enabled(building, record) {
        return;
    }
    let named: Vec<NamedConsole> = named_consoles(&building.home())
        .into_iter()
        .filter(|h| filter::handler_passes(filter::handler_filter(h.level), record.level))
        .collect();
    let console =
        console && filter::handler_passes(filter::handler_filter(Level::Info), record.level);
    if !console && named.is_empty() {
        return;
    }
    let mut out = std::io::stdout().lock();
    if console {
        let pattern = add_tracing_info(building, "console", DEFAULT_FORMAT.into());
        let _ = out.write_all(pattern_line(&pattern, record, &[]).as_bytes());
    }
    for handler in named {
        let _ = out.write_all(pattern_line(&handler.format, record, &[]).as_bytes());
    }
    let _ = out.flush();
}

/// Whether the levels of the options being built (`building`) let `record` through.
fn build_time_enabled(building: &Config, record: &Record) -> bool {
    filter::Filter::of(building).enabled(record.level, record.category)
}

fn now() -> (i64, u32) {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

/// Civil date and time in UTC from seconds since the epoch (Howard Hinnant's algorithm).
fn civil(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `yyyy-MM-dd HH:mm:ss,SSS` in UTC, the image's default timestamp.
pub fn timestamp() -> String {
    simple_date_format("yyyy-MM-dd HH:mm:ss,SSS")
}

/// The subset of `java.text.SimpleDateFormat` log patterns use, in UTC (the image's zone).
fn simple_date_format(fmt: &str) -> String {
    let (secs, nanos) = now();
    simple_date_format_at(fmt, secs * 1000 + i64::from(nanos / 1_000_000))
}

/// [`simple_date_format`] at `millis` since the epoch.
fn simple_date_format_at(fmt: &str, millis: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (secs, millis) = (millis.div_euclid(1000), millis.rem_euclid(1000));
    let (y, mo, d, h, mi, s) = civil(secs);
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '\'' {
                out.push(chars[j]);
                j += 1;
            }
            i = j + 1;
            continue;
        }
        if !c.is_ascii_alphabetic() {
            out.push(c);
            i += 1;
            continue;
        }
        let mut n = 1;
        while i + n < chars.len() && chars[i + n] == c {
            n += 1;
        }
        let pad = |v: i64, w: usize| format!("{v:0w$}");
        out.push_str(&match c {
            'y' if n == 2 => pad(y % 100, 2),
            'y' => pad(y, n.max(4)),
            'M' if n == 3 => MONTHS[(mo - 1) as usize].to_owned(),
            'M' => pad(mo, n),
            'd' => pad(d, n),
            'H' => pad(h, n),
            'm' => pad(mi, n),
            's' => pad(s, n),
            'S' => pad(millis, n),
            'Z' => "+0000".into(),
            'X' => "Z".into(),
            other => other.to_string().repeat(n),
        });
        i += n;
    }
    out
}

/// The JBoss pattern formatter for the conversions Keycloak's formats use.
fn pattern_line(pattern: &str, r: &Record, mdc: &[(String, String)]) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        let mut left = false;
        if chars.get(i) == Some(&'-') {
            left = true;
            i += 1;
        }
        let mut width = String::new();
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            width.push(chars[i]);
            i += 1;
        }
        let mut max = String::new();
        if chars.get(i) == Some(&'.') {
            i += 1;
            while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
                max.push(chars[i]);
                i += 1;
            }
        }
        let Some(&conv) = chars.get(i) else { break };
        i += 1;
        let mut arg = None;
        if chars.get(i) == Some(&'{') {
            let end = chars[i..].iter().position(|c| *c == '}').map(|p| i + p);
            if let Some(end) = end {
                arg = Some(chars[i + 1..end].iter().collect::<String>());
                i = end + 1;
            }
        }
        let text = match conv {
            'd' => simple_date_format(arg.as_deref().unwrap_or("yyyy-MM-dd HH:mm:ss,SSS")),
            'p' => r.level.name().to_owned(),
            'c' => abbreviate(r.category, arg.as_deref()),
            't' => r.thread.to_owned(),
            's' | 'm' => r.message.to_owned(),
            'e' | 'E' => String::new(),
            'n' => "\n".to_owned(),
            '%' => "%".to_owned(),
            'X' => match arg.as_deref() {
                // `%X`: the whole map as `java.util.Map.toString` prints it.
                None => {
                    let entries: Vec<String> =
                        mdc.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    format!("{{{}}}", entries.join(", "))
                }
                Some(key) => mdc
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default(),
            },
            'x' => String::new(),
            'h' | 'H' => hostname(),
            'i' => std::process::id().to_string(),
            'N' => "keycloak".to_owned(),
            other => format!("%{other}"),
        };
        let text = match max.parse::<usize>() {
            Ok(m) if text.chars().count() > m => {
                text.chars().skip(text.chars().count() - m).collect()
            }
            _ => text,
        };
        let w: usize = width.parse().unwrap_or(0);
        let len = text.chars().count();
        if len < w {
            let fill = " ".repeat(w - len);
            if left {
                out.push_str(&text);
                out.push_str(&fill);
            } else {
                out.push_str(&fill);
                out.push_str(&text);
            }
        } else {
            out.push_str(&text);
        }
    }
    out
}

/// `%c{n}`: the last `n` segments of the category. `%c{1.}` (a precision with dots, as in `%c{3.}` or `%c{1.2.}`):
/// every segment but the last cut to the width at its position, the pattern's last width repeating, so
/// `io.quarkus` renders `i.quarkus` (`LoggingDistTest.java:129` reads `[i.quarkus]`).
fn abbreviate(category: &str, arg: Option<&str>) -> String {
    let Some(arg) = arg else {
        return category.to_owned();
    };
    if arg.contains('.') {
        let widths: Vec<usize> = arg
            .split('.')
            .filter(|w| !w.is_empty())
            .map(|w| w.parse().unwrap_or(usize::MAX))
            .collect();
        let parts: Vec<&str> = category.split('.').collect();
        let last = parts.len() - 1;
        return parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let width = widths
                    .get(i)
                    .or(widths.last())
                    .copied()
                    .unwrap_or(usize::MAX);
                if i == last {
                    (*part).to_owned()
                } else {
                    part.chars().take(width).collect()
                }
            })
            .collect::<Vec<_>>()
            .join(".");
    }
    match arg.parse::<usize>() {
        Ok(n) if n > 0 => {
            let parts: Vec<&str> = category.split('.').collect();
            parts[parts.len().saturating_sub(n)..].join(".")
        }
        _ => category.to_owned(),
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_else(|| "localhost".into())
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `log-<handler>-json-format`: Quarkus's default key set or Elastic Common Schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonFormat {
    Default,
    Ecs,
}

/// The JSON layout of `handler` (`console`, `file`, `syslog`) when `log-<handler>-output=json`, else `None`.
fn json_format(config: &Config, handler: &str) -> Option<JsonFormat> {
    config
        .value(&format!("log-{handler}-output"))
        .is_some_and(|v| v.eq_ignore_ascii_case("json"))
        .then(
            || match config.value(&format!("log-{handler}-json-format")) {
                Some(v) if v.eq_ignore_ascii_case("ecs") => JsonFormat::Ecs,
                _ => JsonFormat::Default,
            },
        )
}

/// One JSON log line. Of Quarkus's layouts it keeps exactly what upstream's distribution tests read (`CLIResult`'s JSON-log assertions): the default layout's `timestamp`, `message` and `level`
/// (`CLIResult.assertJsonLogDefaultsApplied`) with `"loggerName":"<category>","level":"<LEVEL>"` adjacent
/// (`LoggingDistTest.java:112`), and ECS's `@timestamp` and `ecs.version` (`LoggingDistTest.java:255-260`) beside its
/// `log.logger`, `log.level` and `message`. The MDC follows as `mdc` when it has entries. No Java thread, logger
/// class, sequence or process fields.
fn json_line(r: &Record, format: JsonFormat, mdc: &[(String, String)]) -> String {
    let (secs, nanos) = now();
    let (y, mo, d, h, mi, s) = civil(secs);
    let mut fraction = format!("{nanos:09}");
    while fraction.ends_with('0') {
        fraction.pop();
    }
    let ts = if fraction.is_empty() {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
    } else {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{fraction}Z")
    };
    let mdc = if mdc.is_empty() {
        String::new()
    } else {
        let entries: Vec<String> = mdc
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
            .collect();
        format!(",\"mdc\":{{{}}}", entries.join(","))
    };
    let (category, level, message) = (
        json_string(r.category),
        r.level.name(),
        json_string(r.message),
    );
    match format {
        JsonFormat::Default => format!(
            "{{\"timestamp\":\"{ts}\",\"loggerName\":{category},\"level\":\"{level}\",\"message\":{message}{mdc}}}\n"
        ),
        JsonFormat::Ecs => format!(
            "{{\"@timestamp\":\"{ts}\",\"log.logger\":{category},\"log.level\":\"{level}\",\"message\":{message},\"ecs.version\":\"1.12.2\"{mdc}}}\n"
        ),
    }
}

/// `LoggingPropertyMappers.addTracingAndMdcInfo` for `handler` (`console`, `file`, `syslog`;
/// `LoggingPropertyMappers.java:74`, `:130`, `:218`): the default format gains the MDC map (`%X `) when MDC logging and
/// `log-<handler>-include-mdc` are on, otherwise the trace fields when tracing and `log-<handler>-include-trace` are
/// on. An explicitly set format stays as it is (`TracingConfigurationTest.assertLogFormat`).
fn add_tracing_info(config: &Config, handler: &str, format: String) -> String {
    if format != DEFAULT_FORMAT {
        return format;
    }
    if default_format_has_mdc(config, handler) {
        return "%d{yyyy-MM-dd HH:mm:ss,SSS} %X %-5p [%c] (%t) %s%e%n".into();
    }
    if default_format_has_trace(config, handler) {
        return "%d{yyyy-MM-dd HH:mm:ss,SSS} traceId=%X{traceId}, parentId=%X{parentId}, spanId=%X{spanId}, sampled=%X{sampled} %-5p [%c] (%t) %s%e%n".into();
    }
    format
}

/// Whether `addTracingAndMdcInfo` turns `handler`'s default format into the one with trace fields.
pub fn default_format_has_trace(config: &Config, handler: &str) -> bool {
    !default_format_has_mdc(config, handler)
        && config.flag("tracing-enabled")
        && config.flag(&format!("log-{handler}-include-trace"))
}

/// Whether `addTracingAndMdcInfo` turns `handler`'s default format into the one with the MDC map.
pub fn default_format_has_mdc(config: &Config, handler: &str) -> bool {
    config.flag("log-mdc-enabled") && config.flag(&format!("log-{handler}-include-mdc"))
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
    fn the_build_time_record_honours_the_levels_being_built() {
        let record = Record {
            level: Level::Info,
            category: "io.quarkus.deployment.QuarkusAugmentor",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: "Quarkus augmentation completed in 1ms",
        };
        let with = |level: &str| config_with(&[("log-level", level)], &[]);
        assert!(build_time_enabled(&Config::default(), &record));
        assert!(build_time_enabled(&with("org.keycloak:debug"), &record));
        assert!(!build_time_enabled(
            &with("off,org.keycloak:debug,liquibase:debug"),
            &record
        ));
        assert!(!build_time_enabled(&with("warn"), &record));
        assert!(!build_time_enabled(&with("info,io.quarkus:error"), &record));
        assert!(build_time_enabled(&with("off,io.quarkus:info"), &record));
    }

    #[test]
    fn category_precision_abbreviates_packages() {
        assert_eq!(abbreviate("io.quarkus", Some("1.")), "i.quarkus");
        assert_eq!(
            abbreviate(
                "org.keycloak.services.resources.KeycloakApplication",
                Some("1.")
            ),
            "o.k.s.r.KeycloakApplication"
        );
        assert_eq!(
            abbreviate("org.keycloak.services", Some("3.")),
            "org.key.services"
        );
        assert_eq!(
            abbreviate("org.keycloak.services", Some("1.2.")),
            "o.ke.services"
        );
        assert_eq!(abbreviate("keycloak", Some("1.")), "keycloak");
        assert_eq!(
            abbreviate("org.keycloak.services", Some("2")),
            "keycloak.services"
        );
        assert_eq!(
            abbreviate("org.keycloak.services", None),
            "org.keycloak.services"
        );
        let record = Record {
            level: Level::Info,
            category: "io.quarkus",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: "Profile dev activated.",
        };
        assert_eq!(
            pattern_line("%-5p [%c{1.}] (%t) %s%e%n", &record, &[]),
            "INFO  [i.quarkus] (main) Profile dev activated.\n"
        );
    }

    /// The default layout's pieces upstream's distribution tests read: the level padded to 5
    /// before `[<category>`, the MDC map before the level, the empty trace fields when tracing is on.
    #[test]
    fn default_layout_renders_what_the_distribution_tests_read() {
        let record = |level, category| Record {
            level,
            category,
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: "m",
        };
        let plain = add_tracing_info(&Config::default(), "console", DEFAULT_FORMAT.into());
        assert!(
            pattern_line(&plain, &record(Level::Info, "io.quarkus"), &[])
                .contains(" INFO  [io.quarkus] ")
        );
        assert!(
            pattern_line(&plain, &record(Level::Debug, "org.keycloak.timer"), &[])
                .contains(" DEBUG [org.keycloak.timer] ")
        );
        let mdc_config = config_with(&[("log-mdc-enabled", "true")], &[]);
        let with_mdc = add_tracing_info(&mdc_config, "console", DEFAULT_FORMAT.into());
        let mdc = [("kc.realmName".to_owned(), "master".to_owned())];
        assert!(
            pattern_line(
                &with_mdc,
                &record(
                    Level::Debug,
                    "org.keycloak.transaction.JtaTransactionWrapper"
                ),
                &mdc
            )
            .contains("{kc.realmName=master} DEBUG [org.keycloak.")
        );
        let tracing = config_with(&[("tracing-enabled", "true")], &[]);
        let with_trace = add_tracing_info(&tracing, "console", DEFAULT_FORMAT.into());
        assert!(
            pattern_line(&with_trace, &record(Level::Info, "io.quarkus"), &[])
                .contains("traceId=, parentId=, spanId=, sampled= INFO  [io.quarkus]")
        );
        let hidden = config_with(
            &[
                ("tracing-enabled", "true"),
                ("log-console-include-trace", "false"),
            ],
            &[],
        );
        assert_eq!(
            add_tracing_info(&hidden, "console", DEFAULT_FORMAT.into()),
            DEFAULT_FORMAT
        );
    }

    #[test]
    fn json_lines_carry_what_the_distribution_tests_read() {
        let record = Record {
            level: Level::Debug,
            category: "org.keycloak.services.resources.KeycloakApplication",
            logger_class: "org.jboss.logging.Logger",
            thread: "main",
            thread_id: 1,
            message: "a \"b\"",
        };
        let line = json_line(&record, JsonFormat::Default, &[]);
        let json: serde_json::Value = serde_json::from_str(&line).unwrap();
        for key in ["timestamp", "message", "level"] {
            assert!(json.get(key).is_some(), "{line}");
        }
        assert!(line.contains(
            r#""loggerName":"org.keycloak.services.resources.KeycloakApplication","level":"DEBUG""#
        ));
        assert_eq!(json["message"], "a \"b\"");
        assert!(
            !line.contains("thread") && !line.contains("loggerClassName") && !line.contains("mdc")
        );
        let mdc = [("kc.realmName".to_owned(), "master".to_owned())];
        let line = json_line(&record, JsonFormat::Ecs, &mdc);
        let json: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(
            json.get("@timestamp").is_some() && json.get("ecs.version").is_some(),
            "{line}"
        );
        assert_eq!(json["log.level"], "DEBUG");
        assert_eq!(json["mdc"]["kc.realmName"], "master");
    }

    #[test]
    fn quarkus_properties_declares_named_console_handlers() {
        let home = std::env::temp_dir().join(format!("kc-named-consoles-{}", std::process::id()));
        std::fs::create_dir_all(home.join("conf")).unwrap();
        let home_str = home.to_string_lossy().into_owned();
        assert_eq!(named_consoles(&home_str), []);
        std::fs::write(
            home.join("conf/quarkus.properties"),
            "# test\nquarkus.log.handler.console.\"console-2\".enable=true\n\
             quarkus.log.handler.console.\"console-2\".format=Keycloak is the best\n\
             quarkus.log.handler.console.\"off\".enable=false\n\
             quarkus.log.handler.console.\"plain\".level=WARN\n\
             quarkus.log.handlers=console-2, off,plain\n",
        )
        .unwrap();
        assert_eq!(
            named_consoles(&home_str),
            [
                NamedConsole {
                    format: "Keycloak is the best".into(),
                    level: Level::All
                },
                NamedConsole {
                    format: QUARKUS_CONSOLE_FORMAT.into(),
                    level: Level::Warn
                },
            ]
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn java_util_logging_level_names_are_thresholds() {
        assert_eq!(Level::parse("WARNING"), Some(Level::Warn));
        assert_eq!(Level::parse("severe"), Some(Level::Error));
        assert_eq!(Level::parse("FINE"), Some(Level::Debug));
        assert_eq!(Level::parse("finer"), Some(Level::Trace));
        assert_eq!(Level::parse("FINEST"), Some(Level::All));
        assert_eq!(Level::parse("config"), Some(Level::Info));
    }

    #[test]
    fn mdc_entries_are_ordered_by_name_and_none_removes() {
        let mut entries = Vec::new();
        put_entry(&mut entries, "realmName", Some("master"));
        put_entry(&mut entries, "clientId", Some("admin-cli"));
        put_entry(&mut entries, "authenticationTabId", Some("t"));
        put_entry(&mut entries, "realmName", Some("other"));
        assert_eq!(
            entries,
            [
                ("kc.authenticationTabId".to_owned(), "t".to_owned()),
                ("kc.clientId".to_owned(), "admin-cli".to_owned()),
                ("kc.realmName".to_owned(), "other".to_owned()),
            ]
        );
        put_entry(&mut entries, "clientId", None);
        put_entry(&mut entries, "userId", None);
        assert_eq!(entries.len(), 2);
    }

    /// inside a traced request the record's MDC has the request's trace context beside the `kc.*` keys, so
    /// the JSON `mdc` and the default format's trace fields show it (oracle, 2026-11-11: the `LOGIN_ERROR` record's
    /// `"mdc":{"spanId":"...","traceId":"...","sampled":"false"}` under `always_off`).
    #[tokio::test]
    async fn the_json_mdc_carries_the_live_trace_context() {
        let context = vec![
            ("sampled", "true".to_owned()),
            ("spanId", "6ebe82096813a50c".to_owned()),
            ("traceId", "0afc3669b7f2f98f7ef141b0856adc82".to_owned()),
        ];
        let record = Record {
            level: Level::Warn,
            category: "org.keycloak.events",
            logger_class: "org.jboss.logging.Logger",
            thread: "1071-traced-thread",
            thread_id: 1,
            message: "type=\"LOGIN_ERROR\"",
        };
        let (json, pattern) = with_trace_mdc(context, async {
            mdc_scope(async {
                REQUEST_MDC.with(|m| put_entry(&mut m.borrow_mut(), "realmName", Some("master")));
                let mdc = mdc_of(record.thread);
                (
                    json_line(&record, JsonFormat::Default, &mdc),
                    pattern_line(
                        "traceId=%X{traceId}, parentId=%X{parentId}, spanId=%X{spanId}, sampled=%X{sampled} %-5p %s%n",
                        &record,
                        &mdc,
                    ),
                )
            })
            .await
        })
        .await;
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["mdc"]["traceId"], "0afc3669b7f2f98f7ef141b0856adc82");
        assert_eq!(json["mdc"]["spanId"], "6ebe82096813a50c");
        assert_eq!(json["mdc"]["sampled"], "true");
        assert_eq!(json["mdc"]["kc.realmName"], "master");
        assert_eq!(
            pattern,
            "traceId=0afc3669b7f2f98f7ef141b0856adc82, parentId=, spanId=6ebe82096813a50c, sampled=true WARN  type=\"LOGIN_ERROR\"\n"
        );
        assert!(mdc_of(record.thread).is_empty());
    }

    #[tokio::test]
    async fn a_request_scope_has_its_own_mdc() {
        let first = mdc_scope(async {
            REQUEST_MDC.with(|m| put_entry(&mut m.borrow_mut(), "realmName", Some("a")));
            mdc_of("executor-thread-1")
        })
        .await;
        assert_eq!(first, [("kc.realmName".to_owned(), "a".to_owned())]);
        let second = mdc_scope(async { mdc_of("executor-thread-1") }).await;
        assert!(second.is_empty());
    }

    #[test]
    fn enabled_ignores_handler_levels() {
        let l = Logger {
            json: None,
            pattern: DEFAULT_FORMAT.into(),
            console: true,
            console_level: Level::Error,
            filter: filter::Filter::new("debug,org.keycloak.events.=off"),
            mdc_keys: None,
            named_consoles: Vec::new(),
        };
        assert!(!l.enabled(Level::Fatal, "org.keycloak.events"));
        // The console handler's ERROR level does not make the category disabled.
        assert!(l.enabled(Level::Debug, "io.quarkus"));
    }

    #[test]
    fn log_lazy_builds_no_message_for_a_disabled_category() {
        // The default logger (no `init` in unit tests): root INFO, so `org.keycloak.events` at DEBUG is dropped.
        assert!(!enabled(Level::Debug, "org.keycloak.events"));
        let mut built = false;
        log_lazy(
            Level::Debug,
            "org.keycloak.events",
            "executor-thread-1",
            1,
            || {
                built = true;
                String::new()
            },
        );
        assert!(!built);
    }

    #[tokio::test]
    async fn without_mdc_logging_a_request_opens_no_scope() {
        assert!(logger().mdc_keys.is_none());
        let scoped = with_request_mdc(None, async { REQUEST_MDC.try_with(|_| ()).is_ok() }).await;
        assert!(!scoped);
    }
}
