//! The file and syslog log handlers (`log=file`, `log=syslog`) as `tracing` layers on a `tracing-subscriber` registry.
//!
//! [`super::log`] hands every record that passes the category levels to [`emit`], which raises it as a `tracing` event
//! on this module's own dispatcher, its category as the event's target (one callsite per category and level, made on
//! first use); each layer's `log-<handler>-level` is its per-layer level filter, and the layer formats the record with
//! the handler's `log-*-format` pattern or `log-*-output=json` and writes it. The file goes through `rolling-file` (Quarkus's
//! rotation: on boot, and past 10 MiB, keeping `.1`..`.5`), syslog through `fasyslog`'s RFC 5424/3164 formatters and
//! UDP/TCP senders, `ssl-tcp` through rustls on the ring provider. `log-*-async` puts `tracing-appender`'s non-blocking writer in front, which blocks rather than
//! drops when its queue (`log-*-async-queue-length`) is full, as Quarkus's async handlers do.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use fasyslog::{SDElement, Severity};
use tracing::callsite::{Callsite, Identifier};
use tracing::field::{Field, FieldSet, Value, Visit};
use tracing::metadata::Kind;
use tracing::subscriber::Interest;
use tracing::{Event, Metadata};
use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{FilterExt as _, LevelFilter};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::Registry;

use super::{DEFAULT_FORMAT, JsonFormat, Level, Record};
use crate::config::Config;

/// The fields of the events [`emit`] raises (the category is the target).
const FIELDS: &[&str] = &["level", "logger_class", "thread", "thread_id", "message"];
/// Quarkus's `quarkus.log.file.rotation` defaults: `max-file-size=10M`, `max-backup-index=5`, `rotate-on-boot=true`.
const ROTATE_SIZE: u64 = 10 * 1024 * 1024;
const MAX_BACKUP_INDEX: usize = 5;

static DISPATCH: OnceLock<tracing::Dispatch> = OnceLock::new();
/// The records raised before [`init`] ran, replayed to the handlers when it does.
static EARLY: Early = Early(Mutex::new(Some(Vec::new())));
/// Most records held before the handlers start; a process that never sets them up stops growing here.
const MAX_EARLY: usize = 1024;
/// The async writers' worker guards; [`flush`] drops them, which drains their queues.
static GUARDS: Mutex<Vec<WorkerGuard>> = Mutex::new(Vec::new());

/// A [`Record`] that owns its text.
struct OwnedRecord {
    level: Level,
    category: String,
    logger_class: String,
    thread: String,
    thread_id: u64,
    message: String,
}

impl OwnedRecord {
    fn of(record: &Record) -> Self {
        Self {
            level: record.level,
            category: record.category.into(),
            logger_class: record.logger_class.into(),
            thread: record.thread.into(),
            thread_id: record.thread_id,
            message: record.message.into(),
        }
    }

    fn record(&self) -> Record<'_> {
        Record {
            level: self.level,
            category: &self.category,
            logger_class: &self.logger_class,
            thread: &self.thread,
            thread_id: self.thread_id,
            message: &self.message,
        }
    }
}

/// The records raised before the handlers start: `Some` while they are held, `None` once the handlers have started.
/// The oracle's handlers (the OpenTelemetry one included) see start-up records from the first; here the console
/// prints a record the moment it is raised, so only the handlers on [`DISPATCH`] need the replay, and the console is
/// not written twice.
struct Early(Mutex<Option<Vec<OwnedRecord>>>);

impl Default for Early {
    fn default() -> Self {
        Self(Mutex::new(Some(Vec::new())))
    }
}

impl Early {
    /// Holds `record` for the replay and returns `None`; once the handlers have started it hands the record back.
    fn hold(&self, record: OwnedRecord) -> Option<OwnedRecord> {
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match held.as_mut() {
            Some(records) => {
                if records.len() < MAX_EARLY {
                    records.push(record);
                }
                None
            }
            None => Some(record),
        }
    }

    /// Ends the hold: the held records are raised on `dispatch` in order (dropped when there is none).
    fn start(&self, dispatch: Option<&tracing::Dispatch>) {
        let held = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let (Some(dispatch), Some(records)) = (dispatch, held) {
            for record in &records {
                raise(dispatch, &record.record());
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().as_ref().map_or(0, Vec::len)
    }
}

/// Sets up the handlers `log` lists besides the console; later calls keep the first setup.
pub(super) fn init(config: &Config) {
    if DISPATCH.get().is_some() {
        return;
    }
    let handlers = config.value("log").unwrap_or_else(|| "console".into());
    let listed = |h: &str| handlers.split(',').any(|x| x.trim() == h);
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = Vec::new();
    if listed("file") {
        layers.push(Box::new(
            FileLayer::new(config).with_filter(handler_level(config, "file")),
        ));
    }
    if listed("syslog") {
        layers.push(Box::new(
            SyslogLayer::new(config).with_filter(handler_level(config, "syslog")),
        ));
    }
    if let Some(layer) = crate::telemetry_logs::layer(config) {
        // `telemetry-logs-level` as the layer's level; the exporter's own failure records stay out of its batches.
        let level = config
            .value("telemetry-logs-level")
            .and_then(|l| Level::parse(&l))
            .unwrap_or(Level::All);
        layers.push(Box::new(layer.with_filter(
            super::filter::handler_filter(level).and(tracing_subscriber::filter::filter_fn(|m| {
                crate::telemetry_logs::exports(m.target())
            })),
        )));
    }
    if layers.is_empty() {
        EARLY.start(None);
        return;
    }
    let _ = DISPATCH.set(tracing::Dispatch::new(Registry::default().with(layers)));
    EARLY.start(DISPATCH.get());
}

/// Writes what the async handlers still hold. The process calls it before it exits.
pub fn flush() {
    GUARDS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Raises `record` on the handlers' dispatcher, its category as the target.
pub(super) fn emit(record: &Record) {
    if let Some(dispatch) = DISPATCH.get() {
        raise(dispatch, record);
    } else if let Some(record) = EARLY.hold(OwnedRecord::of(record)) {
        // The handlers started between the two checks.
        if let Some(dispatch) = DISPATCH.get() {
            raise(dispatch, &record.record());
        }
    }
}

/// Raises `record` on `dispatch` when one of its handlers takes it.
fn raise(dispatch: &tracing::Dispatch, record: &Record) {
    let Some(level) = super::filter::tracing_level(record.level) else {
        return;
    };
    let metadata = callsite(record.category, level);
    if !dispatch.enabled(metadata) {
        return;
    }
    let fields = metadata.fields();
    let field = |name: &str| fields.field(name).expect("a record field");
    let (level_name, logger_class, thread, thread_id, message) = (
        field("level"),
        field("logger_class"),
        field("thread"),
        field("thread_id"),
        field("message"),
    );
    let values: [(&Field, Option<&dyn Value>); 5] = [
        (&level_name, Some(&record.level.name())),
        (&logger_class, Some(&record.logger_class)),
        (&thread, Some(&record.thread)),
        (&thread_id, Some(&record.thread_id)),
        (&message, Some(&record.message)),
    ];
    let values = fields.value_set(&values);
    dispatch.event(&Event::new(metadata, &values));
}

/// A callsite whose metadata names a record category as its target, made at run time ([`callsite`]).
struct RecordCallsite {
    metadata: OnceLock<Metadata<'static>>,
}

impl Callsite for RecordCallsite {
    fn set_interest(&self, _: Interest) {}

    fn metadata(&self) -> &Metadata<'_> {
        self.metadata.get().expect("set when made")
    }
}

/// The metadata of `category`'s records at `level`: one leaked callsite per pair, kept for the process (the
/// categories are the call sites' fixed names, a bounded set).
fn callsite(category: &str, level: tracing::Level) -> &'static Metadata<'static> {
    type Callsites = HashMap<(String, tracing::Level), &'static RecordCallsite>;
    static CALLSITES: OnceLock<Mutex<Callsites>> = OnceLock::new();
    let mut callsites = CALLSITES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(cs) = callsites.get(&(category.to_owned(), level)) {
        return cs.metadata();
    }
    let cs: &'static RecordCallsite = Box::leak(Box::new(RecordCallsite {
        metadata: OnceLock::new(),
    }));
    let target: &'static str = Box::leak(category.to_owned().into_boxed_str());
    let _ = cs.metadata.set(Metadata::new(
        "record",
        target,
        level,
        None,
        None,
        None,
        FieldSet::new(FIELDS, Identifier(cs)),
        Kind::EVENT,
    ));
    tracing::callsite::register(cs);
    callsites.insert((category.to_owned(), level), cs);
    cs.metadata()
}

/// A record rebuilt from an event's fields.
#[derive(Default)]
struct Fields {
    level: Option<Level>,
    category: String,
    logger_class: String,
    thread: String,
    thread_id: u64,
    message: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "level" => self.level = Level::parse(value),
            "logger_class" => self.logger_class = value.to_owned(),
            "thread" => self.thread = value.to_owned(),
            "message" => self.message = value.to_owned(),
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "thread_id" => self.thread_id = value,
            _ => {}
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}
}

impl Fields {
    fn of(event: &tracing::Event<'_>) -> Option<Fields> {
        let mut fields = Fields {
            category: event.metadata().target().to_owned(),
            ..Fields::default()
        };
        event.record(&mut fields);
        fields.level.is_some().then_some(fields)
    }

    fn record(&self) -> Record<'_> {
        Record {
            level: self.level.unwrap_or(Level::Info),
            category: &self.category,
            logger_class: &self.logger_class,
            thread: &self.thread,
            thread_id: self.thread_id,
            message: &self.message,
        }
    }
}

/// A handler's `log-<handler>-format` pattern or `log-<handler>-output=json` in its `log-<handler>-json-format`.
enum Format {
    Pattern(String),
    Json(JsonFormat),
}

impl Format {
    fn of(config: &Config, handler: &str) -> Format {
        if let Some(json) = super::json_format(config, handler) {
            return Format::Json(json);
        }
        Format::Pattern(super::add_tracing_info(
            config,
            handler,
            config
                .value(&format!("log-{handler}-format"))
                .unwrap_or_else(|| DEFAULT_FORMAT.into()),
        ))
    }

    fn line(&self, fields: &Fields) -> String {
        let record = fields.record();
        let mdc = super::mdc_of(&fields.thread);
        match self {
            Format::Pattern(pattern) => super::pattern_line(pattern, &record, &mdc),
            Format::Json(json) => super::json_line(&record, *json, &mdc),
        }
    }
}

/// `log-<handler>-level` as the handler layer's level filter (`ALL` when unset).
fn handler_level(config: &Config, handler: &str) -> LevelFilter {
    super::filter::handler_filter(
        config
            .value(&format!("log-{handler}-level"))
            .and_then(|l| Level::parse(&l))
            .unwrap_or(Level::All),
    )
}

/// `log-<handler>-async`: the writer behind `tracing-appender`'s non-blocking queue, which blocks when full.
fn maybe_async(
    config: &Config,
    handler: &str,
    writer: impl Write + Send + 'static,
) -> Box<dyn Write + Send> {
    if !config.flag(&format!("log-{handler}-async")) {
        return Box::new(writer);
    }
    let queue = config
        .value(&format!("log-{handler}-async-queue-length"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(512);
    let (non_blocking, guard): (NonBlocking, WorkerGuard) = NonBlockingBuilder::default()
        .lossy(false)
        .buffered_lines_limit(queue)
        .thread_name("keycloak-log-async")
        .finish(writer);
    GUARDS.lock().unwrap_or_else(|e| e.into_inner()).push(guard);
    Box::new(non_blocking)
}

/// The file handler (`log-file`, `log-file-level`, `log-file-format`, `log-file-output`, `log-file-async`).
struct FileLayer {
    format: Format,
    writer: Mutex<Box<dyn Write + Send>>,
}

/// `log-file`: `${kc.home.dir}/data/log/keycloak.log` by default; a value naming a directory (ending in `/`) gets
/// `keycloak.log` appended.
fn file_path(config: &Config) -> PathBuf {
    match config.value("log-file") {
        Some(v) if v.ends_with('/') || v.ends_with(std::path::MAIN_SEPARATOR) => {
            Path::new(&v).join("keycloak.log")
        }
        Some(v) => PathBuf::from(v),
        None => Path::new(&config.home()).join("data/log/keycloak.log"),
    }
}

/// A rolling file that writes each record through at once.
struct Rolling(Option<rolling_file::BasicRollingFileAppender>);

impl Write for Rolling {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(file) = &mut self.0 else {
            return Ok(buf.len());
        };
        file.write_all(buf)?;
        file.flush()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.as_mut().map_or(Ok(()), Write::flush)
    }
}

impl FileLayer {
    fn new(config: &Config) -> FileLayer {
        let path = file_path(config);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let had_content = std::fs::metadata(&path).is_ok_and(|m| m.len() > 0);
        let mut file = rolling_file::BasicRollingFileAppender::new(
            &path,
            rolling_file::RollingConditionBasic::new().max_size(ROTATE_SIZE),
            MAX_BACKUP_INDEX,
        )
        .ok();
        if had_content && let Some(file) = &mut file {
            // Quarkus's `rotate-on-boot`.
            let _ = file.rollover();
        }
        FileLayer {
            format: Format::of(config, "file"),
            writer: Mutex::new(maybe_async(config, "file", Rolling(file))),
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for FileLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let Some(fields) = Fields::of(event) else {
            return;
        };
        let line = self.format.line(&fields);
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writer.write_all(line.as_bytes());
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyslogType {
    Rfc5424,
    Rfc3164,
}

/// The syslog handler as Quarkus sets the JBoss `SyslogHandler` up: facility USER, the category (cut to 32 characters)
/// as RFC 5424 MSGID, octet counting (RFC 6587) over TCP unless `log-syslog-counting-framing` says otherwise, records
/// cut at `log-syslog-max-length` bytes (2048 for RFC 5424, 1024 for RFC 3164, never below 128).
struct SyslogLayer {
    format: Format,
    kind: SyslogType,
    context: fasyslog::format::SyslogContext,
    counting: bool,
    max_length: usize,
    writer: Mutex<Box<dyn Write + Send>>,
}

/// `MemorySizeConverter`: digits with an optional binary suffix (`k` is 1024).
fn memory_size(value: &str) -> Option<u64> {
    let v = value.trim();
    let (digits, suffix) = match v.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&v[..i], Some(c.to_ascii_uppercase())),
        _ => (v, None),
    };
    let n: u64 = digits.parse().ok()?;
    let shift = match suffix {
        None | Some('B') => 0,
        Some('K') => 10,
        Some('M') => 20,
        Some('G') => 30,
        Some('T') => 40,
        Some('P') => 50,
        Some('E') => 60,
        Some('Z' | 'Y') => return Some(u64::MAX),
        Some(_) => return None,
    };
    Some(
        n.checked_shl(shift)
            .filter(|r| r >> shift == n)
            .unwrap_or(u64::MAX),
    )
}

/// `SyslogHandler.Severity.fromLevel`.
fn severity(level: Level) -> Severity {
    match level {
        Level::Fatal | Level::Off => Severity::EMERGENCY,
        Level::Error => Severity::ERROR,
        Level::Warn => Severity::WARNING,
        Level::Info => Severity::INFORMATIONAL,
        Level::Debug | Level::Trace | Level::All => Severity::DEBUG,
    }
}

impl SyslogLayer {
    fn new(config: &Config) -> SyslogLayer {
        let kind = match config.value("log-syslog-type") {
            Some(t) if t.eq_ignore_ascii_case("rfc3164") => SyslogType::Rfc3164,
            _ => SyslogType::Rfc5424,
        };
        let protocol = config
            .value("log-syslog-protocol")
            .unwrap_or_else(|| "tcp".into())
            .to_ascii_lowercase();
        let counting = match config.value("log-syslog-counting-framing").as_deref() {
            Some("true") => true,
            Some("false") => false,
            _ => protocol != "udp",
        };
        let default_length = match kind {
            SyslogType::Rfc5424 => 2048,
            SyslogType::Rfc3164 => 1024,
        };
        let mut max_length = config
            .value("log-syslog-max-length")
            .and_then(|v| memory_size(&v))
            .map_or(default_length, |n| usize::try_from(n).unwrap_or(usize::MAX));
        if max_length < 128 {
            eprintln!(
                "LogManager error of type GENERIC_FAILURE: Using 128 as the value of maxLength for SyslogHandler as using a smaller value is not allowed"
            );
            max_length = 128;
        }
        let mut context = fasyslog::format::SyslogContext::const_new();
        context
            .hostname(super::hostname())
            .appname(
                config
                    .value("log-syslog-app-name")
                    .unwrap_or_else(|| "keycloak".into()),
            )
            .procid(std::process::id().to_string());
        let endpoint = config
            .value("log-syslog-endpoint")
            .unwrap_or_else(|| "localhost:514".into());
        let tls = (protocol == "ssl-tcp").then(|| tls_config(config));
        let transport = Transport::new(&protocol, endpoint, tls);
        SyslogLayer {
            format: Format::of(config, "syslog"),
            kind,
            context,
            counting,
            max_length,
            writer: Mutex::new(maybe_async(config, "syslog", transport)),
        }
    }

    /// The record's header and payload, cut at `max_length` and framed.
    fn frame(&self, fields: &Fields, payload: &str) -> Vec<u8> {
        let severity = severity(fields.record().level);
        let mut out = match self.kind {
            SyslogType::Rfc5424 => {
                let msgid: Option<String> = (!fields.category.is_empty())
                    .then(|| fields.category.chars().take(32).collect());
                format!(
                    "{}",
                    self.context.format_rfc5424(
                        severity,
                        msgid,
                        Vec::<SDElement>::new(),
                        Some(format_args!("\u{feff}{payload}"))
                    )
                )
            }
            SyslogType::Rfc3164 => {
                format!("{}", self.context.format_rfc3164(severity, Some(payload)))
            }
        }
        .into_bytes();
        out.truncate(self.max_length);
        if self.counting {
            let mut framed = format!("{} ", out.len()).into_bytes();
            framed.extend_from_slice(&out);
            framed
        } else {
            out
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for SyslogLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let Some(fields) = Fields::of(event) else {
            return;
        };
        let frame = self.frame(&fields, &self.format.line(&fields));
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writer.write_all(&frame);
    }
}

/// The client side of `ssl-tcp`: jboss-logmanager's `SSLSocketFactory.getDefault()`, which on Keycloak trusts the
/// merged trust store (the default one, `conf/truststores`, `truststore-paths`; it is in place before the handlers
/// connect) and checks no host name, whatever `tls-hostname-verifier` says.
fn tls_config(config: &Config) -> Option<Arc<rustls::ClientConfig>> {
    let certificates = match crate::outgoing::Trust::from_config(config) {
        Ok(trust) => trust.certificates,
        // The start fails on this trust store later; until then the default trust store applies.
        Err(_) => crate::outgoing::trust().certificates.clone(),
    };
    crate::outgoing::Trust {
        certificates,
        any_hostname: true,
        policy: Default::default(),
    }
    .client_config()
    .ok()
}

/// What `SSLSocketImpl` throws when the handshake of the first write fails, as `SyslogHandler` reports it (`Could not
/// write to syslog`), the Java frames left out.
fn handshake_failure(e: &io::Error) -> String {
    const PKIX: &str = "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    const NO_PATH: &str = "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    let tls = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)) => format!(
            "javax.net.ssl.SSLHandshakeException: (certificate_unknown) {PKIX}\nCaused by: sun.security.validator.ValidatorException: {PKIX}\nCaused by: {NO_PATH}"
        ),
        Some(other) => format!("javax.net.ssl.SSLHandshakeException: {other}"),
        None if e.kind() == io::ErrorKind::UnexpectedEof => "javax.net.ssl.SSLHandshakeException: Remote host terminated the handshake\nCaused by: java.io.EOFException: SSL peer shut down incorrectly".to_owned(),
        None => format!("javax.net.ssl.SSLException: {e}"),
    }
}

/// How long a TCP endpoint that refused is left alone before the next record tries again.
const RECONNECT_AFTER: Duration = Duration::from_secs(5);

/// The syslog endpoint: one `write` is one framed record, sent as one datagram or onto the TCP stream.
struct Transport {
    endpoint: String,
    udp: bool,
    /// `ssl-tcp`: the client configuration (`None` when it could not be built: nothing is sent then).
    tls: Option<Option<Arc<rustls::ClientConfig>>>,
    udp_sender: Option<fasyslog::sender::UdpSender>,
    tcp_sender: Option<fasyslog::sender::TcpSender>,
    tls_stream: Option<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
    last_attempt: Option<Instant>,
    reported: bool,
}

impl Transport {
    fn new(
        protocol: &str,
        endpoint: String,
        tls: Option<Option<Arc<rustls::ClientConfig>>>,
    ) -> Transport {
        let mut transport = Transport {
            endpoint,
            udp: protocol == "udp",
            tls,
            udp_sender: None,
            tcp_sender: None,
            tls_stream: None,
            last_attempt: None,
            reported: false,
        };
        transport.connect();
        transport
    }

    fn connect(&mut self) {
        if self.udp {
            if self.udp_sender.is_none() {
                self.udp_sender = fasyslog::sender::udp("0.0.0.0:0", &self.endpoint).ok();
            }
            return;
        }
        if self.tcp_sender.is_some()
            || self.tls_stream.is_some()
            || self
                .last_attempt
                .is_some_and(|t| t.elapsed() < RECONNECT_AFTER)
        {
            return;
        }
        self.last_attempt = Some(Instant::now());
        if let Some(tls) = &self.tls {
            // `TcpOutputStream` connects the socket; the handshake waits for the first write.
            let Some(config) = tls.clone() else {
                return;
            };
            match TcpStream::connect(&self.endpoint) {
                Ok(socket) => {
                    let Ok(connection) =
                        rustls::ClientConnection::new(config, server_name(&self.endpoint))
                    else {
                        return;
                    };
                    self.tls_stream = Some(rustls::StreamOwned::new(connection, socket));
                }
                Err(e) => self.report(&e),
            }
            return;
        }
        match fasyslog::sender::tcp(&self.endpoint) {
            Ok(mut sender) => {
                // keyclaw frames each record itself.
                sender.set_postfix("");
                self.tcp_sender = Some(sender);
            }
            Err(e) => self.report(&e),
        }
    }

    /// What the log manager prints once when its TCP stream cannot connect (the Java frames left out).
    fn report(&mut self, e: &io::Error) {
        let exception = match e.kind() {
            io::ErrorKind::ConnectionRefused => "Connection refused".to_owned(),
            _ => e.to_string(),
        };
        self.report_once(&format!(
            "Error writing to TCP stream\njava.net.ConnectException: {exception}"
        ));
    }

    /// The handler's error manager prints only its first error (`OnlyOnceErrorManager`).
    fn report_once(&mut self, message: &str) {
        if self.reported {
            return;
        }
        self.reported = true;
        eprintln!("LogManager error of type WRITE_FAILURE: {message}");
    }
}

impl Write for Transport {
    fn write(&mut self, frame: &[u8]) -> io::Result<usize> {
        self.connect();
        if let Some(stream) = &mut self.tls_stream {
            let handshaking = stream.conn.is_handshaking();
            if let Err(e) = stream.write_all(frame).and_then(|()| stream.flush()) {
                self.tls_stream = None;
                if handshaking {
                    self.report_once(&format!(
                        "Could not write to syslog\n{}",
                        handshake_failure(&e)
                    ));
                }
            }
        } else if let Some(sender) = &mut self.udp_sender {
            let _ = sender.send_formatted(frame);
        } else if let Some(sender) = &mut self.tcp_sender
            && sender
                .send_formatted(frame)
                .and_then(|()| sender.flush())
                .is_err()
        {
            self.tcp_sender = None;
        }
        Ok(frame.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The host of a `host:port` endpoint as the TLS server name: an IP address sends no SNI, as with Java.
fn server_name(endpoint: &str) -> rustls::pki_types::ServerName<'static> {
    let host = endpoint
        .rsplit_once(':')
        .map_or(endpoint, |(h, _)| h)
        .trim_start_matches('[')
        .trim_end_matches(']');
    rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap_or_else(|_| {
        rustls::pki_types::ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(level: Level, category: &str, message: &str) -> Fields {
        Fields {
            level: Some(level),
            category: category.into(),
            message: message.into(),
            ..Fields::default()
        }
    }

    fn layer(kind: SyslogType, counting: bool, max_length: usize) -> SyslogLayer {
        let mut context = fasyslog::format::SyslogContext::const_new();
        context.hostname("h").appname("kc").procid("7");
        SyslogLayer {
            format: Format::Pattern("%s%n".into()),
            kind,
            context,
            counting,
            max_length,
            writer: Mutex::new(Box::new(io::sink())),
        }
    }

    /// Captures the category (target) and message of the events its layer sees.
    struct Capture(Arc<Mutex<Vec<(String, String)>>>);

    impl<S: tracing::Subscriber> Layer<S> for Capture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if let Some(f) = Fields::of(event) {
                self.0.lock().unwrap().push((f.category, f.message));
            }
        }
    }

    fn config(options: &[(&str, &str)]) -> Config {
        let mut config = Config::default();
        for (k, v) in options {
            config.cli.insert(format!("kc.{k}"), (*v).to_owned());
        }
        config
    }

    /// `LoggingPropertyMappers.addTracingAndMdcInfo` on the file and syslog handlers (
    /// `TracingConfigurationTest.fileLog*`, `syslogLog*`): the default format gains the trace fields with tracing on and
    /// `log-<handler>-include-trace` (default true), the MDC map with MDC logging and `log-<handler>-include-mdc`
    /// (default true, and it wins over the trace fields), neither with the option false, and an explicit format stays.
    #[test]
    fn file_and_syslog_default_formats_gain_trace_fields_or_the_mdc_map() {
        let line = |options: &[(&str, &str)], handler: &str| {
            let mut f = fields(Level::Info, "io.quarkus", "m");
            f.thread = "0299-no-mdc-thread".into();
            Format::of(&config(options), handler).line(&f)
        };
        for handler in ["file", "syslog"] {
            let include_trace = format!("log-{handler}-include-trace");
            let include_mdc = format!("log-{handler}-include-mdc");
            let plain = line(&[], handler);
            assert!(plain.contains(" INFO  [io.quarkus] "), "{plain}");
            assert!(
                !plain.contains("traceId=") && !plain.contains("{}"),
                "{plain}"
            );
            let traced = line(&[("tracing-enabled", "true")], handler);
            assert!(
                traced.contains("traceId=, parentId=, spanId=, sampled= INFO  [io.quarkus]"),
                "{traced}"
            );
            assert!(
                !line(
                    &[("tracing-enabled", "true"), (&include_trace, "false")],
                    handler
                )
                .contains("traceId=")
            );
            let mdc = line(
                &[("log-mdc-enabled", "true"), ("tracing-enabled", "true")],
                handler,
            );
            assert!(mdc.contains(" {} INFO  [io.quarkus]"), "{mdc}");
            assert!(!mdc.contains("traceId="), "{mdc}");
            assert!(
                !line(
                    &[("log-mdc-enabled", "true"), (&include_mdc, "false")],
                    handler
                )
                .contains("{}")
            );
            let explicit_format = format!("log-{handler}-format");
            assert_eq!(
                line(
                    &[("tracing-enabled", "true"), (&explicit_format, "%p %s%n")],
                    handler
                ),
                "INFO m\n"
            );
        }
    }

    /// `log-<handler>-json-format=ecs` on the file and syslog handlers: each record is a JSON object with ECS's
    /// `@timestamp`, `log.logger`, `log.level`, `message` and `ecs.version` (`LoggingDistTest.java:259-260`).
    #[test]
    fn file_and_syslog_ecs_records_parse_as_json_with_the_ecs_fields() {
        for handler in ["file", "syslog"] {
            let output = format!("log-{handler}-output");
            let json_format = format!("log-{handler}-json-format");
            let format = Format::of(
                &config(&[(&output, "json"), (&json_format, "ecs")]),
                handler,
            );
            let line = format.line(&fields(
                Level::Warn,
                "org.keycloak.services",
                "KC-SERVICES0110: x",
            ));
            let json: serde_json::Value = serde_json::from_str(line.trim_end()).expect(&line);
            assert!(json["@timestamp"].is_string(), "{line}");
            assert_eq!(json["log.logger"], "org.keycloak.services");
            assert_eq!(json["log.level"], "WARN");
            assert_eq!(json["message"], "KC-SERVICES0110: x");
            assert!(json["ecs.version"].is_string(), "{line}");
        }
    }

    #[test]
    fn records_reach_a_handler_under_their_category_through_its_level_filter() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let dispatch = tracing::Dispatch::new(Registry::default().with(
            Capture(seen.clone()).with_filter(super::super::filter::handler_filter(Level::Info)),
        ));
        let send = |level, category, message| {
            let record = Record {
                level,
                category,
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message,
            };
            let level = super::super::filter::tracing_level(level).unwrap();
            assert_eq!(callsite(category, level).target(), category);
            raise(&dispatch, &record);
        };
        send(Level::Info, "org.keycloak.events", "one");
        send(Level::Debug, "org.keycloak.events", "hidden");
        send(Level::Error, "org.keycloak.services", "two");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("org.keycloak.events".to_owned(), "one".to_owned()),
                ("org.keycloak.services".to_owned(), "two".to_owned())
            ]
        );
        assert!(std::ptr::eq(
            callsite("org.keycloak.events", tracing::Level::INFO),
            callsite("org.keycloak.events", tracing::Level::INFO)
        ));
    }

    /// Records raised before the handlers are set up are held and replayed in order once they are;
    /// one raised after goes straight through, and a setup with no handler drops what was held.
    #[test]
    fn early_records_are_replayed_in_order_when_the_handlers_start() {
        let early = Early::default();
        let record = |message| {
            OwnedRecord::of(&Record {
                level: Level::Info,
                category: "org.keycloak.common.Profile",
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message,
            })
        };
        assert!(early.hold(record("one")).is_none());
        assert!(early.hold(record("two")).is_none());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let dispatch = tracing::Dispatch::new(Registry::default().with(
            Capture(seen.clone()).with_filter(super::super::filter::handler_filter(Level::All)),
        ));
        early.start(Some(&dispatch));
        let messages = |seen: &Arc<Mutex<Vec<(String, String)>>>| -> Vec<String> {
            seen.lock()
                .unwrap()
                .iter()
                .map(|(_, m)| m.clone())
                .collect()
        };
        assert_eq!(messages(&seen), ["one", "two"]);
        // Started: a later record is handed back to be raised directly, not held.
        assert!(early.hold(record("three")).is_some());
        let none = Early::default();
        none.hold(record("lost"));
        none.start(None);
        assert!(none.hold(record("later")).is_some());
    }

    /// The hold is bounded, so a process that never sets handlers up does not grow without limit.
    #[test]
    fn the_early_hold_is_bounded() {
        let early = Early::default();
        for _ in 0..MAX_EARLY + 10 {
            early.hold(OwnedRecord::of(&Record {
                level: Level::Info,
                category: "c",
                logger_class: "l",
                thread: "t",
                thread_id: 1,
                message: "m",
            }));
        }
        assert_eq!(early.len(), MAX_EARLY);
    }

    #[test]
    fn memory_sizes_follow_the_quarkus_converter() {
        assert_eq!(memory_size("120"), Some(120));
        assert_eq!(memory_size("2k"), Some(2048));
        assert_eq!(memory_size("1M"), Some(1 << 20));
        assert_eq!(memory_size("1x"), None);
        assert_eq!(memory_size("k"), None);
    }

    #[test]
    fn rfc5424_records_carry_the_category_as_msgid_and_are_counted_and_cut() {
        let l = layer(SyslogType::Rfc5424, true, 2048);
        let f = fields(
            Level::Error,
            "org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler",
            "boom",
        );
        let framed = String::from_utf8(l.frame(&f, "boom\n")).unwrap();
        let (count, record) = framed.split_once(' ').unwrap();
        assert_eq!(count.parse::<usize>().unwrap(), record.len());
        assert!(record.starts_with("<11>1 "), "{record}");
        assert!(
            record.ends_with(" h kc 7 org.keycloak.quarkus.runtime.cli - \u{feff}boom\n"),
            "{record}"
        );
        let cut = layer(SyslogType::Rfc5424, false, 128).frame(&f, &"x".repeat(500));
        assert_eq!(cut.len(), 128);
    }

    /// What the new test framework's `SysLog.parse` reads off one received line
    /// (`test-framework/core/src/main/java/org/keycloak/testframework/events/SysLog.java:19-30`): the timestamp
    /// (`Instant.parse(header[1])`), hostname, app name, category (`header[5]`) and the message after ` - \u{feff}`.
    /// `None` where Java throws.
    fn sys_log(entry: &str) -> Option<[String; 4]> {
        const SEPARATOR: &str = " - \u{feff}";
        let i = entry.find(SEPARATOR)?;
        let header: Vec<&str> = entry[..i].split(' ').collect();
        // `Instant.parse`: `DateTimeFormatter.ISO_INSTANT`, offsets accepted.
        let instant = regex::Regex::new(
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2}(:\d{2})?)$",
        )
        .unwrap();
        if !instant.is_match(header.get(1)?) {
            return None;
        }
        Some([
            header.get(2)?.to_string(),
            header.get(3)?.to_string(),
            header.get(5)?.to_string(),
            entry[i + SEPARATOR.len()..].to_owned(),
        ])
    }

    /// The key-value map `EventParser.parse` (`starts_with = "type="`) or `AdminEventsParser.parse`
    /// (`"operationType="`) builds from a `SysLog` (`events/EventParser.java:14-30`,
    /// `events/AdminEventsParser.java:15-31`): `None` where they return `null` or throw.
    fn event_map(
        category: &str,
        message: &str,
        starts_with: &str,
    ) -> Option<Vec<(String, String)>> {
        if category != "org.keycloak.events" {
            return None;
        }
        // `message.substring(message.indexOf(')') + 1).trim()`: no `)` reads the whole message.
        let message =
            message[message.find(')').map_or(0, |i| i + 1)..].trim_matches(|c: char| c <= ' ');
        if !message.starts_with(starts_with) {
            return None;
        }
        message
            .split(", ")
            .map(|s| {
                let mut parts = s.split('=');
                let key = parts.next()?;
                let value = parts.next()?;
                // `value.substring(1, value.length() - 1)`: throws below one character.
                let inner = value.get(1..value.len().checked_sub(1)?)?;
                Some((key.to_owned(), inner.to_owned()))
            })
            .collect()
    }

    /// One event line in the jboss-logging listener's shape: `key=<value>` pairs joined by `, `, each value through
    /// the listener's own quoting.
    fn event_line(pairs: &[(&str, &str)]) -> String {
        let options = super::super::event_listener::Options::default();
        let mut line = String::new();
        for (i, (key, value)) in pairs.iter().enumerate() {
            if i > 0 {
                line.push_str(", ");
            }
            line.push_str(key);
            line.push('=');
            options.value(&mut line, Some(value));
        }
        line
    }

    #[test]
    fn event_records_parse_as_the_test_framework_reads_them() {
        // the log-semantics rule's syslog exception: of an `org.keycloak.events` record the test framework reads the header fields
        // above, the MSGID, the separator, a `)` before the event text and the text; the rest of the envelope (here
        // the default pattern's timestamp, level, category and thread) is free. `SysLogServer` reads lines, so the
        // record is read without octet counting (with it every line starts `<n> <PRI>1`, which `Instant.parse`
        // rejects on Keycloak too).
        let mut l = layer(SyslogType::Rfc5424, false, 2048);
        l.format = Format::Pattern(DEFAULT_FORMAT.into());
        let user = [
            ("type", "LOGIN"),
            ("realmId", "r1"),
            ("realmName", "master"),
            ("clientId", "account"),
            ("userId", "u1"),
            ("sessionId", "s1"),
            ("ipAddress", "127.0.0.1"),
            ("auth_method", "openid-connect"),
            ("username", "admin"),
        ];
        let admin = [
            ("operationType", "CREATE"),
            ("realmId", "r1"),
            ("realmName", "master"),
            ("clientId", "c1"),
            ("userId", "u1"),
            ("ipAddress", "127.0.0.1"),
            ("resourceType", "USER"),
            ("resourcePath", "users/u1"),
        ];
        let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let read = |category: &str, message: &str| -> [String; 4] {
            let mut f = fields(Level::Info, category, message);
            f.thread = "executor-thread-1".into();
            let record = String::from_utf8(l.frame(&f, &l.format.line(&f))).unwrap();
            let line = record.strip_suffix('\n').unwrap_or(&record);
            sys_log(line).unwrap_or_else(|| panic!("SysLog.parse throws on {line:?}"))
        };

        let [host, app, category, message] = read("org.keycloak.events", &event_line(&user));
        assert_eq!((host.as_str(), app.as_str()), ("h", "kc"));
        assert_eq!(event_map(&category, &message, "type="), Some(owned(&user)));
        assert_eq!(event_map(&category, &message, "operationType="), None);

        let [_, _, category, message] = read("org.keycloak.events", &event_line(&admin));
        assert_eq!(
            event_map(&category, &message, "operationType="),
            Some(owned(&admin))
        );
        assert_eq!(event_map(&category, &message, "type="), None);

        // Another category is not an event, whatever its text (`EventParserTest.testParseNonEvent`).
        let [_, _, category, message] = read("org.keycloak.services", &event_line(&user));
        assert_eq!(category, "org.keycloak.services");
        assert_eq!(event_map(&category, &message, "type="), None);
    }

    #[test]
    fn the_event_parser_port_reads_the_upstream_fixtures() {
        // `EventParserTest` / `SysLogTest`'s own lines, so the port above reads what upstream's parsers read.
        let login = "<14>1 2024-08-21T08:14:33.591+02:00 fedora keycloak 17377 org.keycloak.events - \u{feff}2024-08-21 08:14:33,591 INFO  [org.keycloak.events] (executor-thread-12) type=\"LOGIN\", realmId=\"c4730c14-e66f-4372-89df-9910e769f3b9\", clientId=\"security-admin-console\"";
        let [host, app, category, message] = sys_log(login).unwrap();
        assert_eq!((host.as_str(), app.as_str()), ("fedora", "keycloak"));
        let map = event_map(&category, &message, "type=").unwrap();
        assert!(map.contains(&("clientId".into(), "security-admin-console".into())));
        let non_event = login.replace(" org.keycloak.events - ", " org.keycloak.category - ");
        let [_, _, category, message] = sys_log(&non_event).unwrap();
        assert_eq!(event_map(&category, &message, "type="), None);
        let entry = "<14>1 2024-08-21T08:14:33.591+02:00 fedora keycloak 17377 org.keycloak.category - \u{feff}Some log message";
        assert_eq!(sys_log(entry).unwrap()[3], "Some log message");
        // Octet counting in front of the line: `header[1]` is `<14>1`.
        assert_eq!(sys_log(&format!("123 {entry}")), None);
    }

    #[test]
    fn rfc3164_records_name_the_app_and_pid() {
        let l = layer(SyslogType::Rfc3164, false, 1024);
        let record =
            String::from_utf8(l.frame(&fields(Level::Info, "io.quarkus", "hi"), "hi\n")).unwrap();
        assert!(record.starts_with("<14>"), "{record}");
        assert!(record.ends_with(" h kc[7]: hi\n"), "{record}");
    }

    #[test]
    fn tls_failures_read_as_the_jdk_reports_them() {
        let untrusted = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        let lines: Vec<String> = handshake_failure(&untrusted)
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(
            lines[0].starts_with("javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX")
        );
        assert!(lines[2].starts_with("Caused by: sun.security.provider.certpath."));
        assert_eq!(
            server_name("host.docker.internal:6514"),
            rustls::pki_types::ServerName::try_from("host.docker.internal").unwrap()
        );
        assert!(matches!(
            server_name("[::1]:6514"),
            rustls::pki_types::ServerName::IpAddress(_)
        ));
    }

    #[test]
    fn the_file_rotates_on_boot() {
        let dir = std::env::temp_dir().join(format!("kc-log-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keycloak.log");
        std::fs::write(&path, "old\n").unwrap();
        let mut file = rolling_file::BasicRollingFileAppender::new(
            &path,
            rolling_file::RollingConditionBasic::new().max_size(ROTATE_SIZE),
            MAX_BACKUP_INDEX,
        )
        .unwrap();
        file.rollover().unwrap();
        let mut rolling = Rolling(Some(file));
        rolling.write_all(b"new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("keycloak.log.1")).unwrap(),
            "old\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
