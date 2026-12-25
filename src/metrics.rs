//! The management interface's `/metrics`: what Quarkus's Micrometer Prometheus endpoint (Micrometer 1.14 on
//! simpleclient 0.16) serves for Keycloak 26.5.3 with `metrics-enabled=true`.
//!
//! The metric families, their help texts, types and series are the oracle's: `metrics_catalog.om` is a first scrape of
//! the oracle (`start-dev`, metrics enabled), the Infinispan node name replaced by `{{node}}`. keyclaw has no JVM,
//! no Agroal pool, no Netty allocator and no Infinispan, so those families keep the oracle's idle values (the decision is per family); the process, HTTP and Vert.x worker-pool families carry live values. The order of families is free: the oracle's is per-process random
//! (`CollectorRegistry.collectors()` is a `HashSet` over collectors with identity hash codes).

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::java::double_to_string;

mod instruments;
mod process;
mod resources;
mod uri_template;

pub use instruments::{ActiveRequest, Connection, WorkerTask, server_span_finished};
use instruments::{
    Counters, Exemplar, PasswordTags, Server, SpanIds, Summary, TimeWindowMax, UserEventSettings,
    WorkerPool,
};
pub use uri_template::{Invoked, Route};

const CATALOG: &str = include_str!("metrics_catalog.om");

/// `TextFormat.CONTENT_TYPE_004` and `CONTENT_TYPE_OPENMETRICS_100`.
pub const TEXT_004: &str = "text/plain; version=0.0.4; charset=utf-8";
pub const OPENMETRICS_100: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Text004,
    OpenMetrics100,
}

impl Format {
    pub fn content_type(self) -> &'static str {
        match self {
            Format::Text004 => TEXT_004,
            Format::OpenMetrics100 => OPENMETRICS_100,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Counter,
    Gauge,
    Summary,
    Histogram,
}

impl Kind {
    fn parse(s: &str) -> Kind {
        match s {
            "counter" => Kind::Counter,
            "summary" => Kind::Summary,
            "histogram" => Kind::Histogram,
            _ => Kind::Gauge,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
            Kind::Summary => "summary",
            Kind::Histogram => "histogram",
        }
    }
}

#[derive(Clone, Debug)]
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
    /// The sample's exemplar, written in OpenMetrics only (simpleclient's `Sample.exemplar`).
    exemplar: Option<Exemplar>,
}

#[derive(Clone, Debug)]
struct Family {
    name: String,
    kind: Kind,
    help: String,
    samples: Vec<Sample>,
}

/// One `http.server.requests` timer: Micrometer's Vert.x binder tags, alphabetical as Micrometer sorts them.
struct RequestTimer {
    method: String,
    outcome: &'static str,
    status: u16,
    uri: String,
    count: u64,
    sum: f64,
    max: TimeWindowMax,
    /// Cumulative counts per bucket bound of `Options::http_buckets`.
    buckets: Vec<u64>,
    /// Without buckets, the `_count` sample's exemplar (`PrometheusTimer.lastExemplar`, value 1.0).
    exemplar: Option<Exemplar>,
    /// With buckets, one exemplar per bucket, `+Inf` last: the observation's value, kept by the bucket the
    /// observation fell in (`PrometheusHistogram`'s per-bucket `exemplars`).
    bucket_exemplars: Vec<Option<Exemplar>>,
}

impl RequestTimer {
    /// Samples the exemplars of one observation of `seconds` while `span` is current.
    fn sample_exemplars(&mut self, bounds: &[f64], seconds: f64, span: Option<&SpanIds>) {
        let now = instruments::now_ms();
        if bounds.is_empty() {
            self.exemplar = Exemplar::sample(self.exemplar.as_ref(), 1.0, span, now);
            return;
        }
        self.bucket_exemplars.resize(bounds.len() + 1, None);
        let bucket = bounds
            .iter()
            .position(|b| seconds <= *b)
            .unwrap_or(bounds.len());
        let slot = &mut self.bucket_exemplars[bucket];
        *slot = Exemplar::sample(slot.as_ref(), seconds, span, now);
    }

    /// The `_count` sample's exemplar: with buckets, the most recent bucket exemplar with value 1.0
    /// (`PrometheusHistogram.lastExemplar`).
    fn count_exemplar(&self) -> Option<Exemplar> {
        if self.bucket_exemplars.is_empty() {
            return self.exemplar.clone();
        }
        self.bucket_exemplars
            .iter()
            .flatten()
            .max_by_key(|e| e.timestamp_ms)
            .map(|e| Exemplar {
                value: 1.0,
                ..e.clone()
            })
    }
}

/// The options that shape the registry's meters.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// `http-metrics-histograms-enabled`: a percentile histogram with Micrometer's default timer buckets on
    /// `http.server.requests` (`HistogramMeterFilter`).
    pub http_histograms: bool,
    /// `http-metrics-slos`, in seconds: service level objective buckets on `http.server.requests`.
    pub http_slos: Vec<f64>,
    /// `cache-metrics-histograms-enabled`: Infinispan's cache timers as histograms with a `_max` gauge.
    pub cache_histograms: bool,
}

impl Options {
    /// `http-metrics-slos` as `HistogramMeterFilter` reads it: comma-separated milliseconds, blanks skipped.
    pub fn parse_slos(value: Option<&str>) -> Vec<f64> {
        value
            .into_iter()
            .flat_map(|v| v.split(','))
            .filter(|s| !s.trim().is_empty())
            .filter_map(|s| s.parse::<i64>().ok())
            .map(|ms| (ms as f64 * 1e6) / 1e9)
            .collect()
    }

    /// The bucket bounds of `http.server.requests`, ascending, without `+Inf`; empty when it is a plain summary.
    fn http_buckets(&self) -> Vec<f64> {
        let mut bounds: Vec<f64> = Vec::new();
        if self.http_histograms {
            bounds.extend(DEFAULT_TIMER_BUCKETS_NANOS.iter().map(|&n| n as f64 / 1e9));
        }
        bounds.extend(&self.http_slos);
        bounds.sort_by(f64::total_cmp);
        bounds.dedup();
        bounds
    }
}

/// Micrometer's `PercentileHistogramBuckets` for a timer with its default range (1 ms to 30 s), in nanoseconds.
const DEFAULT_TIMER_BUCKETS_NANOS: [u64; 68] = [
    1000000,
    1048576,
    1398101,
    1747626,
    2097151,
    2446676,
    2796201,
    3145726,
    3495251,
    3844776,
    4194304,
    5592405,
    6990506,
    8388607,
    9786708,
    11184809,
    12582910,
    13981011,
    15379112,
    16777216,
    22369621,
    27962026,
    33554431,
    39146836,
    44739241,
    50331646,
    55924051,
    61516456,
    67108864,
    89478485,
    111848106,
    134217727,
    156587348,
    178956969,
    201326590,
    223696211,
    246065832,
    268435456,
    357913941,
    447392426,
    536870911,
    626349396,
    715827881,
    805306366,
    894784851,
    984263336,
    1073741824,
    1431655765,
    1789569706,
    2147483647,
    2505397588,
    2863311529,
    3221225470,
    3579139411,
    3937053352,
    4294967296,
    5726623061,
    7158278826,
    8589934591,
    10021590356,
    11453246121,
    12884901886,
    14316557651,
    15748213416,
    17179869184,
    22906492245,
    28633115306,
    30000000000,
];

/// Infinispan's cache timers with `cache-metrics-histograms-enabled`: each summary becomes a histogram over the default
/// timer buckets and gains a `_max` gauge with the same help.
fn cache_histograms(families: Vec<Family>) -> Vec<Family> {
    let mut out = Vec::with_capacity(families.len());
    for f in families {
        if !(f.kind == Kind::Summary
            && f.name.starts_with("vendor_")
            && f.name.ends_with("_times_seconds"))
        {
            out.push(f);
            continue;
        }
        let count_name = format!("{}_count", f.name);
        let sum_name = format!("{}_sum", f.name);
        let mut histogram = Family {
            name: f.name.clone(),
            kind: Kind::Histogram,
            help: f.help.clone(),
            samples: Vec::new(),
        };
        let mut max = Family {
            name: format!("{}_max", f.name),
            kind: Kind::Gauge,
            help: f.help.clone(),
            samples: Vec::new(),
        };
        for count in f.samples.iter().filter(|s| s.name == count_name) {
            let sum = f
                .samples
                .iter()
                .find(|s| s.name == sum_name && s.labels == count.labels)
                .map_or(0.0, |s| s.value);
            histogram.samples.extend(bucket_samples(
                &f.name,
                &count.labels,
                &default_buckets(),
                count.value,
            ));
            histogram.samples.push(count.clone());
            histogram.samples.push(Sample {
                exemplar: None,
                name: sum_name.clone(),
                labels: count.labels.clone(),
                value: sum,
            });
            max.samples.push(Sample {
                exemplar: None,
                name: max.name.clone(),
                labels: count.labels.clone(),
                value: 0.0,
            });
        }
        // A collector's families: `MicrometerCollector.collect` gathers them in a `HashMap` by name; that order is not
        // contract.
        out.extend([histogram, max]);
    }
    out
}

fn default_buckets() -> Vec<f64> {
    DEFAULT_TIMER_BUCKETS_NANOS
        .iter()
        .map(|&n| n as f64 / 1e9)
        .collect()
}

/// Cumulative `_bucket` samples, `+Inf` last. Without per-observation data every observation counts in `+Inf` only.
fn bucket_samples(
    name: &str,
    labels: &[(String, String)],
    bounds: &[f64],
    count: f64,
) -> Vec<Sample> {
    bounds
        .iter()
        .map(|&b| (go_double(b), 0.0))
        .chain(std::iter::once(("+Inf".to_owned(), count)))
        .map(|(le, value)| {
            let mut labels = labels.to_vec();
            labels.push(("le".to_owned(), le));
            Sample {
                exemplar: None,
                name: format!("{name}_bucket"),
                labels,
                value,
            }
        })
        .collect()
}

pub struct Registry {
    options: Options,
    started: Instant,
    start_epoch: f64,
    families: Vec<Family>,
    requests: Mutex<Vec<RequestTimer>>,
    /// The HTTP servers the Vert.x binder tags by `server_port`, in registration order.
    servers: Mutex<Vec<&'static Server>>,
    password_validations: Counters,
    user_events: Counters,
    session_expiration: Summary,
    worker_pool: WorkerPool,
    process_usage: process::RecentUsage,
    base_process_usage: process::RecentUsage,
    system_usage: process::RecentUsage,
}

static REGISTRY: OnceLock<Registry> = OnceLock::new();

/// Creates the registry when the server starts with metrics enabled.
pub fn init(options: Options) -> &'static Registry {
    REGISTRY.get_or_init(|| Registry::new(options))
}

/// The registry, when metrics are enabled.
pub fn registry() -> Option<&'static Registry> {
    REGISTRY.get()
}

/// The settings of the meters other providers feed, read once at start ([`configure`]).
#[derive(Debug, Clone, Default)]
struct Instrumentation {
    password_tags: PasswordTags,
    /// `Some` when the `micrometer-user-event-metrics` listener runs: metrics enabled, feature `user-event-metrics`
    /// and `event-metrics-user-enabled`.
    user_events: Option<UserEventSettings>,
    /// `http-pool-max-threads` as given; the worker pool's size is [`worker_pool_max`].
    http_pool_max_threads: Option<u64>,
}

/// The Vert.x worker pool's size: `http-pool-max-threads` (`quarkus.thread-pool.max-threads`), by default the greater
/// of 50 and 4 per available processor (`HttpPropertyMappers.resolveMaxThreads`).
fn worker_pool_max() -> u64 {
    instrumentation().http_pool_max_threads.unwrap_or_else(|| {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
        50.max(4 * cpus)
    })
}

static INSTRUMENTATION: OnceLock<Instrumentation> = OnceLock::new();

fn instrumentation() -> &'static Instrumentation {
    INSTRUMENTATION.get_or_init(Instrumentation::default)
}

/// Reads the providers' metric settings from the configuration: the password counter's
/// `spi-credential--keycloak-password--validations-counter-tags` and the user event listener's options.
pub fn configure(config: &crate::config::Config) {
    let spi = |key: &str| {
        config
            .value(&format!("spi-{key}"))
            .or_else(|| config.value(&format!("spi-{}", key.replace("--", "-"))))
    };
    let user_events_on = config.flag("metrics-enabled")
        && crate::realm::features::configure(config)
            .is_ok_and(|p| p.enabled_version("user-event-metrics").is_some())
        && config.flag("event-metrics-user-enabled");
    let settings = Instrumentation {
        password_tags: PasswordTags::parse(
            spi("credential--keycloak-password--validations-counter-tags").as_deref(),
        ),
        user_events: user_events_on.then(|| {
            UserEventSettings::parse(
                Some(
                    config
                        .value("event-metrics-user-tags")
                        .as_deref()
                        .unwrap_or("realm"),
                ),
                config.value("event-metrics-user-events").as_deref(),
            )
        }),
        http_pool_max_threads: config
            .value("http-pool-max-threads")
            .and_then(|v| v.trim().parse::<u64>().ok()),
    };
    let _ = INSTRUMENTATION.set(settings);
}

/// Registers an HTTP server (`server_port` is the configured port) so its series exist from the start, as the binder
/// registers them when the server listens.
pub fn register_server(port: u16, scheme: &'static str) {
    if let Some(registry) = registry() {
        registry.server(port, scheme);
    }
}

/// A connection accepted on `port`, counted until it is dropped; `None` with metrics disabled.
pub fn connection(port: u16, scheme: &'static str) -> Option<Connection> {
    registry().map(|r| Connection::open(r.server(port, scheme)))
}

/// One run of a management handler the oracle runs on the Vert.x worker pool (the Prometheus route's answers, the
/// health checks), in use until the guard drops; `None` with metrics disabled.
pub fn worker_task() -> Option<WorkerTask> {
    registry().map(|r| r.worker_pool.begin())
}

/// `PasswordCredentialProvider.publishMetricIfEnabled`: one password validation of `realm` against `stored`, with
/// outcome `valid`, `invalid` or `error`.
pub fn password_validation(realm: &str, stored: &crate::credential::StoredPassword, outcome: &str) {
    let Some(registry) = registry() else {
        return;
    };
    // `session.getProvider(PasswordHashProvider.class, algorithm)` is null for an unknown algorithm: no validation,
    // no count.
    if !matches!(
        stored.algorithm.as_str(),
        "argon2" | "pbkdf2" | "pbkdf2-sha256" | "pbkdf2-sha512"
    ) {
        return;
    }
    let tags = &instrumentation().password_tags;
    let mut labels = Vec::new();
    if tags.algorithm {
        labels.push(("algorithm".to_owned(), stored.algorithm.clone()));
    }
    if tags.hashing_strength {
        labels.push(("hashing_strength".to_owned(), hashing_strength(stored)));
    }
    if tags.realm {
        labels.push(("realm".to_owned(), realm.to_owned()));
    }
    if tags.outcome {
        labels.push(("outcome".to_owned(), outcome.to_owned()));
    }
    registry.password_validations.increment(labels);
}

/// `PasswordHashProvider.credentialHashingStrength`: Argon2's `Argon2<type>-<version>[m=..,t=..,p=..]`, the iteration
/// count for the PBKDF2 providers.
fn hashing_strength(stored: &crate::credential::StoredPassword) -> String {
    let param = |k: &str| {
        stored
            .parameters
            .iter()
            .find(|(n, _)| n == k)
            .map_or("null", |(_, v)| v.as_str())
    };
    if stored.algorithm == "argon2" {
        format!(
            "Argon2{}-{}[m={},t={},p={}]",
            param("type"),
            param("version"),
            param("memory"),
            stored.iterations,
            param("parallelism")
        )
    } else {
        stored.iterations.to_string()
    }
}

/// `MicrometerUserEventMetricsEventListenerProvider.countEvent`, after the request's commit: one user event, when the
/// listener runs.
pub fn user_event(
    event_type: &str,
    error: Option<&str>,
    realm_name: &str,
    identity_provider: Option<&str>,
    client_id: Option<&str>,
) {
    let (Some(registry), Some(settings)) = (registry(), instrumentation().user_events.as_ref())
    else {
        return;
    };
    if let Some(labels) =
        settings.labels(event_type, error, realm_name, identity_provider, client_id)
    {
        registry.user_events.increment(labels);
    }
}

/// The `keycloak.user` counters registered so far (`Metrics.globalRegistry.find("keycloak.user").meters()`), each as
/// its tags sorted by name (Prometheus names: `client_id` for Micrometer's `client.id`) and its count, in registration
/// order; none while metrics are off. The old suite's `EventMetricsProviderTest` reads them on the server.
pub fn user_event_counters() -> Vec<(Vec<(String, String)>, f64)> {
    registry().map_or_else(Vec::new, |r| r.user_events.snapshot())
}

/// `ExpirationTaskFactory`'s `keycloak.session.expiration.task` timer: one run of the session expiration task.
pub fn session_expiration_task(duration: Duration) {
    if let Some(registry) = registry() {
        registry
            .session_expiration
            .record(duration.as_secs_f64(), &default_buckets());
    }
}

/// The values of the `agroal_*` families, as Agroal's `ConnectionPoolMetrics` reports them; times are in
/// milliseconds, the averages divide by the acquisitions and creations.
pub(crate) struct Agroal {
    pub active: u64,
    pub available: u64,
    pub awaiting: u64,
    pub max_used: u64,
    pub acquired: u64,
    pub created: u64,
    pub destroyed: u64,
    pub reaped: u64,
    pub invalid: u64,
    pub blocking_total: f64,
    pub blocking_average: f64,
    pub blocking_max: f64,
    pub creation_total: f64,
    pub creation_average: f64,
    pub creation_max: f64,
}

static AGROAL: OnceLock<fn() -> Option<Agroal>> = OnceLock::new();

/// The connection pool of the store (the PostgreSQL one; the other databases keep the snapshot) tells the families its
/// values through `source`, which answers `None` while the pool is not there.
pub(crate) fn agroal_source(source: fn() -> Option<Agroal>) {
    let _ = AGROAL.set(source);
}

/// The `agroal_*` families (`datasource="default"`) from the PostgreSQL pool's own counts, as Agroal's
/// `ConnectionPoolMetrics` reports them; without a pool (another database) they keep the catalog's idle snapshot.
fn live_agroal(families: &mut [Family]) {
    let Some(pool) = AGROAL.get().and_then(|source| source()) else {
        return;
    };
    for sample in families.iter_mut().flat_map(|f| f.samples.iter_mut()) {
        let live = match sample.name.as_str() {
            "agroal_active_count" => pool.active as f64,
            "agroal_available_count" => pool.available as f64,
            "agroal_awaiting_count" => pool.awaiting as f64,
            "agroal_max_used_count" => pool.max_used as f64,
            "agroal_acquire_count_total" => pool.acquired as f64,
            "agroal_creation_count_total" => pool.created as f64,
            "agroal_destroy_count_total" => pool.destroyed as f64,
            "agroal_reap_count_total" => pool.reaped as f64,
            "agroal_invalid_count_total" => pool.invalid as f64,
            "agroal_flush_count_total" | "agroal_leak_detection_count_total" => 0.0,
            "agroal_blocking_time_total_milliseconds" => pool.blocking_total,
            "agroal_blocking_time_average_milliseconds" => pool.blocking_average,
            "agroal_blocking_time_max_milliseconds" => pool.blocking_max,
            "agroal_creation_time_total_milliseconds" => pool.creation_total,
            "agroal_creation_time_average_milliseconds" => pool.creation_average,
            "agroal_creation_time_max_milliseconds" => pool.creation_max,
            _ => continue,
        };
        sample.value = live;
    }
}

impl Registry {
    fn new(options: Options) -> Self {
        let node = node_name();
        let mut families = parse_catalog(&CATALOG.replace("{{node}}", &node));
        if options.cache_histograms {
            families = cache_histograms(families);
        }
        Registry {
            options,
            families,
            started: Instant::now(),
            start_epoch: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_millis() as f64 / 1000.0),
            requests: Mutex::new(Vec::new()),
            servers: Mutex::new(Vec::new()),
            password_validations: Counters::default(),
            user_events: Counters::default(),
            session_expiration: Summary::default(),
            worker_pool: WorkerPool::default(),
            process_usage: process::RecentUsage::new(),
            base_process_usage: process::RecentUsage::new(),
            system_usage: process::RecentUsage::new(),
        }
    }

    /// The server meters of `port`, registered on first use.
    fn server(&self, port: u16, scheme: &'static str) -> &'static Server {
        let mut servers = self.servers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = servers.iter().find(|s| s.port == port) {
            return s;
        }
        let server: &'static Server = Box::leak(Box::new(Server::new(port, scheme)));
        servers.push(server);
        server
    }

    /// Records one answered request as Micrometer's Vert.x HTTP binder does, after the answer is sent: a Vert.x route
    /// (the management interface) leaves no template, so the path itself is the `uri`.
    pub fn record_request(&self, method: &str, path: &str, status: u16, seconds: f64) {
        self.record(method, path, None, false, status, seconds, None);
    }

    /// `VertxHttpServerMetrics.responseEnd`: `initial_path` is the request's path as sent, `template` the
    /// `UrlPathTemplate` the resources left (`main_template`), `cors_preflight` a CORS preflight request; `span` the
    /// request's sampled server span, which the timer's exemplars name.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        method: &str,
        initial_path: &str,
        template: Option<&str>,
        cors_preflight: bool,
        status: u16,
        seconds: f64,
        span: Option<&SpanIds>,
    ) {
        let uri = request_uri(initial_path, template, cors_preflight, status);
        let outcome = outcome(status);
        let bounds = self.options.http_buckets();
        let hits = |b: &f64| u64::from(seconds <= *b);
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        // `quarkus.micrometer.binder.http-server.max-uri-tags` (100): `MeterFilter.maximumAllowableTags` denies the
        // timers of any further `uri` value.
        let denied =
            !requests.iter().any(|t| t.uri == uri) && distinct_uris(&requests) >= MAX_URI_TAGS;
        match requests
            .iter_mut()
            .find(|t| t.method == method && t.status == status && t.uri == uri)
        {
            Some(t) => {
                t.count += 1;
                t.sum += seconds;
                t.max.record(seconds);
                for (n, b) in t.buckets.iter_mut().zip(&bounds) {
                    *n += hits(b);
                }
                t.sample_exemplars(&bounds, seconds, span);
            }
            None if denied => {}
            None => requests.push({
                let mut t = RequestTimer {
                    method: method.to_owned(),
                    outcome,
                    status,
                    uri,
                    count: 1,
                    sum: seconds,
                    max: {
                        let max = TimeWindowMax::default();
                        max.record(seconds);
                        max
                    },
                    buckets: bounds.iter().map(hits).collect(),
                    exemplar: None,
                    bucket_exemplars: Vec::new(),
                };
                t.sample_exemplars(&bounds, seconds, span);
                t
            }),
        }
    }

    pub fn scrape(&self, format: Format) -> String {
        let mut families = self.families.clone();
        let uptime = self.started.elapsed();
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
        let cpu_time = process::cpu_time_nanos();
        let load = process::load_average();
        let open_files = process::open_files();
        let max_files = process::max_files();
        for family in &mut families {
            for sample in &mut family.samples {
                let live = match sample.name.as_str() {
                    "process_uptime_seconds" => Some(uptime.as_millis() as f64 / 1000.0),
                    "base_jvm_uptime" => Some(uptime.as_millis() as f64),
                    "process_start_time_seconds" => Some(self.start_epoch),
                    "system_cpu_count" | "base_cpu_availableProcessors" => Some(cpus),
                    "process_cpu_time_ns_total" | "base_cpu_processCpuTime" => cpu_time,
                    "process_cpu_usage" => self.process_usage.process(),
                    "base_cpu_processCpuLoad" => self.base_process_usage.process(),
                    "system_cpu_usage" => self.system_usage.system(),
                    "system_load_average_1m" | "base_cpu_systemLoadAverage" => load,
                    "process_files_open_files" => open_files,
                    "process_files_max_files" => max_files,
                    _ => None,
                };
                if let Some(value) = live {
                    sample.value = value;
                }
            }
        }
        self.live_server_samples(&mut families);
        self.live_session_expiration(&mut families);
        self.live_worker_pool(&mut families);
        live_agroal(&mut families);
        families.extend(self.request_families());
        families.extend(self.counter_families());
        render(&families, format)
    }

    /// The Vert.x binder's connection and byte meters, once a server is registered (the catalog's otherwise).
    fn live_server_samples(&self, families: &mut [Family]) {
        let servers = self
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if servers.is_empty() {
            return;
        }
        let port = |s: &Server| vec![("server_port".to_owned(), s.port.to_string())];
        let sample = |name: &str, labels: Vec<(String, String)>, value: f64| Sample {
            exemplar: None,
            name: name.to_owned(),
            labels,
            value,
        };
        for family in families.iter_mut() {
            let name = family.name.as_str();
            let samples: Option<Vec<Sample>> = match name {
                "http_server_bytes_read" | "http_server_bytes_written" => Some(
                    servers
                        .iter()
                        .flat_map(|s| {
                            let summary = if name == "http_server_bytes_read" {
                                &s.bytes_read
                            } else {
                                &s.bytes_written
                            }
                            .snapshot(0);
                            [
                                Sample {
                                    exemplar: summary.exemplar.clone(),
                                    ..sample(
                                        &format!("{name}_count"),
                                        port(s),
                                        summary.count as f64,
                                    )
                                },
                                sample(&format!("{name}_sum"), port(s), summary.sum),
                            ]
                        })
                        .collect(),
                ),
                "http_server_bytes_read_max" | "http_server_bytes_written_max" => Some(
                    servers
                        .iter()
                        .map(|s| {
                            let summary = if name == "http_server_bytes_read_max" {
                                &s.bytes_read
                            } else {
                                &s.bytes_written
                            };
                            sample(name, port(s), summary.snapshot(0).max)
                        })
                        .collect(),
                ),
                "http_server_connections_seconds" => Some(
                    servers
                        .iter()
                        .flat_map(|s| {
                            let (active, sum, _) = s.connections();
                            [
                                sample(&format!("{name}_active_count"), port(s), active as f64),
                                sample(&format!("{name}_duration_sum"), port(s), sum),
                            ]
                        })
                        .collect(),
                ),
                "http_server_connections_seconds_max" => Some(
                    servers
                        .iter()
                        .map(|s| sample(name, port(s), s.connections().2))
                        .collect(),
                ),
                "http_server_active_connections" => Some(
                    servers
                        .iter()
                        .map(|s| sample(name, port(s), s.connections().0 as f64))
                        .collect(),
                ),
                "http_server_active_requests" => Some(
                    servers
                        .iter()
                        .map(|s| {
                            let mut labels = port(s);
                            labels.push(("url_scheme".to_owned(), s.scheme.to_owned()));
                            sample(name, labels, s.active_requests() as f64)
                        })
                        .collect(),
                ),
                _ => None,
            };
            if let Some(samples) = samples {
                family.samples = samples;
            }
        }
    }

    /// The `vert.x-worker-thread` series of the `worker_pool_*` families (`VertxPoolMetrics`); the
    /// `vert.x-internal-blocking` pool keeps the catalog's values, those of a pool that never ran a task.
    fn live_worker_pool(&self, families: &mut [Family]) {
        let max = worker_pool_max();
        let pool = self.worker_pool.snapshot(max);
        for sample in families.iter_mut().flat_map(|f| f.samples.iter_mut()) {
            if !sample
                .labels
                .iter()
                .any(|(k, v)| k == "pool_name" && v == "vert.x-worker-thread")
            {
                continue;
            }
            let live = match sample.name.as_str() {
                "worker_pool_active" => pool.active as f64,
                "worker_pool_idle" => max.saturating_sub(pool.active) as f64,
                "worker_pool_ratio" => pool.ratio.unwrap_or(f64::NAN),
                "worker_pool_queue_size" | "worker_pool_rejected_total" => 0.0,
                "worker_pool_completed_total" => pool.completed as f64,
                "worker_pool_queue_delay_seconds_count" => pool.queue_delay.count as f64,
                "worker_pool_queue_delay_seconds_sum" => pool.queue_delay.sum,
                "worker_pool_queue_delay_seconds_max" => pool.queue_delay.max,
                "worker_pool_usage_seconds_count" => pool.usage.count as f64,
                "worker_pool_usage_seconds_sum" => pool.usage.sum,
                "worker_pool_usage_seconds_max" => pool.usage.max,
                _ => continue,
            };
            sample.value = live;
        }
    }

    /// `keycloak_session_expiration_task_seconds`: a percentile histogram over the default timer buckets and its max.
    fn live_session_expiration(&self, families: &mut [Family]) {
        const NAME: &str = "keycloak_session_expiration_task_seconds";
        let bounds = default_buckets();
        let snapshot = self.session_expiration.snapshot(bounds.len());
        for family in families.iter_mut() {
            if family.name == NAME {
                let mut samples: Vec<Sample> = bounds
                    .iter()
                    .zip(&snapshot.buckets)
                    .map(|(b, n)| Sample {
                        exemplar: None,
                        name: format!("{NAME}_bucket"),
                        labels: vec![("le".to_owned(), go_double(*b))],
                        value: *n as f64,
                    })
                    .collect();
                samples.push(Sample {
                    exemplar: None,
                    name: format!("{NAME}_bucket"),
                    labels: vec![("le".to_owned(), "+Inf".to_owned())],
                    value: snapshot.count as f64,
                });
                samples.push(Sample {
                    exemplar: None,
                    name: format!("{NAME}_count"),
                    labels: Vec::new(),
                    value: snapshot.count as f64,
                });
                samples.push(Sample {
                    exemplar: None,
                    name: format!("{NAME}_sum"),
                    labels: Vec::new(),
                    value: snapshot.sum,
                });
                family.samples = samples;
            } else if family.name == format!("{NAME}_max") {
                family.samples = vec![Sample {
                    exemplar: None,
                    name: family.name.clone(),
                    labels: Vec::new(),
                    value: snapshot.max,
                }];
            }
        }
    }

    /// The counters whose series appear on their first increment.
    fn counter_families(&self) -> Vec<Family> {
        [
            (
                "keycloak_credentials_password_hashing_validations",
                "Password validations",
                &self.password_validations,
            ),
            (
                "keycloak_user_events",
                "Keycloak user events",
                &self.user_events,
            ),
        ]
        .into_iter()
        .filter_map(|(name, help, counters)| {
            let series = counters.snapshot();
            (!series.is_empty()).then(|| Family {
                name: name.to_owned(),
                kind: Kind::Counter,
                help: help.to_owned(),
                samples: series
                    .into_iter()
                    .map(|(labels, value)| Sample {
                        exemplar: None,
                        name: format!("{name}_total"),
                        labels,
                        value,
                    })
                    .collect(),
            })
        })
        .collect()
    }

    fn request_families(&self) -> Vec<Family> {
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        if requests.is_empty() {
            return Vec::new();
        }
        let help = "HTTP server request processing time".to_owned();
        let labels = |t: &RequestTimer| {
            vec![
                ("method".to_owned(), t.method.clone()),
                ("outcome".to_owned(), t.outcome.to_owned()),
                ("status".to_owned(), t.status.to_string()),
                ("uri".to_owned(), t.uri.clone()),
            ]
        };
        let bounds = self.options.http_buckets();
        let mut summary = Family {
            name: "http_server_requests_seconds".into(),
            kind: if bounds.is_empty() {
                Kind::Summary
            } else {
                Kind::Histogram
            },
            help: help.clone(),
            samples: Vec::new(),
        };
        let mut max = Family {
            name: "http_server_requests_seconds_max".into(),
            kind: Kind::Gauge,
            help,
            samples: Vec::new(),
        };
        let bucket_bounds: Vec<String> = if bounds.is_empty() {
            Vec::new()
        } else {
            bounds
                .iter()
                .map(|&b| go_double(b))
                .chain(std::iter::once("+Inf".to_owned()))
                .collect()
        };
        for t in requests.iter() {
            for (i, le) in bucket_bounds.iter().cloned().enumerate() {
                let mut labels = labels(t);
                labels.push(("le".to_owned(), le));
                summary.samples.push(Sample {
                    exemplar: t.bucket_exemplars.get(i).cloned().flatten(),
                    name: "http_server_requests_seconds_bucket".into(),
                    labels,
                    value: t.buckets.get(i).copied().unwrap_or(t.count) as f64,
                });
            }
            summary.samples.push(Sample {
                exemplar: t.count_exemplar(),
                name: "http_server_requests_seconds_count".into(),
                labels: labels(t),
                value: t.count as f64,
            });
            summary.samples.push(Sample {
                exemplar: None,
                name: "http_server_requests_seconds_sum".into(),
                labels: labels(t),
                value: t.sum,
            });
            max.samples.push(Sample {
                exemplar: None,
                name: "http_server_requests_seconds_max".into(),
                labels: labels(t),
                value: t.max.poll(),
            });
        }
        vec![summary, max]
    }
}

/// Infinispan's generated node name: the host name, a dash and a random number.
fn node_name() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
        })
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into());
    format!("{host}-{}", rand::random::<u16>())
}

/// `quarkus.micrometer.binder.http-server.max-uri-tags`' default.
const MAX_URI_TAGS: usize = 100;

fn distinct_uris(requests: &[RequestTimer]) -> usize {
    let mut uris: Vec<&str> = requests.iter().map(|t| t.uri.as_str()).collect();
    uris.sort_unstable();
    uris.dedup();
    uris.len()
}

/// A request answered on the main interface, as the Vert.x binder records it.
pub struct MainRequest<'a> {
    pub method: &'a str,
    /// The path as sent, `http-relative-path` included (`HttpRequestMetric.initialPath`).
    pub initial_path: &'a str,
    /// `HttpRequestMetric.isCORSPreflightRequest`: OPTIONS with `Origin`, `Access-Control-Request-Method` and
    /// `Access-Control-Request-Headers`.
    pub cors_preflight: bool,
}

impl MainRequest<'_> {
    pub fn is_cors_preflight(request: &crate::http1::Request) -> bool {
        request.method == "OPTIONS"
            && request.header("origin").is_some()
            && request.header("access-control-request-method").is_some()
            && request.header("access-control-request-headers").is_some()
    }
}

/// The `UrlPathTemplate` Quarkus REST leaves on `request` (the resources' view of it: below `http-relative-path`)
/// answered with `response`; `None` without metrics or when no resource matched.
pub fn main_template(
    request: &crate::http1::Request,
    response: &crate::http1::Response,
) -> Option<String> {
    registry()?;
    uri_template::template(&uri_template::Request {
        method: &request.method,
        path: request.path(),
        accept: request.header("accept"),
        content_type: request.header("content-type"),
        status: response.status,
        thrown_by: response.thrown_by,
        realm_exists: &|name| crate::realm::realm(name).is_some(),
        hostname_debug: crate::hostname::debug::enabled(crate::providers::server_options::get()),
        multi_site: crate::config::multi_site(crate::providers::server_options::get()),
    })
}

/// The route Quarkus REST matched for a request to the main interface (`path` below `http-relative-path`, as sent):
/// the `UrlPathTemplate` and the resource methods and locators that ran, whether or not metrics are on (the request
/// spans of `tracing-enabled` name them too). `None` when no resource matched.
pub fn main_route(
    method: &str,
    path: &str,
    accept: Option<&str>,
    content_type: Option<&str>,
    response: &crate::http1::Response,
    realm_exists: &dyn Fn(&str) -> bool,
) -> Option<Route> {
    uri_template::route(&uri_template::Request {
        method,
        path,
        accept,
        content_type,
        status: response.status,
        thrown_by: response.thrown_by,
        realm_exists,
        hostname_debug: crate::hostname::debug::enabled(crate::providers::server_options::get()),
        multi_site: crate::config::multi_site(crate::providers::server_options::get()),
    })
}

/// Records one answered request with the current request's server span, if any, for its timer's exemplars: every
/// main-interface request, and a traced management-interface one (no template, never a CORS preflight).
pub fn record_main(request: &MainRequest, template: Option<&str>, status: u16, seconds: f64) {
    if let Some(registry) = registry() {
        registry.record(
            request.method,
            request.initial_path,
            template,
            request.cors_preflight,
            status,
            seconds,
            instruments::finished_server_span().as_ref(),
        );
    }
}

/// `RequestMetricInfo.normalizePath`: one leading slash, no trailing ones, `/` for nothing.
fn normalize_uri_path(uri: &str) -> String {
    let trimmed = uri.trim_start_matches('/');
    let path = format!("/{trimmed}");
    let end = path.trim_end_matches('/');
    if end.is_empty() {
        "/".into()
    } else {
        end.to_owned()
    }
}

/// The `uri` tag (`HttpRequestMetric.getNormalizedUriPath`, then `HttpCommonTags.uri` without
/// `suppress-4xx-errors`): the normalised path, replaced by the template when there is one; `root` for `/`; a 3xx or
/// 404 whose path is no template (the template equals the path) is `REDIRECTION` or `NOT_FOUND`.
fn request_uri(initial: &str, template: Option<&str>, cors_preflight: bool, status: u16) -> String {
    let path = if cors_preflight {
        "/cors-preflight".to_owned()
    } else {
        let path = normalize_uri_path(initial);
        match template {
            Some(t) if path.len() > 1 => normalize_uri_path(t),
            _ => path,
        }
    };
    if path.is_empty() || path == "/" {
        return "root".into();
    }
    let templated = initial != path && initial != format!("{path}/");
    match status {
        300..=399 if !templated => "REDIRECTION".into(),
        404 if !templated => "NOT_FOUND".into(),
        _ => path,
    }
}

fn outcome(status: u16) -> &'static str {
    match status {
        100..=199 => "INFORMATIONAL",
        200..=299 => "SUCCESS",
        300..=399 => "REDIRECTION",
        400..=499 => "CLIENT_ERROR",
        500..=599 => "SERVER_ERROR",
        _ => "UNKNOWN",
    }
}

/// Reads an OpenMetrics text exposition (the catalog's format) back into families.
fn parse_catalog(text: &str) -> Vec<Family> {
    let mut families: Vec<Family> = Vec::new();
    for line in text.lines() {
        if line == "# EOF" || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap_or((rest, "gauge"));
            families.push(Family {
                name: name.to_owned(),
                kind: Kind::parse(kind),
                help: String::new(),
                samples: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("# HELP ") {
            let (_, help) = rest.split_once(' ').unwrap_or((rest, ""));
            if let Some(f) = families.last_mut() {
                f.help = unescape(help);
            }
        } else if let Some(f) = families.last_mut() {
            f.samples.push(parse_sample(line));
        }
    }
    families
}

fn parse_sample(line: &str) -> Sample {
    let (series, value) = line.rsplit_once(' ').unwrap_or((line, "0.0"));
    let value = match value {
        "+Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        "NaN" => f64::NAN,
        v => v.parse().unwrap_or(0.0),
    };
    let Some((name, labels)) = series.split_once('{') else {
        return Sample {
            exemplar: None,
            name: series.to_owned(),
            labels: Vec::new(),
            value,
        };
    };
    let labels = labels.strip_suffix('}').unwrap_or(labels);
    let mut out = Vec::new();
    let mut chars = labels.chars().peekable();
    loop {
        let key: String = chars.by_ref().take_while(|&c| c != '=').collect();
        if key.is_empty() {
            break;
        }
        chars.next(); // opening quote
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some(other) => value.push(other),
                    None => {}
                },
                '"' => break,
                c => value.push(c),
            }
        }
        out.push((key.trim_start_matches(',').to_owned(), value));
        if chars.peek() == Some(&',') {
            chars.next();
        }
    }
    Sample {
        exemplar: None,
        name: name.to_owned(),
        labels: out,
        value,
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// simpleclient's `TextFormat.write004` and `writeOpenMetrics100`.
fn render(families: &[Family], format: Format) -> String {
    let mut out = String::new();
    for f in families {
        match format {
            Format::Text004 => {
                // Counters are named with their `_total` sample name in 0.0.4.
                let name = if f.kind == Kind::Counter {
                    format!("{}_total", f.name)
                } else {
                    f.name.clone()
                };
                out.push_str(&format!("# HELP {name} {}\n", escape_help(&f.help, false)));
                out.push_str(&format!("# TYPE {name} {}\n", f.kind.name()));
            }
            Format::OpenMetrics100 => {
                out.push_str(&format!("# TYPE {} {}\n", f.name, f.kind.name()));
                out.push_str(&format!(
                    "# HELP {} {}\n",
                    f.name,
                    escape_help(&f.help, true)
                ));
            }
        }
        for s in &f.samples {
            out.push_str(&s.name);
            if !s.labels.is_empty() {
                out.push('{');
                for (i, (k, v)) in s.labels.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(k);
                    out.push_str("=\"");
                    out.push_str(&escape_label(v));
                    out.push('"');
                }
                if format == Format::Text004 {
                    out.push(',');
                }
                out.push('}');
            }
            out.push(' ');
            out.push_str(&go_double(s.value));
            if let Some(e) = s
                .exemplar
                .as_ref()
                .filter(|_| format == Format::OpenMetrics100)
            {
                write_exemplar(&mut out, e);
            }
            out.push('\n');
        }
    }
    if format == Format::OpenMetrics100 {
        out.push_str("# EOF\n");
    }
    out
}

/// `TextFormat.writeOpenMetrics100`'s exemplar: ` # {span_id="..",trace_id=".."} <value> <timestamp>`, the
/// timestamp as `omWriteTimestamp` writes it (seconds, a dot, the milliseconds zero-padded to three digits).
fn write_exemplar(out: &mut String, e: &Exemplar) {
    out.push_str(" # {span_id=\"");
    out.push_str(&escape_label(&e.span_id));
    out.push_str("\",trace_id=\"");
    out.push_str(&escape_label(&e.trace_id));
    out.push_str("\"} ");
    out.push_str(&go_double(e.value));
    out.push_str(&format!(
        " {}.{:03}",
        e.timestamp_ms / 1000,
        e.timestamp_ms % 1000
    ));
}

/// `Collector.doubleToGoString`.
fn go_double(v: f64) -> String {
    if v == f64::INFINITY {
        "+Inf".into()
    } else if v == f64::NEG_INFINITY {
        "-Inf".into()
    } else {
        double_to_string(v)
    }
}

/// 0.0.4 escapes backslashes and newlines in help texts; OpenMetrics also escapes double quotes.
fn escape_help(s: &str, quotes: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quotes => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// A `produces` media type: type, subtype and the parameters an accepted entry must carry.
type Produced = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// The answer format for an `Accept` header, or `None` when Vert.x's `produces` matching falls through to the 406
/// route. The route produces `text/plain` and `application/openmetrics-text; version=1.0.0; charset=utf-8`; types match
/// case-sensitively with `*` wildcards, and a produced type's parameters must all be present in the accepted entry
/// (values compared case-insensitively). `PrometheusHandler.chooseContentType` then picks the format from the raw
/// header: 0.0.4 when it contains `text/plain` or `text/html`, OpenMetrics otherwise.
pub fn negotiate(accept: Option<&str>) -> Option<Format> {
    let Some(accept) = accept.filter(|a| !a.trim().is_empty()) else {
        return Some(Format::OpenMetrics100);
    };
    let produced: [Produced; 2] = [
        ("text", "plain", &[]),
        (
            "application",
            "openmetrics-text",
            &[("version", "1.0.0"), ("charset", "utf-8")],
        ),
    ];
    let acceptable = accept.split(',').any(|entry| {
        let mut parts = entry.split(';');
        let mime = parts.next().unwrap_or("").trim();
        let (component, sub) = mime.split_once('/').unwrap_or((mime, ""));
        let params: Vec<(&str, &str)> = parts
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                Some((k.trim(), v.trim()))
            })
            .collect();
        produced.iter().any(|(pc, ps, required)| {
            (component == "*" || component == *pc)
                && (sub == "*" || sub == *ps)
                && required.iter().all(|(rk, rv)| {
                    params
                        .iter()
                        .any(|(k, v)| k == rk && v.eq_ignore_ascii_case(rv))
                })
        })
    });
    if !acceptable {
        return None;
    }
    if accept.contains("text/plain") || accept.contains("text/html") {
        Some(Format::Text004)
    } else {
        Some(Format::OpenMetrics100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_as_the_oracle() {
        for (accept, want) in [
            (None, Some(Format::OpenMetrics100)),
            (Some(""), Some(Format::OpenMetrics100)),
            (Some("*/*"), Some(Format::OpenMetrics100)),
            (Some("*/*;q=0.1"), Some(Format::OpenMetrics100)),
            (Some("text/*"), Some(Format::OpenMetrics100)),
            (Some("text/plain"), Some(Format::Text004)),
            (Some("text/plain;q=0"), Some(Format::Text004)),
            (Some("text/plain, */*"), Some(Format::Text004)),
            (
                Some("text/plain;q=0.5, application/openmetrics-text;q=0.9"),
                Some(Format::Text004),
            ),
            (Some("application/xml, */*"), Some(Format::OpenMetrics100)),
            (
                Some("application/openmetrics-text;version=1.0.0;charset=UTF-8"),
                Some(Format::OpenMetrics100),
            ),
            (
                Some("application/openmetrics-text; version=1.0.0; charset=utf-8; foo=bar"),
                Some(Format::OpenMetrics100),
            ),
            (Some("application/openmetrics-text"), None),
            (Some("application/openmetrics-text; version=1.0.0"), None),
            (Some("application/json"), None),
            (Some("application/*"), None),
            (Some("text/html"), None),
            (Some("application/json, text/html"), None),
            (Some("TEXT/PLAIN"), None),
        ] {
            assert_eq!(negotiate(accept), want, "{accept:?}");
        }
    }

    #[test]
    fn the_catalog_round_trips_in_openmetrics() {
        let families = parse_catalog(CATALOG);
        assert_eq!(families.len(), 198);
        assert_eq!(render(&families, Format::OpenMetrics100), CATALOG);
    }

    #[test]
    fn text_004_names_counters_with_total_and_ends_labels_with_a_comma() {
        let families = parse_catalog(CATALOG);
        let text = render(&families, Format::Text004);
        assert!(text.contains(
            "# HELP jvm_info_total JVM version info\n# TYPE jvm_info_total counter\n\
             jvm_info_total{runtime=\"OpenJDK Runtime Environment\",vendor=\"Red Hat, Inc.\",version=\"21.0.10+7-LTS\",} 1.0\n"
        ));
        assert!(text.contains("# HELP process_cpu_usage The \"recent cpu usage\" for the Java Virtual Machine process\n"));
        assert!(!text.contains("# EOF"));
    }

    #[test]
    fn request_uris_follow_the_vertx_binder() {
        let raw = |path, status| request_uri(path, None, false, status);
        assert_eq!(raw("/metrics/", 200), "/metrics");
        assert_eq!(raw("/", 200), "root");
        assert_eq!(raw("/", 404), "root");
        assert_eq!(raw("/metrics/x/y", 200), "/metrics/x/y");
        assert_eq!(raw("/metricsx", 404), "NOT_FOUND");
        assert_eq!(raw("/nothing/", 404), "NOT_FOUND");
        // Only the path plus one slash counts as the path itself.
        assert_eq!(raw("/nothing//", 404), "/nothing");
        assert_eq!(raw("/nothing//", 400), "/nothing");
        assert_eq!(raw("/admin", 302), "REDIRECTION");
        let templated = |path, template, status| request_uri(path, Some(template), false, status);
        assert_eq!(
            templated("/realms/nope", "/realms/{realm}/", 404),
            "/realms/{realm}"
        );
        assert_eq!(templated("/admin", "/admin/", 302), "REDIRECTION");
        assert_eq!(templated("/", "/", 302), "root");
        assert_eq!(
            templated("/admin/master/console", "/admin/{realm}/console/", 302),
            "/admin/{realm}/console"
        );
        assert_eq!(
            request_uri("/realms/x/protocol/openid-connect/token", None, true, 200),
            "/cors-preflight"
        );
    }

    #[test]
    fn default_timer_buckets_print_as_the_oracle_labels_them() {
        let catalog = parse_catalog(CATALOG);
        let session = catalog
            .iter()
            .find(|f| f.name == "keycloak_session_expiration_task_seconds")
            .unwrap();
        let oracle: Vec<&str> = session
            .samples
            .iter()
            .filter_map(|s| {
                s.labels
                    .iter()
                    .find(|(k, _)| k == "le")
                    .map(|(_, v)| v.as_str())
            })
            .collect();
        let ours: Vec<String> = default_buckets()
            .into_iter()
            .map(go_double)
            .chain(std::iter::once("+Inf".to_owned()))
            .collect();
        assert_eq!(ours, oracle);
    }

    #[test]
    fn hashing_strength_follows_the_hash_providers() {
        let argon2 = crate::credential::StoredPassword::parse(
            r#"{"value":"x","salt":"AAAA"}"#,
            r#"{"hashIterations":5,"algorithm":"argon2","additionalParameters":{"hashLength":["32"],"memory":["7168"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#,
        )
        .unwrap();
        assert_eq!(hashing_strength(&argon2), "Argon2id-1.3[m=7168,t=5,p=1]");
        let pbkdf2 = crate::credential::StoredPassword::parse(
            r#"{"value":"x","salt":"AAAA"}"#,
            r#"{"hashIterations":210000,"algorithm":"pbkdf2-sha512","additionalParameters":{}}"#,
        )
        .unwrap();
        assert_eq!(hashing_strength(&pbkdf2), "210000");
    }

    #[test]
    fn slos_are_milliseconds() {
        assert_eq!(
            Options::parse_slos(Some("5,10,,250")),
            vec![0.005, 0.01, 0.25]
        );
        assert!(Options::parse_slos(None).is_empty());
    }

    fn timer() -> RequestTimer {
        RequestTimer {
            method: "GET".into(),
            outcome: "SUCCESS",
            status: 200,
            uri: "root".into(),
            count: 0,
            sum: 0.0,
            max: TimeWindowMax::default(),
            buckets: Vec::new(),
            exemplar: None,
            bucket_exemplars: Vec::new(),
        }
    }

    #[test]
    fn a_summary_timer_has_its_count_exemplar() {
        let span = (
            "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            "00f067aa0ba902b7".to_owned(),
        );
        let mut t = timer();
        t.sample_exemplars(&[], 0.25, Some(&span));
        let e = t.count_exemplar().unwrap();
        assert_eq!((e.value, e.span_id.as_str()), (1.0, "00f067aa0ba902b7"));
        assert!(t.bucket_exemplars.is_empty());
    }

    #[test]
    fn a_histogram_timer_keeps_exemplars_per_bucket_and_counts_the_latest() {
        let a = ("a".repeat(32), "a".repeat(16));
        let mut t = timer();
        let bounds = [0.1, 1.0];
        t.sample_exemplars(&bounds, 0.5, Some(&a));
        t.sample_exemplars(&bounds, 5.0, Some(&a));
        assert!(t.bucket_exemplars[0].is_none());
        assert_eq!(t.bucket_exemplars[1].as_ref().unwrap().value, 0.5);
        assert_eq!(t.bucket_exemplars[2].as_ref().unwrap().value, 5.0);
        let count = t.count_exemplar().unwrap();
        assert_eq!(count.value, 1.0);
    }

    #[test]
    fn exemplars_print_in_openmetrics_only() {
        let family = Family {
            name: "x".into(),
            kind: Kind::Summary,
            help: "h".into(),
            samples: vec![Sample {
                name: "x_count".into(),
                labels: vec![("a".into(), "b".into())],
                value: 2.0,
                exemplar: Some(Exemplar {
                    span_id: "59fb88a687095d04".into(),
                    trace_id: "a4d15d4deaa6f6ee7ac2da092f292925".into(),
                    value: 1.0,
                    timestamp_ms: 1_743_780_073_051,
                }),
            }],
        };
        let om = render(std::slice::from_ref(&family), Format::OpenMetrics100);
        assert!(om.contains(
            "x_count{a=\"b\"} 2.0 # {span_id=\"59fb88a687095d04\",trace_id=\"a4d15d4deaa6f6ee7ac2da092f292925\"} 1.0 1743780073.051\n"
        ));
        let text = render(&[family], Format::Text004);
        assert!(text.contains("x_count{a=\"b\",} 2.0\n"));
    }
}
