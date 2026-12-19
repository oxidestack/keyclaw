//! The meters keyclaw feeds itself: Quarkus's Vert.x HTTP server binder (`VertxHttpServerMetrics` over
//! `VertxTcpServerMetrics`), Keycloak's password validation counter (`PasswordCredentialProviderFactory`), the
//! `micrometer-user-event-metrics` listener's counter, the session expiration timer (`ExpirationTaskFactory`) and the
//! Vert.x worker pool's meters (`VertxPoolMetrics`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Micrometer's `TimeWindowMax` with the registry defaults (`DistributionStatisticConfig`: expiry 2 minutes, buffer
/// length 3): the largest value recorded in the last 80 to 120 seconds.
#[derive(Debug)]
pub struct TimeWindowMax {
    inner: Mutex<WindowState>,
}

#[derive(Debug)]
struct WindowState {
    ring: [f64; 3],
    current: usize,
    last_rotate: Instant,
}

const EXPIRY: Duration = Duration::from_secs(120);
const ROTATE: Duration = Duration::from_secs(40);

impl Default for TimeWindowMax {
    fn default() -> Self {
        TimeWindowMax {
            inner: Mutex::new(WindowState {
                ring: [0.0; 3],
                current: 0,
                last_rotate: Instant::now(),
            }),
        }
    }
}

impl TimeWindowMax {
    pub fn record(&self, value: f64) {
        self.record_at(value, Instant::now());
    }

    pub fn poll(&self) -> f64 {
        self.poll_at(Instant::now())
    }

    fn record_at(&self, value: f64, now: Instant) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        s.rotate(now);
        for slot in &mut s.ring {
            if value > *slot {
                *slot = value;
            }
        }
    }

    fn poll_at(&self, now: Instant) -> f64 {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        s.rotate(now);
        s.ring[s.current]
    }
}

impl WindowState {
    fn rotate(&mut self, now: Instant) {
        let mut since = now.saturating_duration_since(self.last_rotate);
        if since < ROTATE {
            return;
        }
        if since >= EXPIRY {
            self.ring = [0.0; 3];
            self.current = 0;
            let rest = Duration::from_nanos((since.as_nanos() % ROTATE.as_nanos()) as u64);
            self.last_rotate = now - rest;
            return;
        }
        let mut iterations = 0;
        loop {
            self.ring[self.current] = 0.0;
            self.current = (self.current + 1) % self.ring.len();
            since -= ROTATE;
            self.last_rotate += ROTATE;
            iterations += 1;
            if !(since >= ROTATE && iterations < self.ring.len()) {
                break;
            }
        }
    }
}

/// The `(trace id, span id)` of a sampled span, as lowercase hex.
pub type SpanIds = (String, String);

/// An exemplar of simpleclient 0.16 (`io.prometheus.client.exemplars.Exemplar`) as `DefaultExemplarSampler` makes
/// it: the labels `span_id` and `trace_id` of the current sampled span, the observed value and the instant.
#[derive(Debug, Clone, PartialEq)]
pub struct Exemplar {
    pub span_id: String,
    pub trace_id: String,
    pub value: f64,
    pub timestamp_ms: u64,
}

/// `DefaultExemplarSampler.minRetentionIntervalMs`: an exemplar stays until an observation comes later than this.
const MIN_RETENTION_MS: u64 = 7109;

impl Exemplar {
    /// `DefaultExemplarSampler.doSample`: the exemplar a slot holding `previous` holds after observing `value` at
    /// `now_ms` while `span` is current. A new one replaces the previous one when there is a sampled span and the
    /// previous one is older than the retention interval; otherwise the slot keeps what it had.
    pub fn sample(
        previous: Option<&Exemplar>,
        value: f64,
        span: Option<&SpanIds>,
        now_ms: u64,
    ) -> Option<Exemplar> {
        let fresh =
            previous.is_none_or(|p| now_ms.saturating_sub(p.timestamp_ms) > MIN_RETENTION_MS);
        match span {
            Some((trace_id, span_id)) if fresh => Some(Exemplar {
                span_id: span_id.clone(),
                trace_id: trace_id.clone(),
                value,
                timestamp_ms: now_ms,
            }),
            _ => previous.cloned(),
        }
    }
}

std::thread_local! {
    /// The sampled server span of the request whose trace finished last on this thread ([`server_span_finished`]).
    static FINISHED_SERVER_SPAN: std::cell::RefCell<Option<SpanIds>> = const { std::cell::RefCell::new(None) };
}

/// The tracing provider's hook: the request's server span (`None` when not sampled) has ended, and is the current span
/// while the Vert.x binder records the request, which happens on the same thread with no await in between: its timer
/// ([`finished_server_span`]), then its response bytes ([`take_finished_server_span`]).
pub fn server_span_finished(span: Option<SpanIds>) {
    FINISHED_SERVER_SPAN.set(span);
}

/// The span [`server_span_finished`] left on this thread, still there for the response bytes.
pub fn finished_server_span() -> Option<SpanIds> {
    FINISHED_SERVER_SPAN.with_borrow(Clone::clone)
}

/// The span [`server_span_finished`] left on this thread, then forgotten: the response bytes are the request's last
/// meter, and the next request on the thread that ends no trace (the management interface's) finds none.
pub fn take_finished_server_span() -> Option<SpanIds> {
    FINISHED_SERVER_SPAN.take()
}

/// Milliseconds since the epoch, an exemplar's timestamp (`System.currentTimeMillis`).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// A `DistributionSummary` (or a `Timer` in seconds) without percentiles: count, total and windowed max; with
/// `buckets`, the cumulative counts per bound of a percentile histogram.
#[derive(Debug, Default)]
pub struct Summary {
    state: Mutex<SummaryState>,
    max: TimeWindowMax,
}

#[derive(Debug, Default, Clone)]
struct SummaryState {
    count: u64,
    sum: f64,
    /// Per bound, how many observations were at most that bound.
    buckets: Vec<u64>,
    /// The `_count` sample's exemplar (Micrometer's `PrometheusDistributionSummary.lastExemplar`, value 1.0).
    exemplar: Option<Exemplar>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SummarySnapshot {
    pub count: u64,
    pub sum: f64,
    pub max: f64,
    pub buckets: Vec<u64>,
    pub exemplar: Option<Exemplar>,
}

impl Summary {
    pub fn record(&self, value: f64, bounds: &[f64]) {
        self.record_traced(value, bounds, None);
    }

    /// [`Summary::record`] while `span` is the current span: the count's exemplar sampled as well.
    pub fn record_traced(&self, value: f64, bounds: &[f64], span: Option<&SpanIds>) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.buckets.len() != bounds.len() {
            s.buckets = vec![0; bounds.len()];
        }
        s.count += 1;
        s.sum += value;
        s.exemplar = Exemplar::sample(s.exemplar.as_ref(), 1.0, span, now_ms());
        for (n, b) in s.buckets.iter_mut().zip(bounds) {
            if value <= *b {
                *n += 1;
            }
        }
        drop(s);
        self.max.record(value);
    }

    pub fn snapshot(&self, bounds: usize) -> SummarySnapshot {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut buckets = s.buckets;
        buckets.resize(bounds, 0);
        SummarySnapshot {
            count: s.count,
            sum: s.sum,
            max: self.max.poll(),
            buckets,
            exemplar: s.exemplar,
        }
    }
}

/// Vert.x's `ConnectionBase.METRICS_REPORTED_BYTES_LOW_MASK`: byte counts reach the metrics in multiples of 4096,
/// the remainder when the connection closes.
const LOW_MASK: u64 = 0xFFF;

/// One HTTP server (a port the binder tags as `server_port`) and its meters.
#[derive(Debug)]
pub struct Server {
    pub port: u16,
    pub scheme: &'static str,
    pub bytes_read: Summary,
    pub bytes_written: Summary,
    active_requests: AtomicU64,
    /// The open connections' start instants, by connection id (`LongTaskTimer` samples).
    connections: Mutex<Vec<(u64, Instant)>>,
}

impl Server {
    pub fn new(port: u16, scheme: &'static str) -> Self {
        Server {
            port,
            scheme,
            bytes_read: Summary::default(),
            bytes_written: Summary::default(),
            active_requests: AtomicU64::new(0),
            connections: Mutex::new(Vec::new()),
        }
    }

    pub fn active_requests(&self) -> u64 {
        self.active_requests.load(Ordering::Relaxed)
    }

    /// `http_server_active_connections` and the long task timer's active count, total and max duration (seconds).
    pub fn connections(&self) -> (u64, f64, f64) {
        let now = Instant::now();
        let open = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        let durations = open
            .iter()
            .map(|(_, t)| now.saturating_duration_since(*t).as_secs_f64());
        let (sum, max) = durations.fold((0.0, 0.0f64), |(s, m), d| (s + d, m.max(d)));
        (open.len() as u64, sum, max)
    }
}

/// One accepted connection: counted active until dropped, its body bytes batched as Vert.x batches them.
#[derive(Debug)]
pub struct Connection {
    server: &'static Server,
    id: u64,
    unreported_read: AtomicU64,
    unreported_written: AtomicU64,
    /// The sampled server span of the connection's last answered request: Vert.x reports a connection's bytes with
    /// the connection's context current, which still holds that request's span (the byte summaries' exemplars).
    span: Mutex<Option<SpanIds>>,
}

impl Connection {
    pub fn open(server: &'static Server) -> Connection {
        static IDS: AtomicU64 = AtomicU64::new(0);
        let id = IDS.fetch_add(1, Ordering::Relaxed);
        server
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, Instant::now()));
        Connection {
            server,
            id,
            unreported_read: AtomicU64::new(0),
            unreported_written: AtomicU64::new(0),
            span: Mutex::new(None),
        }
    }

    /// `reportBytesRead`: request body bytes (Vert.x reports the content of each request, not its head).
    pub fn read(&self, bytes: usize) {
        report(
            &self.unreported_read,
            bytes as u64,
            &self.server.bytes_read,
            self.span().as_ref(),
        );
    }

    /// `reportBytesWritten`: response body bytes.
    /// The request's server span, finished by now, becomes the connection's ([`take_finished_server_span`]).
    pub fn written(&self, bytes: usize) {
        let span = take_finished_server_span();
        *self.span.lock().unwrap_or_else(|e| e.into_inner()) = span.clone();
        report(
            &self.unreported_written,
            bytes as u64,
            &self.server.bytes_written,
            span.as_ref(),
        );
    }

    fn span(&self) -> Option<SpanIds> {
        self.span.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `http_server_active_requests` while the guard lives.
    pub fn request(&self) -> ActiveRequest {
        self.server.active_requests.fetch_add(1, Ordering::Relaxed);
        ActiveRequest {
            server: self.server,
        }
    }
}

fn report(unreported: &AtomicU64, bytes: u64, summary: &Summary, span: Option<&SpanIds>) {
    if bytes == 0 {
        return;
    }
    let total = unreported.fetch_add(bytes, Ordering::Relaxed) + bytes;
    if total & !LOW_MASK != 0 {
        let rest = total & LOW_MASK;
        unreported.store(rest, Ordering::Relaxed);
        summary.record_traced((total - rest) as f64, &[], span);
    }
}

impl Drop for Connection {
    /// `ConnectionBase.handleClosed`: the remainders are flushed, then the connection leaves the active ones.
    fn drop(&mut self) {
        let span = self.span();
        for (rest, summary) in [
            (&self.unreported_read, &self.server.bytes_read),
            (&self.unreported_written, &self.server.bytes_written),
        ] {
            let rest = rest.swap(0, Ordering::Relaxed);
            if rest > 0 {
                summary.record_traced(rest as f64, &[], span.as_ref());
            }
        }
        self.server
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.id);
    }
}

pub struct ActiveRequest {
    server: &'static Server,
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.server.active_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Quarkus's `VertxPoolMetrics` on the Vert.x worker pool (`vert.x-worker-thread`). On the oracle the pool runs the
/// management interface's blocking handlers, one task per answer of the Prometheus route or of a health check;
/// keyclaw runs the same handlers inline, so a task is one such handler run. Nothing waits in a queue: the
/// queue delay is the instant between submission and start, and the queue size and rejections stay zero.
#[derive(Debug, Default)]
pub struct WorkerPool {
    current: AtomicU64,
    completed: AtomicU64,
    pub queue_delay: Summary,
    pub usage: Summary,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WorkerPoolSnapshot {
    pub active: u64,
    pub completed: u64,
    /// `ratio`: `None` (NaN) until the pool's first task, then `active / max` as of the latest transition.
    pub ratio: Option<f64>,
    pub queue_delay: SummarySnapshot,
    pub usage: SummarySnapshot,
}

impl WorkerPool {
    /// `submitted` then `begin`: the task is in use until the returned guard drops (`end`).
    pub fn begin(&'static self) -> WorkerTask {
        let submitted = Instant::now();
        self.queue_delay
            .record(submitted.elapsed().as_secs_f64(), &[]);
        self.current.fetch_add(1, Ordering::SeqCst);
        WorkerTask {
            pool: self,
            started: Instant::now(),
        }
    }

    pub fn snapshot(&self, max: u64) -> WorkerPoolSnapshot {
        let queue_delay = self.queue_delay.snapshot(0);
        let active = self.current.load(Ordering::SeqCst);
        WorkerPoolSnapshot {
            active,
            completed: self.completed.load(Ordering::SeqCst),
            ratio: (queue_delay.count > 0).then(|| active as f64 / max.max(1) as f64),
            queue_delay,
            usage: self.usage.snapshot(0),
        }
    }
}

/// One task of the [`WorkerPool`], in use while it lives.
pub struct WorkerTask {
    pool: &'static WorkerPool,
    started: Instant,
}

impl Drop for WorkerTask {
    /// `end`: out of use, the usage timer stopped, then counted as completed.
    fn drop(&mut self) {
        self.pool.current.fetch_sub(1, Ordering::SeqCst);
        self.pool
            .usage
            .record(self.started.elapsed().as_secs_f64(), &[]);
        self.pool.completed.fetch_add(1, Ordering::SeqCst);
    }
}

/// A counter family whose series appear on their first increment (`Meter.MeterProvider<Counter>.withTags`).
#[derive(Debug, Default)]
pub struct Counters {
    series: Mutex<Vec<(Vec<(String, String)>, f64)>>,
}

impl Counters {
    /// `labels` sorted by name, as Micrometer sorts tags.
    pub fn increment(&self, mut labels: Vec<(String, String)>) {
        labels.sort_by(|a, b| a.0.cmp(&b.0));
        let mut series = self.series.lock().unwrap_or_else(|e| e.into_inner());
        match series.iter_mut().find(|(l, _)| *l == labels) {
            Some((_, n)) => *n += 1.0,
            None => series.push((labels, 1.0)),
        }
    }

    pub fn snapshot(&self) -> Vec<(Vec<(String, String)>, f64)> {
        self.series
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// `validations-counter-tags` of `credential-keycloak-password`: which tags the password counter carries.
#[derive(Debug, Clone, PartialEq)]
pub struct PasswordTags {
    pub realm: bool,
    pub algorithm: bool,
    pub hashing_strength: bool,
    pub outcome: bool,
}

impl Default for PasswordTags {
    fn default() -> Self {
        PasswordTags::parse(None)
    }
}

impl PasswordTags {
    /// `config.get(HASHES_COUNTER_TAGS, "realm,algorithm,hashing_strength,outcome").split(",")` into a set: exact
    /// names, untrimmed.
    pub fn parse(value: Option<&str>) -> PasswordTags {
        let value = value.unwrap_or("realm,algorithm,hashing_strength,outcome");
        let has = |t: &str| value.split(',').any(|v| v == t);
        PasswordTags {
            realm: has("realm"),
            algorithm: has("algorithm"),
            hashing_strength: has("hashing_strength"),
            outcome: has("outcome"),
        }
    }
}

/// The `micrometer-user-event-metrics` listener's settings (`event-metrics-user-tags`, `event-metrics-user-events`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UserEventSettings {
    pub realm: bool,
    pub idp: bool,
    pub client_id: bool,
    /// `None` counts every event type.
    pub events: Option<Vec<String>>,
}

impl UserEventSettings {
    /// The factory's `init`: tags trimmed (an unknown one fails Keycloak's start; ignored here, as the option's
    /// expected values already reject it), events trimmed, a blank list meaning all.
    pub fn parse(tags: Option<&str>, events: Option<&str>) -> UserEventSettings {
        let mut s = UserEventSettings::default();
        for t in tags.into_iter().flat_map(|t| t.split(',')) {
            match t.trim() {
                "realm" => s.realm = true,
                "idp" => s.idp = true,
                "clientId" => s.client_id = true,
                _ => {}
            }
        }
        s.events = events
            .filter(|e| !e.trim().is_empty())
            .map(|e| e.split(',').map(|x| x.trim().to_owned()).collect());
        s
    }

    /// `countEvent`'s tags for one event, or `None` when the event type is filtered out.
    pub fn labels(
        &self,
        event_type: &str,
        error: Option<&str>,
        realm_name: &str,
        identity_provider: Option<&str>,
        client_id: Option<&str>,
    ) -> Option<Vec<(String, String)>> {
        let is_error = event_type.ends_with("_ERROR");
        let base = event_type.strip_suffix("_ERROR").unwrap_or(event_type);
        let tag = base.to_lowercase();
        if self.events.as_ref().is_some_and(|e| !e.contains(&tag)) {
            return None;
        }
        let error_tag = match error {
            Some(e) => e.to_owned(),
            None if is_error => "unknown".to_owned(),
            None => String::new(),
        };
        let mut labels = vec![("event".to_owned(), tag), ("error".to_owned(), error_tag)];
        if self.realm {
            labels.push(("realm".to_owned(), realm_name.to_owned()));
        }
        if self.idp {
            labels.push((
                "idp".to_owned(),
                identity_provider.unwrap_or_default().to_owned(),
            ));
        }
        if self.client_id {
            // `client.id`, which the Prometheus naming convention writes `client_id`; `CLIENT_NOT_FOUND` is tagged
            // `unknown` to bound the cardinality.
            let value = if error == Some("client_not_found") {
                "unknown"
            } else {
                client_id.unwrap_or_default()
            };
            labels.push(("client_id".to_owned(), value.to_owned()));
        }
        Some(labels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(server: Server) -> &'static Server {
        Box::leak(Box::new(server))
    }

    #[test]
    fn bytes_reach_the_summary_in_4096_multiples_and_the_rest_on_close() {
        let server = leak(Server::new(9000, "http"));
        {
            let c = Connection::open(server);
            c.written(134539);
            assert_eq!(server.bytes_written.snapshot(0).count, 1);
            assert_eq!(server.bytes_written.snapshot(0).sum, 131072.0);
            assert_eq!(server.connections().0, 1);
        }
        let s = server.bytes_written.snapshot(0);
        assert_eq!((s.count, s.sum, s.max), (2, 134539.0, 131072.0));
        assert_eq!(server.connections().0, 0);
    }

    #[test]
    fn small_bodies_on_one_connection_add_up_before_they_are_reported() {
        let server = leak(Server::new(8080, "http"));
        let c = Connection::open(server);
        c.read(3000);
        c.read(0);
        assert_eq!(server.bytes_read.snapshot(0).count, 0);
        c.read(3000);
        assert_eq!(server.bytes_read.snapshot(0).sum, 4096.0);
        drop(c);
        let s = server.bytes_read.snapshot(0);
        assert_eq!((s.count, s.sum, s.max), (2, 6000.0, 4096.0));
    }

    #[test]
    fn active_requests_follow_their_guards() {
        let server = leak(Server::new(8080, "http"));
        let c = Connection::open(server);
        let r = c.request();
        assert_eq!(server.active_requests(), 1);
        drop(r);
        assert_eq!(server.active_requests(), 0);
    }

    #[test]
    fn the_window_max_expires() {
        let max = TimeWindowMax::default();
        let t0 = max.inner.lock().unwrap().last_rotate;
        max.record_at(5.0, t0);
        assert_eq!(max.poll_at(t0 + Duration::from_secs(79)), 5.0);
        max.record_at(1.0, t0 + Duration::from_secs(79));
        assert_eq!(max.poll_at(t0 + Duration::from_secs(121)), 1.0);
        assert_eq!(max.poll_at(t0 + Duration::from_secs(500)), 0.0);
    }

    #[test]
    fn a_worker_task_sees_itself_in_use_and_completes_on_drop() {
        let pool: &'static WorkerPool = Box::leak(Box::default());
        let idle = pool.snapshot(7);
        assert_eq!((idle.active, idle.completed, idle.ratio), (0, 0, None));
        let task = pool.begin();
        let during = pool.snapshot(7);
        assert_eq!(
            (
                during.active,
                during.completed,
                during.queue_delay.count,
                during.usage.count
            ),
            (1, 0, 1, 0)
        );
        assert_eq!(during.ratio, Some(1.0 / 7.0));
        drop(task);
        let after = pool.snapshot(7);
        assert_eq!(
            (
                after.active,
                after.completed,
                after.queue_delay.count,
                after.usage.count
            ),
            (0, 1, 1, 1)
        );
        assert_eq!(after.ratio, Some(0.0));
    }

    #[test]
    fn counters_sort_their_tags() {
        let c = Counters::default();
        c.increment(vec![
            ("realm".into(), "r".into()),
            ("outcome".into(), "valid".into()),
        ]);
        c.increment(vec![
            ("outcome".into(), "valid".into()),
            ("realm".into(), "r".into()),
        ]);
        assert_eq!(
            c.snapshot(),
            vec![(
                vec![
                    ("outcome".into(), "valid".into()),
                    ("realm".into(), "r".into())
                ],
                2.0
            )]
        );
    }

    #[test]
    fn password_tags_default_to_all_four() {
        assert_eq!(
            PasswordTags::default(),
            PasswordTags {
                realm: true,
                algorithm: true,
                hashing_strength: true,
                outcome: true
            }
        );
        assert_eq!(
            PasswordTags::parse(Some("realm")),
            PasswordTags {
                realm: true,
                algorithm: false,
                hashing_strength: false,
                outcome: false
            }
        );
    }

    #[test]
    fn user_event_labels_follow_the_listener() {
        let s = UserEventSettings::parse(Some("realm"), None);
        assert_eq!(
            s.labels(
                "LOGIN_ERROR",
                Some("invalid_user_credentials"),
                "master",
                None,
                Some("admin-cli")
            ),
            Some(vec![
                ("event".into(), "login".into()),
                ("error".into(), "invalid_user_credentials".into()),
                ("realm".into(), "master".into()),
            ])
        );
        assert_eq!(
            s.labels("LOGOUT_ERROR", None, "master", None, None)
                .unwrap()[1]
                .1,
            "unknown"
        );
        let all = UserEventSettings::parse(Some("realm,idp,clientId"), Some("logout, login"));
        assert_eq!(
            all.labels(
                "LOGIN_ERROR",
                Some("client_not_found"),
                "m",
                None,
                Some("nope")
            )
            .unwrap()[4],
            ("client_id".into(), "unknown".into())
        );
        assert_eq!(all.labels("CODE_TO_TOKEN", None, "m", None, None), None);
    }

    fn ids(trace: &str, span: &str) -> SpanIds {
        (trace.to_owned(), span.to_owned())
    }

    #[test]
    fn an_exemplar_is_kept_for_the_retention_interval_and_needs_a_span() {
        let a = ids("aa", "01");
        let b = ids("bb", "02");
        assert_eq!(Exemplar::sample(None, 1.0, None, 1_000), None);
        let first = Exemplar::sample(None, 1.0, Some(&a), 1_000).unwrap();
        assert_eq!(
            (first.trace_id.as_str(), first.span_id.as_str()),
            ("aa", "01")
        );
        // `DefaultExemplarSampler`: replaced only when strictly older than 7109 ms.
        let kept = Exemplar::sample(Some(&first), 2.0, Some(&b), 8_109).unwrap();
        assert_eq!(kept, first);
        let replaced = Exemplar::sample(Some(&first), 2.0, Some(&b), 8_110).unwrap();
        assert_eq!(
            (
                replaced.span_id.as_str(),
                replaced.value,
                replaced.timestamp_ms
            ),
            ("02", 2.0, 8_110)
        );
        // No sampled span: the slot keeps what it had.
        assert_eq!(
            Exemplar::sample(Some(&first), 2.0, None, 99_999),
            Some(first)
        );
    }

    #[test]
    fn a_connection_reports_its_bytes_with_its_last_request_span() {
        let server = leak(Server::new(8081, "http"));
        let c = Connection::open(server);
        c.read(10);
        server_span_finished(Some(ids("t1", "s1")));
        assert_eq!(finished_server_span(), Some(ids("t1", "s1")));
        c.written(20);
        // The response's bytes end the request: the next one on the thread starts without a span.
        assert_eq!(finished_server_span(), None);
        drop(c);
        for summary in [&server.bytes_read, &server.bytes_written] {
            let e = summary.snapshot(0).exemplar.expect("an exemplar");
            assert_eq!(
                (e.trace_id.as_str(), e.span_id.as_str(), e.value),
                ("t1", "s1", 1.0)
            );
        }
    }
}
