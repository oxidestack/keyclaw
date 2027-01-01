//! The management interface (port 9000): SmallRye Health's endpoints as Keycloak configures them, and Micrometer's
//! Prometheus endpoint (`crate::metrics`).

pub mod openapi;

use crate::http1::{Request, Response};
use crate::metrics;
use crate::tracing_provider::{ManagementSpan, ManagementTrace};

/// SmallRye Health's pretty-printed JSON, 4-space indented, with its empty-array spelling.
const UP_NO_CHECKS: &str = "{\n    \"status\": \"UP\",\n    \"checks\": [\n    ]\n}";
/// `KeycloakReadyHealthCheck`'s name.
const DATABASE_CHECK: &str = "Keycloak database connections async health check";
/// `KeycloakClusterReadyHealthCheck`'s name.
const CLUSTER_CHECK: &str = "Keycloak cluster health check";
const NOT_FOUND: &str = "<html><body><h1>Resource not found</h1></body></html>";
const ROOT: &str = "Keycloak Management Interface";

pub struct Health {
    pub enabled: bool,
    /// Keycloak's readiness check on the database exists only with metrics enabled: it reads the pool's metrics,
    /// and `KeycloakProcessor` removes the bean otherwise.
    pub database_check: bool,
    /// `KeycloakClusterReadyHealthCheckProducer`'s check: embedded caches clustered over the `jdbc-ping` stack, the
    /// only one `JdbcPingClusterHealthImpl` supports. A node without a channel is always healthy.
    pub cluster_check: bool,
    /// `RejectNonNormalizedPathFilter` on this interface (`KeycloakProcessor.filterAllManagementRequests`).
    pub reject_non_normalized_paths: bool,
    /// `openapi-enabled`: the OpenAPI routes on this interface.
    pub openapi: Option<openapi::OpenApi>,
}

/// The management routes as the main router carries them (`legacy-observability-interface`): the main interface's
/// server span covers the request there.
pub async fn handle(request: &Request, health: &Health) -> Response {
    let started = std::time::Instant::now();
    let (response, taken) = route(request, health, "/").await;
    finish(request, None, taken, response, started)
}

/// A request to the management interface itself below its root path `root` (`/`, or `http-management-relative-path`
/// without its trailing `/`, the request's path already stripped of it). `trace` is the request's as it arrived
/// ([`ManagementTrace::capture`] before the strip, with `tracing-enabled`): it gets the Vert.x server span the oracle
/// exports for it, the root route's `http.route` being `root`.
pub async fn serve(
    request: &Request,
    health: &Health,
    root: &'static str,
    trace: Option<ManagementTrace>,
) -> Response {
    let started = std::time::Instant::now();
    let (response, taken) = route(request, health, root).await;
    finish(request, trace, taken, response, started)
}

/// A request to the management interface outside its relative path, answered by `RelativePath::outside` with
/// `response`: the redirect of `/` is a route of its own (`http.route` `/`), every other path passes the path filter's
/// `/*` route to the router's 404 (oracle `tracing_management_openapi_relative_path`). The binder's
/// record of it is not observed and not made.
pub fn outside(request: &Request, trace: Option<ManagementTrace>, response: Response) -> Response {
    if let Some(trace) = trace {
        let root = crate::http1::normalize_path(request.path()).is_some_and(|p| p == "/");
        trace.finish(
            ManagementSpan::Route(if root { "/" } else { "/*" }),
            &response,
        );
    }
    response
}

/// Ends the request's span, if traced, and records the request.
fn finish(
    request: &Request,
    trace: Option<ManagementTrace>,
    taken: ManagementSpan,
    response: Response,
    started: std::time::Instant,
) -> Response {
    let seconds = started.elapsed().as_secs_f64();
    match trace {
        // The span ends before the binder records the request, whose timer then names it in its exemplars as on the
        // main interface (oracle: a management 404 leaves one on `uri="NOT_FOUND"`). A Vert.x route
        // leaves no template, and no management request is a CORS preflight, so `record_main` records it exactly as
        // `record_request` does, with the span.
        Some(trace) => {
            trace.finish(taken, &response);
            let request = metrics::MainRequest {
                method: &request.method,
                initial_path: request.path(),
                cors_preflight: false,
            };
            metrics::record_main(&request, None, response.status, seconds);
        }
        None => {
            if let Some(registry) = metrics::registry() {
                registry.record_request(&request.method, request.path(), response.status, seconds);
            }
        }
    }
    response
}

/// The OpenAPI routes (`openapi-enabled`) on the management interface, at its root whatever its relative path, behind
/// the interface's `RejectNonNormalizedPathFilter` (`/openapi/ui/../openapi` is `missingNormalization`); `None` passes
/// the request on to the root path and [`serve`]. The binder records each answer as it records the
/// interface's other routes: a Vert.x route, no template (oracle `management_openapi_metrics`). Its span
/// is the route's, unless `suppress-non-application-uris` drops it ([`OPENAPI_DROP_TARGETS`]).
/// `trace` is taken when the OpenAPI routes answer, and left for the routes after them otherwise.
pub fn openapi(
    request: &Request,
    health: &Health,
    trace: &mut Option<ManagementTrace>,
) -> Option<Response> {
    let started = std::time::Instant::now();
    let (response, taken) = openapi_answer(request, health, true)?;
    let trace = trace.take();
    let taken = match &trace {
        Some(trace) if trace.dropped(OPENAPI_DROP_TARGETS) => ManagementSpan::Suppressed,
        _ => taken,
    };
    Some(finish(request, trace, taken, response, started))
}

/// The OpenAPI endpoints' paths among Quarkus's non-application ones, whose spans `DropTargetsSampler` drops: the
/// document's and the UI's, not `/openapi.json`, `/openapi.yaml` nor a file below the UI (oracle
/// `tracing_management_openapi_relative_path`).
const OPENAPI_DROP_TARGETS: &[&str] = &["/openapi", "/openapi/ui"];

/// The OpenAPI routes alone, unrecorded: with `legacy-observability-interface` the main router carries them at its
/// root, outside `http-relative-path` (oracle `management_openapi_legacy_relative_path`), and the main interface
/// records the request as it records every other one.
pub fn openapi_route(request: &Request, health: &Health) -> Option<Response> {
    openapi_answer(request, health, false).map(|(response, _)| response)
}

/// The OpenAPI answer and its route: `/openapi` for the document (`/openapi/` too), `/openapi.json` and the other
/// extensions their own, `/openapi/ui` for the UI and every file below it (oracle
/// `tracing_management_openapi_relative_path`). A path filter rejection is answered before any route
/// (unobserved for these paths; as on the interface's own routes). `management`: the management
/// interface's own routes, not the main router's in legacy mode.
fn openapi_answer(
    request: &Request,
    health: &Health,
    management: bool,
) -> Option<(Response, ManagementSpan)> {
    let openapi = health.openapi.as_ref()?;
    let normalized = crate::http1::normalize_path(request.path())?;
    if !normalized.starts_with("/openapi") {
        return None;
    }
    let answer = match openapi::route(request, &normalized, openapi) {
        Some(answer) => answer,
        // On the management interface the UI's route takes every path below it and answers a file it lacks with the
        // router's 404 (oracle `tracing_management_openapi_relative_path`: `/openapi/ui/nope.js`, route
        // `/openapi/ui`); the main router passes it on to RESTEasy.
        None if management && openapi.ui && normalized.starts_with("/openapi/ui/") => {
            not_found(request)
        }
        None => return None,
    };
    // The management interface's path filter passes a target opening with `//`, whose path is then the part after
    // the authority `java.net.URI` reads there (oracle: `//openapi` and `//openapi/ui/` are answered, 200), when that
    // part is normalised; the main router's rejects it (`management_openapi_legacy`).
    let authority_form = management && request.path().starts_with("//") && {
        let path = crate::tracing_provider::uri_path(request.path());
        path.is_empty() || crate::http1::normalize_path(path).is_some_and(|n| n == path)
    };
    if health.reject_non_normalized_paths
        && !authority_form
        && let Some(rejected) = crate::http1::reject_non_normalized(request)
    {
        return Some((rejected, ManagementSpan::Unrouted));
    }
    let route = match normalized.strip_prefix("/openapi") {
        Some(".json") => "/openapi.json",
        Some(".yaml") => "/openapi.yaml",
        Some(".yml") => "/openapi.yml",
        Some("" | "/") => "/openapi",
        _ => "/openapi/ui",
    };
    Some((answer, ManagementSpan::Route(route)))
}

/// The management routes match Vert.x's normalised path and run ahead of the path filter, which therefore answers
/// only the paths no route takes (`//health` is health, `/nope//x` is `missingNormalization`).
/// Answers how the router took the request too ([`ManagementSpan`]).
async fn route(
    request: &Request,
    health: &Health,
    root: &'static str,
) -> (Response, ManagementSpan) {
    // Vert.x-web normalises the path before any route; a path it cannot normalise (a malformed escape) fails the
    // context with 400, which the router's default error handler answers.
    let Some(normalized) = crate::http1::normalize_path(request.path()) else {
        const BAD_REQUEST: &str = "Bad Request";
        let response = if request.method == "HEAD" {
            Response::new(400)
        } else {
            Response::new(400)
                .header("content-length", BAD_REQUEST.len().to_string())
                .body(BAD_REQUEST)
        };
        return (response, ManagementSpan::Malformed);
    };
    let raw_path = normalized.as_str();
    if let Some(registry) = metrics::registry()
        && (raw_path == "/metrics" || raw_path.starts_with("/metrics/"))
    {
        return (
            metrics_answer(request, registry),
            ManagementSpan::Suppressed,
        );
    }
    if raw_path == "/" {
        // The oracle answers HEAD without a content-length (`tracing_management_requests_health`).
        let response = if request.method == "HEAD" {
            Response::new(200)
        } else {
            Response::new(200)
                .header("content-length", ROOT.len().to_string())
                .body(ROOT)
        };
        return (response, ManagementSpan::Route(root));
    }
    let path = raw_path;
    let path = path
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(path);
    let health_enabled = health.enabled;
    // `/health` and `/health/ready` run the readiness group (the database check when it exists); liveness and startup
    // have no checks.
    let readiness = match path {
        "/health" | "/health/ready" if health_enabled => Some(true),
        "/health/live" | "/health/started" if health_enabled => Some(false),
        _ => None,
    };
    if readiness.is_none()
        && health.reject_non_normalized_paths
        && let Some(rejected) = crate::http1::reject_non_normalized(request)
    {
        return (rejected, ManagementSpan::Unrouted);
    }
    let response = match readiness {
        Some(true) if health.database_check || health.cluster_check => {
            let database = if health.database_check {
                // SmallRye Health runs a group with a blocking check (the database check of `/health` and
                // `/health/ready`) on the Vert.x worker pool; the liveness and startup groups have none.
                let _task = metrics::worker_task();
                // Boxed: the check's future (a connection attempt among its states) would otherwise sit inside every
                // router future, the main interface's included, and overflow the worker's stack.
                Some(Box::pin(database::check()).await)
            } else {
                None
            };
            // The oracle lists the database check first (`health_ready_cache_ispn`).
            let mut checks = Vec::new();
            if let Some(failing) = database {
                checks.push((DATABASE_CHECK, failing));
            }
            if health.cluster_check {
                checks.push((CLUSTER_CHECK, cluster_failing()));
            }
            let up = checks.iter().all(|(_, failing)| failing.is_none());
            health_answer(request, if up { 200 } else { 503 }, &checks_body(&checks))
        }
        Some(_) => health_answer(request, 200, UP_NO_CHECKS),
        // Without the path filter the oracle answers every path no route takes with Quarkus's error page.
        None if !health.reject_non_normalized_paths => error_page(request),
        None => not_found(request),
    };
    let taken = match readiness {
        Some(_) => ManagementSpan::Suppressed,
        // Without the path filter no route takes the path, and the router fails the request.
        None if !health.reject_non_normalized_paths => ManagementSpan::Unrouted,
        // The path filter's `/*` route passes it on, and the router answers 404.
        None => ManagementSpan::Route("/*"),
    };
    (response, taken)
}

/// `KeycloakClusterReadyHealthCheck`: the `Failing since` datum while this node is on the losing side of a partition.
/// Without a channel (the default) the node is alone and healthy.
fn cluster_failing() -> Option<String> {
    static FAILING_SINCE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let healthy = crate::caches::channel::healthy()?;
    let mut since = FAILING_SINCE.lock().unwrap_or_else(|e| e.into_inner());
    if healthy {
        *since = None;
        return None;
    }
    Some(since.get_or_insert_with(crate::logging::timestamp).clone())
}

/// The router's 404 page; the oracle's HEAD answers to unknown paths carry no headers.
fn not_found(request: &Request) -> Response {
    if request.method == "HEAD" {
        return Response::new(404);
    }
    Response::new(404)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", NOT_FOUND.len().to_string())
        .body(NOT_FOUND)
}

/// `QuarkusErrorHandler`'s JSON answer: an error id of a per-process random base and a counter starting at 1.
fn error_page(request: &Request) -> Response {
    static BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = BASE.get_or_init(crate::crypto::uuid_v4);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let response = Response::new(500).header("content-type", "application/json; charset=utf-8");
    if request.method == "HEAD" {
        return response;
    }
    let body = format!(r#"{{"details":"Error id {base}-{count}","stack":""}}"#);
    response
        .header("content-length", body.len().to_string())
        .body(body)
}

/// SmallRye Health's pretty-printed group answer: each check UP, or DOWN with its `Failing since` datum
/// (`KeycloakReadyHealthCheck`, `KeycloakClusterReadyHealthCheck`); the group is DOWN when any check is.
fn checks_body(checks: &[(&str, Option<String>)]) -> String {
    let up = checks.iter().all(|(_, failing)| failing.is_none());
    let entries: Vec<String> = checks
        .iter()
        .map(|(name, failing)| match failing {
            None => format!(
                "        {{\n            \"name\": \"{name}\",\n            \"status\": \"UP\"\n        }}"
            ),
            Some(since) => format!(
                "        {{\n            \"name\": \"{name}\",\n            \"status\": \"DOWN\",\n            \"data\": {{\n                \"Failing since\": \"{since}\"\n            }}\n        }}"
            ),
        })
        .collect();
    format!(
        "{{\n    \"status\": \"{}\",\n    \"checks\": [\n{}\n    ]\n}}",
        if up { "UP" } else { "DOWN" },
        entries.join(",\n")
    )
}

/// The status line follows the group's overall status: 200 UP, 503 DOWN.
fn health_answer(request: &Request, status: u16, body: &str) -> Response {
    let response = Response::new(status)
        .header("content-type", "application/json; charset=UTF-8")
        .header("cache-control", "no-store");
    if request.method == "HEAD" {
        // The oracle answers HEAD without a content-length.
        return response;
    }
    response
        .header("content-length", body.len().to_string())
        .body(body)
}

/// Quarkus's Prometheus route: `produces` text/plain or OpenMetrics, with a fallback route answering 406.
fn metrics_answer(request: &Request, registry: &metrics::Registry) -> Response {
    let accept = request.header("accept");
    let head = request.method == "HEAD";
    let Some(format) = metrics::negotiate(accept) else {
        let response = Response::new(406).reason(format!(
            "Micrometer prometheus endpoint does not support {}",
            accept.unwrap_or("")
        ));
        // The oracle's HEAD answers carry no content-length.
        return if head {
            response
        } else {
            response.header("content-length", "0")
        };
    };
    // Past the `produces` match the route's blocking handler runs on the Vert.x worker pool, whatever the method; a
    // scrape sees its own task in use.
    let _task = metrics::worker_task();
    let response = Response::new(200).header("Content-Type", format.content_type());
    if head {
        return response;
    }
    let body = registry.scrape(format);
    response
        .header("content-length", body.len().to_string())
        .body(body)
}

/// `KeycloakReadyHealthCheck` over the store's PostgreSQL connection (a pool connection), whose holder
/// stands for Agroal's `activeCount`: with that connection in use and no connection ever found invalid, the check answers UP without touching the database; otherwise it
/// validates a connection as Quarkus's `DataSourceHealthCheck` does (`AgroalDataSource.isHealthy(false)`), waiting at
/// most Agroal's acquisition timeout for one, and the validation itself without a timeout. A connection the server
/// closed is replaced by a new one. The dev stores' database is in process and always UP.
///
/// The check's own validation is not a connection in use (Agroal's `activeCount` stays 0 while it hangs on a paused
/// database). With cache `ispn` every probe also starts the cluster check, whose `JGROUPS_PING` query takes a pool
/// connection (`JdbcPingClusterHealthImpl.java:84-91`, `KEYCLOAK_JDBC_PING2.java:268`), so there a validation in
/// progress stands for that query and counts as in use; with `local` there is no cluster check.
pub mod database {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Quarkus's default `quarkus.datasource.jdbc.acquisition-timeout`; Keycloak does not set it.
    const ACQUISITION_TIMEOUT: Duration = Duration::from_secs(5);

    /// Agroal's `invalidCount` is a running total: once a connection failed validation, the check never takes the
    /// in-use shortcut again.
    static INVALID: AtomicBool = AtomicBool::new(false);
    /// `failingSince`, already formatted: set by the first DOWN, kept by the next ones, cleared by an UP.
    static FAILING_SINCE: Mutex<Option<String>> = Mutex::new(None);
    /// Set while the check's own validation holds the store's connection, as opposed to the store's work.
    static VALIDATING: AtomicBool = AtomicBool::new(false);

    /// Clears [`VALIDATING`] when the validation lets the connection go, however it ends.
    struct Validating;

    impl Drop for Validating {
        fn drop(&mut self) {
            VALIDATING.store(false, Ordering::SeqCst);
        }
    }

    /// The embedded caches are clustered (`cache=ispn`, the production default), so readiness runs the cluster check.
    fn clustered() -> bool {
        crate::providers::server_options::get()
            .value("cache")
            .is_none_or(|v| v != "local")
    }

    /// `None` when the database is UP, else the `Failing since` datum (`yyyy-MM-dd HH:mm:ss,SSS`, the image's zone).
    pub async fn check() -> Option<String> {
        let up = healthy().await;
        let mut since = FAILING_SINCE.lock().unwrap_or_else(|e| e.into_inner());
        if up {
            *since = None;
            None
        } else {
            Some(since.get_or_insert_with(crate::logging::timestamp).clone())
        }
    }

    async fn healthy() -> bool {
        // SQL Server: a connection from its pool that answers a query, within the acquisition timeout.
        if let Some(up) = crate::storage::mssql::pool::healthy().await {
            return up;
        }
        // MySQL/MariaDB: the same, over its pool.
        if let Some(up) = crate::storage::mysql::pool::healthy().await {
            return up;
        }
        // Oracle: the same, over its pool.
        if let Some(up) = crate::storage::oracle::pool::healthy().await {
            return up;
        }
        let Some(crate::store::Postgres { client, .. }) =
            crate::store::installed().and_then(|b| b.postgres())
        else {
            return true;
        };
        if client.in_use() {
            let invalid = INVALID.load(Ordering::SeqCst);
            let validating = VALIDATING.load(Ordering::SeqCst);
            // `activeCount() >= 1 && invalidCount() == 0`: a connection is in use (the store's work, or with `ispn` the
            // cluster check's query), so the pool is alive.
            if !invalid && (!validating || clustered()) {
                return true;
            }
            // With `local`, while no connection was ever found invalid, the pool still has the idle connections it
            // opened: this probe validates another one, which a paused database holds as long as the one in progress.
            // keyclaw validates through the store's connection, so it waits for that validation, without the
            // acquisition timeout.
            let deadline = (invalid || !validating).then(|| Instant::now() + ACQUISITION_TIMEOUT);
            return validate(client, deadline).await;
        }
        validate(client, Some(Instant::now() + ACQUISITION_TIMEOUT)).await
    }

    /// Validates a connection the store's lock takes from the pool, waiting for it until `deadline` (`None`: as long
    /// as it takes). The pool drops an idle connection the server closed and opens a new one in its place; that
    /// counts as one found invalid, as Agroal's validation of the dead one does.
    async fn validate(client: &crate::store::StoreClient, deadline: Option<Instant>) -> bool {
        let closed_before = crate::storage::postgres::pool::closed_found();
        let guard = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline.into(), client.lock())
                .await
                .ok(),
            None => Some(client.lock().await),
        };
        if crate::storage::postgres::pool::closed_found() > closed_before {
            INVALID.store(true, Ordering::SeqCst);
        }
        let Some(guard) = guard else {
            return false;
        };
        VALIDATING.store(true, Ordering::SeqCst);
        let _validating = Validating;
        let Ok(connection) = guard.client() else {
            return false;
        };
        // pgjdbc's `isValid(0)`: an empty query, no timeout.
        if connection.simple_query("").await.is_ok() {
            return true;
        }
        INVALID.store(true, Ordering::SeqCst);
        false
    }
}

#[cfg(test)]
mod tests {
    /// The oracle's `/health/ready` with PostgreSQL stopped (2026-10-16), its cluster check (M7) taken out.
    /// The oracle's `/health/ready` with metrics (`management_health_metrics.golden.json`).
    #[test]
    fn the_up_answer_is_smallrye_healths() {
        assert_eq!(
            super::checks_body(&[(super::DATABASE_CHECK, None)]),
            "{\n    \"status\": \"UP\",\n    \"checks\": [\n        {\n            \"name\": \"Keycloak database connections async health check\",\n            \"status\": \"UP\"\n        }\n    ]\n}"
        );
    }

    #[test]
    fn the_down_answer_is_smallrye_healths() {
        assert_eq!(
            super::checks_body(&[(
                super::DATABASE_CHECK,
                Some("2026-10-16 04:53:47,275".into())
            )]),
            "{\n    \"status\": \"DOWN\",\n    \"checks\": [\n        {\n            \"name\": \"Keycloak database connections async health check\",\n            \"status\": \"DOWN\",\n            \"data\": {\n                \"Failing since\": \"2026-10-16 04:53:47,275\"\n            }\n        }\n    ]\n}"
        );
    }
}
