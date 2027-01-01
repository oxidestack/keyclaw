//! The listeners and the startup and shutdown lines.

use std::time::Instant;
use tokio::net::TcpListener;

use crate::config::Config;
use crate::{http1, logging, main_plane, management, welcome};

pub struct Settings {
    pub http_host: String,
    pub http_port: u16,
    /// The plain HTTP listener: `http-enabled`, forced in the dev profile.
    pub http_enabled: bool,
    pub https_port: u16,
    /// The HTTPS listener's key material; `None` serves no HTTPS.
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    /// The management interface's key material when its scheme is `inherited` and HTTPS is configured.
    pub management_tls: Option<tokio_rustls::TlsAcceptor>,
    pub management: Option<(String, u16)>,
    pub health: bool,
    /// `http-management-health-enabled` (`quarkus.smallrye-health.management.enabled`): `false` puts SmallRye
    /// Health's routes on the main router, at the non-application root path `/${quarkus.http.root-path}`.
    pub management_health: bool,
    /// The readiness group's `Keycloak cluster health check` (`KeycloakClusterReadyHealthCheckProducer`).
    pub cluster_check: bool,
    pub metrics: bool,
    pub metrics_options: crate::metrics::Options,
    pub profile: String,
    pub db: String,
    /// `http-accept-non-normalized-paths`: without it both interfaces install `RejectNonNormalizedPathFilter`.
    pub accept_non_normalized_paths: bool,
    /// `http-relative-path` (`quarkus.http.root-path`); `None` when it is `/`.
    pub relative_path: Option<RelativePath>,
    /// `http-management-relative-path`, mapped from `http-relative-path` when unset (`quarkus.management.root-path`).
    pub management_relative_path: Option<RelativePath>,
    /// `proxy-protocol-enabled` (`quarkus.http.proxy.use-proxy-protocol`): the main interface's listeners only.
    pub proxy_protocol: bool,
    /// `legacy-observability-interface`: health and metrics on the main interface, no management interface.
    pub legacy_observability: bool,
    /// `openapi-enabled` (and `openapi-ui-enabled`): SmallRye OpenAPI's document, and Swagger UI, on the management
    /// interface, which they open on their own (`ManagementInterfaceBuildTimeConfig`).
    pub openapi: Option<management::openapi::OpenApi>,
    /// The `client-admin-api:v2` feature: its representations' Bean Validation brings Quarkus'
    /// `hibernate-validator` extension (`Installed features`, oracle).
    pub client_admin_api_v2: bool,
    /// `-Dkc.launch.mode=test` (`Environment.isTestLaunchMode`): `KeycloakMain.run` exits once started instead of
    /// waiting for a signal, as upstream's distribution harness expects of every short-lived launch.
    pub test_launch_mode: bool,
    /// The JVM's IP stack settings, `-Djava.net.preferIPv4Stack` / `-Djava.net.preferIPv6Addresses`.
    pub ip_stack: IpStack,
}

/// What `java.net.preferIPv4Stack` and `java.net.preferIPv6Addresses` (`Boolean.parseBoolean` of the `-D` system
/// properties) change about the listeners.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct IpStack {
    /// `preferIPv4Stack=true`: every socket is `AF_INET`, so nothing listens on IPv6.
    pub prefer_ipv4_stack: bool,
    /// `preferIPv6Addresses=true`: a host name resolves to its IPv6 address ahead of its IPv4 one.
    pub prefer_ipv6_addresses: bool,
}

impl IpStack {
    fn from_config(config: &Config) -> Self {
        let flag = |name: &str| {
            config
                .system_properties
                .get(name)
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        };
        IpStack {
            prefer_ipv4_stack: flag("java.net.preferIPv4Stack"),
            prefer_ipv6_addresses: flag("java.net.preferIPv6Addresses"),
        }
    }
}

/// A listener's root path other than `/`: Vert.x serves the routes only below it, answers its 404 page everywhere
/// else, and `KeycloakProcessor.configureRedirectForRootPath` / `configureManagementInterface` redirect `/` to it.
#[derive(Clone, Debug, PartialEq)]
pub struct RelativePath {
    /// The option's value as given, the redirect's target (`routingContext.redirect(relativePath)`).
    pub value: String,
    /// The root path without trailing `/`, as matched against Vert.x's normalised request path.
    pub prefix: String,
}

impl RelativePath {
    pub fn parse(value: Option<String>) -> Option<RelativePath> {
        let value = value.filter(|v| !v.trim().is_empty())?;
        let prefix = format!("/{}", value.trim_matches('/'));
        (prefix != "/").then_some(RelativePath { value, prefix })
    }

    /// Whether Vert.x's normalised `path` is the root path or below it.
    fn covers(&self, path: &str) -> bool {
        path.strip_prefix(self.prefix.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// The answer for a request outside the root path: `/` redirects to it (`RoutingContext.redirect`, any method),
    /// everything else is the router's 404 page. `None` for a request inside it, or a path Vert.x cannot normalise
    /// (left to the routes' own 400).
    fn outside(&self, request: &http1::Request) -> Option<http1::Response> {
        let normalized = http1::normalize_path(request.path())?;
        if self.covers(&normalized) {
            return None;
        }
        if normalized == "/" {
            let body = format!("Redirecting to {}.", self.value);
            let r = http1::Response::new(302)
                .header("location", self.value.clone())
                .header("content-type", "text/plain; charset=utf-8");
            return Some(if request.method == "HEAD" {
                r
            } else {
                r.header("content-length", body.len().to_string())
                    .body(body)
            });
        }
        // Vert.x's router 404: a HEAD answer carries neither the type nor the length.
        const NOT_FOUND: &str = "<html><body><h1>Resource not found</h1></body></html>";
        Some(if request.method == "HEAD" {
            http1::Response::new(404)
        } else {
            http1::Response::new(404)
                .header("content-type", "text/html; charset=utf-8")
                .header("content-length", NOT_FOUND.len().to_string())
                .body(NOT_FOUND)
        })
    }

    /// Takes the root path off the request target, so the routes see the paths they serve at `/`: `/kc/realms/x`
    /// becomes `/realms/x`, `/kc` and `/kc?q` become the empty path. A raw path that only its normalised form puts
    /// below the root path (`/./kc/x`) is rewritten to that form first.
    fn strip(&self, request: &mut http1::Request) {
        if !self.covers(request.path()) {
            let Some(normalized) = http1::normalize_path(request.path()) else {
                return;
            };
            let query = request
                .target
                .find('?')
                .map(|i| request.target[i..].to_owned())
                .unwrap_or_default();
            request.target = normalized + &query;
        }
        if self.covers(request.path()) {
            request.target.drain(..self.prefix.len());
        }
    }
}

impl Settings {
    /// The server's settings, logging set up, and Quarkus's main-router `AccessLogHandler` created: its failure (an
    /// exclude pattern `Pattern.compile` refuses, a pattern left inside braces) is the `Err`, the exception's message,
    /// which the start reports as `ExecutionExceptionHandler` does.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        // The providers' metric settings (password validation counter tags, user event metrics listener).
        crate::metrics::configure(config);
        crate::realm::client_policies::register_security_profile(
            config
                .value("spi-security-profile--default--name")
                .as_deref(),
        );
        let health = config.flag("health-enabled");
        let metrics = config.flag("metrics-enabled");
        let management_health = config
            .value("http-management-health-enabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
        let legacy = config.flag("legacy-observability-interface");
        let openapi = config
            .flag("openapi-enabled")
            .then(|| management::openapi::OpenApi {
                ui: config.flag("openapi-ui-enabled"),
                paths: RelativePath::parse(config.value("http-relative-path")).is_none(),
            });
        let management_on =
            ((health && management_health) || metrics || openapi.is_some()) && !legacy;
        let port = |key: &str, default: u16| {
            config
                .value(key)
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(default)
        };
        Settings {
            http_host: config
                .value("http-host")
                .unwrap_or_else(|| "0.0.0.0".into()),
            http_port: port("http-port", 8080),
            http_enabled: config.profile == "dev" || config.flag("http-enabled"),
            https_port: port("https-port", 8443),
            tls: None,
            management_tls: None,
            management: management_on.then(|| {
                (
                    config
                        .value("http-management-host")
                        .unwrap_or_else(|| "0.0.0.0".into()),
                    port("http-management-port", 9000),
                )
            }),
            health,
            management_health,
            // `KeycloakProcessor.disableHealthCheckBean` keeps the cluster check with embedded caches only; the
            // producer adds it when `JdbcPingClusterHealthImpl` found `KEYCLOAK_JDBC_PING2` in the transport's stack,
            // which `cache=local` lacks and only the `jdbc-ping` stack has.
            cluster_check: health
                && config.value("cache").is_none_or(|v| v != "local")
                && !crate::config::remote_infinispan(config)
                && config
                    .mapped_value("cache-stack")
                    .filter(|s| !s.is_empty())
                    .is_none_or(|s| s == "jdbc-ping"),
            metrics,
            metrics_options: crate::metrics::Options {
                http_histograms: config.flag("http-metrics-histograms-enabled"),
                http_slos: crate::metrics::Options::parse_slos(
                    config.value("http-metrics-slos").as_deref(),
                ),
                cache_histograms: config.flag("cache-metrics-histograms-enabled"),
            },
            profile: config.profile.clone(),
            db: config.value("db").unwrap_or_else(|| "dev-file".into()),
            accept_non_normalized_paths: config.flag("http-accept-non-normalized-paths"),
            relative_path: RelativePath::parse(config.value("http-relative-path")),
            // `mapFrom(HTTP_RELATIVE_PATH)`: the management option's own default `/` applies only without either.
            management_relative_path: RelativePath::parse(
                config
                    .get("http-management-relative-path")
                    .ok()
                    .flatten()
                    .filter(|r| r.source != crate::config::Source::Default)
                    .map(|r| r.value)
                    .or_else(|| config.value("http-relative-path")),
            ),
            proxy_protocol: config.flag("proxy-protocol-enabled"),
            legacy_observability: legacy,
            openapi,
            client_admin_api_v2: crate::realm::features::configure(config)
                .is_ok_and(|p| p.enabled_version("client-admin-api") == Some(2)),
            test_launch_mode: config
                .system_properties
                .get("kc.launch.mode")
                .is_some_and(|m| m == "test"),
            ip_stack: IpStack::from_config(config),
        }
        .with_logging(config)
    }

    fn with_logging(self, config: &Config) -> Result<Self, String> {
        logging::init(config);
        if self.profile != "nonserver" {
            Self::create_access_log()?;
        }
        Ok(self)
    }

    /// Quarkus creates the main router's `AccessLogHandler` while the runtime starts, before Keycloak's bootstrap
    /// (oracle: no `KC-SERVICES` record precedes its failure): the pattern's unknown tokens are logged, and an exclude
    /// pattern `Pattern.compile` refuses or a pattern left inside braces fails the start with the exception's message
    fn create_access_log() -> Result<(), String> {
        logging::access_log::start_up()
    }

    /// Quarkus's `Installed features` list for this configuration.
    pub fn installed_features(&self) -> String {
        let jdbc = match self.db.as_str() {
            "dev-file" | "dev-mem" => "jdbc-h2",
            "postgres" => "jdbc-postgresql",
            "mariadb" => "jdbc-mariadb",
            "mysql" | "tidb" => "jdbc-mysql",
            "mssql" => "jdbc-mssql",
            "oracle" => "jdbc-oracle",
            _ => "jdbc-h2",
        };
        let mut features = vec![
            "agroal",
            "cdi",
            "hibernate-orm",
            jdbc,
            "keycloak",
            "narayana-jta",
            "opentelemetry",
            "reactive-routes",
            "rest",
            "rest-jackson",
            "smallrye-context-propagation",
            "vertx",
        ];
        if self.metrics {
            features.push("micrometer");
        }
        if self.health {
            features.push("smallrye-health");
        }
        if self.client_admin_api_v2 {
            features.push("hibernate-validator");
        }
        if let Some(openapi) = self.openapi {
            features.push("smallrye-openapi");
            if openapi.ui {
                features.push("swagger-ui");
            }
        }
        features.sort();
        format!("[{}]", features.join(", "))
    }
}

/// Binds a listener on a host name as Vert.x on the JVM does: the name resolves to one address, the JVM's first (IPv4
/// ahead of IPv6 unless `java.net.preferIPv6Addresses=true`; IPv4 only under `java.net.preferIPv4Stack=true`), and
/// the socket listens on that address only. `--http-management-host=localhost` therefore listens on 127.0.0.1 where
/// `/etc/hosts` lists `::1` first (`ManagementDistTest#testManagementDifferentHost` connects to `localhost:9000` from
/// the JVM, which tries 127.0.0.1).
///
/// Without `preferIPv4Stack` the JVM's server sockets are `AF_INET6` with `IPV6_V6ONLY` off (OpenJDK `Net.socket0`),
/// and an IPv4 wildcard address binds as the IPv6 wildcard (`NET_InetAddressToSockaddr`): the default host `0.0.0.0`
/// listens dual-stack, so `http://[::1]:8080` answers (oracle; `IpStackDistTest`). Any other IPv4
/// address binds its v4-mapped form, which takes IPv4 only, the same as an `AF_INET` socket on it. Where the host
/// has no IPv6 the JVM falls back to the IPv4 stack, and so does this.
async fn bind(host: &str, port: u16, stack: IpStack) -> std::io::Result<TcpListener> {
    let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await?
        .filter(|a| a.is_ipv4() || !stack.prefer_ipv4_stack)
        .collect();
    let preferred = addresses
        .iter()
        .find(|a| a.is_ipv6() == stack.prefer_ipv6_addresses)
        .or_else(|| addresses.first())
        .copied()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("no address for {host}"),
            )
        })?;
    let dual_stack = match preferred.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() && !stack.prefer_ipv4_stack => Some(
            std::net::SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), preferred.port()),
        ),
        std::net::IpAddr::V6(_) => Some(preferred),
        std::net::IpAddr::V4(_) => None,
    };
    if let Some(address) = dual_stack {
        match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) {
            Ok(socket) => match listen_v6(socket, address) {
                // No IPv6 address to bind the wildcard to: the JVM's IPv4 stack.
                Err(e)
                    if preferred.is_ipv4() && e.kind() == std::io::ErrorKind::AddrNotAvailable => {}
                listener => return listener,
            },
            // No `AF_INET6` sockets on this host: the JVM's IPv4 stack.
            Err(_) if preferred.is_ipv4() => {}
            Err(e) => return Err(e),
        }
    }
    TcpListener::bind(preferred).await
}

/// An `AF_INET6` listener with `IPV6_V6ONLY` off, as the JVM opens one, with the options `TcpListener::bind` sets.
fn listen_v6(
    socket: socket2::Socket,
    address: std::net::SocketAddr,
) -> std::io::Result<TcpListener> {
    socket.set_only_v6(false)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// Test seam: `KEYCLOAK_RS_BIND_PORTS=8080:54321,9000:54322` binds a configured port on another one while every
/// printed line keeps the configured port, so process scenarios compare output exactly without fixed ports.
fn bind_port(configured: u16) -> u16 {
    std::env::var("KEYCLOAK_RS_BIND_PORTS")
        .ok()
        .and_then(|spec| {
            spec.split(',').find_map(|pair| {
                let (from, to) = pair.split_once(':')?;
                (from.trim().parse::<u16>().ok()? == configured).then(|| to.trim().parse().ok())?
            })
        })
        .unwrap_or(configured)
}

/// Test seam: `KEYCLOAK_RS_PORTS_FILE=<path>` writes the ports the listeners actually bound, by role
/// (`http=54321,https=54322,management=54323`), to `path` before the started line. With `KEYCLOAK_RS_BIND_PORTS`
/// mapping to port 0 the harnesses learn their ports without a window in which another process can take them.
/// Written to a temporary sibling and renamed, so a reader never sees a partial file.
fn report_bound_ports(bound: &[(&str, u16)]) -> std::io::Result<()> {
    let Some(path) = std::env::var_os("KEYCLOAK_RS_PORTS_FILE") else {
        return Ok(());
    };
    let path = std::path::PathBuf::from(path);
    let text = bound
        .iter()
        .map(|(role, port)| format!("{role}={port}"))
        .collect::<Vec<_>>()
        .join(",");
    let partial = path.with_extension("partial");
    std::fs::write(&partial, text)?;
    std::fs::rename(partial, path)
}

/// Serves until SIGTERM or SIGINT, then prints the stopped line; returns the launcher's exit status (143). In the test
/// launch mode it stops right after the startup lines and returns 0.
pub async fn run(settings: Settings, began: Instant) -> std::io::Result<i32> {
    crate::oidc::verify::startup_time();
    // `DeviceRepresentationProviderFactoryImpl`'s static parser: built during startup, alongside the metrics registry.
    let device_parser = tokio::task::spawn_blocking(crate::oidc::cookies::device::warm);
    // The registry exists before the first listener, so every server's connection meters are registered with it.
    if settings.metrics {
        crate::metrics::init(settings.metrics_options.clone());
    }
    // Quarkus opens the HTTP socket last and logs the started line right after it, so nothing is served before the
    // startup records are logged (oracle: the syslog handler sends them before the first answer). The
    // listeners therefore open only once the startup work is done.
    let _ = device_parser.await;
    let mut urls = Vec::new();
    let mut bound = Vec::new();
    let accept_paths = settings.accept_non_normalized_paths;
    let root: Option<&'static RelativePath> = settings
        .relative_path
        .clone()
        .map(|r| &*Box::leak(Box::new(r)));
    let management_root: Option<&'static RelativePath> = settings
        .management_relative_path
        .clone()
        .map(|r| &*Box::leak(Box::new(r)));
    // With `legacy-observability-interface` the management routes sit on the main router instead; with
    // `http-management-health-enabled=false` the health routes alone do.
    let health_on_main = settings.health && !settings.management_health;
    let legacy: Option<&'static MainObservability> =
        (settings.legacy_observability || health_on_main).then(|| {
            &*Box::leak(Box::new(MainObservability {
                health: management::Health {
                    enabled: settings.health,
                    database_check: settings.metrics,
                    cluster_check: settings.cluster_check,
                    reject_non_normalized_paths: !accept_paths,
                    // `legacy-observability-interface`: the OpenAPI routes too.
                    openapi: settings.openapi.filter(|_| settings.legacy_observability),
                },
                metrics: settings.legacy_observability,
            }))
        });
    // Every answer on the main interface is timed and recorded as the Vert.x binder does: from the request's start
    // to the end of its answer, tagged with the template the resources left. The access log sees the request as the
    // router receives it (its full path) and logs every answer given below `http-relative-path`, the resources' and
    // the filters' alike; the root router's answers outside it are not logged (oracle).
    let main = move |r: http1::Request| async move {
        let access_log = crate::logging::access_log::start(&r);
        let started = Instant::now();
        let initial_path = r.path().to_owned();
        let method = r.method.clone();
        let cors_preflight = crate::metrics::MainRequest::is_cors_preflight(&r);
        // `tracing-enabled`: the request's server span and resource-method spans.
        // The handlers report their context and events to it.
        let trace = crate::tracing_provider::RequestTrace::capture(&r);
        // Without tracing the router runs as it is, so the request's stack depth stays what it was.
        let (routed, trace) = match trace {
            None => (route_main(r, root, accept_paths, legacy).await, None),
            Some(trace) => {
                let (routed, trace) = crate::tracing_provider::traced(
                    trace,
                    route_main(r, root, accept_paths, legacy),
                )
                .await;
                (routed, Some(trace))
            }
        };
        if let Some(trace) = trace {
            trace.finish(&routed.response);
        }
        if !routed.recorded {
            crate::metrics::record_main(
                &crate::metrics::MainRequest {
                    method: &method,
                    initial_path: &initial_path,
                    cors_preflight,
                },
                routed.template.as_deref(),
                routed.response.status,
                started.elapsed().as_secs_f64(),
            );
        }
        if let Some(pending) = access_log.filter(|_| !routed.outside_root) {
            pending.log(&routed.response);
        }
        routed.response
    };
    if settings.http_enabled {
        let http = bind(
            &settings.http_host,
            bind_port(settings.http_port),
            settings.ip_stack,
        )
        .await?;
        let own = http.local_addr()?.port();
        http1::note_own_port(own);
        bound.push(("http", own));
        crate::metrics::register_server(settings.http_port, "http");
        tokio::spawn(accept(
            http,
            None,
            settings.proxy_protocol,
            settings.http_port,
            http1::MAIN,
            main,
        ));
        urls.push(format!(
            "http://{}:{}",
            settings.http_host, settings.http_port
        ));
    }
    if let Some(tls) = &settings.tls {
        let https = bind(
            &settings.http_host,
            bind_port(settings.https_port),
            settings.ip_stack,
        )
        .await?;
        let own = https.local_addr()?.port();
        http1::note_own_port(own);
        bound.push(("https", own));
        crate::metrics::register_server(settings.https_port, "https");
        tokio::spawn(accept(
            https,
            Some(tls.clone()),
            settings.proxy_protocol,
            settings.https_port,
            http1::MAIN,
            main,
        ));
        urls.push(format!(
            "https://{}:{}",
            settings.http_host, settings.https_port
        ));
    }
    // Vert.x's `Listening on: http://... and https://...`.
    let mut listening = format!("Listening on: {}", urls.join(" and "));
    if let Some((host, port)) = &settings.management {
        let mgmt = bind(host, bind_port(*port), settings.ip_stack).await?;
        let own = mgmt.local_addr()?.port();
        http1::note_own_port(own);
        bound.push(("management", own));
        let checks: &'static management::Health = Box::leak(Box::new(management::Health {
            enabled: settings.health && settings.management_health,
            database_check: settings.metrics,
            cluster_check: settings.cluster_check,
            reject_non_normalized_paths: !accept_paths,
            openapi: settings.openapi,
        }));
        let scheme = if settings.management_tls.is_some() {
            "https"
        } else {
            "http"
        };
        crate::metrics::register_server(*port, scheme);
        tokio::spawn(accept(
            mgmt,
            settings.management_tls.clone(),
            false,
            *port,
            http1::MANAGEMENT,
            move |mut r: http1::Request| async move {
                // `*` matches no route; an absolute-form target is routed by its path (oracle `request_target_forms`).
                if let http1::TargetForm::Unroutable(answer) = http1::request_target_form(&mut r) {
                    return answer;
                }
                // The span is the request's as it arrived, before the relative path is stripped.
                let mut trace = crate::tracing_provider::ManagementTrace::capture(&r, scheme);
                if let Some(answer) = management::openapi(&r, checks, &mut trace) {
                    return answer;
                }
                if let Some(root) = management_root {
                    if let Some(answer) = root.outside(&r) {
                        return management::outside(&r, trace, answer);
                    }
                    root.strip(&mut r);
                    if r.path().is_empty() {
                        r.target.insert(0, '/');
                    }
                }
                let root = management_root.map_or("/", |root| root.prefix.as_str());
                management::serve(&r, checks, root, trace).await
            },
        ));
        listening.push_str(&format!(
            ". Management interface listening on {scheme}://{host}:{port}."
        ));
    }
    // The handlers exist before the started line, as the JVM's shutdown hook does: a SIGTERM sent on seeing that line
    // (the process harness does) must not meet the default disposition and kill the process mid-startup-lines.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    // Registrations from above (they cannot be pulled from below: layering): the ports bound, for a handler that calls
    // its own server back, and whether the old suite's testsuite providers JAR is installed, for the client-policy
    // factories and the CIBA channel it adds.
    crate::config::register_bound_ports(bound.iter().map(|(role, port)| (*role, *port)).collect());
    crate::realm::client_policies::register_testsuite_jar(crate::providers::enabled(
        crate::providers::Known::TestsuiteProviders,
    ));
    report_bound_ports(&bound)?;
    let secs = began.elapsed().as_secs_f64();
    logging::info(
        "io.quarkus",
        "main",
        &format!(
            "Keycloak 26.5.3 on JVM (powered by Quarkus 3.27.2) started in {secs:.3}s. {listening}"
        ),
    );
    logging::info(
        "io.quarkus",
        "main",
        &format!("Profile {} activated. ", settings.profile),
    );
    logging::info(
        "io.quarkus",
        "main",
        &format!("Installed features: {}", settings.installed_features()),
    );

    // `KeycloakMain.run`: in the test launch mode `Quarkus.asyncExit` with the application's exit code (0), so the
    // stopped line follows at once; otherwise `Quarkus.waitForExit`, and kc.sh's trap turns the signal into 143.
    if !settings.test_launch_mode {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    let stopping = Instant::now();
    // The node leaves the cluster while the database still answers: its discovery row goes with it.
    crate::caches::channel::stop().await;
    crate::tracing_provider::shutdown().await;
    logging::info(
        "io.quarkus",
        "Shutdown thread",
        &format!(
            "Keycloak stopped in {:.3}s",
            stopping.elapsed().as_secs_f64()
        ),
    );
    // kc.sh traps TERM and INT and exits with 143.
    Ok(if settings.test_launch_mode { 0 } else { 143 })
}

/// An answer of the main interface, with the `UrlPathTemplate` the resources left (`None` when none matched or the
/// answer came before them) and whether a management route already recorded it.
struct Routed {
    response: http1::Response,
    template: Option<String>,
    recorded: bool,
    /// Answered outside `http-relative-path` by the root router, which the access log (a route of the root path's
    /// router) never sees (oracle).
    outside_root: bool,
}

/// The main interface's filter runs ahead of every route (`KeycloakProcessor.filterAllRequests`), but only for a path
/// the router serves: outside `http-relative-path` the router answers first.
async fn route_main(
    mut r: http1::Request,
    root: Option<&'static RelativePath>,
    accept_paths: bool,
    legacy: Option<&'static MainObservability>,
) -> Routed {
    let early = |response| Routed {
        response,
        template: None,
        recorded: false,
        outside_root: false,
    };
    if let Some(rejected) = http1::reject_invalid_uri(&r) {
        return early(rejected);
    }
    // Absolute-form and `*` targets (oracle `request_target_forms`). An absolute-form target without a path is the
    // root, which RESTEasy's welcome resource redirects to the request URI as sent, `//` collapsed, plus `/`.
    match http1::request_target_form(&mut r) {
        http1::TargetForm::Origin => {}
        http1::TargetForm::Unroutable(response) => return early(response),
        http1::TargetForm::Absolute { raw, no_path } => {
            if no_path
                && matches!(r.method.as_str(), "GET" | "HEAD")
                && welcome::html_acceptable(&r)
            {
                if let Some(answer) = welcome_without_slash(&r, &raw.replace("//", "/")) {
                    return early(answer);
                }
            }
        }
    }
    // With `legacy-observability-interface` the OpenAPI routes sit at the main router's root, outside
    // `http-relative-path` (oracle `management_openapi_legacy_relative_path`).
    if let Some(answer) = legacy.and_then(|legacy| management::openapi_route(&r, &legacy.health)) {
        return early(answer);
    }
    if let Some(answer) = root.and_then(|root| root.outside(&r)) {
        return Routed {
            outside_root: true,
            ..early(answer)
        };
    }
    if accept_paths {
        http1::accept_non_normalized(&mut r);
    } else if let Some(rejected) = http1::reject_non_normalized(&r) {
        return early(rejected);
    }
    if let Some(root) = root {
        root.strip(&mut r);
        if r.path().is_empty() {
            if let Some(answer) = welcome_without_slash(&r, &r.target) {
                // `WelcomeResource`'s `/` method answered: its template is `/`, the `root` tag.
                return Routed {
                    response: answer,
                    template: Some("/".into()),
                    recorded: false,
                    outside_root: false,
                };
            }
            r.target.insert(0, '/');
        }
    }
    if let Some(legacy) = legacy
        && legacy_route(r.path(), legacy)
    {
        // `management::handle` records the request as the management interface does: a Vert.x route, no template.
        return Routed {
            response: management::handle(&r, &legacy.health).await,
            template: None,
            recorded: true,
            outside_root: false,
        };
    }
    let response = main_plane::handle(&r).await;
    let template = crate::metrics::main_template(&r, &response);
    Routed {
        response,
        template,
        recorded: false,
        outside_root: false,
    }
}

/// The management routes the main router carries: SmallRye Health's, and with `legacy-observability-interface`
/// Micrometer's too.
struct MainObservability {
    health: management::Health,
    /// `legacy-observability-interface`: `/metrics` on the main router.
    metrics: bool,
}

/// The SmallRye Health and Micrometer routes, which `legacy-observability-interface` adds to the main router: the
/// health checks with an optional trailing slash, `/metrics` and everything below it. With
/// `http-management-health-enabled=false` only the health checks.
fn legacy_route(path: &str, legacy: &MainObservability) -> bool {
    let health = &legacy.health;
    let metrics = legacy.metrics
        && crate::metrics::registry().is_some()
        && (path == "/metrics" || path.starts_with("/metrics/"));
    let trimmed = path
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(path);
    metrics
        || (health.enabled
            && matches!(
                trimmed,
                "/health" | "/health/ready" | "/health/live" | "/health/started"
            ))
}

/// Whether a clear-text connection opens with the HTTP/2 preface (prior knowledge). Peeks without consuming; a client
/// that sent only part of the preface so far is waited for.
async fn speaks_h2c(stream: &tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 24];
    // A client stalled inside the preface for 10 s is left to the HTTP/1.1 reader.
    for _ in 0..2000 {
        let Ok(n) = stream.peek(&mut buf).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        match crate::tls::http2::is_preface(&buf[..n]) {
            Some(h2) => return h2,
            // Fewer bytes than the preface so far: wait for more to arrive.
            None => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
        }
    }
    false
}

/// `WelcomeResource.getWelcomePage` for the root path without its trailing `/` (`GET /kc`, `GET /kc?q`): RESTEasy
/// matches the `/` resource, whose request URI does not end in `/`, so it answers `seeOther(requestUri + "/")`, the
/// query included (`/kc?q` goes to `/kc?q/`, as on the oracle).
fn welcome_without_slash(request: &http1::Request, target: &str) -> Option<http1::Response> {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    let location = format!("{}{}/", crate::hostname::request_origin(request), target);
    let mut r =
        crate::admin::security_headers_by_media_type(http1::Response::new(303), request, None);
    r.headers.push(("Location", location));
    r.headers.sort_by(|a, b| a.0.cmp(b.0));
    let r = r.reason("See Other");
    Some(if request.method == "HEAD" {
        r
    } else {
        r.header("content-length", "0")
    })
}

/// Accepts connections: after the PROXY header when `proxy_protocol` is on, then over TLS when an acceptor is given;
/// a failed header or handshake drops the connection.
async fn accept<F, Fut>(
    listener: TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    proxy_protocol: bool,
    // The configured port, which the Vert.x binder's metrics tag as `server_port`.
    server_port: u16,
    // The interface's request size limits (`quarkus.http.limits` or `quarkus.management.limits`).
    limits: http1::Limits,
    handle: F,
) where
    F: Fn(http1::Request) -> Fut + Copy + Send + 'static,
    Fut: std::future::Future<Output = http1::Response> + Send + 'static,
{
    use crate::hostname::proxy_protocol::{self, Source};
    use crate::tls::http2;
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            continue;
        };
        // Vert.x opens every socket with `TCP_NODELAY` (`HttpServerOptions.DEFAULT_TCP_NO_DELAY`). Without it a
        // response longer than one segment leaves its tail waiting for the client's delayed ACK (~40 ms).
        let _ = stream.set_nodelay(true);
        let tls = tls.clone();
        // `HttpServerRequest.localAddress`: the socket's address, with the listener's configured port.
        let local = crate::logging::access_log::Local {
            ip: stream.local_addr().ok().map(|a| a.ip()),
            port: server_port,
        };
        tokio::spawn(async move {
            let mut peer_ip = peer.ip();
            // `ClientConnection.getRemoteHost`: the PROXY header's source text, kept as written.
            let mut remote_host = None;
            if proxy_protocol {
                match crate::main_plane::boxed(|| {
                    tokio::time::timeout(proxy_protocol::TIMEOUT, proxy_protocol::read(&mut stream))
                })
                .await
                {
                    Ok(Some(Source::Proxied { host, address })) => {
                        peer_ip = address;
                        remote_host = Some(host);
                    }
                    Ok(Some(Source::Local)) => {}
                    _ => {
                        // Netty has consumed what arrived before it closes, so the peer sees a FIN, not a reset.
                        let mut sink = [0u8; 4096];
                        while matches!(stream.try_read(&mut sink), Ok(n) if n > 0) {}
                        return;
                    }
                }
            }
            // The connection's metrics (`crate::metrics`): active while it is open, request and response body bytes,
            // active requests.
            let meter = crate::metrics::connection(
                server_port,
                if tls.is_some() { "https" } else { "http" },
            )
            .map(std::sync::Arc::new);
            let handle = move |mut r: http1::Request| {
                if remote_host.is_some() {
                    r.forwarded_for = remote_host.clone();
                }
                let meter = meter.clone();
                async move {
                    let _active = meter.as_ref().map(|m| m.request());
                    if let Some(m) = &meter {
                        m.read(r.body.len());
                        let m = m.clone();
                        http1::on_late_read(move |n| m.read(n));
                    }
                    let response = crate::logging::access_log::with_local(local, handle(r)).await;
                    if let Some(m) = &meter {
                        m.written(response.body.len());
                    }
                    response
                }
            };
            match tls {
                None => {
                    // Each connection's serve future is [`boxed`](crate::main_plane::boxed): inline, a debug build
                    // keeps copies of it, the request futures included, in this task's poll frame.
                    if crate::main_plane::boxed(|| speaks_h2c(&stream)).await {
                        crate::main_plane::boxed(|| {
                            http2::serve_limited(
                                stream,
                                Some(peer_ip),
                                "http",
                                Vec::new(),
                                limits,
                                handle,
                            )
                        })
                        .await;
                    } else {
                        // HTTP/1.1, unless the first request upgrades to `h2c`.
                        crate::main_plane::boxed(|| {
                            crate::tls::h2c::serve(stream, Some(peer_ip), limits, handle)
                        })
                        .await;
                    }
                }
                Some(tls) if crate::tls::refuses_every_connection(&tls) => {
                    // Read the ClientHello and close: a FIN, no alert, as the oracle.
                    if stream.readable().await.is_ok() {
                        let mut sink = [0u8; 4096];
                        while matches!(stream.try_read(&mut sink), Ok(n) if n > 0) {}
                    }
                }
                Some(_) if !crate::main_plane::boxed(|| crate::tls::speaks_tls(&stream)).await => {
                    // Netty's `NotSslRecordException`: what arrived is consumed and the connection closed, nothing
                    // sent (a FIN, not a reset).
                    let mut sink = [0u8; 4096];
                    while matches!(stream.try_read(&mut sink), Ok(n) if n > 0) {}
                }
                Some(tls) => {
                    if let Ok(stream) = crate::main_plane::boxed(|| tls.accept(stream)).await {
                        // The client certificate chain, for `X509ClientAuthenticator` and the x509 lookups.
                        let chain: Vec<Vec<u8>> = stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .map(|c| c.iter().map(|c| c.to_vec()).collect())
                            .unwrap_or_default();
                        if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                            crate::main_plane::boxed(|| {
                                http2::serve_limited(
                                    stream,
                                    Some(peer_ip),
                                    "https",
                                    chain,
                                    limits,
                                    handle,
                                )
                            })
                            .await;
                        } else {
                            crate::main_plane::boxed(|| {
                                crate::tls::with_peer_certificates(
                                    chain,
                                    http1::serve_limited(
                                        stream,
                                        Some(peer_ip),
                                        "https",
                                        limits,
                                        handle,
                                    ),
                                )
                            })
                            .await;
                        }
                    }
                }
            }
        });
    }
}
