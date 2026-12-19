//! The HTTP access log (`http-access-log-enabled`, `-pattern`, `-exclude`; Quarkus `AccessLogHandler` behind
//! `quarkus.http.access-log.*`): one INFO record per request on the main interface under
//! `org.keycloak.http.access-log` (Keycloak's `application.properties` sets that category), its message the request
//! rendered through the pattern.
//!
//! Pattern semantics follow quarkus-vertx-http 3.27.2 as the 26.5.3 image ships it (the oracle): the named
//! patterns `common`, `combined` and `long`, Undertow's `%x` / `%{...}` tokens (`ExchangeAttributeParser`), every
//! token's empty value rendered as `-` (`SubstituteEmptyWrapper`), any other text literal (quotes passed on the
//! command line included), and an unknown `%` token kept as text. The exclude pattern is a Java regex the whole
//! request path must match (`Pattern.matcher(request.path()).matches()`).

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::http1::{Request, Response};

/// The category `quarkus.http.access-log.category` names in Keycloak's `application.properties`.
pub const CATEGORY: &str = "org.keycloak.http.access-log";

/// The worker thread name a request's records carry (as `main_plane`'s transaction records do).
const THREAD: &str = "executor-thread-1";

/// The access log of this server, when enabled.
pub struct AccessLog {
    tokens: Vec<Token>,
    exclude: Option<fancy_regex::Regex>,
}

/// What setting the access log up gave: the log (when enabled and valid), the start-time records of its pattern, and
/// the error that fails the start.
struct Setup {
    log: Option<AccessLog>,
    unknown_tokens: Vec<String>,
    error: Option<String>,
}

static ACCESS_LOG: OnceLock<Setup> = OnceLock::new();

/// Sets the access log up from the configuration; later calls keep the first setup.
pub fn init(config: &Config) {
    ACCESS_LOG.get_or_init(|| setup(config));
}

/// `AccessLogHandler`'s constructor when the access log is on: `Pattern.compile(exclude)` when set, then the
/// pattern parsed (its unknown tokens noted as they come, before a brace failure).
fn setup(config: &Config) -> Setup {
    let mut setup = Setup {
        log: None,
        unknown_tokens: Vec::new(),
        error: None,
    };
    if !config.flag("http-access-log-enabled") {
        return setup;
    }
    let exclude = match config
        .value("http-access-log-exclude")
        .filter(|p| !p.is_empty())
        .map(|p| compile_exclude(&p))
        .transpose()
    {
        Ok(exclude) => exclude,
        Err(error) => {
            setup.error = Some(error);
            return setup;
        }
    };
    let pattern = config
        .value("http-access-log-pattern")
        .unwrap_or_else(|| "common".to_owned());
    let parsed = parse(&named_pattern(&pattern));
    setup.unknown_tokens = parsed.unknown;
    setup.error = parsed.error;
    if setup.error.is_none() {
        setup.log = Some(AccessLog {
            tokens: parsed.tokens,
            exclude,
        });
    }
    setup
}

/// What creating Quarkus's `AccessLogHandler` at start logs and throws, once logging is up: the pattern's
/// `Unknown token %x` ERROR records (`ExchangeAttributeParser.parseSingleToken`), then the start's failure, if any
/// (`Pattern.compile` of the exclude pattern, `ExchangeAttributeParser.parse`'s `Mismatched braces: <pattern>`), as
/// the exception's message.
pub fn start_up() -> Result<(), String> {
    let Some(setup) = ACCESS_LOG.get() else {
        return Ok(());
    };
    for token in &setup.unknown_tokens {
        crate::logging::log_lazy(
            super::Level::Error,
            "io.quarkus.vertx.http.runtime.attribute.ExchangeAttributeParser",
            "main",
            0,
            || format!("Unknown token {token}"),
        );
    }
    match &setup.error {
        Some(error) => Err(error.clone()),
        None => Ok(()),
    }
}

/// The listener a connection arrived on, as Vert.x's `HttpServerRequest.localAddress` gives it: the socket's local
/// address and the listener's configured port (`%A`, `%p`).
#[derive(Clone, Copy, Debug)]
pub struct Local {
    pub ip: Option<IpAddr>,
    pub port: u16,
}

tokio::task_local! {
    static LOCAL: Local;
}

/// Runs `f` with `local` as the current request's listener.
pub async fn with_local<F: std::future::Future>(local: Local, f: F) -> F::Output {
    LOCAL.scope(local, f).await
}

/// A request on its way to the access log, taken as it arrives at the main router (Quarkus installs the
/// `AccessLogHandler` as the router's first route): the path in full, before `http-relative-path` comes off.
pub struct Pending {
    started: Instant,
    request: Request,
    protocol: &'static str,
    scheme: &'static str,
    local: Option<Local>,
}

/// Takes `request` for the access log when it is on: the request's start, its head, and its connection's protocol,
/// scheme and local address.
pub fn start(request: &Request) -> Option<Pending> {
    ACCESS_LOG.get()?.log.as_ref()?;
    Some(Pending {
        started: Instant::now(),
        request: Request {
            method: request.method.clone(),
            target: request.target.clone(),
            headers: request.headers.clone(),
            body: Vec::new(),
            peer: request.peer,
            forwarded_for: request.forwarded_for.clone(),
        },
        protocol: crate::http1::current_protocol(),
        scheme: crate::hostname::current_scheme(),
        local: LOCAL.try_with(|l| *l).ok(),
    })
}

impl Pending {
    /// Logs the request and its `response` once answered (Vert.x `addRequestDoneHandler`), unless the exclude
    /// pattern matches the path.
    pub fn log(self, response: &Response) {
        let Some(Setup { log: Some(log), .. }) = ACCESS_LOG.get() else {
            return;
        };
        if response.park || log.excluded(self.request.path()) {
            return;
        }
        crate::logging::log_lazy(super::Level::Info, CATEGORY, THREAD, 0, || {
            log.render(&Exchange {
                request: &self.request,
                response,
                elapsed_nanos: self.started.elapsed().as_nanos(),
                now: SystemTime::now(),
                protocol: self.protocol,
                scheme: self.scheme,
                local: self.local,
            })
        });
    }
}

impl AccessLog {
    fn excluded(&self, path: &str) -> bool {
        self.exclude
            .as_ref()
            .is_some_and(|re| re.is_match(path).unwrap_or(false))
    }

    fn render(&self, exchange: &Exchange) -> String {
        let mut out = String::new();
        for token in &self.tokens {
            match token {
                Token::Text(text) => out.push_str(text),
                Token::Attribute(attribute) => {
                    let value = self.attribute(attribute, exchange);
                    match value {
                        Some(v) if !v.is_empty() => out.push_str(&v),
                        _ => out.push('-'),
                    }
                }
            }
        }
        out
    }

    /// `ExchangeAttribute.readAttribute`; `None` is Java's `null`.
    fn attribute(&self, attribute: &Attribute, x: &Exchange) -> Option<String> {
        let request = x.request;
        Some(match attribute {
            Attribute::RemoteIp => request.peer.map(crate::java::ip::java_ip)?,
            Attribute::RemoteHost => request.remote_host()?,
            // `SocketAddress.host()` of the connection's local address.
            Attribute::LocalIp => crate::java::ip::java_ip(x.local?.ip?.to_canonical()),
            Attribute::LocalPort => x.local?.port.to_string(),
            Attribute::LocalServerName => request.header("Host")?.to_owned(),
            Attribute::BytesSent { dash_for_zero } => {
                // `HttpServerResponse.bytesWritten()`, which Vert.x leaves at 0 on an HTTP/2 stream (oracle: `%b` is
                // `-` for every HTTP/2 answer).
                let n = if x.protocol == "HTTP/2" {
                    0
                } else {
                    x.response.body.len()
                };
                if n == 0 && *dash_for_zero {
                    return None;
                }
                n.to_string()
            }
            Attribute::Ident | Attribute::RemoteUser | Attribute::Null => return None,
            Attribute::Protocol => x.protocol.to_owned(),
            Attribute::Method => request.method.clone(),
            Attribute::QueryString { bare } => {
                let (_, query) = request.target.split_once('?')?;
                if query.is_empty() {
                    return None;
                }
                if *bare {
                    query.to_owned()
                } else {
                    format!("?{query}")
                }
            }
            Attribute::RequestLine => {
                format!("{} {} {}", request.method, request.target, x.protocol)
            }
            Attribute::RequestPath => request.path().to_owned(),
            Attribute::RequestUrl => request.target.clone(),
            Attribute::ResponseCode => x.response.status.to_string(),
            Attribute::DateTime(format) => date_time(x.now, format.as_deref()),
            Attribute::Thread => THREAD.to_owned(),
            Attribute::ResponseTime(unit) => response_time(x.elapsed_nanos, *unit),
            Attribute::Scheme | Attribute::TransportProtocol => x.scheme.to_owned(),
            Attribute::Secure => (x.scheme == "https").to_string(),
            Attribute::RequestHeader(name) => listed(
                request
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
                    .collect(),
            )?,
            Attribute::ResponseHeader(name) => listed(
                x.response
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
                    .collect(),
            )?,
            Attribute::Cookie(name) => request
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
                .flat_map(|(_, v)| v.split(';'))
                .find_map(|c| {
                    let (k, v) = c.trim().split_once('=')?;
                    (k == name).then(|| v.to_owned())
                })?,
            Attribute::QueryParameter(name) => listed(query_params(request, name))?,
            Attribute::AllRequestHeaders => {
                if request.headers.is_empty() {
                    return None;
                }
                request
                    .headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", mask_header(k, v)))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        })
    }
}

/// `Pattern.compile(exclude)`, matched as `Matcher.matches` does (the whole path). A pattern that does not compile
/// fails the start with the compiler's message: Java's `PatternSyntaxException.getMessage()` (the oracle prints
/// `Unclosed character class near index 3`, the pattern, and a caret line), or `fancy-regex`'s for a pattern Java
/// accepts and `fancy-regex` does not.
fn compile_exclude(pattern: &str) -> Result<fancy_regex::Regex, String> {
    if let Some(message) = crate::java::pattern::error(pattern) {
        return Err(message);
    }
    fancy_regex::Regex::new(pattern).map_err(|e| e.to_string())?;
    fancy_regex::Regex::new(&format!("\\A(?:{pattern})\\z")).map_err(|e| e.to_string())
}

/// A request and its answer, as the attributes read them.
struct Exchange<'a> {
    request: &'a Request,
    response: &'a Response,
    elapsed_nanos: u128,
    now: SystemTime,
    /// `%H`: `HTTP/1.0`, `HTTP/1.1` or `HTTP/2`.
    protocol: &'static str,
    /// `%{SCHEME}` after proxy headers.
    scheme: &'static str,
    local: Option<Local>,
}

/// `AccessLogHandler.handleCommonNames`.
fn named_pattern(pattern: &str) -> String {
    const COMMON: &str = "%h %l %u %t \"%r\" %s %b";
    match pattern {
        "common" => COMMON.to_owned(),
        "combined" => format!("{COMMON} \"%{{i,Referer}}\" \"%{{i,User-Agent}}\""),
        "long" => "\n%r\n%{ALL_REQUEST_HEADERS}".to_owned(),
        other => other.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeUnit {
    Millis,
    Seconds,
    Micros,
    Nanos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Attribute {
    RemoteIp,
    RemoteHost,
    LocalIp,
    LocalPort,
    LocalServerName,
    BytesSent { dash_for_zero: bool },
    Ident,
    RemoteUser,
    Null,
    Protocol,
    Method,
    QueryString { bare: bool },
    RequestLine,
    RequestPath,
    RequestUrl,
    ResponseCode,
    DateTime(Option<String>),
    Thread,
    ResponseTime(TimeUnit),
    Scheme,
    TransportProtocol,
    Secure,
    RequestHeader(String),
    ResponseHeader(String),
    Cookie(String),
    QueryParameter(String),
    AllRequestHeaders,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Text(String),
    Attribute(Attribute),
}

/// A parsed pattern: its tokens, the unknown `%` tokens Quarkus logs at start (also those before a failure), and the
/// exception's message when the pattern ends inside braces.
struct Parsed {
    tokens: Vec<Token>,
    unknown: Vec<String>,
    error: Option<String>,
}

/// `ExchangeAttributeParser.parse`'s state machine: `%x`, `%<x`, `%{...}` and `${...}` tokens; `%%` and `$$` are a
/// literal `%` / `$`, a `$` before anything else starts a token of its own (`$x`); everything else is text. A pattern
/// that ends inside `%{` or `${` throws `Mismatched braces: <pattern>`.
fn parse(pattern: &str) -> Parsed {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Text,
        Percent,
        PercentBrace,
        Dollar,
        DollarBrace,
        PercentAngle,
    }
    let mut parsed = Parsed {
        tokens: Vec::new(),
        unknown: Vec::new(),
        error: None,
    };
    // Byte offsets: every character the state machine looks at is ASCII.
    let mut start = 0;
    let mut state = State::Text;
    for (i, c) in pattern.char_indices() {
        let next = i + c.len_utf8();
        match state {
            State::Text => {
                if c == '%' || c == '$' {
                    if start != i {
                        single_token(&mut parsed, &pattern[start..i]);
                        start = i;
                    }
                    state = if c == '%' {
                        State::Percent
                    } else {
                        State::Dollar
                    };
                }
            }
            State::Percent => match c {
                '{' => state = State::PercentBrace,
                '<' => state = State::PercentAngle,
                '%' => {
                    push_text(&mut parsed.tokens, "%");
                    start = next;
                    state = State::Text;
                }
                _ => {
                    single_token(&mut parsed, &pattern[start..next]);
                    start = next;
                    state = State::Text;
                }
            },
            State::Dollar => match c {
                '{' => state = State::DollarBrace,
                '$' => {
                    push_text(&mut parsed.tokens, "$");
                    start = next;
                    state = State::Text;
                }
                _ => {
                    single_token(&mut parsed, &pattern[start..next]);
                    start = next;
                    state = State::Text;
                }
            },
            State::PercentBrace | State::DollarBrace => {
                if c == '}' {
                    single_token(&mut parsed, &pattern[start..next]);
                    start = next;
                    state = State::Text;
                }
            }
            State::PercentAngle => {
                single_token(&mut parsed, &pattern[start..next]);
                start = next;
                state = State::Text;
            }
        }
    }
    if matches!(state, State::PercentBrace | State::DollarBrace) {
        parsed.error = Some(format!("Mismatched braces: {pattern}"));
    } else if start != pattern.len() {
        single_token(&mut parsed, &pattern[start..]);
    }
    parsed
}

/// `ExchangeAttributeParser.parseSingleToken`: the attribute a builder makes of `token`, else the token as text,
/// noted as unknown when it starts with `%`.
fn single_token(parsed: &mut Parsed, token: &str) {
    match attribute(token) {
        Some(a) => parsed.tokens.push(Token::Attribute(a)),
        None => {
            if token.starts_with('%') {
                parsed.unknown.push(token.to_owned());
            }
            push_text(&mut parsed.tokens, token);
        }
    }
}

fn push_text(tokens: &mut Vec<Token>, text: &str) {
    if let Some(Token::Text(t)) = tokens.last_mut() {
        t.push_str(text);
    } else {
        tokens.push(Token::Text(text.to_owned()));
    }
}

/// The `ExchangeAttributeBuilder` that accepts `token`.
fn attribute(token: &str) -> Option<Attribute> {
    use Attribute as A;
    let token = token.replacen("%<", "%", 1).replacen("%{<", "%{", 1);
    let between = |prefix: &str| {
        token
            .strip_prefix(prefix)
            .and_then(|t| t.strip_suffix('}'))
            .map(str::to_owned)
    };
    Some(match token.as_str() {
        "%a" | "%{REMOTE_IP}" => A::RemoteIp,
        "%h" | "%{REMOTE_HOST}" => A::RemoteHost,
        "%A" | "%{LOCAL_IP}" => A::LocalIp,
        "%p" | "%{LOCAL_PORT}" => A::LocalPort,
        "%v" | "%{LOCAL_SERVER_NAME}" => A::LocalServerName,
        "%b" | "%{BYTES_SENT}" => A::BytesSent {
            dash_for_zero: true,
        },
        "%B" => A::BytesSent {
            dash_for_zero: false,
        },
        "%l" => A::Ident,
        "%u" | "%{REMOTE_USER}" => A::RemoteUser,
        "%{NULL}" => A::Null,
        "%H" | "%{PROTOCOL}" => A::Protocol,
        "%m" | "%{METHOD}" => A::Method,
        "%q" | "%{QUERY_STRING}" => A::QueryString { bare: false },
        "%{BARE_QUERY_STRING}" => A::QueryString { bare: true },
        "%r" | "%{REQUEST_LINE}" => A::RequestLine,
        "%R" | "%{REQUEST_PATH}" => A::RequestPath,
        "%U" | "%{REQUEST_URL}" => A::RequestUrl,
        "%s" | "%{RESPONSE_CODE}" => A::ResponseCode,
        "%t" | "%{DATE_TIME}" => A::DateTime(None),
        "%I" | "%{THREAD_NAME}" => A::Thread,
        "%D" | "%{RESPONSE_TIME}" => A::ResponseTime(TimeUnit::Millis),
        "%T" => A::ResponseTime(TimeUnit::Seconds),
        "%{RESPONSE_TIME_MICROS}" => A::ResponseTime(TimeUnit::Micros),
        "%{RESPONSE_TIME_NANOS}" => A::ResponseTime(TimeUnit::Nanos),
        "%{SCHEME}" => A::Scheme,
        "%{TRANSPORT_PROTOCOL}" => A::TransportProtocol,
        "%{SECURE}" | "${SECURE}" => A::Secure,
        "%{ALL_REQUEST_HEADERS}" => A::AllRequestHeaders,
        // Values keyclaw never holds: TLS session data, exchange data, OpenTelemetry MDC data.
        "%{SSL_CIPHER}" | "%{SSL_CLIENT_CERT}" | "%{SSL_SESSION_ID}" => A::Null,
        _ => {
            if let Some(name) = between("%{i,") {
                A::RequestHeader(name)
            } else if let Some(name) = between("%{o,") {
                A::ResponseHeader(name)
            } else if let Some(name) = between("%{c,") {
                A::Cookie(name)
            } else if let Some(name) = between("%{q,") {
                A::QueryParameter(name)
            } else if let Some(format) = between("%{time,") {
                A::DateTime(Some(format))
            } else if between("%{d,").is_some() || between("%{X,").is_some() {
                A::Null
            } else {
                return None;
            }
        }
    })
}

/// A multi-valued header or parameter as `RequestHeaderAttribute` writes it: the value alone, or `[a, b]`.
fn listed(values: Vec<String>) -> Option<String> {
    match values.len() {
        0 => None,
        1 => values.into_iter().next(),
        _ => Some(format!("[{}]", values.join(", "))),
    }
}

/// Every decoded value of the query parameter `name`.
fn query_params(request: &Request, name: &str) -> Vec<String> {
    let Some((_, query)) = request.target.split_once('?') else {
        return Vec::new();
    };
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::realm::http::percent_decode(k) == name)
                .then(|| crate::realm::http::percent_decode(&v.replace('+', " ")))
        })
        .collect()
}

/// `AllRequestHeadersAttribute.maskHeaderValue` with no masked headers or cookies configured: an `Authorization`
/// value keeps only its scheme.
fn mask_header(name: &str, value: &str) -> String {
    if !name.eq_ignore_ascii_case("Authorization") {
        return value.to_owned();
    }
    match value.find(' ') {
        Some(at) if at > 0 => format!("{} ...", &value[..at]),
        _ => "...".to_owned(),
    }
}

/// `DateTimeAttribute`: Common Log Format's `[dd/MMM/yyyy:HH:mm:ss Z]` or a `SimpleDateFormat` pattern, in UTC (the
/// image's zone).
fn date_time(now: SystemTime, format: Option<&str>) -> String {
    let millis = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    super::simple_date_format_at(format.unwrap_or("'['dd/MMM/yyyy:HH:mm:ss Z']'"), millis)
}

/// `ResponseTimeAttribute`: milliseconds, seconds with three decimals, microseconds or nanoseconds.
fn response_time(nanos: u128, unit: TimeUnit) -> String {
    match unit {
        TimeUnit::Nanos => nanos.to_string(),
        TimeUnit::Micros => (nanos / 1_000).to_string(),
        TimeUnit::Millis => (nanos / 1_000_000).to_string(),
        TimeUnit::Seconds => {
            let millis = nanos / 1_000_000;
            format!("{}.{:03}", millis / 1000, millis % 1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: method.into(),
            target: target.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: Vec::new(),
            peer: Some("172.17.0.1".parse().unwrap()),
            forwarded_for: None,
        }
    }

    fn log(pattern: &str) -> AccessLog {
        AccessLog {
            tokens: parse(&named_pattern(pattern)).tokens,
            exclude: None,
        }
    }

    fn render(pattern: &str, request: &Request, response: &Response) -> String {
        log(pattern).render(&Exchange {
            request,
            response,
            elapsed_nanos: 12_345_678,
            // 2026-10-13 15:43:19 UTC
            now: UNIX_EPOCH + std::time::Duration::from_secs(1_791_906_199),
            protocol: "HTTP/1.1",
            scheme: "http",
            local: Some(Local {
                ip: Some("172.17.0.9".parse().unwrap()),
                port: 8080,
            }),
        })
    }

    /// The oracle's line for the pattern `LoggingDistTest.httpAccessLogNotNamedPattern` passes (quotes literal).
    #[test]
    fn quoted_custom_pattern_as_the_oracle_prints_it() {
        let r = request(
            "GET",
            "/realms/master/.well-known/openid-configuration",
            &[("User-Agent", "agent/1")],
        );
        assert_eq!(
            render(
                "'%A %{METHOD} %{REQUEST_URL} %{i,User-Agent}'",
                &r,
                &Response::new(200)
            ),
            "'172.17.0.9 GET /realms/master/.well-known/openid-configuration agent/1'"
        );
    }

    /// Every token of the oracle's second run, the time-dependent and
    /// connection-dependent ones fixed.
    #[test]
    fn tokens_as_the_oracle_renders_them() {
        let r = request(
            "GET",
            "/realms/master/.well-known/openid-configuration?x=1&x=2&y",
            &[
                ("Host", "127.0.0.1:36647"),
                ("User-Agent", "agent/1"),
                ("Cookie", "foo=bar"),
            ],
        );
        let response = Response::new(200)
            .header("Content-Type", "application/json")
            .body(vec![b'x'; 6540]);
        let pattern = "a=%a|A=%A|b=%b|B=%B|h=%h|H=%H|l=%l|m=%m|p=%p|q=%q|r=%r|R=%R|s=%s|t=%t|u=%u|U=%U|\
            v=%v|I=%I|ua=%{i,User-Agent}|none=%{i,X-None}|o=%{o,Content-Type}|c=%{c,foo}|qp=%{q,x}|sch=%{SCHEME}|\
            sec=%{SECURE}|bq=%{BARE_QUERY_STRING}|tp=%{TRANSPORT_PROTOCOL}|tm=%{time,yyyy}|pct=%%|zz=%z|end";
        assert_eq!(
            render(pattern, &r, &response),
            "a=172.17.0.1|A=172.17.0.9|b=6540|B=6540|h=172.17.0.1|H=HTTP/1.1|l=-|m=GET|p=8080|q=?x=1&x=2&y|\
             r=GET /realms/master/.well-known/openid-configuration?x=1&x=2&y HTTP/1.1|\
             R=/realms/master/.well-known/openid-configuration|s=200|t=[13/Oct/2026:15:43:19 +0000]|u=-|\
             U=/realms/master/.well-known/openid-configuration?x=1&x=2&y|v=127.0.0.1:36647|I=executor-thread-1|\
             ua=agent/1|none=-|o=application/json|c=bar|qp=[1, 2]|sch=http|sec=false|bq=x=1&x=2&y|tp=http|tm=2026|\
             pct=%|zz=%z|end"
        );
        let head = request("HEAD", "/realms/master", &[]);
        assert_eq!(
            render("b=%b|B=%B|q=%q|c=%{c,foo}", &head, &Response::new(200)),
            "b=-|B=0|q=-|c=-"
        );
    }

    #[test]
    fn named_patterns() {
        let r = request(
            "GET",
            "/x",
            &[("User-Agent", "ua"), ("Authorization", "Bearer abc")],
        );
        let ok = Response::new(200).body("hi");
        assert_eq!(
            render("common", &r, &ok),
            "172.17.0.1 - - [13/Oct/2026:15:43:19 +0000] \"GET /x HTTP/1.1\" 200 2"
        );
        assert_eq!(
            render("combined", &r, &ok),
            "172.17.0.1 - - [13/Oct/2026:15:43:19 +0000] \"GET /x HTTP/1.1\" 200 2 \"-\" \"ua\""
        );
        assert_eq!(
            render("long", &r, &ok),
            "\nGET /x HTTP/1.1\nUser-Agent: ua\nAuthorization: Bearer ..."
        );
    }

    #[test]
    fn exclude_matches_the_whole_path() {
        let mut l = log("common");
        l.exclude = fancy_regex::Regex::new("\\A(?:/realms/master/clients/.*)\\z").ok();
        assert!(l.excluded("/realms/master/clients/account/redirect"));
        assert!(!l.excluded("/x/realms/master/clients/a"));
        // The test's quoted exclude pattern never matches a path.
        l.exclude = fancy_regex::Regex::new("\\A(?:'/realms/master/clients/.*')\\z").ok();
        assert!(!l.excluded("/realms/master/clients/account/redirect"));
    }

    /// `ExchangeAttributeParser.parse` (quarkus-vertx-http 3.27.2, javap): an unclosed `%{` or `${` throws, unknown
    /// `%` tokens are noted for the start-time ERROR and kept as text.
    #[test]
    fn parser_errors_and_unknown_tokens() {
        let failed = parse("%h %z %{i,User-Agent");
        assert_eq!(
            failed.error.as_deref(),
            Some("Mismatched braces: %h %z %{i,User-Agent")
        );
        // Logged before the failure, as on the oracle.
        assert_eq!(failed.unknown, ["%z"]);
        assert_eq!(
            parse("${SECURE").error.as_deref(),
            Some("Mismatched braces: ${SECURE")
        );
        let parsed = parse("%z|%{NOPE}|$x|$$|%%|%");
        assert_eq!(parsed.error, None);
        assert_eq!(parsed.unknown, ["%z", "%{NOPE}", "%"]);
        assert_eq!(parsed.tokens, [Token::Text("%z|%{NOPE}|$x|$|%|%".into())]);
    }

    #[test]
    fn invalid_exclude_fails() {
        // Probe 1 (item 382's oracle notes): `Pattern.compile`'s message, with the pattern and the caret line.
        assert_eq!(
            compile_exclude("[abc").err().as_deref(),
            Some("Unclosed character class near index 3\n[abc\n   ^")
        );
        assert!(compile_exclude("/realms/.*").is_ok());
    }

    /// The connection's protocol, scheme and local address, as an HTTP/2 request over TLS on 8443 carries them.
    #[test]
    fn connection_attributes() {
        let r = request("GET", "/kc/realms/master", &[]);
        let line =
            log("%A %p %H %{SCHEME} %{SECURE} %{TRANSPORT_PROTOCOL} %r %b %B").render(&Exchange {
                request: &r,
                response: &Response::new(200).body("hi"),
                elapsed_nanos: 0,
                now: UNIX_EPOCH,
                protocol: "HTTP/2",
                scheme: "https",
                local: Some(Local {
                    ip: Some("::ffff:127.0.0.1".parse().unwrap()),
                    port: 8443,
                }),
            });
        assert_eq!(
            line,
            "127.0.0.1 8443 HTTP/2 https true https GET /kc/realms/master HTTP/2 - 0"
        );
    }

    #[test]
    fn response_times() {
        assert_eq!(response_time(12_345_678, TimeUnit::Millis), "12");
        assert_eq!(response_time(12_345_678, TimeUnit::Seconds), "0.012");
        assert_eq!(response_time(12_345_678, TimeUnit::Micros), "12345");
        assert_eq!(response_time(12_345_678, TimeUnit::Nanos), "12345678");
    }
}
