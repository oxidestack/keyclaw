//! The `jboss-logging` event listener's options (`JBossLoggingEventListenerProviderFactory.init`) and its value
//! formatting (`JBossLoggingEventListenerProvider.sanitize`, `StringUtil.sanitizeSpacesAndQuotes`).
//!
//! The options are the server options `spi-events-listener--jboss-logging--<property>` (legacy single-dash forms
//! too): `success-level` (default `debug`), `error-level` (default `warn`), `sanitize` (default true), `quotes` (one
//! character, or `none`; default `"`) and `include-representation` (default false).

use std::sync::OnceLock;

use super::Level;

/// `JBossLoggingEventListenerProviderFactory`'s state after `init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub success_level: Level,
    pub error_level: Level,
    pub sanitize: bool,
    /// `null` for `none`.
    pub quotes: Option<char>,
    pub include_representation: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            success_level: Level::Debug,
            error_level: Level::Warn,
            sanitize: true,
            quotes: Some('"'),
            include_representation: false,
        }
    }
}

/// `Config.Scope.getBoolean` through SmallRye's boolean converter.
fn boolean(value: Option<String>, default: bool) -> bool {
    value.map_or(default, |v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "y" | "on"
        )
    })
}

impl Options {
    /// `init(config)` over `option(property)`; the second value is the warning `init` logs for a `quotes` longer
    /// than one character (the default quote is used then).
    pub fn from(option: impl Fn(&str) -> Option<String>) -> (Options, Option<&'static str>) {
        let d = Options::default();
        let level =
            |p: &str, default: Level| option(p).and_then(|v| Level::parse(&v)).unwrap_or(default);
        let mut warning = None;
        let quotes = match option("quotes") {
            None => d.quotes,
            Some(q) if q == "none" => None,
            Some(q) if q.chars().count() > 1 => {
                warning = Some(
                    "Invalid quotes configuration, it should be none or one character to use as quotes. Using default \" quotes",
                );
                d.quotes
            }
            // `quotesString.charAt(0)`: an empty value throws at start on Keycloak; keep the default here.
            Some(q) => q.chars().next().or(d.quotes),
        };
        (
            Options {
                success_level: level("success-level", d.success_level),
                error_level: level("error-level", d.error_level),
                sanitize: boolean(option("sanitize"), d.sanitize),
                quotes,
                include_representation: boolean(
                    option("include-representation"),
                    d.include_representation,
                ),
            },
            warning,
        )
    }

    /// `sanitize(sb, str)`: the value between the quotes, its line breaks (and quotes) escaped when `sanitize` is on;
    /// a missing value is `null` (`StringBuilder.append(null)`).
    pub fn value(&self, out: &mut String, value: Option<&str>) {
        if let Some(q) = self.quotes {
            out.push(q);
        }
        match value {
            None => out.push_str("null"),
            Some(v) if self.sanitize => out.push_str(&sanitize_spaces_and_quotes(v, self.quotes)),
            Some(v) => out.push_str(v),
        }
        if let Some(q) = self.quotes {
            out.push(q);
        }
    }
}

/// Java's `Character.isWhitespace` for a UTF-16 unit (no-break spaces excluded).
fn java_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{1C}'..='\u{1F}'
    ) || (c.is_whitespace() && !matches!(c, '\u{A0}' | '\u{2007}' | '\u{202F}' | '\u{85}'))
}

/// `StringUtil.sanitizeSpacesAndQuotes(str, quotes)`: whitespace other than a space, and U+00A0, become a space;
/// `quotes` is escaped with a backslash.
pub fn sanitize_spaces_and_quotes(s: &str, quotes: Option<char>) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (java_whitespace(c) && c != ' ') || c == '\u{A0}' {
            out.push(' ');
        } else if Some(c) == quotes {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// The category both lines are logged under (`Logger.getLogger("org.keycloak.events")`).
pub const CATEGORY: &str = "org.keycloak.events";

/// `logger.isTraceEnabled()`: the listener's TRACE branch is taken.
pub fn trace_enabled() -> bool {
    super::enabled(Level::Trace, CATEGORY)
}

/// `logger.isEnabled(level)`, then `logger.log(logger.isTraceEnabled() ? TRACE : level, ...)`: the level an event line
/// of `level` is logged at, or `None` when it is not logged (and need not be built).
pub fn line_level(level: Level) -> Option<Level> {
    if !super::enabled(level, CATEGORY) {
        None
    } else if trace_enabled() {
        Some(Level::Trace)
    } else {
        Some(level)
    }
}

/// The request as `setKeycloakContext` reads it from the session's context: `getUri().getRequestUri()` and
/// `getRequestHeaders().getCookies()`. Taken when the event's builder is made, only while the TRACE branch is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    request_uri: String,
    /// `Cookie.toString()` of each cookie of the request, one per name.
    cookies: Vec<String>,
}

impl TraceContext {
    /// The context of `request`, or `None` when `org.keycloak.events` is not at TRACE.
    pub fn of(request: &crate::http1::Request) -> Option<TraceContext> {
        trace_enabled().then(|| TraceContext::from_request(request))
    }

    fn from_request(request: &crate::http1::Request) -> TraceContext {
        TraceContext {
            request_uri: format!("{}{}", crate::hostname::origin_of(request), request.target),
            cookies: cookies(request),
        }
    }

    /// `setKeycloakContext(sb)`: `, requestUri=` (formatted as any value) and `, cookies=[...]` (each cookie
    /// sanitized without quotes).
    pub fn append(&self, options: &Options, out: &mut String) {
        out.push_str(", requestUri=");
        options.value(out, Some(&self.request_uri));
        out.push_str(", cookies=[");
        for (i, c) in self.cookies.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&sanitize_spaces_and_quotes(c, None));
        }
        out.push(']');
    }
}

/// `HttpHeaders.getCookies()` rendered by `Cookie.toString()`: each `name=value` pair of the `Cookie` headers, a later
/// pair replacing an earlier one of the same name (a map keyed by name; its order is not contract).
fn cookies(request: &crate::http1::Request) -> Vec<String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (_, header) in request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
    {
        for pair in header.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty() || name.starts_with('$') {
                continue;
            }
            out.retain(|(n, _)| n != name);
            out.push((name.to_owned(), value.to_owned()));
        }
    }
    out.into_iter().map(|(n, v)| format!("{n}={v}")).collect()
}

static OPTIONS: OnceLock<Options> = OnceLock::new();

/// `JBossLoggingEventListenerProviderFactory.init` at server start, once the server options are installed: resolves
/// the options and logs the `quotes` warning under `org.keycloak.events`.
pub fn init() {
    options();
}

/// The listener's options for this server (resolved on first use when nothing called [`init`]).
pub fn options() -> &'static Options {
    OPTIONS.get_or_init(|| {
        let config = crate::providers::server_options::get();
        let (options, warning) = Options::from(|p| {
            crate::providers::server_options::scope_get(
                config,
                "events-listener",
                "jboss-logging",
                p,
            )
        });
        if let Some(w) = warning {
            super::log_lazy(Level::Warn, CATEGORY, "main", 1, || w.to_owned());
        }
        options
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> (Options, Option<&'static str>) {
        Options::from(|p| {
            pairs
                .iter()
                .find(|(k, _)| *k == p)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    fn render(o: &Options, v: Option<&str>) -> String {
        let mut s = String::new();
        o.value(&mut s, v);
        s
    }

    #[test]
    fn defaults_quote_and_sanitize_every_value() {
        let (o, w) = with(&[]);
        assert_eq!(o, Options::default());
        assert!(w.is_none());
        assert_eq!(render(&o, Some("a\nb\"c\u{A0}d e")), "\"a b\\\"c d e\"");
        assert_eq!(render(&o, None), "\"null\"");
    }

    #[test]
    fn quotes_none_or_one_character_and_sanitize_off() {
        let (o, _) = with(&[("quotes", "none"), ("sanitize", "false")]);
        assert_eq!(render(&o, Some("a\nb\"")), "a\nb\"");
        let (o, _) = with(&[("quotes", "'")]);
        assert_eq!(render(&o, Some("it's \"x\"\t")), "'it\\'s \"x\" '");
        let (o, w) = with(&[("quotes", "<>")]);
        assert_eq!(o.quotes, Some('"'));
        assert!(w.is_some());
    }

    #[test]
    fn levels_and_include_representation() {
        let (o, _) = with(&[
            ("success-level", "info"),
            ("error-level", "error"),
            ("include-representation", "TRUE"),
        ]);
        assert_eq!(o.success_level, Level::Info);
        assert_eq!(o.error_level, Level::Error);
        assert!(o.include_representation);
    }
    #[test]
    fn the_trace_context_carries_the_request_uri_and_its_cookies() {
        let request = crate::http1::Request {
            method: "POST".into(),
            target: "/realms/master/protocol/openid-connect/token?x=a%20b".into(),
            headers: vec![
                ("Host".into(), "localhost:8080".into()),
                ("Cookie".into(), "a=1; b=\"two\"; a=3".into()),
            ],
            body: Vec::new(),
            peer: None,
            forwarded_for: None,
        };
        let t = TraceContext::from_request(&request);
        assert!(
            t.request_uri
                .ends_with("://localhost:8080/realms/master/protocol/openid-connect/token?x=a%20b")
        );
        assert_eq!(t.cookies, vec!["b=\"two\"".to_owned(), "a=3".to_owned()]);
        let t = TraceContext {
            request_uri: "http://h/p".into(),
            cookies: vec!["a=1".into(), "b=x\ty".into()],
        };
        let mut line = String::new();
        t.append(&Options::default(), &mut line);
        assert_eq!(line, ", requestUri=\"http://h/p\", cookies=[a=1, b=x y]");
        let mut line = String::new();
        TraceContext {
            request_uri: "u".into(),
            cookies: Vec::new(),
        }
        .append(&Options::default(), &mut line);
        assert_eq!(line, ", requestUri=\"u\", cookies=[]");
    }
}
