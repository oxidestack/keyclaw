//! The adapter side of the old suite JAR's realm resource `app` (`TestApplicationResourceProvider`): the
//! callbacks Keycloak sends to a client's management or logout URL when that URL points at
//! `/realms/master/app/admin`, and the readers the test JVM polls them with (`testingClient.testApp()`).
//!
//! - `POST admin/k_logout`, `admin/k_push_not_before`, `admin/k_test_available` (`@Consumes(TEXT_PLAIN_UTF_8)`): the
//!   body is a compact JWS (`new JWSInput(data)`, signature not checked) whose content Jackson reads as a
//!   `LogoutAction`, `PushNotBeforeAction` or `TestAvailabilityAction`; 204.
//! - `POST admin/backchannelLogout`: the form's first `logout_token`, kept raw; 204. None (no such parameter, or not a
//!   form) puts `null` into a `LinkedBlockingDeque`: a 500.
//! - `GET admin/frontchannelLogout?sid&iss`: a `LogoutToken` with those two; 204.
//! - `GET poll-admin-logout`, `poll-admin-not-before`, `poll-test-available` (10 s), `poll-backchannel-logout`,
//!   `poll-backchannel-raw-logout`, `poll-frontchannel-logout` (20 s): the oldest queued item, re-serialized as
//!   `JsonSerialization` writes it (null members left out), the raw token for `poll-backchannel-raw-logout`; an empty
//!   queue answers 204 when the wait ends (500 for `poll-backchannel-logout`: `new JWSInput(null)`).
//! - `POST clear-admin-actions`: empties the logout and not-before queues (not the others); 204.
//! - `GET get-account-profile?token&account-uri`: the JS page that reads the account REST endpoint.
//!
//! The queues belong to the factory, so they are process-wide and shared by every realm, as upstream's are. Every
//! answer here was recorded from 26.5.3 (scenario `testsuite_providers_app_callbacks`).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::testsuite::{admits, not_acceptable};
use super::timeoffset::{json, uncaught};
use crate::http1::{Request, Response};
use crate::oidc::client_jws::Jws;
use crate::realm::Realm;

const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
const MAPPING: &str = r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#;
const SYNTAX: &str = r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#;
const JSON_TYPE: &str = "application/json;charset=UTF-8";
const NPE: &str = "java.lang.NullPointerException";

/// `TestApplicationResourceProviderFactory`'s queues.
struct Queues {
    admin_logout: Mutex<VecDeque<String>>,
    backchannel: Mutex<VecDeque<String>>,
    frontchannel: Mutex<VecDeque<String>>,
    not_before: Mutex<VecDeque<String>>,
    test_available: Mutex<VecDeque<String>>,
}

static QUEUES: Queues = Queues {
    admin_logout: Mutex::new(VecDeque::new()),
    backchannel: Mutex::new(VecDeque::new()),
    frontchannel: Mutex::new(VecDeque::new()),
    not_before: Mutex::new(VecDeque::new()),
    test_available: Mutex::new(VecDeque::new()),
};

fn push(queue: &Mutex<VecDeque<String>>, item: String) {
    queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push_back(item);
}

/// `BlockingQueue.poll(timeout)`: the oldest item, or `None` once `timeout` has passed with the queue empty.
async fn poll(queue: &Mutex<VecDeque<String>>, timeout: Duration) -> Option<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(item) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front() {
            return Some(item);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(50))).await;
    }
}

/// The poll readers' names.
pub const POLLS: &[&str] = &[
    "poll-admin-logout",
    "poll-backchannel-logout",
    "poll-backchannel-raw-logout",
    "poll-frontchannel-logout",
    "poll-admin-not-before",
    "poll-test-available",
];

/// `admin/{name}` (and anything deeper under `admin/`).
pub fn admin(request: &Request, realm: &Realm, rest: &str) -> Response {
    if request.method == "OPTIONS" {
        return crate::admin::automatic_options(request, Some(realm), "HEAD, POST, GET, OPTIONS");
    }
    let name = crate::realm::http::percent_decode(rest);
    let answer = match (request.method.as_str(), name.as_str()) {
        (_, n) if n.contains('/') => return json(Some(realm), 404, NOT_FOUND),
        ("POST", "k_logout") => admin_action(request, realm, ActionKind::Logout),
        ("POST", "k_push_not_before") => admin_action(request, realm, ActionKind::PushNotBefore),
        ("POST", "k_test_available") => admin_action(request, realm, ActionKind::TestAvailability),
        ("POST", "backchannelLogout") => {
            let token = crate::oidc::form(request)
                .into_iter()
                .find(|(k, _)| k == "logout_token")
                .map(|(_, v)| v);
            match token {
                Some(token) => {
                    push(&QUEUES.backchannel, token);
                    no_content(request, realm)
                }
                None => uncaught(realm, NPE),
            }
        }
        ("GET" | "HEAD", "frontchannelLogout") => {
            let sid = crate::admin::realms::query_param(request, "sid");
            let iss = crate::admin::realms::query_param(request, "iss");
            let mut token = serde_json::Map::new();
            token.insert("sid".into(), sid.map_or(Value::Null, Value::String));
            token.insert("iss".into(), iss.map_or(Value::Null, Value::String));
            push(&QUEUES.frontchannel, logout_token_json(token));
            no_content(request, realm)
        }
        ("GET" | "POST", _) => json(Some(realm), 404, NOT_FOUND),
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    };
    answer
}

/// `GET`/`HEAD` of one of [`POLLS`].
pub async fn poll_answer(request: &Request, realm: &Realm, name: &str) -> Response {
    if !admits(request, "application/json") {
        return not_acceptable(request, realm);
    }
    const SHORT: Duration = Duration::from_secs(10);
    const LONG: Duration = Duration::from_secs(20);
    let item = match name {
        "poll-admin-logout" => poll(&QUEUES.admin_logout, SHORT).await,
        "poll-admin-not-before" => poll(&QUEUES.not_before, SHORT).await,
        "poll-test-available" => poll(&QUEUES.test_available, SHORT).await,
        "poll-frontchannel-logout" => poll(&QUEUES.frontchannel, LONG).await,
        "poll-backchannel-raw-logout" => poll(&QUEUES.backchannel, LONG).await,
        _ => {
            // `new JWSInput(token).readJsonContent(LogoutToken.class)`.
            let Some(raw) = poll(&QUEUES.backchannel, LONG).await else {
                return uncaught(
                    realm,
                    &format!("org.keycloak.jose.jws.JWSInputException: {NPE}"),
                );
            };
            match read_jws(&raw, logout_token) {
                Ok(body) => Some(body),
                Err(e) => return failure(realm, e),
            }
        }
    };
    match item {
        Some(body) => sorted(json(Some(realm), 200, &body).with_content_type(JSON_TYPE)),
        None => no_content(request, realm),
    }
}

/// `POST clear-admin-actions`.
pub fn clear(request: &Request, realm: &Realm) -> Response {
    QUEUES
        .admin_logout
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    QUEUES
        .not_before
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    no_content(request, realm)
}

/// `GET`/`HEAD get-account-profile` (`@NoCache`, `@Produces(TEXT_HTML_UTF_8)`).
pub fn account_profile(request: &Request, realm: &Realm) -> Response {
    if !admits(request, "text/html") {
        return not_acceptable(request, realm);
    }
    let token = crate::admin::realms::query_param(request, "token");
    let uri = crate::admin::realms::query_param(request, "account-uri");
    let mut js = String::from("function getProfile() {\n");
    js.push_str(" var req = new XMLHttpRequest();\n");
    js.push_str(&format!(
        " req.open('GET', '{}', false);\n",
        uri.as_deref().unwrap_or("null")
    ));
    if let Some(token) = token {
        js.push_str(&format!(
            " req.setRequestHeader('Authorization', 'Bearer {token}');\n"
        ));
    }
    js.push_str(" req.setRequestHeader('Accept', 'application/json');\n");
    js.push_str(" req.send(null);\n");
    js.push_str(" document.getElementById('profileOutput').innerHTML=\"<span id='innerOutput'>\" + req.status + '///' + req.responseText; + \"</span>\"\n");
    js.push('}');
    let html = format!(
        "<html><head><title>Account Profile JS Test</title><script>\n{js}</script></head>\n<body onload='getProfile()'><div id='profileOutput'></div></body></html>"
    );
    let r = Response::new(200)
        .header("content-length", html.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "text/html;charset=utf-8");
    sorted(crate::admin::security_headers_by_media_type(r, request, Some(realm)).body(html))
}

/// The oracle's answers carry their headers sorted by name, `content-length` first.
pub fn sorted(mut r: Response) -> Response {
    r.headers.sort_by_key(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        (lower != "content-length", lower)
    });
    r
}

/// A 204 with the header set the request's content type selects.
pub(super) fn no_content(request: &Request, realm: &Realm) -> Response {
    sorted(crate::admin::security_headers_by_media_type(
        Response::new(204),
        request,
        Some(realm),
    ))
}

pub(super) trait WithContentType {
    fn with_content_type(self, value: &str) -> Self;
}

impl WithContentType for Response {
    fn with_content_type(mut self, value: &str) -> Self {
        for (name, v) in &mut self.headers {
            if name.eq_ignore_ascii_case("Content-Type") {
                *v = value.to_owned();
            }
        }
        self
    }
}

#[derive(Clone, Copy)]
enum ActionKind {
    Logout,
    PushNotBefore,
    TestAvailability,
}

/// Why reading a JWS failed, as `KeycloakErrorHandler` tells the cases of `JWSInputException(cause)` apart.
#[derive(Debug, PartialEq)]
enum Failure {
    /// Not a JWS (split, base64): the generic 500.
    Jws(String),
    /// A Jackson syntax error (`JsonParseException`): `invalid_request`.
    Syntax(String),
    /// Any other Jackson failure: `unknown_error`, "Cannot parse the JSON".
    Mapping(String),
    /// The content is JSON `null`: the queue refuses it.
    Null,
}

fn failure(realm: &Realm, failure: Failure) -> Response {
    let exception = |cause: &str| format!("org.keycloak.jose.jws.JWSInputException: {cause}");
    match failure {
        Failure::Jws(cause) => uncaught(realm, &exception(&cause)),
        Failure::Syntax(cause) => {
            let _ = uncaught(realm, &exception(&cause));
            json(Some(realm), 500, SYNTAX)
        }
        Failure::Mapping(cause) => {
            let _ = uncaught(realm, &exception(&cause));
            json(Some(realm), 500, MAPPING)
        }
        Failure::Null => uncaught(realm, NPE),
    }
}

/// `@Consumes(TEXT_PLAIN_UTF_8)`: no content type, or `text/plain` with any parameters.
fn consumes_text(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/plain")
    })
}

fn admin_action(request: &Request, realm: &Realm, kind: ActionKind) -> Response {
    if !consumes_text(request) {
        return json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type");
    }
    let data = String::from_utf8_lossy(&request.body);
    let read = match kind {
        ActionKind::Logout => read_jws(&data, |v| admin_action_json(v, LOGOUT_FIELDS)),
        ActionKind::PushNotBefore => read_jws(&data, |v| admin_action_json(v, NOT_BEFORE_FIELDS)),
        ActionKind::TestAvailability => read_jws(&data, |v| admin_action_json(v, &[])),
    };
    match read {
        Ok(body) => {
            let queue = match kind {
                ActionKind::Logout => &QUEUES.admin_logout,
                ActionKind::PushNotBefore => &QUEUES.not_before,
                ActionKind::TestAvailability => &QUEUES.test_available,
            };
            push(queue, body);
            no_content(request, realm)
        }
        Err(e) => failure(realm, e),
    }
}

/// `new JWSInput(wire).readJsonContent(type)`, the content re-serialized by `read`.
fn read_jws(
    wire: &str,
    read: impl Fn(&serde_json::Map<String, Value>) -> Result<String, String>,
) -> Result<String, Failure> {
    let jws = Jws::parse(wire).map_err(|cause| {
        if cause.starts_with("com.fasterxml.jackson.core.JsonParseException")
            || cause.starts_with("com.fasterxml.jackson.core.io.JsonEOFException")
        {
            Failure::Syntax(cause)
        } else if cause.starts_with("com.fasterxml.jackson.") {
            Failure::Mapping(cause)
        } else {
            Failure::Jws(cause)
        }
    })?;
    if jws.content.iter().all(u8::is_ascii_whitespace) {
        return Err(Failure::Mapping(
            "com.fasterxml.jackson.databind.exc.MismatchedInputException: No content to map due to end-of-input".into(),
        ));
    }
    let value: Value = serde_json::from_slice(&jws.content).map_err(|e| {
        let cause = format!("com.fasterxml.jackson.core.JsonParseException: {e}");
        if e.is_data() {
            Failure::Mapping(cause)
        } else {
            Failure::Syntax(cause)
        }
    })?;
    match value {
        Value::Null => Err(Failure::Null),
        Value::Object(map) => read(&map).map_err(Failure::Mapping),
        other => Err(Failure::Mapping(format!(
            "com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize from {}",
            kind_name(&other)
        ))),
    }
}

fn kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "Boolean value",
        Value::Number(_) => "Number value",
        Value::String(_) => "String value",
        Value::Array(_) => "Array value",
        Value::Object(_) => "Object value",
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Int,
    StrList,
}

const ADMIN_ACTION_FIELDS: &[(&str, Kind)] = &[
    ("id", Kind::Str),
    ("expiration", Kind::Int),
    ("resource", Kind::Str),
    ("action", Kind::Str),
];
const LOGOUT_FIELDS: &[(&str, Kind)] = &[
    ("adapterSessionIds", Kind::StrList),
    ("notBefore", Kind::Int),
    ("keycloakSessionIds", Kind::StrList),
];
const NOT_BEFORE_FIELDS: &[(&str, Kind)] = &[("notBefore", Kind::Int)];

fn mismatch(field: &str, v: &Value) -> String {
    format!(
        "com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize `{field}` from {}",
        kind_name(v)
    )
}

/// Jackson's `String` from a JSON scalar (`null` stays null).
pub(super) fn jackson_string(field: &str, v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(mismatch(field, v)),
    }
}

/// Jackson's `long`/`Long` from a JSON value: integers, floats truncated (`ACCEPT_FLOAT_AS_INT`), numeric strings.
pub(super) fn jackson_long(field: &str, v: &Value) -> Result<Option<i64>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64))
            .map(Some)
            .ok_or_else(|| mismatch(field, v)),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().filter(|f| f.is_finite()).map(|f| f.trunc() as i64))
            .map(Some)
            .ok_or_else(|| {
                format!("com.fasterxml.jackson.databind.exc.InvalidFormatException: Cannot deserialize `{field}` from String \"{s}\"")
            }),
        _ => Err(mismatch(field, v)),
    }
}

/// Jackson's `int` (a primitive: null is 0).
fn jackson_int(field: &str, v: &Value) -> Result<i32, String> {
    let n = jackson_long(field, v)?.unwrap_or(0);
    i32::try_from(n).map_err(|_| {
        format!(
            "com.fasterxml.jackson.core.exc.InputCoercionException: `{field}` out of range of int"
        )
    })
}

fn jackson_string_list(field: &str, v: &Value) -> Result<Option<Vec<Value>>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Array(items) => items
            .iter()
            .map(|item| Ok(jackson_string(field, item)?.map_or(Value::Null, Value::String)))
            .collect::<Result<Vec<_>, String>>()
            .map(Some),
        _ => Err(mismatch(field, v)),
    }
}

/// An `AdminAction` subclass read from `map` (unknown properties fail) and written back: `id`, `expiration`,
/// `resource`, `action`, then the subclass's own fields; null members left out, primitives always written.
fn admin_action_json(
    map: &serde_json::Map<String, Value>,
    own: &[(&str, Kind)],
) -> Result<String, String> {
    let fields: Vec<(&str, Kind)> = ADMIN_ACTION_FIELDS.iter().chain(own).copied().collect();
    if let Some(unknown) = map.keys().find(|k| !fields.iter().any(|(f, _)| f == k)) {
        return Err(format!(
            "com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException: Unrecognized field \"{unknown}\""
        ));
    }
    let mut out: Vec<(String, Value)> = Vec::new();
    for (name, kind) in fields {
        let v = map.get(name);
        let value = match kind {
            Kind::Int => Some(Value::from(match v {
                Some(v) => jackson_int(name, v)?,
                None => 0,
            })),
            Kind::Str => match v {
                Some(v) => jackson_string(name, v)?.map(Value::String),
                None => None,
            },
            Kind::StrList => match v {
                Some(v) => jackson_string_list(name, v)?.map(Value::Array),
                None => None,
            },
        };
        if let Some(value) = value {
            out.push((name.to_owned(), value));
        }
    }
    Ok(object(&out))
}

/// `LogoutToken` read from `map` (other claims kept) and written back.
fn logout_token(map: &serde_json::Map<String, Value>) -> Result<String, String> {
    let mut token = map.clone();
    // `StringOrArrayDeserializer`: a string or an array of strings.
    if let Some(aud) = map.get("aud") {
        let aud = match aud {
            Value::Null => Value::Null,
            Value::Array(_) => Value::Array(jackson_string_list("aud", aud)?.unwrap_or_default()),
            other => jackson_string("aud", other)?
                .map_or(Value::Null, |s| Value::Array(vec![Value::String(s)])),
        };
        token.insert("aud".into(), aud);
    }
    for field in ["exp", "nbf", "iat"] {
        if let Some(v) = map.get(field) {
            let n = jackson_long(field, v)?;
            token.insert(field.into(), n.map_or(Value::Null, Value::from));
        }
    }
    for field in ["jti", "iss", "sub", "typ", "azp", "sid"] {
        if let Some(v) = map.get(field) {
            let s = jackson_string(field, v)?;
            token.insert(field.into(), s.map_or(Value::Null, Value::String));
        }
    }
    if let Some(events) = map.get("events")
        && !matches!(events, Value::Null | Value::Object(_))
    {
        return Err(mismatch("events", events));
    }
    Ok(logout_token_json(token))
}

/// A `LogoutToken` written as `JsonSerialization` does: `JsonWebToken`'s fields in order, `sid`, `events`, then the
/// other claims; `typ` defaults to `Logout` and `events` to `{}` (the constructor's values), null members left out.
fn logout_token_json(mut token: serde_json::Map<String, Value>) -> String {
    token
        .entry("typ")
        .or_insert_with(|| Value::String("Logout".into()));
    token
        .entry("events")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    const ORDER: &[&str] = &[
        "exp", "nbf", "iat", "jti", "iss", "aud", "sub", "typ", "azp", "sid", "events",
    ];
    let mut out: Vec<(String, Value)> = Vec::new();
    for name in ORDER {
        match token.remove(*name) {
            None | Some(Value::Null) => {}
            // `StringOrArraySerializer`: one audience as a string.
            Some(Value::Array(mut a)) if *name == "aud" && a.len() == 1 => {
                out.push((name.to_string(), a.remove(0)))
            }
            Some(v) => out.push((name.to_string(), v)),
        }
    }
    out.extend(token.into_iter().filter(|(_, v)| !v.is_null()));
    object(&out)
}

fn object(members: &[(String, Value)]) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), v))
        .collect();
    format!("{{{}}}", body.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logout_action_round_trip_drops_nulls_and_coerces_ints() {
        let map = serde_json::from_str::<Value>(
            r#"{"adapterSessionIds":[],"keycloakSessionIds":null,"expiration":"7","notBefore":1}"#,
        )
        .unwrap();
        assert_eq!(
            admin_action_json(map.as_object().unwrap(), LOGOUT_FIELDS).unwrap(),
            r#"{"expiration":7,"adapterSessionIds":[],"notBefore":1}"#
        );
    }

    #[test]
    fn admin_actions_refuse_unknown_properties() {
        let map = serde_json::from_str::<Value>(r#"{"zzz":1}"#).unwrap();
        assert!(admin_action_json(map.as_object().unwrap(), &[]).is_err());
    }

    #[test]
    fn logout_token_defaults_and_single_audience() {
        let map =
            serde_json::from_str::<Value>(r#"{"aud":["a"],"events":null,"exp":1.5}"#).unwrap();
        assert_eq!(
            logout_token(map.as_object().unwrap()).unwrap(),
            r#"{"exp":1,"aud":"a","typ":"Logout"}"#
        );
    }

    #[tokio::test]
    async fn an_empty_poll_waits_its_timeout() {
        let queue = Mutex::new(VecDeque::new());
        let start = tokio::time::Instant::now();
        assert_eq!(poll(&queue, Duration::from_millis(200)).await, None);
        assert!(start.elapsed() >= Duration::from_millis(200));
        push(&queue, "x".into());
        push(&queue, "y".into());
        assert_eq!(
            poll(&queue, Duration::from_secs(10)).await.as_deref(),
            Some("x")
        );
    }
}
