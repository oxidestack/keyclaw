//! `TimeOffSetRealmResourceProvider` (`keycloak-test-framework-remote-providers` 26.5.3), the realm resource
//! `testing-timeoffset`: `GET` answers `{"offset":n}`, `PUT {"offset":n}` moves Keycloak's clock ([`crate::clock`]),
//! as `Time.setOffset` does inside Keycloak. The body binds to a `Map<String, Integer>` through Jackson.

use crate::http1::{Request, Response};
use crate::json::{self, BindError, Json, Shape};
use crate::realm::Realm;
use crate::realm::http::security_headers;

pub const ID: &str = "testing-timeoffset";

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
const SERVER_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;

/// A JSON answer with the REST security headers.
pub(super) fn json(realm: Option<&Realm>, status: u16, body: &str) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    security_headers(r, realm, true).body(body.to_owned())
}

/// `KeycloakErrorHandler` for an exception the resource throws: an ERROR line and a 500.
pub(super) fn uncaught(realm: &Realm, exception: &str) -> Response {
    log_uncaught(exception);
    json(Some(realm), 500, SERVER_ERROR)
}

/// The handler's ERROR line for an uncaught `exception`.
pub(super) fn log_uncaught(exception: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services.error.KeycloakErrorHandler",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!("Uncaught server error: {exception}"),
    });
}

/// `/realms/{realm}/testing-timeoffset[/{sub}]`.
pub fn handle(request: &Request, realm: &str, sub: &str) -> Response {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        return json(None, 404, REALM_NOT_FOUND);
    };
    let realm = &*realm;
    if !sub.is_empty() {
        return json(Some(realm), 404, NOT_FOUND);
    }
    match request.method.as_str() {
        "GET" => {
            let body = format!(r#"{{"offset":{}}}"#, crate::clock::offset());
            let r = Response::new(200)
                .header("content-length", body.len().to_string())
                .header("Content-Type", "application/json;charset=UTF-8");
            security_headers(r, Some(realm), true).body(body)
        }
        "HEAD" => security_headers(
            Response::new(200).header("Content-Type", "application/json;charset=UTF-8"),
            Some(realm),
            true,
        ),
        "OPTIONS" => {
            crate::admin::automatic_options(request, Some(realm), "HEAD, GET, OPTIONS, PUT")
        }
        "PUT" => put(request, realm),
        _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
    }
}

/// `@Consumes(APPLICATION_JSON)`: no content type is taken as JSON; parameters and case do not matter.
fn consumes_json(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("application/json")
    })
}

/// Why a member's value does not bind to `Integer`.
#[derive(Debug, PartialEq)]
enum Unbound {
    /// An integral number beyond `int`: Jackson's `InputCoercionException`, a read error, not a mapping one.
    Overflow,
    Mapping,
}

/// `Integer` from one JSON value as Jackson coerces it: `None` for `null` (and `""`, which coerces to null).
fn integer(v: &Json) -> Result<Option<i32>, Unbound> {
    match v {
        Json::Null => Ok(None),
        Json::Number(n) if !n.contains(['.', 'e', 'E']) => {
            n.parse::<i32>().map(Some).map_err(|_| Unbound::Overflow)
        }
        Json::Number(n) => {
            // `ACCEPT_FLOAT_AS_INT`: the fraction is truncated.
            let f: f64 = n.parse().map_err(|_| Unbound::Mapping)?;
            if f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX) {
                Ok(Some(f.trunc() as i32))
            } else {
                Err(Unbound::Mapping)
            }
        }
        Json::String(s) if s.trim().is_empty() => Ok(None),
        Json::String(s) => s
            .trim()
            .parse::<i32>()
            .map(Some)
            .map_err(|_| Unbound::Mapping),
        _ => Err(Unbound::Mapping),
    }
}

/// What a body binds to: the map's members (`None` for a null map), or the answer for a body that does not bind.
fn bind(body: &[u8]) -> Result<Option<Vec<(String, Option<i32>)>>, &'static str> {
    const MAPPING: &str =
        r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#;
    const SYNTAX: &str =
        r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#;
    const OVERFLOW: &str =
        r#"{"error":"HTTP 400 Bad Request","error_description":"Cannot parse the JSON"}"#;
    let members = match json::bind_shape(body, Shape::Map(&Shape::Any), "Map") {
        Err((BindError::Null, _)) => return Ok(None),
        Err((BindError::Syntax, _)) => return Err(SYNTAX),
        Err(_) => return Err(MAPPING),
        Ok(Json::Object(members)) => members,
        Ok(_) => return Err(MAPPING),
    };
    // Members bind in document order: the first that does not decides.
    members
        .into_iter()
        .map(|(k, v)| match integer(&v) {
            Ok(n) => Ok((k, n)),
            Err(Unbound::Overflow) => Err(OVERFLOW),
            Err(Unbound::Mapping) => Err(MAPPING),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// `setTimeOffset(Map<String, Integer> time)`.
fn put(request: &Request, realm: &Realm) -> Response {
    if !consumes_json(request) {
        return json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type");
    }
    let time = match bind(&request.body) {
        Err(body) => return json(Some(realm), 400, body),
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "java.util.Map.containsKey(Object)" because "time" is null"#,
            );
        }
        Ok(Some(time)) => time,
    };
    // A `HashMap`: a repeated key keeps its last value.
    let Some((_, offset)) = time.iter().rev().find(|(k, _)| k == "offset") else {
        return security_headers(Response::new(400), Some(realm), true)
            .header("content-length", "0");
    };
    let Some(offset) = offset else {
        return uncaught(
            realm,
            r#"java.lang.NullPointerException: Cannot invoke "java.lang.Integer.intValue()" because the return value of "java.util.Map.get(Object)" is null"#,
        );
    };
    crate::clock::set_offset(*offset);
    security_headers(
        Response::new(200).header("Content-Type", "application/json"),
        Some(realm),
        true,
    )
    .header("content-length", "0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_as_jackson_map_of_integer() {
        assert_eq!(
            bind(br#"{"offset":10}"#),
            Ok(Some(vec![("offset".into(), Some(10))]))
        );
        assert_eq!(
            bind(br#"{"offset":"5"}"#),
            Ok(Some(vec![("offset".into(), Some(5))]))
        );
        assert_eq!(
            bind(br#"{"offset":1.5}"#),
            Ok(Some(vec![("offset".into(), Some(1))]))
        );
        assert_eq!(bind(br#"{"offset":-7,"x":1}"#).unwrap().unwrap().len(), 2);
        assert_eq!(
            bind(br#"{"offset":null}"#),
            Ok(Some(vec![("offset".into(), None)]))
        );
        assert_eq!(bind(b""), Ok(None));
        assert!(
            bind(br#"{"offset":true}"#)
                .unwrap_err()
                .contains("unknown_error")
        );
        assert!(bind(b"[]").unwrap_err().contains("unknown_error"));
        assert!(
            bind(br#"{"offset":10,"x":"y"}"#)
                .unwrap_err()
                .contains("unknown_error")
        );
        assert!(
            bind(br#"{"offset":99999999999}"#)
                .unwrap_err()
                .contains("HTTP 400 Bad Request")
        );
        assert!(bind(b"nope").unwrap_err().contains("invalid_request"));
    }
}
