//! The event store endpoints of `TestingResourceProvider`: `EventStoreProvider` (`JpaEventStoreProvider`
//! over `EVENT_ENTITY` / `ADMIN_EVENT_ENTITY`) read and written directly, without the admin API's permission checks
//! and with `JpaEventQuery` / `JpaAdminEventQuery`'s own semantics:
//!
//! - `clear-event-store-for-realm`, `clear-admin-event-store-for-realm`, `clear-admin-event-store-older-than` (`GET`):
//!   the realm named by id (`getRealm(realmId)`), `ErrorResponse.error("Realm not found", 404)` otherwise;
//! - `clear-expired-events` (`GET`): `clearExpiredEvents` and `clearExpiredAdminEvents`, the realms'
//!   `eventsExpiration` and `adminEventsExpiration`;
//! - `query-events`, `query-admin-events` (`GET`, `@NoCache`): every realm unless `realmId` is given, newest first,
//!   `yyyy-MM-dd` dates (`SimpleDateFormat`, lenient, UTC); `query-events` pages only when asked, `query-admin-events`
//!   pages 0/100 as soon as `first` or `max` is given;
//! - `on-event` (`PUT`), `on-admin-event` (`POST`): an `EventRepresentation` / `AdminEventRepresentation` stored as
//!   given, with a new id (`repToModel`).

use serde_json::{Value, json};

use super::{
    Params, REALM_NOT_FOUND_ERROR_MESSAGE, consumes_json, json_answer, no_content, uncaught,
};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self as rest_json, BindError, Class, Json, Shape};
use crate::oidc::event::EVENT_TYPES;
use crate::realm::Realm;
use crate::store::{self, Write};

const OPERATION_TYPES: [&str; 4] = ["CREATE", "UPDATE", "DELETE", "ACTION"];
const NULL_KEYS: &str = "java.lang.NullPointerException: Null keys are not supported!";

const EVENT_REPRESENTATION: Class = Class {
    name: "EventRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("time", Shape::Long),
        ("type", Shape::Str),
        ("realmId", Shape::Str),
        ("clientId", Shape::Str),
        ("userId", Shape::Str),
        ("sessionId", Shape::Str),
        ("ipAddress", Shape::Str),
        ("error", Shape::Str),
        ("details", Shape::Map(&Shape::Str)),
    ],
};

const AUTH_DETAILS_REPRESENTATION: Class = Class {
    name: "AuthDetailsRepresentation",
    properties: &[
        ("realmId", Shape::Str),
        ("clientId", Shape::Str),
        ("userId", Shape::Str),
        ("ipAddress", Shape::Str),
    ],
};

const ADMIN_EVENT_REPRESENTATION: Class = Class {
    name: "AdminEventRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("time", Shape::Long),
        ("realmId", Shape::Str),
        ("authDetails", Shape::Class(&AUTH_DETAILS_REPRESENTATION)),
        ("operationType", Shape::Str),
        ("resourceType", Shape::Str),
        ("resourcePath", Shape::Str),
        ("representation", Shape::Str),
        ("error", Shape::Str),
        ("details", Shape::Map(&Shape::Str)),
    ],
};

fn store_error(realm: &Realm, e: &str) -> Response {
    uncaught(realm, &format!("java.lang.RuntimeException: {e}"))
}

/// `session.realms().getRealm(realmId)`: by id; a null id fails in the realm cache.
fn realm_by_id(realm: &Realm, params: &Params) -> Result<std::sync::Arc<Realm>, Response> {
    let Some(id) = params.one("realmId") else {
        return Err(uncaught(realm, NULL_KEYS));
    };
    crate::realm::realm_by_id(&id)
        .ok_or_else(|| json_answer(Some(realm), 404, REALM_NOT_FOUND_ERROR_MESSAGE))
}

/// `clear-event-store-for-realm` / `clear-admin-event-store-for-realm`: `eventStore.clear(realm)` /
/// `clearAdmin(realm)`.
pub async fn clear(request: &Request, realm: &Realm, admin: bool) -> Response {
    let params = Params::of(request);
    let target = match realm_by_id(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let table = if admin {
        "admin_event_entity"
    } else {
        "event_entity"
    };
    let delete = Write::Delete {
        table,
        key: vec![("realm_id", json!(target.id))],
    };
    match store::backend().execute(&[delete]).await {
        Ok(()) => no_content(request, realm),
        Err(e) => store_error(realm, &e),
    }
}

/// The ids of the rows of `table` matching `keep`.
async fn ids_where(
    table: &str,
    key: &[(&str, Value)],
    keep: impl Fn(&crate::realm::Row) -> bool,
) -> Result<Vec<String>, String> {
    let rows = store::backend().select(table, key).await?;
    Ok(rows
        .iter()
        .filter(|r| keep(r))
        .filter_map(|r| r.value("id").as_str().map(str::to_owned))
        .collect())
}

/// `clear-admin-event-store-older-than`: `clearAdmin(realm, olderThan)`, the rows with `time < olderThan`; a missing
/// `olderThan` is the primitive's 0, one `Long.valueOf` rejects is a 404.
pub async fn clear_admin_older_than(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let older_than = match params.one("olderThan").map(|v| v.parse::<i64>()) {
        None => 0,
        Some(Ok(v)) => v,
        Some(Err(_)) => return super::not_found(realm),
    };
    let target = match realm_by_id(realm, &params) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let ids = match ids_where(
        "admin_event_entity",
        &[("realm_id", json!(target.id))],
        |r| {
            r.value("admin_event_time")
                .as_i64()
                .is_some_and(|t| t < older_than)
        },
    )
    .await
    {
        Ok(ids) => ids,
        Err(e) => return store_error(realm, &e),
    };
    let delete = Write::DeleteIn {
        table: "admin_event_entity",
        column: "id",
        values: ids,
    };
    match store::backend().execute(&[delete]).await {
        Ok(()) => no_content(request, realm),
        Err(e) => store_error(realm, &e),
    }
}

/// `clear-expired-events`: `eventStore.clearExpiredEvents()` then `session.invalidate(JPA_EVENT_STORE)`
/// (`clearExpiredAdminEvents`), the scheduled `ClearExpiredEvents` and `ClearExpiredAdminEvents` run at once.
pub async fn clear_expired(request: &Request, realm: &Realm) -> Response {
    let result = async {
        crate::admin::event_store::clear_expired_events().await?;
        crate::admin::event_store::clear_expired_admin_events().await
    };
    match result.await {
        Ok(()) => no_content(request, realm),
        Err(e) => store_error(realm, &e),
    }
}

/// `new SimpleDateFormat("yyyy-MM-dd").parse(date)` in UTC (the server's default zone in the image): lenient, so
/// fields overflow into the next (`1969-13-01` is 1970-01-01) and text after the day is ignored; epoch milliseconds
/// of the day's start.
pub fn simple_date(value: &str) -> Option<i64> {
    fn digits(s: &str) -> Option<(i64, &str)> {
        let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        if end == 0 || end > 18 {
            return None;
        }
        Some((s[..end].parse().ok()?, &s[end..]))
    }
    let (y, rest) = digits(value)?;
    let (m, rest) = digits(rest.strip_prefix('-')?)?;
    let (d, _) = digits(rest.strip_prefix('-')?)?;
    let months = y * 12 + (m - 1);
    let (y, m) = (months.div_euclid(12), months.rem_euclid(12) + 1);
    // Days from the civil date (Howard Hinnant's algorithm), then the day-of-month offset (lenient overflow).
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468 + (d - 1);
    days.checked_mul(86_400_000)
}

/// `formatDate(date, paramName)`: the `BadRequestException`'s 400 for a date `SimpleDateFormat` rejects.
fn date_param(
    realm: &Realm,
    params: &Params,
    name: &str,
    label: &str,
) -> Result<Option<i64>, Response> {
    match params.one(name) {
        None => Ok(None),
        Some(v) => simple_date(&v).map(Some).ok_or_else(|| {
            let message = format!("Invalid value for '{label}', expected format is yyyy-MM-dd");
            json_answer(
                Some(realm),
                400,
                &format!(r#"{{"error":{}}}"#, json_string(&message)),
            )
        }),
    }
}

/// `@QueryParam Integer`: `Integer.valueOf`, a 404 for anything else.
fn int_param(realm: &Realm, params: &Params, name: &str) -> Result<Option<i64>, Response> {
    match params.one(name) {
        None => Ok(None),
        Some(v) => v
            .parse::<i32>()
            .map(|i| Some(i64::from(i)))
            .map_err(|_| super::not_found(realm)),
    }
}

/// `paginateQuery`: a negative first or max is not applied.
fn page<T>(items: Vec<T>, first: Option<i64>, max: Option<i64>) -> Vec<T> {
    let skip = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
    let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
    items.into_iter().skip(skip).take(take).collect()
}

/// A stored column as JSON text, `None` for null.
fn column(r: &crate::realm::Row, c: &str) -> Option<String> {
    Some(r.value(c))
        .filter(|v| !v.is_null())
        .map(Value::to_string)
}

/// `getDetailsJson()` as a JSON object: `EventEntity` reads the long-value column before `details_json`.
fn details(r: &crate::realm::Row) -> Option<String> {
    let long = r.value("details_json_long_value");
    let text = if long.is_string() {
        long
    } else {
        r.value("details_json")
    };
    text.as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| v.is_object())
        .map(|v| v.to_string())
}

/// An object of the given members, null ones left out (`NON_NULL`).
fn object(members: Vec<(&str, Option<String>)>) -> String {
    let parts: Vec<String> = members
        .into_iter()
        .filter_map(|(k, v)| Some(format!("{}:{}", json_string(k), v?)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn listing(realm: &Realm, items: Vec<String>) -> Response {
    let body = format!("[{}]", items.join(","));
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(realm), true).body(body)
}

/// The rows of `table`, of one realm or all, newest first (`orderByDescTime`).
async fn rows_newest_first(
    table: &str,
    time: &str,
    realm_id: Option<&str>,
) -> Result<store::Rows, String> {
    let key: Vec<(&str, Value)> = realm_id
        .map(|id| ("realm_id", json!(id)))
        .into_iter()
        .collect();
    let mut rows = store::backend().select(table, &key).await?;
    let at = rows.0.columns.iter().position(|c| c == time);
    // A stable sort on the reversed physical order: rows of the same time come newest-inserted first.
    rows.0.rows.reverse();
    rows.0
        .rows
        .sort_by_key(|values| std::cmp::Reverse(at.and_then(|i| values[i].as_i64()).unwrap_or(0)));
    Ok(rows)
}

/// `query-events`.
pub async fn query_events(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let types = params.all("type");
    // `@QueryParam Integer` conversion happens before the method runs.
    let (first, max) = match (
        int_param(realm, &params, "first"),
        int_param(realm, &params, "max"),
    ) {
        (Ok(f), Ok(m)) => (f, m),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    if let Some(t) = types.iter().find(|t| !EVENT_TYPES.contains(&t.as_str())) {
        return uncaught(
            realm,
            &format!(
                "java.lang.IllegalArgumentException: No enum constant org.keycloak.events.EventType.{t}"
            ),
        );
    }
    let from = match date_param(realm, &params, "dateFrom", "Date(From)") {
        Ok(v) => v,
        Err(r) => return r,
    };
    // `JpaEventQuery.toDate(Date)`: the end of that day.
    let to = match date_param(realm, &params, "dateTo", "Date(To)") {
        Ok(v) => v.map(|t| t + 86_399_999),
        Err(r) => return r,
    };
    let rows = match rows_newest_first(
        "event_entity",
        "event_time",
        params.one("realmId").as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return store_error(realm, &e),
    };
    let eq = |r: &crate::realm::Row, c: &str, p: &str| {
        params
            .one(p)
            .is_none_or(|v| r.value(c).as_str() == Some(&v))
    };
    let matching: Vec<String> = rows
        .iter()
        .filter(|r| {
            let t = r.value("event_time").as_i64().unwrap_or(0);
            from.is_none_or(|f| t >= f)
                && to.is_none_or(|x| t <= x)
                && eq(r, "client_id", "client")
                && eq(r, "user_id", "user")
                && eq(r, "ip_address", "ipAddress")
                && (types.is_empty()
                    || r.value("type")
                        .as_str()
                        .is_some_and(|v| types.iter().any(|t| t == v)))
        })
        .map(|r| {
            object(vec![
                ("id", column(&r, "id")),
                ("time", column(&r, "event_time")),
                ("type", column(&r, "type")),
                ("realmId", column(&r, "realm_id")),
                ("clientId", column(&r, "client_id")),
                ("userId", column(&r, "user_id")),
                ("sessionId", column(&r, "session_id")),
                ("ipAddress", column(&r, "ip_address")),
                ("error", column(&r, "error")),
                ("details", details(&r)),
            ])
        })
        .collect();
    listing(realm, page(matching, first, max))
}

/// `SQL LIKE` with `%` (from `*`) and `_` wildcards.
fn like(value: &str, pattern: &str) -> bool {
    fn go(v: &[char], p: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some('%') => (0..=v.len()).any(|i| go(&v[i..], &p[1..])),
            Some('_') => !v.is_empty() && go(&v[1..], &p[1..]),
            Some(c) => v.first() == Some(c) && go(&v[1..], &p[1..]),
        }
    }
    let v: Vec<char> = value.chars().collect();
    let p: Vec<char> = pattern.replace('*', "%").chars().collect();
    go(&v, &p)
}

/// `query-admin-events`.
pub async fn query_admin_events(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let (first, max) = match (
        int_param(realm, &params, "first"),
        int_param(realm, &params, "max"),
    ) {
        (Ok(f), Ok(m)) => (f, m),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let operations = params.all("operationTypes");
    if let Some(t) = operations
        .iter()
        .find(|t| !OPERATION_TYPES.contains(&t.as_str()))
    {
        return uncaught(
            realm,
            &format!(
                "java.lang.IllegalArgumentException: No enum constant org.keycloak.events.admin.OperationType.{t}"
            ),
        );
    }
    let from = match date_param(realm, &params, "dateFrom", "Date(From)") {
        Ok(v) => v,
        Err(r) => return r,
    };
    // `JpaAdminEventQuery.toTime(Date)`: the day's start, not its end.
    let to = match date_param(realm, &params, "dateTo", "Date(To)") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (first, max) = if first.is_some() || max.is_some() {
        (Some(first.unwrap_or(0)), Some(max.unwrap_or(100)))
    } else {
        (None, None)
    };
    let rows = match rows_newest_first(
        "admin_event_entity",
        "admin_event_time",
        params.one("realmId").as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return store_error(realm, &e),
    };
    let eq = |r: &crate::realm::Row, c: &str, p: &str| {
        params
            .one(p)
            .is_none_or(|v| r.value(c).as_str() == Some(&v))
    };
    let path = params.one("resourcePath");
    let matching: Vec<String> = rows
        .iter()
        .filter(|r| {
            let t = r.value("admin_event_time").as_i64().unwrap_or(0);
            from.is_none_or(|f| t >= f)
                && to.is_none_or(|x| t <= x)
                && eq(r, "auth_realm_id", "authRealm")
                && eq(r, "auth_client_id", "authClient")
                && eq(r, "auth_user_id", "authUser")
                && eq(r, "ip_address", "authIpAddress")
                && path.as_deref().is_none_or(|p| {
                    r.value("resource_path")
                        .as_str()
                        .is_some_and(|v| like(v, p))
                })
                && (operations.is_empty()
                    || r.value("operation_type")
                        .as_str()
                        .is_some_and(|v| operations.iter().any(|o| o == v)))
        })
        .map(|r| {
            let auth = object(vec![
                ("realmId", column(&r, "auth_realm_id")),
                ("clientId", column(&r, "auth_client_id")),
                ("userId", column(&r, "auth_user_id")),
                ("ipAddress", column(&r, "ip_address")),
            ]);
            object(vec![
                ("id", column(&r, "id")),
                ("time", column(&r, "admin_event_time")),
                ("realmId", column(&r, "realm_id")),
                ("authDetails", Some(auth)),
                ("operationType", column(&r, "operation_type")),
                ("resourceType", column(&r, "resource_type")),
                ("resourcePath", column(&r, "resource_path")),
                ("representation", column(&r, "representation")),
                ("error", column(&r, "error")),
                ("details", details(&r)),
            ])
        })
        .collect();
    listing(realm, page(matching, first, max))
}

/// A bound body: its members, or the answer for one that does not bind (`None` members for a null entity).
pub(super) fn bind(
    request: &Request,
    realm: &Realm,
    class: &'static Class,
) -> Result<Option<Vec<(String, Json)>>, Response> {
    if !consumes_json(request) {
        return Err(super::unsupported(realm));
    }
    match rest_json::bind(&request.body, class) {
        Ok(Json::Object(members)) => Ok(Some(members)),
        Ok(_) => Err(json_answer(
            Some(realm),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        )),
        Err((BindError::Null, _)) => Ok(None),
        Err((
            BindError::Unrecognized {
                field,
                line,
                column,
            },
            class,
        )) => {
            let message = format!(
                "Invalid json representation for {class}. Unrecognized field \"{field}\" at line {line} column {column}."
            );
            Err(json_answer(
                Some(realm),
                400,
                &format!(r#"{{"error":{}}}"#, json_string(&message)),
            ))
        }
        Err((BindError::Mapping | BindError::Overflow, _)) => Err(json_answer(
            Some(realm),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        )),
        Err((BindError::Syntax, _)) => Err(json_answer(
            Some(realm),
            400,
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#,
        )),
    }
}

/// A `List<EventType>` body (`addEventsToEmailEventListenerProvider`): Jackson reads each element as an enum
/// constant by exact name or by ordinal number, a `null` element stays a null; any other element is a mapping error
/// and the whole body is refused. `None` for an empty body or a JSON `null`.
pub(super) fn bind_event_types(
    request: &Request,
    realm: &Realm,
) -> Result<Option<Vec<String>>, Response> {
    if !consumes_json(request) {
        return Err(super::unsupported(realm));
    }
    let mapping = || {
        json_answer(
            Some(realm),
            400,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        )
    };
    match rest_json::bind_shape(&request.body, Shape::List(&Shape::Any), "List") {
        Ok(Json::Array(items)) => {
            let mut types = Vec::new();
            for item in items {
                match item {
                    Json::Null => {}
                    Json::String(name) if EVENT_TYPES.contains(&name.as_str()) => types.push(name),
                    Json::Number(n) => {
                        match n.parse::<usize>().ok().and_then(|i| EVENT_TYPES.get(i)) {
                            Some(name) => types.push((*name).to_owned()),
                            None => return Err(mapping()),
                        }
                    }
                    _ => return Err(mapping()),
                }
            }
            Ok(Some(types))
        }
        Ok(_)
        | Err((BindError::Mapping | BindError::Overflow | BindError::Unrecognized { .. }, _)) => {
            Err(mapping())
        }
        Err((BindError::Null, _)) => Ok(None),
        Err((BindError::Syntax, _)) => Err(json_answer(
            Some(realm),
            400,
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#,
        )),
    }
}

fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    // Jackson sets each property in document order: the last occurrence wins.
    members
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// A `String` property's value: scalars bound as their text (Jackson's coercion), null otherwise.
fn scalar(v: Option<&Json>) -> Value {
    match v {
        Some(Json::String(s) | Json::Number(s)) => Value::String(s.clone()),
        Some(Json::Bool(b)) => Value::String(b.to_string()),
        _ => Value::Null,
    }
}

fn text(members: &[(String, Json)], name: &str) -> Value {
    scalar(member(members, name))
}

/// `Event.maxLength(string, 255)` of the `realmId`, `clientId`, `userId` and `sessionId` setters: a longer value
/// keeps its first 254 UTF-16 units.
fn text_max(members: &[(String, Json)], name: &str) -> Value {
    match text(members, name) {
        Value::String(s) if s.encode_utf16().count() > 255 => {
            let units: Vec<u16> = s.encode_utf16().take(254).collect();
            Value::String(String::from_utf16_lossy(&units))
        }
        other => other,
    }
}

/// A `long` property: null or absent is 0; a string holds the number (bound already).
fn long(members: &[(String, Json)], name: &str) -> i64 {
    match member(members, name) {
        Some(Json::Number(n) | Json::String(n)) => n
            .trim()
            .parse::<i64>()
            .or_else(|_| n.trim().parse::<f64>().map(|f| f as i64))
            .unwrap_or(0),
        _ => 0,
    }
}

/// `setDetails(...)`: the map as `JsonSerialization` writes it (null values left out), or null without one.
fn details_json(members: &[(String, Json)]) -> Value {
    let Some(Json::Object(entries)) = member(members, "details") else {
        return Value::Null;
    };
    let parts: Vec<String> = entries
        .iter()
        .filter_map(|(k, v)| match scalar(Some(v)) {
            Value::String(s) => Some(format!("{}:{}", json_string(k), json_string(&s))),
            _ => None,
        })
        .collect();
    Value::String(format!("{{{}}}", parts.join(",")))
}

/// `on-event`: `eventStore.onEvent(repToModel(rep))`, a `void` method (204).
pub async fn on_event(request: &Request, realm: &Realm) -> Response {
    let members = match bind(request, realm, &EVENT_REPRESENTATION) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.representations.idm.EventRepresentation.getClientId()" because "rep" is null"#,
            );
        }
        Err(r) => return r,
    };
    let event_type = text(&members, "type");
    match event_type.as_str() {
        None => return uncaught(realm, "java.lang.NullPointerException: Name is null"),
        Some(t) if !EVENT_TYPES.contains(&t) => {
            return uncaught(
                realm,
                &format!(
                    "java.lang.IllegalArgumentException: No enum constant org.keycloak.events.EventType.{t}"
                ),
            );
        }
        Some(_) => {}
    }
    let insert = Write::Insert {
        table: "event_entity",
        values: vec![
            ("id", Value::String(crate::crypto::uuid_v4())),
            ("client_id", text_max(&members, "clientId")),
            ("details_json", Value::Null),
            ("error", text(&members, "error")),
            ("ip_address", text(&members, "ipAddress")),
            ("realm_id", text_max(&members, "realmId")),
            ("session_id", text_max(&members, "sessionId")),
            ("event_time", Value::from(long(&members, "time"))),
            ("type", event_type),
            ("user_id", text_max(&members, "userId")),
            ("details_json_long_value", details_json(&members)),
        ],
    };
    match store::backend().execute(&[insert]).await {
        Ok(()) => no_content(request, realm),
        Err(e) => store_error(realm, &e),
    }
}

/// `on-admin-event`: `eventStore.onEvent(repToModel(rep), includeRepresentation)` (`Boolean.valueOf` of the query
/// parameter); the representation's details are not copied.
pub async fn on_admin_event(request: &Request, realm: &Realm) -> Response {
    let include = Params::of(request)
        .one("includeRepresentation")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let members = match bind(request, realm, &ADMIN_EVENT_REPRESENTATION) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return uncaught(
                realm,
                r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.representations.idm.AdminEventRepresentation.getAuthDetails()" because "rep" is null"#,
            );
        }
        Err(r) => return r,
    };
    let Some(Json::Object(auth)) = member(&members, "authDetails") else {
        return uncaught(
            realm,
            r#"java.lang.NullPointerException: Cannot invoke "org.keycloak.representations.idm.AuthDetailsRepresentation.getClientId()" because "rep" is null"#,
        );
    };
    let operation = text(&members, "operationType");
    match operation.as_str() {
        None => return uncaught(realm, "java.lang.NullPointerException: Name is null"),
        Some(o) if !OPERATION_TYPES.contains(&o) => {
            return uncaught(
                realm,
                &format!(
                    "java.lang.IllegalArgumentException: No enum constant org.keycloak.events.admin.OperationType.{o}"
                ),
            );
        }
        Some(_) => {}
    }
    let insert = Write::Insert {
        table: "admin_event_entity",
        values: vec![
            ("id", Value::String(crate::crypto::uuid_v4())),
            ("admin_event_time", Value::from(long(&members, "time"))),
            ("realm_id", text(&members, "realmId")),
            ("operation_type", operation),
            ("auth_realm_id", text(auth, "realmId")),
            ("auth_client_id", text(auth, "clientId")),
            ("auth_user_id", text(auth, "userId")),
            ("ip_address", text(auth, "ipAddress")),
            ("resource_path", text(&members, "resourcePath")),
            (
                "representation",
                if include {
                    text(&members, "representation")
                } else {
                    Value::Null
                },
            ),
            ("error", text(&members, "error")),
            ("resource_type", text(&members, "resourceType")),
            ("details_json", Value::Null),
        ],
    };
    match store::backend().execute(&[insert]).await {
        Ok(()) => no_content(request, realm),
        Err(e) => store_error(realm, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_parse_as_lenient_simple_date_format() {
        assert_eq!(simple_date("1970-01-02"), Some(86_400_000));
        assert_eq!(simple_date("1970-01-02xyz"), Some(86_400_000));
        assert_eq!(simple_date("1969-13-01"), Some(0));
        assert_eq!(simple_date("1970-01-00"), Some(-86_400_000));
        assert_eq!(simple_date("2026-10-03"), Some(1_790_985_600_000));
        assert_eq!(simple_date("86400000"), None);
        assert_eq!(simple_date("2020/01/01"), None);
        assert_eq!(simple_date("x"), None);
    }

    #[test]
    fn resource_paths_match_as_sql_like() {
        assert!(like("users/1", "users/*"));
        assert!(like("users/1", "users_1"));
        assert!(!like("clients/2", "users/*"));
    }

    #[test]
    fn paging_ignores_negative_values() {
        assert_eq!(page(vec![1, 2, 3], Some(-1), Some(-1)), vec![1, 2, 3]);
        assert_eq!(page(vec![1, 2, 3], Some(1), Some(1)), vec![2]);
        assert_eq!(page(vec![1, 2, 3], None, Some(0)), Vec::<i32>::new());
    }
}
