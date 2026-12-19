//! The realm's stored events through the admin API (`RealmAdminResource.getEvents` / `clearEvents` on `events` and
//! `admin-events`, `JpaEventQuery` / `JpaAdminEventQuery`): `GET` lists the `EVENT_ENTITY` / `ADMIN_EVENT_ENTITY` rows
//! of the realm with the query's filters, newest first unless `direction=asc`; `DELETE` removes them all. `GET
//! events/config` reads the realm's events settings (`PUT` is `realm_update::events_config`).

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::{SERVER_ERROR, entity, error, warn};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::store::{self, Write};

/// `Constants.DEFAULT_MAX_RESULTS`.
const DEFAULT_MAX_RESULTS: i64 = 100;

/// `OperationType` names.
const OPERATION_TYPES: [&str; 4] = ["CREATE", "UPDATE", "DELETE", "ACTION"];

/// Every value of a repeated query parameter, decoded.
fn query_params(request: &Request, name: &str) -> Vec<String> {
    let Some((_, query)) = request.target.split_once('?') else {
        return Vec::new();
    };
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::realm::http::percent_decode(k) == name)
                .then(|| crate::realm::http::percent_decode(&v.replace('+', " ")))
        })
        .collect()
}

fn query_param(request: &Request, name: &str) -> Option<String> {
    query_params(request, name).into_iter().next()
}

fn bad_request(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        400,
        format!(r#"{{"error":{}}}"#, crate::json::json_string(message)),
    )
}

/// `DateUtil.toStartOfDay` / `toEndOfDay`: `yyyy-MM-dd` (UTC) or epoch milliseconds.
fn date(value: &str, end: bool) -> Option<i64> {
    if !value.contains('-') {
        return value.parse().ok();
    }
    let mut parts = value.splitn(3, '-');
    let (y, m, d): (i64, i64, i64) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || value.len() != 10 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let start = days * 86_400_000;
    Some(if end { start + 86_399_999 } else { start })
}

/// SQL `LIKE` with `%` (from `*`) and `_` wildcards.
fn like(value: &str, pattern: &str) -> bool {
    fn go(v: &[char], p: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some('%') => (0..=v.len()).any(|i| go(&v[i..], &p[1..])),
            Some('_') => !v.is_empty() && go(&v[1..], &p[1..]),
            Some(c) => v.first() == Some(c) && go(&v[1..], &p[1..]),
        }
    }
    let (v, p): (Vec<char>, Vec<char>) = (
        value.chars().collect(),
        pattern.replace('*', "%").chars().collect(),
    );
    go(&v, &p)
}

/// `getDetailsJson()` as a JSON object (null when absent): `EventEntity` reads `details_json_long_value` before
/// `details_json`; `AdminEventEntity` has `details_json` only.
fn details(row: &crate::realm::Row) -> Value {
    let long = row.value("details_json_long_value");
    let text = if long.is_string() {
        long
    } else {
        row.value("details_json")
    };
    text.as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null)
}

/// An object of the given members (values as JSON text), null ones left out (`NON_NULL`).
fn object(members: Vec<(&str, Option<String>)>) -> String {
    let parts: Vec<String> = members
        .into_iter()
        .filter_map(|(k, v)| Some(format!("{}:{}", json!(k), v?)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// `GET events` or `GET admin-events`.
pub async fn list(request: &Request, auth: &AdminAuth, target: &Realm, admin: bool) -> Response {
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_view_events()) {
        return r;
    }
    let int = |name: &str| -> Result<Option<i64>, ()> {
        match query_param(request, name) {
            None => Ok(None),
            Some(v) => v.trim().parse().map(Some).map_err(|_| ()),
        }
    };
    let (Ok(first), Ok(max)) = (int("first"), int("max")) else {
        return error(Some(target), 404, super::NOT_FOUND);
    };
    let mut from = None;
    if let Some(v) = query_param(request, "dateFrom") {
        match date(&v, false) {
            Some(t) => from = Some(t),
            None => {
                return bad_request(
                    target,
                    "Invalid value for 'dateFrom', expected format is yyyy-MM-dd or an Epoch timestamp",
                );
            }
        }
    }
    let mut to = None;
    if let Some(v) = query_param(request, "dateTo") {
        match date(&v, true) {
            Some(t) => to = Some(t),
            None => {
                return bad_request(
                    target,
                    "Invalid value for 'dateTo', expected format is yyyy-MM-dd or an Epoch timestamp",
                );
            }
        }
    }
    let ascending = match query_param(request, "direction").as_deref() {
        None | Some("desc") => false,
        Some("asc") => true,
        Some(_) => {
            return bad_request(
                target,
                "Invalid value for sortDirection, expected value is asc or desc",
            );
        }
    };
    let (table, time) = if admin {
        ("admin_event_entity", "admin_event_time")
    } else {
        ("event_entity", "event_time")
    };
    if admin {
        if let Some(t) = query_params(request, "operationTypes")
            .iter()
            .find(|t| !OPERATION_TYPES.contains(&t.as_str()))
        {
            warn(&format!(
                "No enum constant org.keycloak.events.admin.OperationType.{t}"
            ));
            return error(Some(target), 500, SERVER_ERROR);
        }
    }
    let rows = match store::backend()
        .select(table, &[("realm_id", json!(target.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => {
            warn(&e);
            return error(Some(target), 500, SERVER_ERROR);
        }
    };
    let eq = |r: &crate::realm::Row, column: &str, param: &str| {
        query_param(request, param).is_none_or(|v| r.value(column).as_str() == Some(v.as_str()))
    };
    let any = |r: &crate::realm::Row, column: &str, param: &str| {
        let wanted = query_params(request, param);
        wanted.is_empty()
            || r.value(column)
                .as_str()
                .is_some_and(|v| wanted.iter().any(|w| w == v))
    };
    let mut matching: Vec<crate::realm::Row> = rows
        .iter()
        .filter(|r| {
            let t = r.value(time).as_i64().unwrap_or(0);
            from.is_none_or(|f| t >= f) && to.is_none_or(|x| t <= x)
        })
        .filter(|r| {
            if admin {
                eq(r, "auth_realm_id", "authRealm")
                    && eq(r, "auth_client_id", "authClient")
                    && eq(r, "auth_user_id", "authUser")
                    && eq(r, "ip_address", "authIpAddress")
                    && query_param(request, "resourcePath").is_none_or(|p| {
                        r.value("resource_path")
                            .as_str()
                            .is_some_and(|v| like(v, &p))
                    })
                    && any(r, "operation_type", "operationTypes")
                    && any(r, "resource_type", "resourceTypes")
            } else {
                eq(r, "client_id", "client")
                    && eq(r, "user_id", "user")
                    && eq(r, "ip_address", "ipAddress")
                    && any(r, "type", "type")
            }
        })
        .collect();
    matching.sort_by_key(|r| r.value(time).as_i64().unwrap_or(0));
    if !ascending {
        matching.reverse();
    }
    let skip = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
    let take = match max.or(Some(DEFAULT_MAX_RESULTS)) {
        Some(m) if m >= 0 => m as usize,
        _ => usize::MAX,
    };
    let s = |r: &crate::realm::Row, c: &str| {
        Some(r.value(c))
            .filter(|v| !v.is_null())
            .map(Value::to_string)
    };
    let items: Vec<String> = matching
        .iter()
        .skip(skip)
        .take(take)
        .map(|r| {
            let details = Some(details(r))
                .filter(|v| !v.is_null())
                .map(|v| v.to_string());
            if admin {
                let auth = object(vec![
                    ("realmId", s(r, "auth_realm_id")),
                    ("clientId", s(r, "auth_client_id")),
                    ("userId", s(r, "auth_user_id")),
                    ("ipAddress", s(r, "ip_address")),
                ]);
                object(vec![
                    ("id", s(r, "id")),
                    ("time", s(r, "admin_event_time")),
                    ("realmId", s(r, "realm_id")),
                    ("authDetails", Some(auth)),
                    ("operationType", s(r, "operation_type")),
                    ("resourceType", s(r, "resource_type")),
                    ("resourcePath", s(r, "resource_path")),
                    ("representation", s(r, "representation")),
                    ("error", s(r, "error")),
                    ("details", details),
                ])
            } else {
                object(vec![
                    ("id", s(r, "id")),
                    ("time", s(r, "event_time")),
                    ("type", s(r, "type")),
                    ("realmId", s(r, "realm_id")),
                    ("clientId", s(r, "client_id")),
                    ("userId", s(r, "user_id")),
                    ("sessionId", s(r, "session_id")),
                    ("ipAddress", s(r, "ip_address")),
                    ("error", s(r, "error")),
                    ("details", details),
                ])
            }
        })
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET events/config` (`getRealmEventsConfig`, `ModelToRepresentation.toEventsConfigReprensetation`): the realm's
/// events settings, `eventsExpiration` left out when 0, and the types `EventType.isSaveByDefault` names when the
/// realm has no `enabledEventTypes`.
pub fn config(auth: &AdminAuth, target: &Realm) -> Response {
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_view_events()) {
        return r;
    }
    let strings = |items: Vec<&str>| -> String {
        let quoted: Vec<String> = items
            .iter()
            .map(|s| crate::json::json_string(s))
            .collect();
        format!("[{}]", quoted.join(","))
    };
    let distinct = |rows: &[String]| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in rows {
            if !out.contains(r) {
                out.push(r.clone());
            }
        }
        out
    };
    let listeners = distinct(&target.rows.events_listeners);
    let mut types = distinct(&target.rows.enabled_event_types);
    if types.is_empty() {
        types = crate::oidc::event::saved_by_default()
            .map(str::to_owned)
            .collect();
    }
    let expiration = target.column_i64("events_expiration");
    let body = object(vec![
        (
            "eventsEnabled",
            Some(target.column_bool("events_enabled").to_string()),
        ),
        (
            "eventsExpiration",
            (expiration != 0).then(|| expiration.to_string()),
        ),
        (
            "eventsListeners",
            Some(strings(listeners.iter().map(String::as_str).collect())),
        ),
        (
            "enabledEventTypes",
            Some(strings(types.iter().map(String::as_str).collect())),
        ),
        (
            "adminEventsEnabled",
            Some(target.column_bool("admin_events_enabled").to_string()),
        ),
        (
            "adminEventsDetailsEnabled",
            Some(
                target
                    .column_bool("admin_events_details_enabled")
                    .to_string(),
            ),
        ),
    ]);
    entity(Some(target), body)
}

/// `DELETE events` or `DELETE admin-events`.
pub async fn clear(request: &Request, auth: &AdminAuth, target: &Realm, admin: bool) -> Response {
    let permissions = auth.on(target);
    if let Err(r) = permissions.require(permissions.can_manage_events()) {
        return r;
    }
    let table = if admin {
        "admin_event_entity"
    } else {
        "event_entity"
    };
    if let Err(e) = store::backend()
        .execute(&[Write::Delete {
            table,
            key: vec![("realm_id", json!(target.id))],
        }])
        .await
    {
        warn(&e);
        return error(Some(target), 500, SERVER_ERROR);
    }
    super::no_content(request, Some(target))
}

/// The ids of the rows of `table` in `realm_ids` whose `time_column` is before `limit` (SQL `time < :limit`, so a
/// `NULL` time never matches).
async fn expired_ids(
    table: &str,
    time_column: &str,
    realm_ids: &[&str],
    limit: i64,
) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    for realm_id in realm_ids {
        let rows = store::backend()
            .select(table, &[("realm_id", json!(realm_id))])
            .await?;
        ids.extend(
            rows.iter()
                .filter(|r| r.value(time_column).as_i64().is_some_and(|t| t < limit))
                .filter_map(|r| r.value("id").as_str().map(str::to_owned)),
        );
    }
    Ok(ids)
}

/// Groups `(realm id, expiration)` pairs by expiration, in first-seen order.
fn by_expiration<'a>(pairs: impl Iterator<Item = (&'a str, i64)>) -> Vec<(i64, Vec<&'a str>)> {
    let mut groups: Vec<(i64, Vec<&str>)> = Vec::new();
    for (id, expiration) in pairs {
        match groups.iter_mut().find(|(e, _)| *e == expiration) {
            Some((_, ids)) => ids.push(id),
            None => groups.push((expiration, vec![id])),
        }
    }
    groups
}

/// Deletes the rows of each expiration group older than `now - expiration` seconds, in one transaction per group (one
/// `delete ... where realmId in :realmIds and time < :eventTime` each).
async fn delete_expired(
    table: &'static str,
    time_column: &str,
    groups: Vec<(i64, Vec<&str>)>,
) -> Result<(), String> {
    let now = crate::clock::current_time_millis();
    for (expiration, realm_ids) in groups {
        let limit = now.wrapping_sub(expiration.wrapping_mul(1000));
        let values = expired_ids(table, time_column, &realm_ids, limit).await?;
        store::backend()
            .execute(&[Write::DeleteIn {
                table,
                column: "id",
                values,
            }])
            .await?;
    }
    Ok(())
}

/// `JpaEventStoreProvider.clearExpiredEvents` (the `ClearExpiredEvents` scheduled task and the testing provider's
/// `clear-expired-events`): for every distinct positive `REALM.EVENTS_EXPIRATION`, the `EVENT_ENTITY` rows of those
/// realms with `time < now - expiration * 1000`.
pub async fn clear_expired_events() -> Result<(), String> {
    let realms = crate::realm::realms();
    let pairs = realms
        .iter()
        .map(|r| (r.id.as_str(), r.column_i64("events_expiration")))
        .filter(|(_, e)| *e > 0);
    delete_expired("event_entity", "event_time", by_expiration(pairs)).await
}

/// `JpaEventStoreProvider.clearExpiredAdminEvents` (the `ClearExpiredAdminEvents` scheduled task, through
/// `PeriodicEventInvalidation.JPA_EVENT_STORE`): the realms whose non-empty `adminEventsExpiration` attribute parses
/// (`Long.parseLong`) to a positive number of seconds lose their `ADMIN_EVENT_ENTITY` rows older than that. A value
/// that does not parse is warned about and skipped.
pub async fn clear_expired_admin_events() -> Result<(), String> {
    let realms = crate::realm::realms();
    let pairs = realms.iter().filter_map(|r| {
        let value = r
            .attribute("adminEventsExpiration")
            .filter(|v| !v.is_empty())?;
        match parse_long(value) {
            Some(e) => (e > 0).then_some((r.id.as_str(), e)),
            None => {
                unparsable_admin_expiration(value, &r.id);
                None
            }
        }
    });
    delete_expired(
        "admin_event_entity",
        "admin_event_time",
        by_expiration(pairs),
    )
    .await
}

/// `Long.parseLong`: an optional sign and decimal digits, nothing else (no whitespace), within `long`.
fn parse_long(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// `clearExpiredAdminEvents`' `logger.warnf(...)` on a value `Long.parseLong` rejects.
fn unparsable_admin_expiration(value: &str, realm_id: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.events.jpa.JpaEventStoreProvider",
        logger_class: "org.jboss.logging.Logger",
        thread: "Timer-0",
        thread_id: 1,
        message: &format!(
            "Unable to parse value '{value}' for attribute 'adminEventsExpiration' in realm '{realm_id}' (expecting it to be decimal numeric): java.lang.NumberFormatException: For input string: \"{value}\""
        ),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_patterns_follow_keycloak() {
        assert_eq!(date("1970-01-02", false), Some(86_400_000));
        assert_eq!(date("1970-01-01", true), Some(86_399_999));
        assert_eq!(date("2026-10-03", false), Some(1_790_985_600_000));
        assert_eq!(date("12345", false), Some(12345));
        assert_eq!(date("2026-13-01", false), None);
        assert!(like("users/abc", "users/*"));
        assert!(!like("clients/abc", "users/*"));
    }

    #[test]
    fn admin_expirations_parse_as_long_parse_long() {
        assert_eq!(parse_long("60"), Some(60));
        assert_eq!(parse_long("+60"), Some(60));
        assert_eq!(parse_long("-1"), Some(-1));
        assert_eq!(parse_long(" 60"), None);
        assert_eq!(parse_long("6e1"), None);
        assert_eq!(parse_long("+"), None);
        assert_eq!(parse_long("9223372036854775808"), None);
    }

    #[test]
    fn realms_are_grouped_by_expiration() {
        let pairs = [("a", 60), ("b", 30), ("c", 60)];
        assert_eq!(
            by_expiration(pairs.into_iter()),
            vec![(60, vec!["a", "c"]), (30, vec!["b"])]
        );
    }
}
