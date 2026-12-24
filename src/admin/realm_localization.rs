//! `RealmLocalizationResource` (`/admin/realms/{realm}/localization`): the realm's localization texts, one
//! `REALM_LOCALIZATIONS` row per locale whose `texts` column holds the locale's map as `MapStringConverter` writes it
//! (`JsonSerialization`, `NON_NULL`: null values are left out). None of the methods writes an admin event.

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::realms::query_param;
use super::users::server_error;
use super::{
    FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity_with, error, no_content,
};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Json, Shape};
use crate::realm::Realm;
use crate::realm::http::{percent_decode, security_headers};
use crate::store::{self, Write};

const TABLE: &str = "realm_localizations";

/// RESTEasy Reactive's answer when the request's media type is not the method's `@Consumes`.
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

/// A locale's texts in stored order; `None` values are the nulls a `putAll` brought in, left out when written.
type Texts = Vec<(String, Option<String>)>;

/// A row's texts: `None` for a row stored with a null map (`null`), which the cached realm cannot read (500 on
/// every read and write of the locale but the deletes).
type Row = (String, Option<Texts>);

/// Everything under `localization`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/').map(percent_decode).collect()
    };
    match (segments.as_slice(), method) {
        ([], "GET") => locales(auth, target).await,
        ([], "PUT" | "POST" | "DELETE") => error(Some(target), 404, NOT_FOUND),
        ([], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        ([locale], "GET") => texts(request, auth, target, locale).await,
        ([locale], "POST") => create_or_update(request, auth, target, locale).await,
        ([locale], "DELETE") => delete_locale(request, auth, target, locale).await,
        ([_], "PUT") => error(Some(target), 404, NOT_FOUND),
        ([_], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        ([locale, key], "GET") => text(auth, target, locale, key).await,
        ([locale, key], "PUT") => save_text(request, auth, target, locale, key).await,
        ([locale, key], "DELETE") => delete_text(request, auth, target, locale, key).await,
        ([_, _], "POST") => error(Some(target), 404, NOT_FOUND),
        ([_, _], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// The realm's rows: (locale, texts) in physical order.
async fn rows(target: &Realm) -> Result<Vec<Row>, String> {
    let rows = store::backend()
        .select(TABLE, &[("realm_id", json!(target.id))])
        .await?;
    Ok(rows
        .iter()
        .map(|r| (r.str("locale").to_owned(), parse(r.str("texts"))))
        .collect())
}

/// `MapStringConverter.convertToEntityAttribute`.
fn parse(texts: &str) -> Option<Texts> {
    match serde_json::from_str::<Value>(texts) {
        Ok(Value::Object(m)) => Some(
            m.into_iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::Null => None,
                        Value::String(s) => Some(s),
                        other => Some(other.to_string()),
                    };
                    (k, v)
                })
                .collect(),
        ),
        _ => None,
    }
}

/// `MapStringConverter.convertToDatabaseColumn`: the map as JSON, null values left out.
fn serialize(texts: &Texts) -> String {
    let members: Vec<String> = texts
        .iter()
        .filter_map(|(k, v)| {
            let v = v.as_ref()?;
            Some(format!(
                "{}:{}",
                crate::json::json_string(k),
                crate::json::json_string(v)
            ))
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

/// `Map.put`: replaces an existing key's value in place, appends a new one.
fn put(texts: &mut Texts, key: &str, value: Option<String>) {
    match texts.iter_mut().find(|(k, _)| k == key) {
        Some((_, v)) => *v = value,
        None => texts.push((key.to_owned(), value)),
    }
}

/// The locale's row: `Some(None)` when it holds a null map.
fn find<'a>(rows: &'a [Row], locale: &str) -> Option<Option<&'a Texts>> {
    rows.iter()
        .find(|(l, _)| l == locale)
        .map(|(_, t)| t.as_ref())
}

/// The locale's texts for a read or a merge: none when there is no row, the 500 of a null map.
fn readable<'a>(rows: &'a [Row], locale: &str) -> Result<Option<&'a Texts>, Response> {
    match find(rows, locale) {
        None => Ok(None),
        Some(Some(t)) => Ok(Some(t)),
        // `MapStringConverter.read(null)`: Jackson's `argument "content" is null`.
        Some(None) => Err(super::uncaught(
            "java.lang.IllegalArgumentException: argument \"content\" is null",
        )),
    }
}

/// The row write that stores `texts` for `locale`: an update of the existing row or a new one.
fn store_write(target: &Realm, locale: &str, texts: &Texts, exists: bool) -> Write {
    if exists {
        Write::Update {
            table: TABLE,
            key: vec![("realm_id", json!(target.id)), ("locale", json!(locale))],
            set: vec![("texts", json!(serialize(texts)))],
        }
    } else {
        Write::Insert {
            table: TABLE,
            values: vec![
                ("realm_id", json!(target.id)),
                ("locale", json!(locale)),
                ("texts", json!(serialize(texts))),
            ],
        }
    }
}

async fn execute(writes: Vec<Write>) -> Result<(), Response> {
    store::backend()
        .execute(&writes)
        .await
        .map_err(|e| server_error(&e))
}

/// A JSON map entity.
fn map_entity(target: &Realm, texts: &Texts) -> Response {
    entity_with(Some(target), serialize(texts), false)
}

/// `GET localization`: `getRealmLocalizationTexts().keySet()` sorted (`String.compareTo`).
async fn locales(auth: &AdminAuth, target: &Realm) -> Response {
    if !auth.is_admin_of(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let mut locales: Vec<&str> = rows.iter().map(|(l, _)| l.as_str()).collect();
    locales.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let items: Vec<String> = locales
        .iter()
        .map(|l| crate::json::json_string(l))
        .collect();
    entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

/// `GET localization/{locale}`: the locale's texts (none: `{}`); with `useRealmDefaultLocaleFallback=true` over the
/// realm's default locale's texts.
async fn texts(request: &Request, auth: &AdminAuth, target: &Realm, locale: &str) -> Response {
    // `AdminPermissions.realms(session, auth.adminAuth()).isAdmin()`.
    if !auth.is_admin() {
        return error(Some(target), 403, FORBIDDEN);
    }
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    // `@QueryParam Boolean`: `Boolean.valueOf`.
    let fallback = query_param(request, "useRealmDefaultLocaleFallback")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut out: Texts = Vec::new();
    if fallback
        && let Some(default) = target
            .column_str("default_locale")
            .filter(|d| !d.trim().is_empty())
    {
        match readable(&rows, default) {
            Ok(t) => out = t.cloned().unwrap_or_default(),
            Err(r) => return r,
        }
    }
    let own = match readable(&rows, locale) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Some(t) = own {
        for (k, v) in t {
            put(&mut out, k, v.clone());
        }
    }
    map_entity(target, &out)
}

/// `GET localization/{locale}/{key}`: the text as `text/plain`.
async fn text(auth: &AdminAuth, target: &Realm, locale: &str, key: &str) -> Response {
    if !auth.is_admin_of(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let texts = match readable(&rows, locale) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(text) = texts
        .and_then(|t| t.iter().find(|(k, _)| k == key))
        .and_then(|(_, v)| v.clone())
    else {
        return not_found(target, "Localization text not found");
    };
    let r = Response::new(200)
        .header("content-length", text.len().to_string())
        .header("Content-Type", "text/plain;charset=UTF-8")
        .length_by_vertx();
    security_headers(r, Some(target), false).body(text)
}

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, crate::json::json_string(message)),
    )
}

/// The request's media type, lower-cased, without parameters; `None` when there is none (or it is empty).
fn media_type(request: &Request) -> Option<String> {
    request
        .header("Content-Type")
        .map(|t| {
            t.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|t| !t.is_empty())
}

/// `PUT localization/{locale}/{key}` (`@Consumes(TEXT_PLAIN)`): `saveLocalizationText`.
async fn save_text(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    locale: &str,
    key: &str,
) -> Response {
    // No media type matches the method too.
    if !matches!(media_type(request).as_deref(), None | Some("text/plain")) {
        return error(Some(target), 415, UNSUPPORTED).reason("Unsupported Media Type");
    }
    if !auth.on(target).can_manage_realm() {
        return error(Some(target), 403, FORBIDDEN);
    }
    let value = String::from_utf8_lossy(&request.body).into_owned();
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let existing = match readable(&rows, locale) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut texts = existing.cloned().unwrap_or_default();
    put(&mut texts, key, Some(value));
    if let Err(r) = execute(vec![store_write(
        target,
        locale,
        &texts,
        existing.is_some(),
    )])
    .await
    {
        return r;
    }
    no_content(request, Some(target))
}

/// `POST localization/{locale}`: `createOrUpdateRealmLocalizationTexts` from a JSON map (`@Consumes(APPLICATION_JSON)`)
/// or from the `file` part of a `multipart/form-data` body. Other media types match no method.
async fn create_or_update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    locale: &str,
) -> Response {
    let incoming = match media_type(request).as_deref() {
        // No media type selects the JSON method.
        None | Some("application/json") => {
            // The body binds before the method runs.
            let bound = match json::bind_shape(&request.body, Shape::Map(&Shape::Str), "HashMap") {
                Ok(b) => Some(b),
                Err((BindError::Null, _)) => None,
                Err((e, class)) => return e.response(class),
            };
            if !auth.on(target).can_manage_realm() {
                return error(Some(target), 403, FORBIDDEN);
            }
            bound
        }
        Some("multipart/form-data") => {
            if !auth.on(target).can_manage_realm() {
                return error(Some(target), 403, FORBIDDEN);
            }
            let parts = form_parts(request).await.unwrap_or_default();
            let Some((_, file)) = parts.iter().find(|(n, _)| n == "file") else {
                return error(Some(target), 400, r#"{"error":"HTTP 400 Bad Request"}"#);
            };
            // `JsonSerialization.readValue(inputStream, HashMap<String, String>)`: no content, malformed JSON and
            // uncoercible values are an `IOException`; a JSON `null` reads as a null map.
            if file.iter().all(u8::is_ascii_whitespace) {
                return could_not_read(target);
            }
            match json::bind_shape(file, Shape::Map(&Shape::Str), "HashMap") {
                Ok(b) => Some(b),
                Err((BindError::Null, _)) => None,
                Err(_) => return could_not_read(target),
            }
        }
        _ => return unsupported_media_page(),
    };
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let existing = match readable(&rows, locale) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let texts = match (incoming, existing) {
        // `new HashMap<>(current).putAll(null)`.
        (None, Some(_)) => return error(None, 500, SERVER_ERROR),
        // A new row with a null map: `writeValueAsString(null)` stores `null`, read back as no texts.
        (None, None) => {
            let w = Write::Insert {
                table: TABLE,
                values: vec![
                    ("realm_id", json!(target.id)),
                    ("locale", json!(locale)),
                    ("texts", json!("null")),
                ],
            };
            if let Err(r) = execute(vec![w]).await {
                return r;
            }
            return no_content(request, Some(target));
        }
        (Some(map), existing) => {
            let mut texts = existing.cloned().unwrap_or_default();
            for (k, v) in map.members().unwrap_or(&[]) {
                let v = match v {
                    Json::Null => None,
                    Json::String(s) => Some(s.clone()),
                    Json::Number(n) => Some(n.clone()),
                    Json::Bool(b) => Some(b.to_string()),
                    // Refused by the binding.
                    Json::Array(_) | Json::Object(_) => None,
                };
                put(&mut texts, k, v);
            }
            texts
        }
    };
    if let Err(r) = execute(vec![store_write(
        target,
        locale,
        &texts,
        existing.is_some(),
    )])
    .await
    {
        return r;
    }
    no_content(request, Some(target))
}

fn could_not_read(target: &Realm) -> Response {
    error(Some(target), 400, r#"{"error":"Could not read file."}"#)
}

/// The parts of a `multipart/form-data` body, (name, content) in order; `None` when the body is not one.
async fn form_parts(request: &Request) -> Option<Vec<(String, Vec<u8>)>> {
    let content_type = request.header("Content-Type")?;
    let boundary = multer::parse_boundary(content_type).ok()?;
    let mut form = multer::Multipart::with_reader(request.body.as_slice(), boundary);
    let mut parts = Vec::new();
    while let Ok(Some(field)) = form.next_field().await {
        let name = field.name().unwrap_or_default().to_owned();
        let bytes = field.bytes().await.ok()?;
        parts.push((name, bytes.to_vec()));
    }
    Some(parts)
}

/// Quarkus's 500 page (`QuarkusErrorHandler`: no method consumes the request's media type and no reader applies) as
/// JSON, an error id of a per-process random base and a counter. Curl's requests get a plain-text page instead (not
/// served here).
fn unsupported_media_page() -> Response {
    static BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = BASE.get_or_init(crate::crypto::uuid_v4);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let body = format!(r#"{{"details":"Error id {base}-{count}","stack":""}}"#);
    Response::new(500)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", body.len().to_string())
        .body(body)
}

/// `DELETE localization/{locale}`: `removeRealmLocalizationTexts`.
async fn delete_locale(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    locale: &str,
) -> Response {
    if !auth.on(target).can_manage_realm() {
        return error(Some(target), 403, FORBIDDEN);
    }
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    if find(&rows, locale).is_none() {
        return not_found(
            target,
            &format!("No localization texts for locale {locale} found."),
        );
    }
    let w = Write::Delete {
        table: TABLE,
        key: vec![("realm_id", json!(target.id)), ("locale", json!(locale))],
    };
    if let Err(r) = execute(vec![w]).await {
        return r;
    }
    no_content(request, Some(target))
}

/// `DELETE localization/{locale}/{key}`: `deleteLocalizationText`; the row stays when its last text goes.
async fn delete_text(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    locale: &str,
    key: &str,
) -> Response {
    if !auth.on(target).can_manage_realm() {
        return error(Some(target), 403, FORBIDDEN);
    }
    let rows = match rows(target).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let Some(existing) = find(&rows, locale)
        .flatten()
        .filter(|t| t.iter().any(|(k, _)| k == key))
    else {
        return not_found(target, "Localization text not found");
    };
    let texts: Texts = existing.iter().filter(|(k, _)| k != key).cloned().collect();
    if let Err(r) = execute(vec![store_write(target, locale, &texts, true)]).await {
        return r;
    }
    no_content(request, Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_stored_without_null_values() {
        let mut t = parse(r#"{"a":"1","b":"2"}"#).unwrap();
        put(&mut t, "b", None);
        put(&mut t, "c", Some("x\"y".into()));
        assert_eq!(serialize(&t), r#"{"a":"1","c":"x\"y"}"#);
        assert!(parse("null").is_none());
    }
}
