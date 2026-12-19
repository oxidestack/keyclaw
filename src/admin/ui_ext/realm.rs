//! `UIRealmResource.updateRealm` (`PUT ui-ext/`): the realm update of `RealmAdminResource.updateRealm` with a
//! `UIRealmRepresentation`, whose `upConfig` then goes through `UserProfileResource.setAndGetConfiguration` when the
//! update succeeded. Both run in one transaction upstream: a refused `upConfig` leaves the realm unchanged and drops
//! the REALM admin event, so keyclaw checks the realm, then the profile, and only then writes.

use super::super::auth::AdminAuth;
use crate::json::{self, Json};
use super::super::realm_input::{self, Typed};
use super::super::{error_message_in, realm_update, users};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::user_profile::{Config, ConfigError};

/// `PUT ui-ext/`.
pub(super) async fn update(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let Some((realm_body, up_config)) = split_up_config(&request.body) else {
        // Not an object this scanner follows: the realm binding answers for the whole body.
        return renamed(realm_update::update(request, auth, target).await);
    };
    let realm_request = Request {
        method: request.method.clone(),
        target: request.target.clone(),
        headers: request.headers.clone(),
        body: realm_body,
        peer: request.peer,
        forwarded_for: request.forwarded_for.clone(),
    };
    // The body binds as a whole before the method runs, member by member in document order: the realm members before
    // `upConfig`, then `upConfig`, then the rest. `upConfig: null` sets nothing.
    let mut config = None;
    if let Some(up) = &up_config {
        if let Err(e) = realm_input::bind(&up.prefix) {
            return renamed(e.response("RealmRepresentation"));
        }
        if up.raw.trim() != "null" {
            match Config::bind(up.raw.as_bytes()) {
                Ok(c) => config = Some((c, up.raw.clone())),
                Err(ConfigError::Bind(e, class)) => {
                    return shifted(e.response(class), &request.body, up.offset);
                }
            }
        }
    }
    // The realm members' positions are those of the whole body: `upConfig` is blanked out, not cut.
    let rep = match realm_input::bind(&realm_request.body) {
        Ok(rep) => rep,
        Err(e) => return renamed(e.response("RealmRepresentation")),
    };
    let representation = ui_representation(&rep, config.as_ref().map(|(c, _)| c));
    let prepared =
        match realm_update::prepare(&realm_request, auth, target, &rep, representation).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    // The user profile is set after the realm update; its refusal rolls that update back (nothing written here).
    // A rename onto an existing realm fails in the realm update first, so the commit answers for it.
    let renamed_onto_existing = rep
        .text("realm")
        .is_some_and(|n| n != target.name && crate::realm::realms().iter().any(|r| r.name == n));
    if let Some((c, _)) = &config
        && !renamed_onto_existing
        && *c != Config::of(target)
    {
        let errors = c.validate(target);
        if !errors.is_empty() {
            return error_message_in(Some(target), 400, &format!("[{}]", errors.join(", ")));
        }
    }
    let response = realm_update::commit(&realm_request, target, prepared).await;
    if !(200..300).contains(&response.status) {
        return response;
    }
    let Some((_, raw)) = config else {
        return response;
    };
    let current = crate::realm::realm_by_id(&target.id);
    let current = current.as_deref().unwrap_or(target);
    let profile_request = Request {
        method: "PUT".to_owned(),
        target: request.target.clone(),
        headers: request.headers.clone(),
        body: raw.into_bytes(),
        peer: request.peer,
        forwarded_for: request.forwarded_for.clone(),
    };
    let up = users::profile_put(&profile_request, auth, current).await;
    if !(200..300).contains(&up.status) {
        return up;
    }
    response
}

/// The REALM admin event's representation: the `UIRealmRepresentation` as `JsonSerialization` writes it, its own
/// `upConfig` last. `StripSecretsUtils` looks formatters up by exact class and has none for `UIRealmRepresentation`,
/// so nothing is masked (oracle: the SMTP password is recorded as given).
fn ui_representation(rep: &Typed, config: Option<&Config>) -> String {
    let mut members = match json::parse(&rep.jackson()) {
        Some(Json::Object(m)) => m,
        _ => Vec::new(),
    };
    if let Some(entries) = rep.string_map("smtpServer")
        && let Some(slot) = members.iter_mut().find(|(k, _)| k == "smtpServer")
    {
        slot.1 = Json::Object(
            entries
                .into_iter()
                .filter_map(|(k, v)| Some((k, Json::String(v?))))
                .collect(),
        );
    }
    let mut out = Json::Object(members).to_text();
    if let Some(c) = config {
        out.pop();
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str("\"upConfig\":");
        out.push_str(&c.to_json(false));
        out.push('}');
    }
    out
}

/// An answer with its body replaced (and `content-length` with it).
fn with_body(mut r: Response, body: String) -> Response {
    for (name, value) in r.headers.iter_mut() {
        if name.eq_ignore_ascii_case("content-length") {
            *value = body.len().to_string();
        }
    }
    r.body = body.into_bytes();
    r
}

/// A binding failure names the bound class: `UIRealmRepresentation` here.
fn renamed(r: Response) -> Response {
    const REALM: &str = "Invalid json representation for RealmRepresentation.";
    let Ok(body) = std::str::from_utf8(&r.body) else {
        return r;
    };
    if !body.contains(REALM) {
        return r;
    }
    let body = body.replace(
        REALM,
        "Invalid json representation for UIRealmRepresentation.",
    );
    with_body(r, body)
}

/// A binding failure inside `upConfig` locates itself in the whole body (`at line L column C`).
fn shifted(r: Response, body: &[u8], offset: usize) -> Response {
    let Ok(text) = std::str::from_utf8(&r.body) else {
        return r;
    };
    let Some(at) = text.find(" at line ") else {
        return r;
    };
    let rest = &text[at + " at line ".len()..];
    let Some((line, rest)) = rest.split_once(" column ") else {
        return r;
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let (Ok(line), Ok(column)) = (line.parse::<usize>(), digits.parse::<usize>()) else {
        return r;
    };
    let before = &body[..offset.min(body.len())];
    let lines_before = before.iter().filter(|b| **b == b'\n').count();
    let line_start = before
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1);
    let (line, column) = if line == 1 {
        (1 + lines_before, column + (offset - line_start))
    } else {
        (line + lines_before, column)
    };
    let fixed = format!(
        "{} at line {line} column {column}{}",
        &text[..at],
        &rest[digits.len()..]
    );
    with_body(r, fixed)
}

/// The top-level `upConfig` member of a `PUT ui-ext/` body.
#[derive(Debug)]
struct UpConfig {
    /// Its raw value.
    raw: String,
    /// The value's byte offset in the body.
    offset: usize,
    /// The body up to the member, closed: the realm members Jackson binds before it.
    prefix: Vec<u8>,
}

/// The body with its top-level `upConfig` member (and the comma joining it to a neighbour) blanked out, every byte but
/// line breaks turned into a space so the other members keep their lines and columns, and that member; `None` when
/// the body is not a JSON object this scanner can follow (the realm binding then answers for it).
fn split_up_config(body: &[u8]) -> Option<(Vec<u8>, Option<UpConfig>)> {
    let text = std::str::from_utf8(body).ok()?;
    let bytes = text.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    // (member start, value start, member end) of `upConfig`.
    let mut found: Option<(usize, usize, usize)> = None;
    let mut first_member = true;
    loop {
        i = skip_ws(bytes, i);
        match bytes.get(i)? {
            b'}' => break,
            b',' if !first_member => {
                i += 1;
                i = skip_ws(bytes, i);
            }
            _ if first_member => {}
            _ => return None,
        }
        let member_start = i;
        let key_end = skip_string(bytes, i)?;
        let key: String = serde_json::from_str(&text[i..key_end]).ok()?;
        i = skip_ws(bytes, key_end);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws(bytes, i + 1);
        let value_end = skip_value(bytes, value_start)?;
        if key == "upConfig" {
            found = Some((member_start, value_start, value_end));
        }
        i = value_end;
        first_member = false;
    }
    let Some((start, value_start, end)) = found else {
        return Some((body.to_vec(), None));
    };
    let raw = text[value_start..end].to_owned();
    let before = text[..start].trim_end();
    let prefix = format!("{}}}", before.strip_suffix(',').unwrap_or(before)).into_bytes();
    // Blank the member with the comma that joins it to its neighbour.
    let after = skip_ws(bytes, end);
    let (from, to) = if bytes.get(after) == Some(&b',') {
        (start, after + 1)
    } else if before.ends_with(',') {
        (before.len() - 1, end)
    } else {
        (start, end)
    };
    let mut blanked = body.to_vec();
    for b in &mut blanked[from..to] {
        if *b != b'\n' && *b != b'\r' {
            *b = b' ';
        }
    }
    Some((
        blanked,
        Some(UpConfig {
            raw,
            offset: value_start,
            prefix,
        }),
    ))
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
        i += 1;
    }
    i
}

/// The end (exclusive) of the string starting at `i`.
fn skip_string(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
}

/// The end (exclusive) of the JSON value starting at `i`.
fn skip_value(b: &[u8], i: usize) -> Option<usize> {
    match b.get(i)? {
        b'"' => skip_string(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'"' => {
                        j = skip_string(b, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        _ => {
            let mut j = i;
            while b
                .get(j)
                .is_some_and(|c| !matches!(c, b',' | b'}' | b']') && !c.is_ascii_whitespace())
            {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split_up_config;

    fn split(s: &str) -> (String, Option<(String, String)>) {
        let (b, v) = split_up_config(s.as_bytes()).unwrap();
        (
            String::from_utf8(b).unwrap(),
            v.map(|v| (v.raw, String::from_utf8(v.prefix).unwrap())),
        )
    }

    #[test]
    fn up_config_is_blanked_out_of_the_realm_body() {
        assert_eq!(split(r#"{"a":1}"#), (r#"{"a":1}"#.into(), None));
        assert_eq!(
            split(r#"{"a":1,"upConfig":{"x":[1,"}"]}}"#),
            (
                r#"{"a":1                         }"#.into(),
                Some((r#"{"x":[1,"}"]}"#.into(), r#"{"a":1}"#.into()))
            )
        );
        assert_eq!(
            split("{\"upConfig\":{\n},\n \"a\":\"b\"}"),
            (
                "{            \n  \n \"a\":\"b\"}".into(),
                Some(("{\n}".into(), "{}".into()))
            )
        );
        assert_eq!(
            split(r#"{"upConfig":5}"#),
            ("{            }".into(), Some(("5".into(), "{}".into())))
        );
        assert!(split_up_config(b"[]").is_none());
        assert!(split_up_config(b"").is_none());
    }
}
