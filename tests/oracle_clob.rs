//! Empty strings and CLOB columns on Oracle. Oracle stores `''` as `NULL` and holds long text in CLOBs; the
//! realm, client, user and group attributes, their descriptions and the event details are driven through the admin API with
//! empty, absent and over-4000-byte values, and keyclaw's answers and the rows it leaves are compared with the oracle's
//! (`tests/oracle/clob.golden.txt`, recorded from Keycloak 26.5.3 on the same Oracle Database by `record-clob.sh` and
//! `record_clob` below).
//!
//! Opt-in as `oracle_store.rs`: `KEYCLOAK_RS_ORACLE=1`, `KEYCLOAK_RS_ORACLE_PORT` (database through `ssh -L`). Recording:
//! `KEYCLOAK_RS_ORACLE_ORACLE_USER=<schema the oracle runs on>` and `KEYCLOAK_RS_ORACLE_ORACLE_HTTP=<tunnel to its :8081>`.

mod oracle_support;
mod postgres_support;

use oracle_support::*;
use postgres_support::*;

const REALM: &str = "clobs";

fn long_ascii() -> String {
    (0..5000)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect()
}

/// 3000 characters, 6000 bytes.
fn long_wide() -> String {
    "\u{e9}".repeat(3000)
}

fn token(port: u16, realm: &str, client: &str, user: &str, password: &str) -> (u16, String) {
    let body =
        format!("grant_type=password&client_id={client}&username={user}&password={password}");
    exchange(
        port,
        "POST",
        &format!("/realms/{realm}/protocol/openid-connect/token"),
        &[(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        Some(&body),
    )
}

fn bearer(port: u16) -> Vec<(String, String)> {
    let (status, body) = token(port, "master", "admin-cli", "admin", "admin");
    assert_eq!(status, 200, "admin token: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    vec![
        (
            "Authorization".into(),
            format!("Bearer {}", json["access_token"].as_str().unwrap()),
        ),
        ("Content-Type".into(), "application/json".into()),
    ]
}

/// An HTTP/1.0 exchange: the server answers without chunking, so a body arrives in one piece (`postgres_support::http` speaks
/// 1.1 and returns chunk framing, which splits multi-byte characters).
fn exchange(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.0\r\nHost: localhost:{port}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let status = String::from_utf8_lossy(&raw[..split.unwrap_or(raw.len()).min(20)])
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = split
        .map(|i| String::from_utf8_lossy(&raw[i + 4..]).into_owned())
        .unwrap_or_default();
    (status, dechunk(&body))
}

/// The body of a chunked answer (`http` returns the bytes as received); other bodies as they are.
fn dechunk(body: &str) -> String {
    let mut rest = body;
    let mut out = String::new();
    loop {
        let Some((size, tail)) = rest.split_once("\r\n") else {
            return body.to_owned();
        };
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            return body.to_owned();
        };
        if n == 0 {
            return out;
        }
        if tail.len() < n || !tail.is_char_boundary(n) {
            return body.to_owned();
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].strip_prefix("\r\n").unwrap_or(&tail[n..]);
    }
}

struct Transcript {
    out: String,
    uuid: regex::Regex,
    time: regex::Regex,
}

impl Transcript {
    fn new() -> Transcript {
        Transcript {
            out: String::new(),
            uuid: regex::Regex::new(
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            )
            .unwrap(),
            time: regex::Regex::new(r"\b\d{12,}\b").unwrap(),
        }
    }

    fn mask(&self, s: &str) -> String {
        let s = self.uuid.replace_all(s, "<id>");
        self.time.replace_all(&s, "<time>").into_owned()
    }

    /// Long strings by their length and ends, objects with sorted keys, arrays as sets of their elements' text where the
    /// path says the order is not contract.
    fn shape(&self, v: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match v {
            Value::String(s) if s.chars().count() > 60 => {
                let masked = self.mask(s);
                Value::String(format!(
                    "<{} chars: {}...{}>",
                    s.chars().count(),
                    masked.chars().take(8).collect::<String>(),
                    masked
                        .chars()
                        .rev()
                        .take(8)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<String>()
                ))
            }
            Value::String(s) => Value::String(self.mask(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.shape(x)).collect()),
            Value::Object(m) => {
                Value::Object(m.iter().map(|(k, x)| (k.clone(), self.shape(x))).collect())
            }
            Value::Number(n) if n.as_i64().is_some_and(|i| i > 999_999_999_999) => {
                Value::String("<time>".into())
            }
            other => other.clone(),
        }
    }

    fn call(&mut self, port: u16, method: &str, path: &str, body: Option<&str>) {
        let (status, answer) = exchange(port, method, path, &bearer(port), body);
        let answer = dechunk(&answer);
        let shown = match serde_json::from_str::<serde_json::Value>(&answer) {
            Ok(v) => self.shape(&v).to_string(),
            Err(_) => self.mask(&answer),
        };
        let path = self.mask(path);
        self.out
            .push_str(&format!("{method} {path} -> {status}\n{shown}\n"));
    }
}

/// The steps, against a server on `port`: the same for both sides.
fn steps(port: u16) -> String {
    let mut t = Transcript::new();
    let long = long_ascii();
    let wide = long_wide();
    // a user attribute is at most 2048 characters (the user profile's default length validator): past 255 it goes to LONG_VALUE
    let mid: String = long.chars().take(2000).collect();
    let midwide = "\u{e9}".repeat(2048);
    let realm = serde_json::json!({
        "realm": REALM, "enabled": true, "displayName": "", "displayNameHtml": "",
        "attributes": {"empty": "", "long": long, "wide": wide, "short": "v"},
    });
    t.call(port, "POST", "/admin/realms", Some(&realm.to_string()));
    t.call(port, "GET", &format!("/admin/realms/{REALM}"), None);
    // events on, with details, then the writes below leave admin events
    let events = serde_json::json!({
        "realm": REALM, "eventsEnabled": true, "adminEventsEnabled": true, "adminEventsDetailsEnabled": true,
        "eventsListeners": ["jboss-logging"], "attributes": {"empty": "", "long": long, "wide": wide, "short": "v"},
    });
    t.call(
        port,
        "PUT",
        &format!("/admin/realms/{REALM}"),
        Some(&events.to_string()),
    );
    t.call(port, "GET", &format!("/admin/realms/{REALM}"), None);
    let client = serde_json::json!({
        "clientId": "probe", "description": "", "name": "", "publicClient": true, "directAccessGrantsEnabled": true,
        "attributes": {"empty": "", "long": long, "wide": wide, "short": "v"},
    });
    t.call(
        port,
        "POST",
        &format!("/admin/realms/{REALM}/clients"),
        Some(&client.to_string()),
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/clients?clientId=probe"),
        None,
    );
    let (_, profile) = exchange(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users/profile"),
        &bearer(port),
        None,
    );
    let mut profile: serde_json::Value = serde_json::from_str(&dechunk(&profile)).unwrap();
    profile["unmanagedAttributePolicy"] = "ENABLED".into();
    t.call(
        port,
        "PUT",
        &format!("/admin/realms/{REALM}/users/profile"),
        Some(&profile.to_string()),
    );
    let user = serde_json::json!({
        "username": "probe", "enabled": true, "firstName": "F", "lastName": "L", "email": "p@example.org",
        "attributes": {"empty": [""], "mid": [mid], "midwide": [midwide], "two": ["v1", ""], "short": ["v"]},
        "credentials": [{"type": "password", "value": "secret", "temporary": false}],
    });
    t.call(
        port,
        "POST",
        &format!("/admin/realms/{REALM}/users"),
        Some(&user.to_string()),
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?username=probe&exact=true"),
        None,
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?q=short:v"),
        None,
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?q=empty:"),
        None,
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?q=mid:{mid}"),
        None,
    );
    // GROUP_ATTRIBUTE.VALUE is NVARCHAR2(255) with no long column: a longer value is the oracle's 500
    let group = serde_json::json!({"name": "probe", "attributes": {"empty": [""], "two": ["v1", ""], "edge": ["e".repeat(255)], "short": ["v"]}});
    t.call(
        port,
        "POST",
        &format!("/admin/realms/{REALM}/groups"),
        Some(&group.to_string()),
    );
    let group = serde_json::json!({"name": "toolong", "attributes": {"long": [long]}});
    t.call(
        port,
        "POST",
        &format!("/admin/realms/{REALM}/groups"),
        Some(&group.to_string()),
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/groups?search=probe"),
        None,
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/groups?q=short:v"),
        None,
    );
    // a successful and a failed login: events with details
    let (ok, _) = token(port, REALM, "probe", "probe", "secret");
    let (bad, _) = token(port, REALM, "probe", "probe", "wrong");
    t.out
        .push_str(&format!("login ok {ok}, wrong password {bad}\n"));
    for q in [
        "",
        "?type=LOGIN_ERROR",
        "?type=LOGIN",
        "?client=probe",
        "?user=nobody",
        "?first=0&max=1",
        "?dateFrom=2000-01-01",
    ] {
        t.call(
            port,
            "GET",
            &format!("/admin/realms/{REALM}/events{q}"),
            None,
        );
    }
    for q in [
        "",
        "?operationTypes=CREATE",
        "?operationTypes=UPDATE&resourceTypes=REALM",
        "?resourcePath=users*",
        "?max=2",
    ] {
        t.call(
            port,
            "GET",
            &format!("/admin/realms/{REALM}/admin-events{q}"),
            None,
        );
    }
    // updates that blank a value, and a delete
    let blank = serde_json::json!({"username": "probe", "email": "", "firstName": "", "lastName": "", "attributes": {"short": [""], "mid": [midwide.clone()]}});
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?username=probe&exact=true"),
        None,
    );
    t.out.push_str("-- blank an attribute\n");
    let (_, users) = exchange(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users?username=probe&exact=true"),
        &bearer(port),
        None,
    );
    let id = serde_json::from_str::<serde_json::Value>(&dechunk(&users)).unwrap()[0]["id"]
        .as_str()
        .unwrap_or("none")
        .to_owned();
    t.call(
        port,
        "PUT",
        &format!("/admin/realms/{REALM}/users/{id}"),
        Some(&blank.to_string()),
    );
    t.call(
        port,
        "GET",
        &format!("/admin/realms/{REALM}/users/{id}"),
        None,
    );
    t.out
}

/// The rows the steps leave (the realm's entities), `NULL` for null, long text by length, ids and times masked.
fn rows(db: &Db) -> String {
    let uuid = regex::Regex::new(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    )
    .unwrap();
    let time = regex::Regex::new(r"\b\d{12,}\b").unwrap();
    let conn = db.conn();
    let realm = format!("(SELECT ID FROM REALM WHERE NAME = '{REALM}')");
    let client =
        format!("(SELECT ID FROM CLIENT WHERE REALM_ID = {realm} AND CLIENT_ID = 'probe')");
    let user =
        format!("(SELECT ID FROM USER_ENTITY WHERE REALM_ID = {realm} AND USERNAME = 'probe')");
    let group =
        format!("(SELECT ID FROM KEYCLOAK_GROUP WHERE REALM_ID = {realm} AND NAME = 'probe')");
    let tables: Vec<(&str, String, &str)> = vec![
        ("REALM", format!("ID = {realm}"), "NAME"),
        ("REALM_ATTRIBUTE", format!("REALM_ID = {realm}"), "NAME"),
        ("CLIENT", format!("ID = {client}"), "CLIENT_ID"),
        ("CLIENT_ATTRIBUTES", format!("CLIENT_ID = {client}"), "NAME"),
        ("USER_ENTITY", format!("ID = {user}"), "USERNAME"),
        ("USER_ATTRIBUTE", format!("USER_ID = {user}"), "NAME, VALUE"),
        ("KEYCLOAK_GROUP", format!("ID = {group}"), "NAME"),
        (
            "GROUP_ATTRIBUTE",
            format!("GROUP_ID = {group}"),
            "NAME, VALUE",
        ),
        ("EVENT_ENTITY", format!("REALM_ID = {realm}"), "TYPE"),
        (
            "ADMIN_EVENT_ENTITY",
            format!("REALM_ID = {realm}"),
            "OPERATION_TYPE, RESOURCE_PATH",
        ),
    ];
    let mut out = String::new();
    for (table, filter, _) in &tables {
        let columns: Vec<(String, String)> = conn
            .query(
                &format!("SELECT column_name, data_type FROM user_tab_columns WHERE table_name = '{table}' ORDER BY column_id"),
                &[],
            )
            .unwrap()
            .map(|r| {
                let r = r.unwrap();
                (r.get::<String>(0).unwrap(), r.get::<String>(1).unwrap())
            })
            .collect();
        let select: Vec<String> = columns
            .iter()
            .map(|(name, ty)| match ty.as_str() {
                "RAW" | "LONG RAW" => format!("RAWTOHEX(\"{name}\")"),
                "BLOB" => format!("'blob('||DBMS_LOB.GETLENGTH(\"{name}\")||')'"),
                "CLOB" | "NCLOB" => format!(
                    "CASE WHEN \"{name}\" IS NULL THEN NULL WHEN DBMS_LOB.GETLENGTH(\"{name}\") = 36 OR TO_CHAR(DBMS_LOB.SUBSTR(\"{name}\", 1, 1)) = '{{' THEN 'clob('||DBMS_LOB.GETLENGTH(\"{name}\")||')' ELSE 'clob('||DBMS_LOB.GETLENGTH(\"{name}\")||'):'||TO_CHAR(DBMS_LOB.SUBSTR(\"{name}\", 20, 1))||'..'||TO_CHAR(DBMS_LOB.SUBSTR(\"{name}\", 8, DBMS_LOB.GETLENGTH(\"{name}\")-7)) END"
                ),
                "BOOLEAN" => format!("CASE WHEN \"{name}\" IS NULL THEN NULL WHEN \"{name}\" THEN '1' ELSE '0' END"),
                t if t.starts_with("TIMESTAMP") => format!("TO_CHAR(\"{name}\")"),
                "NUMBER" => format!("TO_CHAR(\"{name}\")"),
                _ => format!("\"{name}\""),
            })
            .collect();
        out.push_str(&format!(
            "-- {table}: {}\n",
            columns
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
        let mut lines: Vec<String> = Vec::new();
        for row in conn
            .query(
                &format!("SELECT {} FROM {table} WHERE {filter}", select.join(", ")),
                &[],
            )
            .unwrap()
        {
            let row = row.unwrap();
            let cells: Vec<String> = columns
                .iter()
                .enumerate()
                .map(|(i, (name, _))| {
                    let v = row
                        .get::<Option<String>>(i)
                        .unwrap()
                        .unwrap_or_else(|| "NULL".into());
                    if [
                        "SECRET",
                        "CREATED_TIMESTAMP",
                        "NOT_BEFORE",
                        "ADMIN_EVENT_TIME",
                        "EVENT_TIME",
                        "SESSION_ID",
                    ]
                    .contains(&name.as_str())
                    {
                        return "<masked>".to_owned();
                    }
                    let v = uuid.replace_all(&v, "<id>");
                    time.replace_all(&v, "<time>").into_owned()
                })
                .collect();
            lines.push(cells.join("|"));
        }
        lines.sort();
        for l in lines {
            out.push_str(&l);
            out.push('\n');
        }
    }
    out
}

fn golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/oracle/clob.golden.txt")
}

/// Arrays of plain strings as sets (Java's hash order is not contract), line by line for the JSON lines.
fn normalise(text: &str) -> String {
    fn sort(v: &mut serde_json::Value) {
        use serde_json::Value;
        match v {
            Value::Array(a) => {
                a.iter_mut().for_each(sort);
                if a.iter().all(|x| x.is_string()) {
                    a.sort_by_key(|x| x.as_str().unwrap().to_owned());
                }
            }
            Value::Object(m) => m.values_mut().for_each(sort),
            _ => {}
        }
    }
    // what depends on the machine or the run: peer addresses, session ids, the order of a scope's words
    let ip = regex::Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").unwrap();
    let session = regex::Regex::new(r#""sessionId":"[^"]*""#).unwrap();
    let scope = regex::Regex::new(r#""scope":"([^"]*)""#).unwrap();
    let text = ip.replace_all(text, "<ip>");
    let text = session.replace_all(&text, r#""sessionId":"<sid>""#);
    let text = scope.replace_all(&text, |c: &regex::Captures| {
        let mut words: Vec<&str> = c[1].split(' ').collect();
        words.sort();
        format!("\"scope\":\"{}\"", words.join(" "))
    });
    text.lines()
        .map(|l| match serde_json::from_str::<serde_json::Value>(l) {
            Ok(mut v) if v.is_array() || v.is_object() => {
                sort(&mut v);
                v.to_string()
            }
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Up to 24 differing lines, each from the first differing character on.
fn first_difference(a: &str, b: &str) -> String {
    let mut out = Vec::new();
    for (n, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            let at = x.chars().zip(y.chars()).take_while(|(p, q)| p == q).count();
            let from = at.saturating_sub(30);
            let cut = |s: &str| s.chars().skip(from).take(160).collect::<String>();
            out.push(format!(
                "line {} (char {at}):\n  keyclaw: {}\n  oracle:  {}",
                n + 1,
                cut(x),
                cut(y)
            ));
            if out.len() == 24 {
                break;
            }
        }
    }
    if out.is_empty() {
        return format!(
            "lengths {} vs {} lines",
            a.lines().count(),
            b.lines().count()
        );
    }
    out.join("\n")
}

/// Writes the golden from the oracle running on `KEYCLOAK_RS_ORACLE_ORACLE_HTTP` over the schema `KEYCLOAK_RS_ORACLE_ORACLE_USER`.
#[test]
fn record_clob() {
    let Some(port) = port() else { return };
    let (Ok(user), Ok(http_port)) = (
        std::env::var("KEYCLOAK_RS_ORACLE_ORACLE_USER"),
        std::env::var("KEYCLOAK_RS_ORACLE_ORACLE_HTTP"),
    ) else {
        return;
    };
    let db = Db {
        port,
        name: user,
        keep: true,
    };
    let p: u16 = http_port.parse().unwrap();
    let _ = exchange(
        p,
        "DELETE",
        &format!("/admin/realms/{REALM}"),
        &bearer(p),
        None,
    );
    let answers = steps(p);
    let golden = format!("== answers\n{answers}== rows\n{}", rows(&db));
    std::fs::write(golden_path(), golden).unwrap();
}

/// The schema keyclaw runs on: `KEYCLOAK_RS_ORACLE_SCHEMA=<user>` names one initialised before (a start on an empty schema takes
/// minutes through the tunnel; created when missing), else a throwaway one.
fn schema(port: u16) -> (Db, bool) {
    let Ok(name) = std::env::var("KEYCLOAK_RS_ORACLE_SCHEMA") else {
        return (Db::new(port), false);
    };
    let sys = connect(port, "system", SYSTEM_PASSWORD);
    let exists = sys
        .query(
            &format!("SELECT COUNT(*) FROM all_users WHERE username = '{name}'"),
            &[],
        )
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .get::<i64>(0)
        .unwrap()
        > 0;
    if exists {
        (
            Db {
                port,
                name,
                keep: true,
            },
            true,
        )
    } else {
        (Db::named(port, Some(name)), true)
    }
}

#[test]
fn empty_strings_and_clobs_match_the_oracle() {
    let Some(port) = port() else { return };
    let want = std::fs::read_to_string(golden_path())
        .expect("tests/oracle/clob.golden.txt (record-clob.sh)")
        .replace("\r\n", "\n");
    let (db, reuse) = schema(port);
    let jar = stub_driver_jar();
    let mut answers = None;
    let run = run_rs_in_bytes(
        &db.args(),
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[("providers/ojdbc17.jar", &jar)],
        &mut |p| {
            if reuse {
                let _ = exchange(
                    p,
                    "DELETE",
                    &format!("/admin/realms/{REALM}"),
                    &bearer(p),
                    None,
                );
            }
            answers = Some(steps(p));
        },
    );
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let log = run.lines();
    let got = format!(
        "== answers\n{}== rows\n{}",
        answers.expect("served"),
        rows(&db)
    );
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(std::path::Path::new(&dir).join("clob.actual.txt"), &got);
    }
    let (got, want) = (normalise(&got), normalise(&want));
    assert!(
        got == want,
        "differs: {}\nlog tail:\n{}",
        first_difference(&got, &want),
        log[log.len().saturating_sub(15)..].join("\n")
    );
}

/// A restart serves the long values back whole.
#[test]
fn long_values_survive_a_restart() {
    let Some(port) = port() else { return };
    let (db, reuse) = schema(port);
    let jar = stub_driver_jar();
    let env = [
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
    ];
    let long = long_ascii();
    let first = run_rs_in_bytes(
        &db.args(),
        &env,
        &[("providers/ojdbc17.jar", &jar)],
        &mut |p| {
            if reuse {
                let _ = exchange(p, "DELETE", "/admin/realms/longs", &bearer(p), None);
            }
            let realm = serde_json::json!({"realm": "longs", "enabled": true, "attributes": {"long": long}});
            let (s, b) = exchange(
                p,
                "POST",
                "/admin/realms",
                &bearer(p),
                Some(&realm.to_string()),
            );
            assert_eq!(s, 201, "{b}");
        },
    );
    assert!(first.started, "{}", first.lines().join("\n"));
    let mut back = String::new();
    let second = run_rs_in_bytes(
        &db.args(),
        &[],
        &[("providers/ojdbc17.jar", &jar)],
        &mut |p| {
            let (_, b) = exchange(p, "GET", "/admin/realms/longs", &bearer(p), None);
            back = serde_json::from_str::<serde_json::Value>(&b).unwrap()["attributes"]["long"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
        },
    );
    assert!(second.started, "{}", second.lines().join("\n"));
    assert_eq!(back.len(), long.len(), "the long attribute after a restart");
    assert_eq!(back, long);
}
