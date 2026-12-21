//! The password grant on PostgreSQL against the oracle: the same database served by the oracle and by
//! keyclaw in turn, so random ids (client scopes, mappers, roles, keys) are shared and token bytes, scope orders,
//! error triples, credential rows and session rows can be compared exactly.
//!
//! Opt-in like the swap harness, because the oracle runs live: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_tokens`.
//!
//! The flow on one database:
//! 1. The oracle creates the master realm with the bootstrap admin `admin`/`admin`.
//! 2. SQL prepares states the admin API would create: users that are disabled, permanently locked out,
//!    pending a required action, service accounts, without password, with OTP, and a full user in groups; brute-force
//!    protection on; admin-cli with full access tokens (not lightweight), a group-membership and a hardcoded-claim
//!    mapper; the realm password policy `hashAlgorithm(pbkdf2-sha512)`.
//! 3. The oracle answers every probe (and rehashes the admin's argon2 password to pbkdf2-sha512).
//! 4. keyclaw answers the same probes: statuses and bodies must be equal after masking times, random token ids,
//!    session ids and signatures; it verifies the oracle's pbkdf2 hash without rehashing it.
//! 5. With the policy removed, keyclaw logs the admin in (rehashing to argon2) and issues online and offline tokens.
//! 6. The oracle logs the admin in with keyclaw's argon2 hash (no rehash) and refreshes keyclaw's tokens.
//! 7. The oracle issues online, offline and OIDC tokens and refreshes them, with error probes of the refresh grant.
//! 8. keyclaw refreshes the same oracle tokens: answers equal after masking, and the session rows change as the
//!    oracle changed them (the refresh time and `version` + 1, nothing else).

#[path = "common/canonical.rs"]
mod canonical;
mod postgres_support;

use base64::Engine;
use postgres_support::*;
use serde_json::Value;
use std::io::{Read, Write};
use std::time::Duration;

const HOST: &str = "kc.test";
/// This suite's name for the scoped comparison rules (`canonical::SET_VALUED`).
const SUITE: &str = "postgres_tokens";
const TOKEN: &str = "/realms/master/protocol/openid-connect/token";

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_SWAP").is_some()
}

/// POST a form to the token endpoint with a fixed `Host`, so both implementations derive the same issuer.
fn post(port: u16, body: &str) -> (u16, String) {
    post_as(port, HOST, body)
}

/// POST a form to the token endpoint with the given `Host`.
fn post_as(port: u16, host: &str, body: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let head = format!(
        "POST {TOKEN} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn decode(part: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|_| "<undecodable>".into())
}

/// Token bytes with what is random per issue masked: JWTs decoded (signatures dropped), times, token ids, session ids,
/// `at_hash`. Everything else (kids, subjects, claims) must be identical on a shared database; JSON member order and
/// the order inside declared sets are canonical (`canonical::text_in`).
fn normalise(body: &str) -> String {
    let jws = regex::Regex::new(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").unwrap();
    let s = jws
        .replace_all(body, |c: &regex::Captures| {
            let mut parts = c[0].split('.');
            format!(
                "<jwt {}.{}>",
                decode(parts.next().unwrap()),
                decode(parts.next().unwrap())
            )
        })
        .into_owned();
    let s = canonical::text_in(&s, SUITE);
    let masks = [
        r#""(exp|iat)":[0-9]+"#,
        r#""jti":"([a-z]{6}:)?[0-9a-f-]{36}""#,
        r#""(sid|session_state|at_hash)":"[^"]*""#,
        // A random id per token family when rotation is on.
        r#""reuse_id":"[^"]*""#,
        // Computed against the clock when the response is built, a second after `iat` at times.
        r#""(refresh_)?expires_in":[1-9][0-9]*"#,
    ];
    masks.iter().fold(s, |s, m| {
        regex::Regex::new(m)
            .unwrap()
            .replace_all(&s, |c: &regex::Captures| {
                let whole = &c[0];
                match whole.find(':') {
                    Some(i) => format!("{}:<masked>", &whole[..i]),
                    None => "<masked>".into(),
                }
            })
            .into_owned()
    })
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

/// RFC 6238 TOTP, SHA-1, 6 digits, 30-second steps, for the OTP user's raw-string secret.
fn totp(secret: &str) -> String {
    use hmac::{Hmac, Mac};
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0xf) as usize;
    let bin = ((u32::from(h[o]) & 0x7f) << 24)
        | (u32::from(h[o + 1]) << 16)
        | (u32::from(h[o + 2]) << 8)
        | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
}

const OTP_SECRET: &str = "DJmQfC73VGFhw7D4QJ8A";

/// Users and realm settings the admin API would create; ids are fixed so rows are recognisable.
fn prepare(pg: &Pg) {
    let sql = format!(
        r#"
DO $$
DECLARE
  v_realm text := (SELECT id FROM realm WHERE name = 'master');
  v_admin text := (SELECT id FROM user_entity WHERE username = 'admin');
  v_cli text := (SELECT id FROM client WHERE client_id = 'admin-cli' AND realm_id = (SELECT id FROM realm WHERE name = 'master'));
  v_role text := (SELECT default_role FROM realm WHERE name = 'master');
  u record;
BEGIN
  FOR u IN SELECT * FROM (VALUES
      ('00000000-0000-4000-8000-000000000001', 'disabled', false, NULL::text, NULL::text, NULL::text),
      ('00000000-0000-4000-8000-000000000002', 'locked', false, NULL, NULL, NULL),
      ('00000000-0000-4000-8000-000000000003', 'pending', true, NULL, NULL, NULL),
      ('00000000-0000-4000-8000-000000000004', 'svc', true, NULL, NULL, NULL),
      ('00000000-0000-4000-8000-000000000005', 'nopass', true, NULL, NULL, NULL),
      ('00000000-0000-4000-8000-000000000006', 'otp', true, NULL, NULL, NULL),
      ('00000000-0000-4000-8000-000000000007', 'ana', true, 'ana@example.com', 'Ana', 'Lopez')
    ) AS t(id, username, enabled, email, first_name, last_name)
  LOOP
    INSERT INTO user_entity (id, email, email_constraint, email_verified, enabled, first_name, last_name, realm_id,
                             username, created_timestamp, not_before)
    VALUES (u.id, u.email, coalesce(u.email, u.id), false, u.enabled, u.first_name, u.last_name, v_realm,
            u.username, 1790000000000, 0);
    INSERT INTO user_role_mapping (role_id, user_id) VALUES (v_role, u.id);
    IF u.username <> 'nopass' THEN
      INSERT INTO credential (id, salt, type, user_id, created_date, user_label, secret_data, credential_data, priority, version)
      SELECT replace(u.id, '00000000-', 'cccccccc-'), salt, type, u.id, created_date, user_label, secret_data,
             credential_data, priority, 0
      FROM credential WHERE user_id = v_admin AND type = 'password';
    END IF;
  END LOOP;
  INSERT INTO user_attribute (name, value, user_id, id)
    VALUES ('disabledReason', 'permanentLockout', '00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-0000000000a2');
  INSERT INTO user_required_action (user_id, required_action) VALUES ('00000000-0000-4000-8000-000000000003', 'UPDATE_PASSWORD');
  UPDATE user_entity SET service_account_client_link = v_cli WHERE id = '00000000-0000-4000-8000-000000000004';
  INSERT INTO credential (id, type, user_id, created_date, user_label, secret_data, credential_data, priority, version)
    VALUES ('dddddddd-0000-4000-8000-000000000006', 'otp', '00000000-0000-4000-8000-000000000006', 1790000000000, NULL,
            '{{"value":"{OTP_SECRET}"}}', '{{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}}', 20, 0);
  INSERT INTO keycloak_group (id, name, parent_group, realm_id, type)
    VALUES ('00000000-0000-4000-8000-0000000000g1', 'staff', ' ', v_realm, 0);
  INSERT INTO keycloak_group (id, name, parent_group, realm_id, type)
    VALUES ('00000000-0000-4000-8000-0000000000g2', 'doctors', '00000000-0000-4000-8000-0000000000g1', v_realm, 0);
  INSERT INTO user_group_membership (group_id, user_id, membership_type)
    VALUES ('00000000-0000-4000-8000-0000000000g2', '00000000-0000-4000-8000-000000000007', 'UNMANAGED');
  UPDATE realm_attribute SET value = 'true' WHERE realm_id = v_realm AND name = 'bruteForceProtected';
  UPDATE realm SET password_policy = 'hashAlgorithm(pbkdf2-sha512)' WHERE id = v_realm;
  UPDATE client_attributes SET value = 'false'
    WHERE client_id = v_cli AND name = 'client.use.lightweight.access.token.enabled';
  INSERT INTO protocol_mapper (id, name, protocol, protocol_mapper_name, client_id)
    VALUES ('00000000-0000-4000-8000-0000000000m1', 'groups', 'openid-connect', 'oidc-group-membership-mapper', v_cli),
           ('00000000-0000-4000-8000-0000000000m2', 'tenant', 'openid-connect', 'oidc-hardcoded-claim-mapper', v_cli);
  INSERT INTO protocol_mapper_config (protocol_mapper_id, value, name) VALUES
    ('00000000-0000-4000-8000-0000000000m1', 'groups', 'claim.name'),
    ('00000000-0000-4000-8000-0000000000m1', 'true', 'full.path'),
    ('00000000-0000-4000-8000-0000000000m1', 'true', 'access.token.claim'),
    ('00000000-0000-4000-8000-0000000000m1', 'true', 'id.token.claim'),
    ('00000000-0000-4000-8000-0000000000m2', 'tenant', 'claim.name'),
    ('00000000-0000-4000-8000-0000000000m2', 'tenant1', 'claim.value'),
    ('00000000-0000-4000-8000-0000000000m2', 'String', 'jsonType.label'),
    ('00000000-0000-4000-8000-0000000000m2', 'true', 'access.token.claim'),
    ('00000000-0000-4000-8000-0000000000m2', 'true', 'id.token.claim');
END $$;
"#
    );
    pg.psql(DB_NAME, &sql);
}

/// Login events on the master realm: `eventsEnabled`, and `types` as `enabledEventTypes` (empty: the
/// types `EventType.isSaveByDefault` names).
fn enable_events(pg: &Pg, types: &[&str]) {
    let mut sql = String::from(
        "UPDATE realm SET events_enabled = true WHERE name = 'master';\nDELETE FROM realm_enabled_event_types \
         WHERE realm_id = (SELECT id FROM realm WHERE name = 'master');\n",
    );
    for t in types {
        sql.push_str(&format!(
            "INSERT INTO realm_enabled_event_types (realm_id, value) SELECT id, '{t}' FROM realm WHERE name = 'master';\n"
        ));
    }
    pg.psql(DB_NAME, &sql);
}

/// Every event type the token endpoint and its siblings raise.
const TOKEN_EVENT_TYPES: &[&str] = &[
    "LOGIN",
    "LOGIN_ERROR",
    "CLIENT_LOGIN",
    "CLIENT_LOGIN_ERROR",
    "REFRESH_TOKEN",
    "REFRESH_TOKEN_ERROR",
    "INTROSPECT_TOKEN",
    "INTROSPECT_TOKEN_ERROR",
    "USER_INFO_REQUEST",
    "USER_INFO_REQUEST_ERROR",
    "LOGOUT",
    "LOGOUT_ERROR",
    "REVOKE_GRANT",
    "REVOKE_GRANT_ERROR",
];

/// The `EVENT_ENTITY` rows written since `before` (by id).
fn new_events(pg: &Pg, before: &[Value]) -> Vec<Value> {
    let seen: std::collections::HashSet<&Value> = before.iter().map(|r| &r["id"]).collect();
    pg.rows(DB_NAME, "event_entity")
        .into_iter()
        .filter(|r| !seen.contains(&r["id"]))
        .collect()
}

/// Event rows as the comparison sees them, sorted: ids, times, session ids and the caller's address masked (a null
/// stays null), the details JSON in canonical member order (a `HashMap`) with UUIDs (token ids, assertion
/// ids) and the refresh token's age in seconds (how long the probes took) masked.
fn event_shapes(rows: &[Value]) -> Vec<String> {
    let uuid =
        regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let age = regex::Regex::new(r#""age_of_refresh_token":"[0-9]+""#).unwrap();
    let mut shapes: Vec<String> = rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            let obj = row.as_object_mut().unwrap();
            for k in ["id", "event_time", "session_id", "ip_address"] {
                if obj.get(k).is_some_and(|v| !v.is_null()) {
                    obj.insert(k.into(), Value::String("<masked>".into()));
                }
            }
            if let Some(Value::String(details)) = obj.get("details_json_long_value") {
                let details = canonical::text_in(details, SUITE);
                obj.insert(
                    "details_json_long_value".into(),
                    Value::String(
                        age.replace_all(
                            &uuid.replace_all(&details, "<id>"),
                            r#""age_of_refresh_token":"<age>""#,
                        )
                        .into_owned(),
                    ),
                );
            }
            row.to_string()
        })
        .collect();
    shapes.sort();
    shapes
}

fn grant(user: &str, password: &str, extra: &str) -> String {
    format!("grant_type=password&client_id=admin-cli&username={user}&password={password}{extra}")
}

/// The probes both implementations answer on the prepared database.
fn probes() -> Vec<(String, String)> {
    let mut p: Vec<(String, String)> = [
        ("admin", grant("admin", "admin", "")),
        (
            "admin openid",
            grant("admin", "admin", "&scope=openid%20microprofile-jwt"),
        ),
        (
            "admin offline",
            grant("admin", "admin", "&scope=offline_access"),
        ),
        (
            "ana",
            grant(
                "ana",
                "admin",
                "&scope=openid%20microprofile-jwt%20phone%20address",
            ),
        ),
        ("ana by email", grant("Ana%40Example.com", "admin", "")),
        (
            "ana offline",
            grant("ana", "admin", "&scope=openid%20offline_access"),
        ),
        ("wrong password", grant("ana", "nope", "")),
        ("disabled", grant("disabled", "admin", "")),
        ("locked", grant("locked", "admin", "")),
        ("pending", grant("pending", "admin", "")),
        ("service account", grant("svc", "admin", "")),
        ("no password", grant("nopass", "admin", "")),
        ("otp missing", grant("otp", "admin", "")),
        ("otp wrong", grant("otp", "admin", "&otp=000000")),
    ]
    .into_iter()
    .map(|(n, b)| (n.to_owned(), b))
    .collect();
    // A browser's password grant: the session carries `KC_DEVICE_NOTE`; `#ua=` is the `User-Agent`.
    p.push((
        "ana with a User-Agent".into(),
        grant("ana", "admin", "#ua=Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"),
    ));
    // The code is computed when the probe is sent: on a loaded host minutes pass between the two implementations.
    p.push(("otp".into(), grant("otp", "admin", "&otp={{totp}}")));
    p
}

/// Sends a probe, with a TOTP code for the current time step in place of `{{totp}}`.
///
/// The OTP user's attempts are spaced by more than the realm's `quickLoginCheckMilliSeconds` (1000): the realm is
/// brute-force protected, and two failures closer than that lock the user out for `minimumQuickLoginWaitSeconds`
/// (`DefaultBruteForceProtector`), so a fast host turned the `otp` probe into a 401 on the oracle. Temporary lockouts
/// are handled elsewhere; these probes compare the rest.
fn send_probe(port: u16, body: &str) -> (u16, String) {
    if body.contains("&username=otp&") {
        std::thread::sleep(Duration::from_millis(1500));
    }
    let body = body.replace("{{totp}}", &totp(OTP_SECRET));
    match body.split_once("#ua=") {
        Some((form, ua)) => exchange_ua(port, form, ua),
        None => post(port, &body),
    }
}

/// [`send_probe`] to keyclaw. An answer with no status (the connection closed, reset or silent past the read timeout)
/// carries what keyclaw was doing then instead of an empty body: its process state, stacks, last output and a liveness
/// probe, so a red run says whether keyclaw hung, died or only did not answer that request.
fn send_probe_of_keyclaw(port: u16, body: &str) -> (u16, String) {
    let started = std::time::Instant::now();
    let (status, answer) = send_probe(port, body);
    if status != 0 {
        return (status, answer);
    }
    let report = rs_state_report().unwrap_or_else(|| "(no keyclaw state: none running)".to_owned());
    (
        0,
        format!(
            "no answer after {:.1?} (read timeout 30 s); partial body {answer:?}\n{report}",
            started.elapsed()
        ),
    )
}

/// POST a form to the token endpoint with a `User-Agent`.
fn exchange_ua(port: u16, body: &str, user_agent: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let head = format!(
        "POST {TOKEN} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn sessions(pg: &Pg) -> (Vec<Value>, Vec<Value>) {
    (
        pg.rows(DB_NAME, "offline_user_session"),
        pg.rows(DB_NAME, "offline_client_session"),
    )
}

/// A session row with its random and per-run values masked; the shape stays, the `DATA` JSON in canonical member order
/// (its notes are Java maps).
fn session_shape(row: &Value) -> Value {
    let mut row = row.clone();
    let obj = row.as_object_mut().unwrap();
    for k in [
        "user_session_id",
        "created_on",
        "last_session_refresh",
        "timestamp",
    ] {
        if obj.contains_key(k) {
            obj.insert(k.into(), Value::String("<masked>".into()));
        }
    }
    if let Some(Value::String(data)) = obj.get("data") {
        let data = canonical::text_in(data, SUITE);
        let masked = regex::Regex::new(r#""(ipAddress|userSessionStartedAt|startedAt)":"[^"]*""#)
            .unwrap()
            .replace_all(&data, "\"$1\":\"<masked>\"");
        let masked = regex::Regex::new(r#":1[0-9]{9}"#)
            .unwrap()
            .replace_all(&masked, ":<time>");
        let masked = regex::Regex::new(r#""iss":"[^"]*""#)
            .unwrap()
            .replace_all(&masked, "\"iss\":\"<iss>\"");
        // `KC_DEVICE_NOTE`: the base64 JSON of the device, decoded with its address masked.
        let masked = regex::Regex::new(r#""KC_DEVICE_NOTE":"([^"]*)""#)
            .unwrap()
            .replace_all(&masked, |c: &regex::Captures| {
                let json = base64::engine::general_purpose::STANDARD
                    .decode(&c[1])
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_else(|_| "<undecodable>".into());
                let json = regex::Regex::new(r#""ipAddress":"[^"]*""#)
                    .unwrap()
                    .replace_all(&json, "\"ipAddress\":\"<masked>\"")
                    .into_owned();
                format!("\"KC_DEVICE_NOTE\":<{json}>")
            });
        obj.insert("data".into(), Value::String(masked.into_owned()));
    }
    row
}

fn sorted_shapes(rows: &[Value]) -> Vec<String> {
    let mut v: Vec<String> = rows.iter().map(|r| session_shape(r).to_string()).collect();
    v.sort();
    v
}

fn new_rows(before: &[Value], after: &[Value]) -> Vec<Value> {
    after
        .iter()
        .filter(|r| !before.contains(r))
        .cloned()
        .collect()
}

fn admin_credential(pg: &Pg) -> Value {
    pg.rows(DB_NAME, "credential")
        .into_iter()
        .find(|c| {
            c["type"] == "password"
                && pg
                    .psql(
                        DB_NAME,
                        &format!(
                            "SELECT username FROM user_entity WHERE id = '{}'",
                            c["user_id"].as_str().unwrap()
                        ),
                    )
                    .trim()
                    == "admin"
        })
        .expect("admin password")
}

fn oracle(pg: &Pg, extra: &[&str], during: &mut dyn FnMut(u16)) -> Run {
    let host = format!("--db-url-host={}", pg.name);
    let db = format!("--db-url-database={DB_NAME}");
    let user = format!("--db-username={DB_USER}");
    let password = format!("--db-password={DB_PASSWORD}");
    let mut args: Vec<&str> = vec![&host, &db, &user, &password];
    args.extend_from_slice(extra);
    let run = run_oracle_with(pg, &args, during);
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    run
}

fn rs(pg: &Pg, during: &mut dyn FnMut(u16)) -> Run {
    let run = run_rs_with(&rs_db_args(pg, DB_NAME), during);
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    run
}

#[test]
fn the_password_grant_matches_the_oracle_on_a_shared_database() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("tokens");
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |_| {},
    );
    let argon2_from_oracle = admin_credential(&pg);
    prepare(&pg);
    enable_events(&pg, &[]);

    // The oracle answers every probe.
    let probes = probes();
    let before = sessions(&pg);
    let events_before = pg.rows(DB_NAME, "event_entity");
    let mut oracle_answers = Vec::new();
    oracle(&pg, &[], &mut |port| {
        for (_, body) in &probes {
            oracle_answers.push(send_probe(port, body));
        }
    });
    let oracle_sessions = sessions(&pg);
    let oracle_events = new_events(&pg, &events_before);
    let events_after_oracle = pg.rows(DB_NAME, "event_entity");
    let pbkdf2_from_oracle = admin_credential(&pg);
    assert_ne!(
        pbkdf2_from_oracle["credential_data"],
        argon2_from_oracle["credential_data"]
    );
    assert!(
        pbkdf2_from_oracle["credential_data"]
            .as_str()
            .unwrap()
            .contains(r#""algorithm":"pbkdf2-sha512""#),
        "{pbkdf2_from_oracle}"
    );

    // keyclaw answers the same probes on the same database.
    let mut rs_answers = Vec::new();
    rs(&pg, &mut |port| {
        for (_, body) in &probes {
            rs_answers.push(send_probe_of_keyclaw(port, body));
        }
    });
    let rs_sessions = sessions(&pg);
    let rs_events = new_events(&pg, &events_after_oracle);
    let mut failures = Vec::new();
    for (((name, _), (os, ob)), (rs_status, rb)) in
        probes.iter().zip(&oracle_answers).zip(&rs_answers)
    {
        let (o, r) = (normalise(ob), normalise(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "{name}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        admin_credential(&pg),
        pbkdf2_from_oracle,
        "keyclaw rehashed a password the policy accepts"
    );
    let oracle_new = (
        new_rows(&before.0, &oracle_sessions.0),
        new_rows(&before.1, &oracle_sessions.1),
    );
    let rs_new = (
        new_rows(&oracle_sessions.0, &rs_sessions.0),
        new_rows(&oracle_sessions.1, &rs_sessions.1),
    );
    assert_eq!(
        sorted_shapes(&rs_new.0),
        sorted_shapes(&oracle_new.0),
        "offline_user_session rows"
    );
    assert_eq!(
        sorted_shapes(&rs_new.1),
        sorted_shapes(&oracle_new.1),
        "offline_client_session rows"
    );
    assert!(
        oracle_events.len() >= probes.len(),
        "the oracle stored too few events: {oracle_events:?}"
    );
    assert_eq!(
        event_shapes(&rs_events),
        event_shapes(&oracle_events),
        "event_entity rows"
    );

    // keyclaw rehashes to the default (argon2) once the policy is gone, and issues tokens.
    pg.psql(
        DB_NAME,
        "UPDATE realm SET password_policy = NULL WHERE name = 'master'",
    );
    let mut issued = Vec::new();
    rs(&pg, &mut |port| {
        issued.push(post(port, &grant("admin", "admin", "")));
        issued.push(post(
            port,
            &grant("admin", "admin", "&scope=offline_access"),
        ));
    });
    let argon2_from_rs = admin_credential(&pg);
    assert!(
        argon2_from_rs["credential_data"]
            .as_str()
            .unwrap()
            .contains(r#""algorithm":"argon2""#),
        "{argon2_from_rs}"
    );
    assert_eq!(
        argon2_from_rs["version"].as_i64(),
        pbkdf2_from_oracle["version"].as_i64().map(|v| v + 1)
    );
    assert_eq!(argon2_from_rs["id"], pbkdf2_from_oracle["id"]);
    assert_eq!(
        argon2_from_rs["created_date"],
        pbkdf2_from_oracle["created_date"]
    );
    assert!(issued.iter().all(|(s, _)| *s == 200), "{issued:?}");

    // The oracle accepts keyclaw's hash as is and refreshes keyclaw's tokens.
    let mut refreshed = Vec::new();
    let mut oracle_issued = Vec::new();
    let mut before_refresh = (Vec::new(), Vec::new());
    let mut oracle_refreshes = Vec::new();
    oracle(&pg, &[], &mut |port| {
        refreshed.push(post(port, &grant("admin", "admin", "")));
        for (_, body) in &issued {
            refreshed.push(post(port, &refresh_body(body)));
        }
        // Step 7: the oracle's own tokens, refreshed by the oracle once their session rows are written.
        for extra in ["", "&scope=offline_access", "&scope=openid", ""] {
            oracle_issued.push(post(port, &grant("admin", "admin", extra)));
        }
        before_refresh = wait_for_sessions(&pg, &oracle_issued);
        // A refresh writes the session times only when they move forward (whole seconds): on a fast host the oracle
        // refreshed within the second it issued the tokens and changed no row, where keyclaw, minutes later, does.
        std::thread::sleep(Duration::from_secs(2));
        oracle_refreshes = refresh_probes(port, &oracle_issued);
    });
    let after_oracle_refresh = sessions(&pg);
    assert_eq!(
        admin_credential(&pg),
        argon2_from_rs,
        "the oracle rehashed keyclaw's argon2 password"
    );

    // Step 8: keyclaw refreshes the oracle's tokens.
    let mut rs_refreshes = Vec::new();
    rs(&pg, &mut |port| {
        rs_refreshes = refresh_probes(port, &oracle_issued)
    });
    let after_rs_refresh = sessions(&pg);
    let mut failures = Vec::new();
    for (i, ((os, ob), (rs_status, rb))) in oracle_refreshes.iter().zip(&rs_refreshes).enumerate() {
        let (o, r) = (normalise(ob), normalise(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "refresh probe {i}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        oracle_refreshes[..3].iter().all(|(s, _)| *s == 200),
        "{oracle_refreshes:?}"
    );
    for (issued, (_, body)) in oracle_issued[..3].iter().zip(&rs_refreshes) {
        assert_eq!(
            json_body(body)["session_state"],
            json_body(&issued.1)["session_state"]
        );
    }
    let oracle_delta = refresh_delta(&before_refresh, &after_oracle_refresh, &oracle_issued[..3]);
    let rs_delta = refresh_delta(
        &after_oracle_refresh,
        &after_rs_refresh,
        &oracle_issued[..3],
    );
    assert_eq!(rs_delta, oracle_delta, "session row changes of a refresh");
    assert_eq!(oracle_delta.len(), 6, "{oracle_delta:?}");
    for (i, (status, body)) in refreshed.iter().enumerate() {
        assert_eq!(*status, 200, "oracle answer {i}: {body}");
    }
    let refreshed_online = json_body(&refreshed[1].1);
    let issued_online = json_body(&issued[0].1);
    assert_eq!(
        refreshed_online["session_state"],
        issued_online["session_state"]
    );
}

fn refresh_body(issued: &str) -> String {
    let token = json_body(issued)["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    format!("grant_type=refresh_token&client_id=admin-cli&refresh_token={token}")
}

/// The refresh of the first three issued tokens (online, offline, OIDC), then the refresh grant's error probes and a
/// narrowing `scope` on the fourth (online) token, whose rows the deltas leave out.
fn refresh_probes(port: u16, issued: &[(u16, String)]) -> Vec<(u16, String)> {
    let mut answers: Vec<(u16, String)> = issued[..3]
        .iter()
        .map(|(_, b)| post(port, &refresh_body(b)))
        .collect();
    let online = json_body(&issued[0].1);
    let refresh = online["refresh_token"].as_str().unwrap_or_default();
    let access = online["access_token"].as_str().unwrap_or_default();
    answers.push(post(port, "grant_type=refresh_token&client_id=admin-cli"));
    answers.push(post(
        port,
        "grant_type=refresh_token&client_id=admin-cli&refresh_token=",
    ));
    answers.push(post(
        port,
        &format!("grant_type=refresh_token&client_id=admin-cli&refresh_token={access}"),
    ));
    answers.push(post(
        port,
        &format!("grant_type=refresh_token&client_id=admin-cli&refresh_token={refresh}x"),
    ));
    answers.push(post_as(port, "other.test", &refresh_body(&issued[0].1)));
    answers.push(post(
        port,
        &format!(
            "grant_type=refresh_token&client_id=security-admin-console&refresh_token={refresh}"
        ),
    ));
    answers.push(post(
        port,
        &format!("grant_type=refresh_token&client_id=admin-cli&refresh_token={refresh}&scope=nope"),
    ));
    answers.push(post(
        port,
        &format!("{}&scope=profile", refresh_body(&issued[3].1)),
    ));
    answers
}

/// Waits until the sessions of `issued` are in the database (the oracle may write them after answering).
fn wait_for_sessions(pg: &Pg, issued: &[(u16, String)]) -> (Vec<Value>, Vec<Value>) {
    let ids: Vec<Value> = issued
        .iter()
        .map(|(_, b)| json_body(b)["session_state"].clone())
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let rows = sessions(pg);
        let present = |table: &[Value]| {
            ids.iter()
                .all(|id| table.iter().any(|r| &r["user_session_id"] == id))
        };
        if present(&rows.0) && present(&rows.1) {
            return rows;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle's session rows did not appear"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A column value as compared: strings (the JSON `DATA`) in canonical member order.
fn canonical_column(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(canonical::text_in(s, SUITE)),
        other => other.clone(),
    }
}

/// What changed in the session rows of `issued` between two snapshots: per table, session (by issue order) and
/// flag, the changed columns and the `version` step; the changed time column must equal the row's new time.
fn refresh_delta(
    before: &(Vec<Value>, Vec<Value>),
    after: &(Vec<Value>, Vec<Value>),
    issued: &[(u16, String)],
) -> Vec<String> {
    let mut out = Vec::new();
    for (table, b, a) in [
        ("offline_user_session", &before.0, &after.0),
        ("offline_client_session", &before.1, &after.1),
    ] {
        for (i, (_, body)) in issued.iter().enumerate() {
            let id = json_body(body)["session_state"].clone();
            for old in b.iter().filter(|r| r["user_session_id"] == id) {
                let new = a
                    .iter()
                    .find(|r| {
                        r["user_session_id"] == id && r["offline_flag"] == old["offline_flag"]
                    })
                    .unwrap_or_else(|| panic!("{table} row of session {i} vanished"));
                let mut changed: Vec<&str> = old
                    .as_object()
                    .unwrap()
                    .iter()
                    // A rewritten `DATA` with its members in another order is unchanged.
                    .filter(|(k, v)| {
                        new.get(k.as_str()).map(canonical_column) != Some(canonical_column(v))
                    })
                    .map(|(k, _)| k.as_str())
                    .collect();
                changed.sort();
                let step =
                    new["version"].as_i64().unwrap_or(0) - old["version"].as_i64().unwrap_or(0);
                out.push(format!(
                    "{table} session {i} flag {}: changed {changed:?}, version +{step}",
                    old["offline_flag"]
                ));
            }
        }
    }
    out
}

/// Without the oracle (runs by default, on a throwaway container or on `KEYCLOAK_RS_POSTGRES`'s server, as in the CI
/// `postgres` job): a keyclaw password grant on PostgreSQL leaves Keycloak's session rows, online with
/// `offline_flag` 0 and offline with 1, the offline token refreshes from those rows, and a restart serves the realm
/// from the database.
#[test]
fn password_grants_persist_sessions_in_keycloaks_rows() {
    let pg = Pg::start("sessions");
    let mut args = rs_db_args(&pg, DB_NAME);
    args.push("--bootstrap-admin-username=admin".into());
    args.push("--bootstrap-admin-password=admin".into());
    let mut answers = Vec::new();
    let run = run_rs_with(&args, &mut |port| {
        answers.push(post(port, &grant("admin", "admin", "")));
        answers.push(post(
            port,
            &grant("admin", "admin", "&scope=offline_access"),
        ));
        answers.push(post(port, &grant("admin", "wrong", "")));
        let offline = answers[1].1.clone();
        answers.push(post(port, &refresh_body(&offline)));
    });
    assert!(run.started, "{}\n{}", run.stdout, run.stderr);
    assert_eq!(
        answers.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        [200, 200, 401, 200],
        "{answers:?}"
    );
    assert_eq!(
        json_body(&answers[3].1)["session_state"],
        json_body(&answers[1].1)["session_state"],
        "the offline token refreshes on its session"
    );
    let (users, clients) = sessions(&pg);
    let flags = |rows: &[Value]| {
        let mut f: Vec<String> = rows
            .iter()
            .map(|r| r["offline_flag"].as_str().unwrap().to_owned())
            .collect();
        f.sort();
        f
    };
    assert_eq!(flags(&users), ["0", "1"]);
    assert_eq!(flags(&clients), ["0", "1"]);
    let online = json_body(&answers[0].1);
    let row = users.iter().find(|r| r["offline_flag"] == "0").unwrap();
    assert_eq!(row["user_session_id"], online["session_state"]);
    assert_eq!(row["version"], 0);
    assert_eq!(row["remember_me"], false);
    let data: Value = serde_json::from_str(row["data"].as_str().unwrap()).unwrap();
    assert_eq!(data["authMethod"], "openid-connect");
    assert_eq!(data["state"], "LOGGED_IN");
    assert_eq!(data["started"], 0);
    let completed: Value =
        serde_json::from_str(data["notes"]["authenticators-completed"].as_str().unwrap()).unwrap();
    assert_eq!(completed.as_object().unwrap().len(), 2);
    let client_row = clients.iter().find(|r| r["offline_flag"] == "1").unwrap();
    assert_eq!(client_row["client_storage_provider"], "local");
    let notes: Value = serde_json::from_str(client_row["data"].as_str().unwrap()).unwrap();
    assert_eq!(notes["notes"]["scope"], "offline_access");
    assert_eq!(
        notes["notes"]["iss"],
        format!("http://{HOST}/realms/master")
    );
}

/// A request with the given method, path, `Host` and extra headers; the answer's status and its `WWW-Authenticate`
/// challenge (if any) followed by the body.
fn call(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, String)],
    body: &str,
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        head.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let challenge = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:"))
        .map(|l| format!("{} | ", l.trim()))
        .unwrap_or_default();
    (status, format!("{challenge}{body}"))
}

const OIDC: &str = "/realms/master/protocol/openid-connect";

/// The tokens of one run of the lifecycle probes, all issued by the oracle: an OIDC online session (A), an offline
/// token (B), online and offline sessions to log out (C, D), and an online session whose refresh token is revoked (E).
fn lifecycle_grants() -> Vec<String> {
    [
        "&scope=openid",
        "&scope=offline_access",
        "",
        "&scope=offline_access",
        "&scope=openid",
    ]
    .iter()
    .map(|extra| grant("admin", "admin", extra))
    .collect()
}

/// Introspection (by the confidential client `conf`), userinfo, revocation and refresh-token logout on one set of
/// tokens, in an order where each probe sees the effects of the earlier ones.
fn lifecycle_probes(port: u16, issued: &[(u16, String)]) -> Vec<(String, u16, String)> {
    let t = |i: usize, kind: &str| {
        json_body(&issued[i].1)[kind]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let conf = [(
        "Authorization",
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("conf:s3cr3t")
        ),
    )];
    let bearer = |token: String| [("Authorization", format!("Bearer {token}"))];
    let introspect = |host: &str, body: String| {
        call(
            port,
            "POST",
            &format!("{OIDC}/token/introspect"),
            host,
            &conf,
            &body,
        )
    };
    let form =
        |path: &str, body: String| call(port, "POST", &format!("{OIDC}/{path}"), HOST, &[], &body);
    let userinfo = |host: &str, token: String| {
        call(
            port,
            "GET",
            &format!("{OIDC}/userinfo"),
            host,
            &bearer(token),
            "",
        )
    };
    let refresh = |i: usize| post(port, &refresh_body(&issued[i].1));
    let mut out = Vec::new();
    let mut add =
        |name: &str, (status, body): (u16, String)| out.push((name.to_owned(), status, body));
    add(
        "introspect A access",
        introspect(HOST, format!("token={}", t(0, "access_token"))),
    );
    add(
        "introspect A refresh",
        introspect(HOST, format!("token={}", t(0, "refresh_token"))),
    );
    add(
        "introspect A refresh as refresh_token",
        introspect(
            HOST,
            format!(
                "token={}&token_type_hint=refresh_token",
                t(0, "refresh_token")
            ),
        ),
    );
    add(
        "introspect A id",
        introspect(HOST, format!("token={}", t(0, "id_token"))),
    );
    add("introspect garbage", introspect(HOST, "token=abc".into()));
    add(
        "introspect A access, other host",
        introspect("other.test", format!("token={}", t(0, "access_token"))),
    );
    add(
        "introspect B access",
        introspect(HOST, format!("token={}", t(1, "access_token"))),
    );
    add(
        "introspect B offline as refresh_token",
        introspect(
            HOST,
            format!(
                "token={}&token_type_hint=refresh_token",
                t(1, "refresh_token")
            ),
        ),
    );
    add("userinfo A", userinfo(HOST, t(0, "access_token")));
    add(
        "userinfo A, other host",
        userinfo("other.test", t(0, "access_token")),
    );
    add("userinfo B", userinfo(HOST, t(1, "access_token")));
    add(
        "revoke A access",
        form(
            "revoke",
            format!("client_id=admin-cli&token={}", t(0, "access_token")),
        ),
    );
    add(
        "introspect revoked A access",
        introspect(HOST, format!("token={}", t(0, "access_token"))),
    );
    add(
        "userinfo revoked A access",
        userinfo(HOST, t(0, "access_token")),
    );
    add(
        "revoke E refresh",
        form(
            "revoke",
            format!("client_id=admin-cli&token={}", t(4, "refresh_token")),
        ),
    );
    add("refresh E", refresh(4));
    add("userinfo E", userinfo(HOST, t(4, "access_token")));
    add(
        "revoke B offline",
        form(
            "revoke",
            format!("client_id=admin-cli&token={}", t(1, "refresh_token")),
        ),
    );
    add("refresh B", refresh(1));
    add(
        "introspect B access after revoke",
        introspect(HOST, format!("token={}", t(1, "access_token"))),
    );
    add(
        "logout C",
        form(
            "logout",
            format!(
                "client_id=admin-cli&refresh_token={}",
                t(2, "refresh_token")
            ),
        ),
    );
    add(
        "logout C again",
        form(
            "logout",
            format!(
                "client_id=admin-cli&refresh_token={}",
                t(2, "refresh_token")
            ),
        ),
    );
    add("refresh C", refresh(2));
    add(
        "logout D offline",
        form(
            "logout",
            format!(
                "client_id=admin-cli&refresh_token={}",
                t(3, "refresh_token")
            ),
        ),
    );
    add("refresh D", refresh(3));
    add(
        "logout A, other host",
        call(
            port,
            "POST",
            &format!("{OIDC}/logout"),
            "other.test",
            &[],
            &format!(
                "client_id=admin-cli&refresh_token={}",
                t(0, "refresh_token")
            ),
        ),
    );
    add(
        "revoke A refresh by conf",
        call(
            port,
            "POST",
            &format!("{OIDC}/revoke"),
            HOST,
            &conf,
            &format!("token={}", t(0, "refresh_token")),
        ),
    );
    add("refresh A", refresh(0));
    out
}

/// Waits until two snapshots of the session tables a few seconds apart agree (the oracle writes and deletes session
/// rows after answering).
fn settled_sessions(pg: &Pg) -> (Vec<Value>, Vec<Value>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let mut last = sessions(pg);
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let now = sessions(pg);
        if now == last || std::time::Instant::now() > deadline {
            return now;
        }
        last = now;
    }
}

/// Which session rows of `issued` exist, per token (by issue order), table and flag.
fn presence(rows: &(Vec<Value>, Vec<Value>), issued: &[(u16, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, (_, body)) in issued.iter().enumerate() {
        let id = json_body(body)["session_state"].clone();
        for (table, list) in [
            ("offline_user_session", &rows.0),
            ("offline_client_session", &rows.1),
        ] {
            let mut flags: Vec<String> = list
                .iter()
                .filter(|r| r["user_session_id"] == id)
                .map(|r| r["offline_flag"].as_str().unwrap_or("?").to_owned())
                .collect();
            flags.sort();
            out.push(format!("token {i} {table}: {flags:?}"));
        }
    }
    out
}

/// On PostgreSQL against the oracle: introspection, userinfo, revocation and refresh-token logout of tokens
/// the oracle issued, answered by the oracle on one set and by keyclaw (after the swap) on another, with equal
/// answers and equal session rows left behind. Opt-in: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_tokens`.
#[test]
fn the_token_lifecycle_matches_the_oracle_on_a_shared_database() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("lifecycle");
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |_| {},
    );
    // A confidential client for introspection: admin-cli's row under another id, with a secret. Tokens and sessions
    // outlive the minutes between the oracle issuing them and keyclaw presenting them.
    pg.psql(
        DB_NAME,
        "CREATE TEMP TABLE c AS SELECT * FROM client WHERE client_id = 'admin-cli';
         UPDATE c SET id = '00000000-0000-4000-8000-0000000000c1', client_id = 'conf', public_client = false,
                      secret = 's3cr3t', client_authenticator_type = 'client-secret';
         INSERT INTO client SELECT * FROM c;
         UPDATE realm SET access_token_lifespan = 36000, sso_idle_timeout = 36000, sso_max_lifespan = 36000
           WHERE name = 'master';",
    );
    let grants = lifecycle_grants();
    let mut for_oracle = Vec::new();
    let mut for_rs = Vec::new();
    let mut oracle_answers = Vec::new();
    oracle(&pg, &[], &mut |port| {
        for body in &grants {
            for_oracle.push(post(port, body));
        }
        for body in &grants {
            for_rs.push(post(port, body));
        }
        let all: Vec<(u16, String)> = for_oracle.iter().chain(&for_rs).cloned().collect();
        wait_for_sessions(&pg, &all);
        oracle_answers = lifecycle_probes(port, &for_oracle);
        settled_sessions(&pg);
    });
    assert!(
        for_oracle.iter().chain(&for_rs).all(|(s, _)| *s == 200),
        "{for_oracle:?} {for_rs:?}"
    );
    let after_oracle = settled_sessions(&pg);
    let mut rs_answers = Vec::new();
    rs(&pg, &mut |port| {
        rs_answers = lifecycle_probes(port, &for_rs)
    });
    let after_rs = sessions(&pg);

    let mut failures = Vec::new();
    for ((name, os, ob), (_, rs_status, rb)) in oracle_answers.iter().zip(&rs_answers) {
        let (o, r) = (normalise(ob), normalise(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "{name}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        presence(&after_rs, &for_rs),
        presence(&after_oracle, &for_oracle),
        "session rows left by the probes"
    );
    // The oracle's answers are the ones the research notes describe.
    let status = |name: &str| oracle_answers.iter().find(|(n, _, _)| n == name).unwrap().1;
    assert_eq!(status("logout C"), 204);
    assert_eq!(status("revoke E refresh"), 200);

    // Rotation (`revokeRefreshToken`, `refreshTokenMaxReuse` 0), set in SQL: the admin API cannot update realms yet
    pg.psql(
        DB_NAME,
        "UPDATE realm SET revoke_refresh_token = true, refresh_token_max_reuse = 0 WHERE name = 'master'",
    );
    let rotation_grants: Vec<String> = ["", "&scope=offline_access", "&scope=openid"]
        .iter()
        .map(|extra| grant("admin", "admin", extra))
        .collect();
    let mut rot_oracle = Vec::new();
    let mut rot_rs = Vec::new();
    let mut oracle_rotation = Vec::new();
    oracle(&pg, &[], &mut |port| {
        for body in &rotation_grants {
            rot_oracle.push(post(port, body));
        }
        for body in &rotation_grants {
            rot_rs.push(post(port, body));
        }
        let all: Vec<(u16, String)> = rot_oracle.iter().chain(&rot_rs).cloned().collect();
        wait_for_sessions(&pg, &all);
        // The reuse checks compare issue times in seconds: the first tokens must be older than their successors on
        // both sides (keyclaw presents tokens issued minutes earlier).
        std::thread::sleep(Duration::from_secs(2));
        oracle_rotation = rotation_probes(port, &rot_oracle);
        settled_sessions(&pg);
    });
    let after_oracle = settled_sessions(&pg);
    let mut rs_rotation = Vec::new();
    rs(&pg, &mut |port| {
        rs_rotation = rotation_probes(port, &rot_rs)
    });
    let after_rs = sessions(&pg);
    let mut failures = Vec::new();
    for (i, ((os, ob), (rs_status, rb))) in oracle_rotation.iter().zip(&rs_rotation).enumerate() {
        let (o, r) = (normalise(ob), normalise(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "rotation probe {i}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        presence(&after_rs, &rot_rs),
        presence(&after_oracle, &rot_oracle),
        "session rows left by rotation"
    );
    assert_eq!(
        rotation_notes(&after_rs, &rot_rs[2]),
        rotation_notes(&after_oracle, &rot_oracle[2]),
        "client session notes of a rotated token family"
    );
    let statuses: Vec<u16> = oracle_rotation.iter().map(|(s, _)| *s).collect();
    assert_eq!(statuses[..3], [200, 400, 400], "{oracle_rotation:?}");
}

/// Rotation on the issued tokens: the online and the offline token are refreshed, reused (over the limit) and their
/// successors presented (their client session is gone); the OIDC token's family is refreshed twice and introspected
/// as refresh tokens.
fn rotation_probes(port: u16, issued: &[(u16, String)]) -> Vec<(u16, String)> {
    let rt = |body: &str| {
        json_body(body)["refresh_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let refresh = |token: &str| {
        post(
            port,
            &format!("grant_type=refresh_token&client_id=admin-cli&refresh_token={token}"),
        )
    };
    let conf = [(
        "Authorization",
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("conf:s3cr3t")
        ),
    )];
    let introspect = |token: &str| {
        call(
            port,
            "POST",
            &format!("{OIDC}/token/introspect"),
            HOST,
            &conf,
            &format!("token={token}&token_type_hint=refresh_token"),
        )
    };
    let mut out = Vec::new();
    for i in [0, 1] {
        let first = rt(&issued[i].1);
        let second = refresh(&first);
        let next = rt(&second.1);
        out.push(second);
        out.push(refresh(&first));
        out.push(refresh(&next));
    }
    // Indexes 0..3 are the online family's answers; keep the assertion in the test pointed at them.
    let r1 = rt(&issued[2].1);
    let a = refresh(&r1);
    let r2 = rt(&a.1);
    let b = refresh(&r2);
    let r3 = rt(&b.1);
    out.push(a);
    out.push(b);
    out.push(introspect(&r3));
    out.push(introspect(&r2));
    out.push(introspect(&r1));
    out
}

/// The note names of the client session of `issued`'s online session, with the token family's id masked.
fn rotation_notes(rows: &(Vec<Value>, Vec<Value>), issued: &(u16, String)) -> Vec<String> {
    let id = json_body(&issued.1)["session_state"].clone();
    let uuid =
        regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let time = regex::Regex::new(r#"\\"1[0-9]{9}\\""#).unwrap();
    rows.1
        .iter()
        .filter(|r| r["user_session_id"] == id && r["offline_flag"] == "0")
        .map(|r| {
            let shape = session_shape(r);
            let s = uuid.replace_all(&shape.to_string(), "<id>").into_owned();
            time.replace_all(&s, "<time>").into_owned()
        })
        .collect()
}

// Client authentication and the client credentials grant.
//
// The oracle's admin API creates the confidential clients (client secret, signed JWT with a JWKS of RSA and EC keys or
// a certificate, client secret JWT, refresh tokens for client credentials, disabled ones, x509, bearer-only) on the
// shared database; then the oracle and keyclaw, each started cold on it, answer the same probes: successful grants
// with each authenticator and algorithm, each authenticator's failures, the grant's own errors, CORS, and the token
// consumers fed with client-credentials tokens (refresh, introspection, userinfo, revocation, logout). Assertions are
// signed when a probe is sent, so each server sees fresh ones.

use keyclaw::crypto::ec::{Curve, fixed};
use rsa::traits::PublicKeyParts;

const ASSERTION_TYPE: &str = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";
const SECRET_JWT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The keys the JWT clients sign with: RSA, and EC on each curve (`crv`, private scalar).
struct ClientKeys {
    rsa: rsa::PrivateKey,
    ec: Vec<(&'static str, num_bigint_dig::BigUint)>,
}

impl ClientKeys {
    fn generate() -> ClientKeys {
        let rsa = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).expect("RSA key");
        let ec = ["P-256", "P-384", "P-521"]
            .into_iter()
            .map(|crv| {
                let curve = Curve::named(crv).unwrap();
                let bytes = keyclaw::crypto::random_bytes(curve.size + 8);
                // Any scalar below the order works; reducing a wider random number keeps it nonzero in practice.
                let d = num_bigint_dig::BigUint::from_bytes_be(&bytes)
                    % (num_bigint_dig::BigUint::from(1u8) << (curve.size * 8 - 9));
                (crv, d)
            })
            .collect();
        ClientKeys { rsa, ec }
    }

    fn ec(&self, crv: &str) -> &num_bigint_dig::BigUint {
        &self.ec.iter().find(|(c, _)| *c == crv).unwrap().1
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// The JWKS of the `jwt` client: the RSA key (`rsa`, and again as `rsa-ps` restricted to PS256), the EC keys by
    /// curve, and an EC key without `use` (ignored by Keycloak).
    fn jwks(&self) -> Value {
        let public = self.rsa.to_public_key();
        let rsa_jwk = |kid: &str, alg: Option<&str>| {
            let mut k = serde_json::json!({
                "kty": "RSA", "use": "sig", "kid": kid,
                "n": Self::b64(&public.n_bytes().to_vec()), "e": Self::b64(&public.e_bytes().to_vec()),
            });
            if let Some(a) = alg {
                k["alg"] = a.into();
            }
            k
        };
        let ec_jwk = |crv: &str, kid: &str, with_use: bool| {
            let curve = Curve::named(crv).unwrap();
            let (x, y) = curve.public_key(self.ec(crv)).unwrap();
            let mut k = serde_json::json!({
                "kty": "EC", "crv": crv, "kid": kid,
                "x": Self::b64(&fixed(&x, curve.size)), "y": Self::b64(&fixed(&y, curve.size)),
            });
            if with_use {
                k["use"] = "sig".into();
            }
            k
        };
        serde_json::json!({"keys": [
            rsa_jwk("rsa", None),
            ec_jwk("P-256", "ec256", true),
            ec_jwk("P-384", "ec384", true),
            ec_jwk("P-521", "ec521", true),
            ec_jwk("P-256", "nouse", false),
            rsa_jwk("rsa-ps", Some("PS256")),
        ]})
    }

    /// A self-signed certificate of the RSA key, base64 DER (`jwt.credential.certificate`).
    fn certificate(&self) -> String {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let der = self.rsa.to_pkcs1_der().unwrap();
        let stored = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
        let key = keyclaw::crypto::RsaKey::from_stored(&stored).unwrap();
        base64::engine::general_purpose::STANDARD
            .encode(key.self_signed_v1("cert", 1_790_000_000_000))
    }

    /// A compact JWS of `claims`: `kid` in the header when given; HS* with `secret`, RS*/PS* with the RSA key, ES*
    /// with the EC key of the algorithm's curve (or `curve`), `none` unsigned.
    fn sign(
        &self,
        alg: &str,
        kid: Option<&str>,
        claims: &Value,
        secret: &str,
        curve: Option<&str>,
    ) -> String {
        use hmac::Mac;
        use sha2::Digest;
        let mut header = serde_json::json!({"alg": alg, "typ": "JWT"});
        if let Some(k) = kid {
            header["kid"] = k.into();
        }
        let input = format!(
            "{}.{}",
            Self::b64(header.to_string().as_bytes()),
            Self::b64(claims.to_string().as_bytes())
        );
        let data = input.as_bytes();
        let digest = |bits: &str| -> Vec<u8> {
            match bits {
                "256" => sha2::Sha256::digest(data).to_vec(),
                "384" => sha2::Sha384::digest(data).to_vec(),
                _ => sha2::Sha512::digest(data).to_vec(),
            }
        };
        let bits = alg.get(2..).unwrap_or("");
        let signature = match alg.get(..2).unwrap_or("") {
            "HS" => match bits {
                "256" => {
                    let mut m =
                        hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
                    m.update(data);
                    m.finalize().into_bytes().to_vec()
                }
                "384" => {
                    let mut m =
                        hmac::Hmac::<sha2::Sha384>::new_from_slice(secret.as_bytes()).unwrap();
                    m.update(data);
                    m.finalize().into_bytes().to_vec()
                }
                _ => {
                    let mut m =
                        hmac::Hmac::<sha2::Sha512>::new_from_slice(secret.as_bytes()).unwrap();
                    m.update(data);
                    m.finalize().into_bytes().to_vec()
                }
            },
            "RS" => {
                let scheme = match bits {
                    "256" => rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    "384" => rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha384>(),
                    _ => rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha512>(),
                };
                self.rsa.sign(scheme, &digest(bits)).unwrap()
            }
            "PS" => {
                let mut rng = rand_0_10::rngs::SysRng;
                match bits {
                    "256" => self.rsa.sign_with_rng(
                        &mut rng,
                        rsa::Pss::<rsa::sha2::Sha256>::new(),
                        &digest(bits),
                    ),
                    "384" => self.rsa.sign_with_rng(
                        &mut rng,
                        rsa::Pss::<rsa::sha2::Sha384>::new(),
                        &digest(bits),
                    ),
                    _ => self.rsa.sign_with_rng(
                        &mut rng,
                        rsa::Pss::<rsa::sha2::Sha512>::new(),
                        &digest(bits),
                    ),
                }
                .unwrap()
            }
            "ES" => {
                let crv = curve.unwrap_or(match bits {
                    "256" => "P-256",
                    "384" => "P-384",
                    _ => "P-521",
                });
                Curve::named(crv).unwrap().sign(self.ec(crv), &digest(bits))
            }
            _ => Vec::new(),
        };
        format!("{input}.{}", Self::b64(&signature))
    }
}

/// A client assertion's claims for `client` (issuer and subject), audience the token endpoint, valid for 50 seconds;
/// `changes` replace claims (`Value::Null` removes one).
fn assertion(client: &str, changes: &[(&str, Value)]) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = serde_json::json!({
        "jti": uuid(),
        "iss": client,
        "sub": client,
        "aud": format!("http://{HOST}{TOKEN}"),
        "exp": now + 50,
        "iat": now,
    });
    for (name, value) in changes {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(*name);
        } else {
            claims[*name] = value.clone();
        }
    }
    claims
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn uuid() -> String {
    keyclaw::crypto::uuid_v4()
}

/// Extra request headers.
type Headers = Vec<(&'static str, String)>;

/// One request of the client probes.
struct Probe {
    name: String,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: String,
}

/// An exchange with `Host: kc.test`: the status, then the CORS and challenge headers in wire order, then the body.
fn exchange(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&'static str, String)],
    body: &str,
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let selected: Vec<&str> = head
        .lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            l.starts_with("access-control-")
                || l.starts_with("www-authenticate:")
                || l.starts_with("cache-control:")
        })
        .collect();
    (status, format!("{} | {body}", selected.join(" | ")))
}

/// The body of an [`exchange`] answer.
fn answer_body(answer: &str) -> &str {
    answer.rsplit_once(" | ").map_or(answer, |(_, body)| body)
}

fn form() -> Vec<(&'static str, String)> {
    vec![(
        "Content-Type",
        "application/x-www-form-urlencoded".to_owned(),
    )]
}

/// The client-authentication and client-credentials probes, built (and their assertions signed) when called.
fn client_probes(keys: &ClientKeys) -> Vec<Probe> {
    let cc = "grant_type=client_credentials";
    let now = now_secs();
    let issuer = format!("http://{HOST}/realms/master");
    let basic = |user: &str, secret: &str| {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"));
        ("Authorization", format!("Basic {token}"))
    };
    let origin = |o: &str| ("Origin", o.to_owned());
    let with_assertion = |assertion: &str, extra: &str| {
        format!("{cc}{extra}&client_assertion_type={ASSERTION_TYPE}&client_assertion={assertion}")
    };
    let signed = |alg: &str, kid: Option<&str>, client: &str, changes: &[(&str, Value)]| {
        keys.sign(alg, kid, &assertion(client, changes), SECRET_JWT, None)
    };
    let unsigned = |header: Value, claims: Value| {
        format!(
            "{}.{}.AAAA",
            ClientKeys::b64(header.to_string().as_bytes()),
            ClientKeys::b64(claims.to_string().as_bytes())
        )
    };
    let reuse = with_assertion(&signed("RS256", Some("rsa"), "jwt", &[]), "");
    let mut probes: Vec<(&str, Headers, String)> = vec![
        // The client secret authenticator and the grant's own checks.
        (
            "svc post",
            vec![],
            format!("{cc}&client_id=svc&client_secret=s3cr3t"),
        ),
        ("svc basic", vec![basic("svc", "s3cr3t")], cc.to_owned()),
        (
            "svc openid",
            vec![],
            format!("{cc}&client_id=svc&client_secret=s3cr3t&scope=openid"),
        ),
        (
            "svc offline",
            vec![],
            format!("{cc}&client_id=svc&client_secret=s3cr3t&scope=offline_access"),
        ),
        (
            "svc bad scope",
            vec![],
            format!("{cc}&client_id=svc&client_secret=s3cr3t&scope=nope"),
        ),
        (
            "svc allowed origin",
            vec![origin("http://localhost")],
            format!("{cc}&client_id=svc&client_secret=s3cr3t"),
        ),
        (
            "svc other origin",
            vec![origin("http://evil")],
            format!("{cc}&client_id=svc&client_secret=s3cr3t"),
        ),
        (
            "svc wrong secret",
            vec![origin("http://evil")],
            format!("{cc}&client_id=svc&client_secret=x"),
        ),
        ("svc no secret", vec![], format!("{cc}&client_id=svc")),
        (
            "svc duplicated",
            vec![],
            format!("{cc}&client_id=svc&client_secret=s3cr3t&scope=a&scope=b"),
        ),
        (
            "no service accounts",
            vec![origin("http://evil")],
            format!("{cc}&client_id=nosvc&client_secret=s"),
        ),
        ("public", vec![], format!("{cc}&client_id=pub")),
        (
            "disabled",
            vec![],
            format!("{cc}&client_id=off&client_secret=s"),
        ),
        (
            "bearer-only",
            vec![],
            format!("{cc}&client_id=bearer&client_secret=s"),
        ),
        (
            "service account missing",
            vec![],
            format!("{cc}&client_id=nosa&client_secret=s"),
        ),
        (
            "service account disabled",
            vec![],
            format!("{cc}&client_id=sadisabled&client_secret=s"),
        ),
        ("x509", vec![], format!("{cc}&client_id=x509")),
        (
            "refresh tokens",
            vec![],
            format!("{cc}&client_id=rt&client_secret=s"),
        ),
        (
            "refresh tokens offline",
            vec![],
            format!("{cc}&client_id=rt&client_secret=s&scope=offline_access"),
        ),
        // With a `User-Agent` the oracle attaches `KC_DEVICE_NOTE` to the service account's session too.
        (
            "refresh tokens with a User-Agent",
            vec![(
                "User-Agent",
                "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
                    .into(),
            )],
            format!("{cc}&client_id=rt&client_secret=s"),
        ),
        (
            "bearer header",
            vec![("Authorization", "Bearer abc".into())],
            cc.to_owned(),
        ),
        (
            "jwt client with a secret",
            vec![],
            format!("{cc}&client_id=jwt&client_secret=x"),
        ),
        (
            "jwt client by basic",
            vec![basic("jwt", "x")],
            cc.to_owned(),
        ),
        // Signed JWT: algorithms and key selection.
        (
            "RS256",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "RS256 no kid",
            vec![],
            with_assertion(&signed("RS256", None, "jwt", &[]), ""),
        ),
        (
            "RS384",
            vec![],
            with_assertion(&signed("RS384", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "RS512",
            vec![],
            with_assertion(&signed("RS512", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "PS256",
            vec![],
            with_assertion(&signed("PS256", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "PS256 PS-only key",
            vec![],
            with_assertion(&signed("PS256", Some("rsa-ps"), "jwt", &[]), ""),
        ),
        (
            "RS256 PS-only key",
            vec![],
            with_assertion(&signed("RS256", Some("rsa-ps"), "jwt", &[]), ""),
        ),
        (
            "PS512",
            vec![],
            with_assertion(&signed("PS512", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "PS512 no kid",
            vec![],
            with_assertion(&signed("PS512", None, "jwt", &[]), ""),
        ),
        (
            "ES256",
            vec![],
            with_assertion(&signed("ES256", Some("ec256"), "jwt", &[]), ""),
        ),
        (
            "ES256 no kid",
            vec![],
            with_assertion(&signed("ES256", None, "jwt", &[]), ""),
        ),
        (
            "ES384",
            vec![],
            with_assertion(&signed("ES384", Some("ec384"), "jwt", &[]), ""),
        ),
        (
            "ES512",
            vec![],
            with_assertion(&signed("ES512", Some("ec521"), "jwt", &[]), ""),
        ),
        (
            "ES512 no kid",
            vec![],
            with_assertion(&signed("ES512", None, "jwt", &[]), ""),
        ),
        (
            "ES256 key without use",
            vec![],
            with_assertion(&signed("ES256", Some("nouse"), "jwt", &[]), ""),
        ),
        (
            "ES256 RSA kid",
            vec![],
            with_assertion(&signed("ES256", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "ES384 P-256 kid",
            vec![],
            with_assertion(
                &keys.sign(
                    "ES384",
                    Some("ec256"),
                    &assertion("jwt", &[]),
                    "",
                    Some("P-384"),
                ),
                "",
            ),
        ),
        (
            "unknown kid",
            vec![],
            with_assertion(&signed("RS256", Some("zzz"), "jwt", &[]), ""),
        ),
        (
            "HS256 on a JWT client",
            vec![],
            with_assertion(
                &keys.sign("HS256", None, &assertion("jwt", &[]), "x", None),
                "",
            ),
        ),
        (
            "HS256 RSA kid",
            vec![],
            with_assertion(
                &keys.sign("HS256", Some("rsa"), &assertion("jwt", &[]), "x", None),
                "",
            ),
        ),
        (
            "none",
            vec![],
            with_assertion(&signed("none", None, "jwt", &[]), ""),
        ),
        (
            "none RSA kid",
            vec![],
            with_assertion(&signed("none", Some("rsa"), "jwt", &[]), ""),
        ),
        (
            "certificate RS256",
            vec![],
            with_assertion(&signed("RS256", None, "cert", &[]), ""),
        ),
        (
            "certificate PS256",
            vec![],
            with_assertion(&signed("PS256", None, "cert", &[]), ""),
        ),
        (
            "certificate other kid",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "cert", &[]), ""),
        ),
        // Signed JWT: claims.
        (
            "audience issuer",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("aud", issuer.clone().into())],
                ),
                "",
            ),
        ),
        (
            "audience introspection",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[(
                        "aud",
                        format!("{issuer}/protocol/openid-connect/token/introspect").into(),
                    )],
                ),
                "",
            ),
        ),
        (
            "audience PAR",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[(
                        "aud",
                        format!("{issuer}/protocol/openid-connect/ext/par/request").into(),
                    )],
                ),
                "",
            ),
        ),
        (
            "audience CIBA",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[(
                        "aud",
                        format!("{issuer}/protocol/openid-connect/ext/ciba/auth").into(),
                    )],
                ),
                "",
            ),
        ),
        (
            "audiences",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("aud", serde_json::json!([issuer.clone(), "x"]))],
                ),
                "",
            ),
        ),
        (
            "audience list of one",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("aud", serde_json::json!([issuer.clone()]))],
                ),
                "",
            ),
        ),
        (
            "audience other",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("aud", "x".into())]),
                "",
            ),
        ),
        (
            "no audience",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("aud", Value::Null)]),
                "",
            ),
        ),
        (
            "no exp",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("exp", Value::Null)]),
                "",
            ),
        ),
        (
            "exp as text",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("exp", (now + 50).to_string().into())],
                ),
                "",
            ),
        ),
        (
            "expired",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("exp", (now - 100).into())]),
                "",
            ),
        ),
        (
            "exp far, no iat",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("exp", (now + 1000).into()), ("iat", Value::Null)],
                ),
                "",
            ),
        ),
        (
            "exp near, no iat",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("exp", (now + 30).into()), ("iat", Value::Null)],
                ),
                "",
            ),
        ),
        (
            "exp far",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("exp", (now + 1000).into())]),
                "",
            ),
        ),
        (
            "issued in the future",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("iat", (now + 100).into())]),
                "",
            ),
        ),
        (
            "issued long ago",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("iat", (now - 100).into())]),
                "",
            ),
        ),
        (
            "not yet valid",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("nbf", (now + 100).into())]),
                "",
            ),
        ),
        (
            "valid within skew",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("nbf", (now + 10).into())]),
                "",
            ),
        ),
        (
            "no jti",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("jti", Value::Null)]),
                "",
            ),
        ),
        (
            "no subject",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("sub", Value::Null), ("iss", Value::Null)],
                ),
                "",
            ),
        ),
        (
            "no subject, client_id",
            vec![],
            with_assertion(
                &signed(
                    "RS256",
                    Some("rsa"),
                    "jwt",
                    &[("sub", Value::Null), ("iss", Value::Null)],
                ),
                "&client_id=jwt",
            ),
        ),
        (
            "third-party issuer",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[("iss", "other".into())]),
                "",
            ),
        ),
        (
            "unknown client",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "ghost", &[]), ""),
        ),
        (
            "client_id of a secret client",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "jwt", &[]), "&client_id=svc"),
        ),
        (
            "client_id other than sub",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "svc", &[]), "&client_id=jwt"),
        ),
        (
            "client_id equal to sub",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "jwt", &[]), "&client_id=jwt"),
        ),
        (
            "secret client by JWT",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "svc", &[]), ""),
        ),
        (
            "disabled client by JWT",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "off", &[]), ""),
        ),
        // Malformed assertions.
        ("garbage", vec![], with_assertion("abc", "")),
        (
            "garbage, client_id",
            vec![],
            with_assertion("abc", "&client_id=jwt"),
        ),
        (
            "bad base64, client_id",
            vec![],
            with_assertion("a.b.c", "&client_id=jwt"),
        ),
        (
            "garbage, secret JWT client_id",
            vec![],
            with_assertion("abc", "&client_id=sjwt"),
        ),
        (
            "garbage, secret client",
            vec![],
            with_assertion("abc", "&client_id=svc&client_secret=s3cr3t"),
        ),
        (
            "unknown algorithm, client_id",
            vec![],
            with_assertion(
                &unsigned(serde_json::json!({"alg": "FOO"}), assertion("jwt", &[])),
                "&client_id=jwt",
            ),
        ),
        (
            "no algorithm",
            vec![],
            with_assertion(
                &unsigned(serde_json::json!({"typ": "JWT"}), assertion("jwt", &[])),
                "",
            ),
        ),
        (
            "empty, client_id",
            vec![],
            with_assertion("", "&client_id=jwt"),
        ),
        (
            "wrong assertion type",
            vec![],
            format!(
                "{cc}&client_assertion_type=foo&client_assertion={}",
                signed("RS256", Some("rsa"), "jwt", &[])
            ),
        ),
        (
            "wrong assertion type, client_id",
            vec![],
            format!(
                "{cc}&client_id=jwt&client_assertion_type=foo&client_assertion={}",
                signed("RS256", Some("rsa"), "jwt", &[])
            ),
        ),
        (
            "no assertion type",
            vec![],
            format!(
                "{cc}&client_assertion={}",
                signed("RS256", Some("rsa"), "jwt", &[])
            ),
        ),
        (
            "assertion type only, client_id",
            vec![],
            format!("{cc}&client_id=jwt&client_assertion_type={ASSERTION_TYPE}"),
        ),
        // Client secret JWT.
        (
            "HS256",
            vec![],
            with_assertion(&signed("HS256", None, "sjwt", &[]), ""),
        ),
        (
            "HS384",
            vec![],
            with_assertion(&signed("HS384", None, "sjwt", &[]), ""),
        ),
        (
            "HS512",
            vec![],
            with_assertion(&signed("HS512", None, "sjwt", &[]), ""),
        ),
        (
            "HS256 wrong secret",
            vec![],
            with_assertion(
                &keys.sign("HS256", None, &assertion("sjwt", &[]), "nope", None),
                "",
            ),
        ),
        (
            "RS256 on a secret JWT client",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "sjwt", &[]), ""),
        ),
        (
            "none on a secret JWT client",
            vec![],
            with_assertion(&signed("none", None, "sjwt", &[]), ""),
        ),
        (
            "HS256 expired",
            vec![],
            with_assertion(
                &signed("HS256", None, "sjwt", &[("exp", (now - 100).into())]),
                "",
            ),
        ),
        (
            "HS256 where HS512 is required",
            vec![],
            with_assertion(&signed("HS256", None, "sjwt512", &[]), ""),
        ),
        (
            "HS512 where HS512 is required",
            vec![],
            with_assertion(&signed("HS512", None, "sjwt512", &[]), ""),
        ),
        (
            "HS512 with a longer max exp",
            vec![],
            with_assertion(
                &signed(
                    "HS512",
                    None,
                    "sjwt512",
                    &[("exp", (now + 200).into()), ("iat", Value::Null)],
                ),
                "",
            ),
        ),
        (
            "another client's JWT",
            vec![],
            with_assertion(&signed("RS256", Some("rsa"), "jwt", &[]), "&client_id=sjwt"),
        ),
        // Reuse, and the password grant of a JWT client.
        ("first use", vec![], reuse.clone()),
        ("second use", vec![], reuse),
        (
            "password grant",
            vec![],
            with_assertion(
                &signed("RS256", Some("rsa"), "jwt", &[]),
                "&username=admin&password=admin",
            )
            .replacen("grant_type=client_credentials", "grant_type=password", 1),
        ),
    ];
    probes
        .drain(..)
        .map(|(name, extra, body)| {
            let mut headers = form();
            headers.extend(extra);
            Probe {
                name: name.to_owned(),
                path: TOKEN.to_owned(),
                headers,
                body,
            }
        })
        .collect()
}

/// The token consumers fed with client credentials tokens issued by the same server: refresh (online and offline),
/// introspection of a transient access token and of its ID token, userinfo, revocation, logout.
fn consumer_probes(port: u16, keys: &ClientKeys) -> Vec<(String, u16, String)> {
    let token =
        |body: &str| json_body(answer_body(&exchange(port, "POST", TOKEN, &form(), body).1));
    let svc =
        token("grant_type=client_credentials&client_id=svc&client_secret=s3cr3t&scope=openid");
    let rt = token("grant_type=client_credentials&client_id=rt&client_secret=s");
    let offline =
        token("grant_type=client_credentials&client_id=rt&client_secret=s&scope=offline_access");
    let text = |v: &Value, name: &str| v[name].as_str().unwrap_or_default().to_owned();
    // A refresh writes the session times only when they move forward (whole seconds).
    std::thread::sleep(Duration::from_secs(2));
    let jwt = keys.sign("RS256", Some("rsa"), &assertion("jwt", &[]), "", None);
    let calls: Vec<(&str, &str, String, Headers, String)> = vec![
        (
            "refresh",
            "POST",
            TOKEN.into(),
            form(),
            format!(
                "grant_type=refresh_token&client_id=rt&client_secret=s&refresh_token={}",
                text(&rt, "refresh_token")
            ),
        ),
        (
            "refresh offline",
            "POST",
            TOKEN.into(),
            form(),
            format!(
                "grant_type=refresh_token&client_id=rt&client_secret=s&refresh_token={}",
                text(&offline, "refresh_token")
            ),
        ),
        (
            "introspect transient",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_id=svc&client_secret=s3cr3t&token={}",
                text(&svc, "access_token")
            ),
        ),
        (
            "introspect transient by a JWT client",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_assertion_type={ASSERTION_TYPE}&client_assertion={jwt}&token={}",
                text(&svc, "access_token")
            ),
        ),
        (
            "introspect ID token",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_id=svc&client_secret=s3cr3t&token={}",
                text(&svc, "id_token")
            ),
        ),
        (
            "userinfo transient",
            "GET",
            format!("{OIDC}/userinfo"),
            vec![(
                "Authorization",
                format!("Bearer {}", text(&svc, "access_token")),
            )],
            String::new(),
        ),
        (
            "introspect online",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_id=rt&client_secret=s&token={}",
                text(&rt, "access_token")
            ),
        ),
        (
            "introspect refresh",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_id=rt&client_secret=s&token={}",
                text(&rt, "refresh_token")
            ),
        ),
        (
            "userinfo without openid",
            "GET",
            format!("{OIDC}/userinfo"),
            vec![(
                "Authorization",
                format!("Bearer {}", text(&rt, "access_token")),
            )],
            String::new(),
        ),
        (
            "revoke transient",
            "POST",
            format!("{OIDC}/revoke"),
            form(),
            format!(
                "client_id=svc&client_secret=s3cr3t&token={}",
                text(&svc, "access_token")
            ),
        ),
        (
            "introspect revoked",
            "POST",
            format!("{OIDC}/token/introspect"),
            form(),
            format!(
                "client_id=svc&client_secret=s3cr3t&token={}",
                text(&svc, "access_token")
            ),
        ),
        (
            "revoke by a secret JWT client",
            "POST",
            format!("{OIDC}/revoke"),
            form(),
            format!(
                "client_assertion_type={ASSERTION_TYPE}&client_assertion={}&token=abc",
                keys.sign("HS256", None, &assertion("sjwt", &[]), SECRET_JWT, None)
            ),
        ),
        (
            "logout",
            "POST",
            format!("{OIDC}/logout"),
            form(),
            format!(
                "client_id=rt&client_secret=s&refresh_token={}",
                text(&rt, "refresh_token")
            ),
        ),
    ];
    calls
        .into_iter()
        .map(|(name, method, path, headers, body)| {
            let (status, answer) = exchange(port, method, &path, &headers, &body);
            (name.to_owned(), status, answer)
        })
        .collect()
}

/// The clients the probes use, created through the oracle's admin API; the service account of `sadisabled` disabled.
fn create_clients(port: u16, keys: &ClientKeys) {
    let (_, answer) = exchange(port, "POST", TOKEN, &form(), &grant("admin", "admin", ""));
    let admin = json_body(answer_body(&answer));
    let bearer = format!(
        "Bearer {}",
        admin["access_token"].as_str().expect("admin token")
    );
    let json_headers = || {
        vec![
            ("Content-Type", "application/json".to_owned()),
            ("Authorization", bearer.clone()),
        ]
    };
    let clients = serde_json::json!([
        {"clientId": "svc", "secret": "s3cr3t", "serviceAccountsEnabled": true, "publicClient": false, "webOrigins": ["http://localhost"]},
        {"clientId": "nosvc", "secret": "s", "serviceAccountsEnabled": false, "publicClient": false},
        {"clientId": "jwt", "clientAuthenticatorType": "client-jwt", "serviceAccountsEnabled": true, "publicClient": false,
         "attributes": {"use.jwks.string": "true", "jwks.string": keys.jwks().to_string()}},
        {"clientId": "cert", "clientAuthenticatorType": "client-jwt", "serviceAccountsEnabled": true, "publicClient": false,
         "attributes": {"jwt.credential.certificate": keys.certificate()}},
        {"clientId": "sjwt", "clientAuthenticatorType": "client-secret-jwt", "secret": SECRET_JWT, "serviceAccountsEnabled": true, "publicClient": false},
        {"clientId": "sjwt512", "clientAuthenticatorType": "client-secret-jwt", "secret": SECRET_JWT, "serviceAccountsEnabled": true, "publicClient": false,
         "attributes": {"token.endpoint.auth.signing.alg": "HS512", "token.endpoint.auth.signing.max.exp": "300"}},
        {"clientId": "off", "secret": "s", "enabled": false, "serviceAccountsEnabled": true, "publicClient": false},
        {"clientId": "pub", "publicClient": true},
        {"clientId": "rt", "secret": "s", "serviceAccountsEnabled": true, "publicClient": false,
         "attributes": {"client_credentials.use_refresh_token": "true"}},
        {"clientId": "x509", "clientAuthenticatorType": "client-x509", "serviceAccountsEnabled": true, "publicClient": false,
         "attributes": {"x509.subjectdn": "CN=x"}},
        {"clientId": "sadisabled", "secret": "s", "serviceAccountsEnabled": true, "publicClient": false},
        {"clientId": "nosa", "secret": "s", "serviceAccountsEnabled": true, "publicClient": false},
        {"clientId": "bearer", "secret": "s", "bearerOnly": true, "serviceAccountsEnabled": true, "publicClient": false},
    ]);
    for client in clients.as_array().unwrap() {
        let (status, answer) = exchange(
            port,
            "POST",
            "/admin/realms/master/clients",
            &json_headers(),
            &client.to_string(),
        );
        assert_eq!(status, 201, "creating {}: {answer}", client["clientId"]);
    }
    let (_, answer) = exchange(
        port,
        "GET",
        "/admin/realms/master/users?username=service-account-sadisabled&exact=true",
        &json_headers(),
        "",
    );
    let mut user = json_body(answer_body(&answer))[0].clone();
    user["enabled"] = false.into();
    let path = format!(
        "/admin/realms/master/users/{}",
        user["id"].as_str().unwrap()
    );
    let (status, answer) = exchange(port, "PUT", &path, &json_headers(), &user.to_string());
    assert_eq!(status, 204, "{answer}");
}

/// [`normalise`], keeping the token-id context (`trrtcc`, `onrtcc`, ...) and masking the client's address, which the
/// oracle sees as the docker gateway.
fn normalise_client(answer: &str) -> String {
    let answer = &canonical_answer(answer);
    let contexts = regex::Regex::new(r#"(?:"jti":")([a-z]{6}):"#).unwrap();
    let decoded_contexts: Vec<String> = {
        // The contexts in token order, read from the decoded JWTs before masking.
        let decoded = canonical::text_in(&normalise_raw_jwts(answer), SUITE);
        contexts
            .captures_iter(&decoded)
            .map(|c| c[1].to_owned())
            .collect()
    };
    let masked = normalise(answer);
    let masked = regex::Regex::new(r#""(clientHost|clientAddress)":"[^"]*""#)
        .unwrap()
        .replace_all(&masked, "\"$1\":\"<address>\"")
        .into_owned();
    format!("{masked} | contexts {decoded_contexts:?}")
}

/// An [`exchange`] answer (`header | ... | body`) with the body in canonical form and the items of declared
/// set-valued headers sorted.
fn canonical_answer(answer: &str) -> String {
    let Some((head, body)) = answer.rsplit_once(" | ") else {
        return canonical::text_in(answer, SUITE);
    };
    let head: Vec<String> = head
        .split(" | ")
        .map(|h| match h.split_once(": ") {
            Some((name, value))
                if canonical::SET_VALUED_HEADERS
                    .iter()
                    .any(|(d, _)| d.eq_ignore_ascii_case(name)) =>
            {
                let mut items: Vec<&str> = value.split(", ").collect();
                items.sort_unstable();
                format!("{name}: {}", items.join(", "))
            }
            _ => h.to_owned(),
        })
        .collect();
    format!("{} | {}", head.join(" | "), canonical::text_in(body, SUITE))
}

/// The answer with its JWTs decoded and nothing masked.
fn normalise_raw_jwts(body: &str) -> String {
    let jws = regex::Regex::new(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").unwrap();
    jws.replace_all(body, |c: &regex::Captures| {
        let mut parts = c[0].split('.');
        format!(
            "<jwt {}.{}>",
            decode(parts.next().unwrap()),
            decode(parts.next().unwrap())
        )
    })
    .into_owned()
}

/// Session rows of service accounts with the address and times masked.
fn client_session_shapes(rows: &[Value]) -> Vec<String> {
    let address = regex::Regex::new(r#""(clientHost|clientAddress)":"[^"]*""#).unwrap();
    let mut shapes: Vec<String> = rows
        .iter()
        .map(|r| {
            let mut shape = session_shape(r);
            if let Some(Value::String(data)) = shape.get("data") {
                let masked = address
                    .replace_all(data, "\"$1\":\"<address>\"")
                    .into_owned();
                shape["data"] = Value::String(masked);
            }
            shape.to_string()
        })
        .collect();
    shapes.sort();
    shapes
}

#[test]
fn client_authentication_and_client_credentials_match_the_oracle_on_a_shared_database() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("clients");
    let keys = ClientKeys::generate();
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |port| create_clients(port, &keys),
    );
    pg.psql(
        DB_NAME,
        "UPDATE user_entity SET service_account_client_link = NULL WHERE username = 'service-account-nosa'",
    );
    enable_events(&pg, TOKEN_EVENT_TYPES);

    let before = sessions(&pg);
    let events_before = pg.rows(DB_NAME, "event_entity");
    let mut oracle_answers = Vec::new();
    let mut oracle_consumers = Vec::new();
    oracle(&pg, &[], &mut |port| {
        for p in client_probes(&keys) {
            let (status, answer) = exchange(port, "POST", &p.path, &p.headers, &p.body);
            oracle_answers.push((p.name, status, answer));
        }
        oracle_consumers = consumer_probes(port, &keys);
    });
    let after_oracle = settled_sessions(&pg);
    let oracle_events = new_events(&pg, &events_before);
    let events_after_oracle = pg.rows(DB_NAME, "event_entity");

    let mut rs_answers = Vec::new();
    let mut rs_consumers = Vec::new();
    rs(&pg, &mut |port| {
        for p in client_probes(&keys) {
            let (status, answer) = exchange(port, "POST", &p.path, &p.headers, &p.body);
            rs_answers.push((p.name, status, answer));
        }
        rs_consumers = consumer_probes(port, &keys);
    });
    let after_rs = sessions(&pg);
    let rs_events = new_events(&pg, &events_after_oracle);

    let mut failures = Vec::new();
    for ((name, os, ob), (_, rs_status, rb)) in oracle_answers
        .iter()
        .chain(&oracle_consumers)
        .zip(rs_answers.iter().chain(&rs_consumers))
    {
        let (o, r) = (normalise_client(ob), normalise_client(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "{name}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let statuses: Vec<u16> = oracle_answers.iter().map(|(_, s, _)| *s).collect();
    assert!(
        statuses.iter().filter(|s| **s == 200).count() >= 30,
        "{statuses:?}"
    );

    // The sessions of the `rt` client: the same rows on both sides (the online one of the consumer probes logged out).
    let oracle_new = (
        new_rows(&before.0, &after_oracle.0),
        new_rows(&before.1, &after_oracle.1),
    );
    let rs_new = (
        new_rows(&after_oracle.0, &after_rs.0),
        new_rows(&after_oracle.1, &after_rs.1),
    );
    assert!(!oracle_new.0.is_empty(), "the oracle wrote no session rows");
    assert_eq!(
        client_session_shapes(&rs_new.0),
        client_session_shapes(&oracle_new.0),
        "offline_user_session rows"
    );
    assert_eq!(
        client_session_shapes(&rs_new.1),
        client_session_shapes(&oracle_new.1),
        "offline_client_session rows"
    );
    assert!(
        oracle_events.len() >= oracle_answers.len(),
        "the oracle stored too few events"
    );
    assert_eq!(
        event_shapes(&rs_events),
        event_shapes(&oracle_events),
        "event_entity rows"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Persisted session expiry
// ---------------------------------------------------------------------------------------------------------------

/// The expiration task's period both servers run with: `sessionExpirationPeriod`'s floor.
const EXPIRATION_PERIOD: &str = "--spi-user-sessions--infinispan--session-expiration-period=60";

/// A JSON request with a bearer token; the status and the body.
fn call_json(port: u16, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

/// The sessions seeded in each round: id, realm (`master` or `expiry`), offline, `created_on` and
/// `last_session_refresh` as seconds before now, `REMEMBER_ME` (`NULL`, `true`, `false`) and `DATA`'s `rememberMe`.
///
/// `master` keeps the defaults (idle 1800, max 36000, remember me off, offline idle 30 days, offline max lifespan off);
/// `expiry` has idle 600, max 3600, remember-me idle 1200 and max 7200, offline idle 2000, offline max 5000 (on). The
/// cleaner adds 180 seconds to every limit; ages sit at least 130 seconds from a limit, as a task run comes up to a
/// period after the seeding.
const EXPIRY_SESSIONS: &[(&str, &str, bool, i64, i64, &str, bool)] = &[
    ("m-on-fresh", "master", false, 100, 100, "false", false),
    ("m-on-idle", "master", false, 3000, 2580, "false", false),
    (
        "m-on-idle-window",
        "master",
        false,
        3000,
        1850,
        "false",
        false,
    ),
    ("m-on-max", "master", false, 36780, 10, "false", false),
    ("m-on-rm", "master", false, 100, 100, "true", true),
    ("m-on-null-rm", "master", false, 3000, 2400, "NULL", true),
    (
        "m-on-null-plain",
        "master",
        false,
        3000,
        1830,
        "NULL",
        false,
    ),
    ("m-on-null-fresh", "master", false, 100, 100, "NULL", true),
    ("m-off-fresh", "master", true, 100, 100, "false", false),
    (
        "m-off-idle",
        "master",
        true,
        2_593_000,
        2_592_780,
        "false",
        false,
    ),
    ("m-off-old", "master", true, 6_000_000, 100, "false", false),
    ("e-on-idle", "expiry", false, 1500, 1080, "false", false),
    ("e-on-rm-keep", "expiry", false, 1500, 1080, "true", true),
    ("e-on-rm-idle", "expiry", false, 2000, 1680, "true", true),
    ("e-on-rm-max", "expiry", false, 7680, 10, "true", true),
    ("e-on-max", "expiry", false, 4080, 10, "false", false),
    ("e-on-rm-max-keep", "expiry", false, 4080, 10, "true", true),
    ("e-on-null-rm", "expiry", false, 1000, 900, "NULL", true),
    ("e-off-idle", "expiry", true, 2500, 2480, "false", false),
    ("e-off-max", "expiry", true, 5480, 10, "false", false),
    ("e-off-keep", "expiry", true, 4700, 1700, "false", false),
];

/// The rows the last step of each realm's `removeExpired` deletes: master's invalid remember-me session, `expiry`'s
/// remember-me session past its lifespan.
const EXPIRY_SENTINELS: &str = "'m-on-rm', 'e-on-rm-max'";

/// Replaces every session row (and event) with [`EXPIRY_SESSIONS`], aged from the database's clock; each session has a
/// client session of its flag, `m-on-idle` and `e-off-max` two.
fn seed_expiry_sessions(pg: &Pg) {
    let mut sql = String::from(
        "DELETE FROM offline_client_session; DELETE FROM offline_user_session; DELETE FROM event_entity;\n",
    );
    for (id, realm, offline, created, refresh, rm, data_rm) in EXPIRY_SESSIONS {
        let flag = if *offline { "1" } else { "0" };
        let client = if *realm == "master" {
            "admin-cli"
        } else {
            "account"
        };
        let data = format!(
            r#"{{"ipAddress":"127.0.0.1","authMethod":"openid-connect","rememberMe":{data_rm},"started":0,"notes":{{}},"state":"LOGGED_IN"}}"#
        );
        sql.push_str(&format!(
            "INSERT INTO offline_user_session (user_session_id, user_id, realm_id, created_on, offline_flag, data, \
             last_session_refresh, broker_session_id, version, remember_me) \
             SELECT '{id}', 'user-{id}', r.id, extract(epoch FROM now())::int - {created}, '{flag}', '{data}', \
             extract(epoch FROM now())::int - {refresh}, NULL, 1, {rm} FROM realm r WHERE r.name = '{realm}';\n"
        ));
        let mut clients = vec![client];
        if *id == "m-on-idle" || *id == "e-off-max" {
            clients.push("broker");
        }
        for c in clients {
            sql.push_str(&format!(
                "INSERT INTO offline_client_session (user_session_id, client_id, offline_flag, timestamp, data, \
                 client_storage_provider, external_client_id, version) \
                 SELECT '{id}', c.id, '{flag}', extract(epoch FROM now())::int - {refresh}, \
                 '{{\"authMethod\":\"openid-connect\",\"notes\":{{}}}}', 'local', 'local', 1 \
                 FROM client c JOIN realm r ON r.id = c.realm_id WHERE r.name = '{realm}' AND c.client_id = '{c}';\n"
            ));
        }
    }
    pg.psql(DB_NAME, &sql);
}

/// Waits (up to 400 seconds) until a run of the expiration task has deleted [`EXPIRY_SENTINELS`], then a little longer
/// for the run to finish.
fn wait_for_expiry(pg: &Pg, who: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(400);
    loop {
        let left = pg.psql(
            DB_NAME,
            &format!("SELECT count(*) FROM offline_user_session WHERE user_session_id IN ({EXPIRY_SENTINELS})"),
        );
        if left.trim() == "0" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{who}: the expiration task did not delete {EXPIRY_SENTINELS}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    std::thread::sleep(Duration::from_secs(5));
}

/// What is left after a round: user sessions (id, flag, `REMEMBER_ME`, version), client sessions (id, flag, client)
/// and the `expiry` realm's events (type, user, session, client, address, error, details), each sorted.
fn expiry_outcome(pg: &Pg) -> (Vec<String>, Vec<String>, Vec<String>) {
    let users: Vec<String> = pg
        .rows(DB_NAME, "offline_user_session")
        .iter()
        .map(|r| {
            format!(
                "{} {} rm={} v={}",
                r["user_session_id"], r["offline_flag"], r["remember_me"], r["version"]
            )
        })
        .collect();
    let clients: Vec<String> = pg
        .rows(DB_NAME, "offline_client_session")
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["user_session_id"], r["offline_flag"], r["client_id"]
            )
        })
        .collect();
    let events: Vec<String> = pg
        .rows(DB_NAME, "event_entity")
        .iter()
        .map(|r| {
            format!(
                "{} user={} session={} client={} ip={} error={} details={}",
                r["type"],
                r["user_id"],
                r["session_id"],
                r["client_id"],
                r["ip_address"],
                r["error"],
                canonical_column(&r["details_json_long_value"])
            )
        })
        .collect();
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    (sorted(users), sorted(clients), sorted(events))
}

#[test]
fn persisted_sessions_expire_as_on_the_oracle() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("expiry");
    // The oracle creates master and, through the admin API, the `expiry` realm.
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |port| {
            let (status, body) = post(port, &grant("admin", "admin", ""));
            assert_eq!(status, 200, "{body}");
            let token = json_body(&body)["access_token"]
                .as_str()
                .unwrap()
                .to_owned();
            let realm = r#"{"realm":"expiry","enabled":true,"rememberMe":true,"ssoSessionIdleTimeout":600,
                "ssoSessionMaxLifespan":3600,"ssoSessionIdleTimeoutRememberMe":1200,
                "ssoSessionMaxLifespanRememberMe":7200,"offlineSessionIdleTimeout":2000,
                "offlineSessionMaxLifespanEnabled":true,"offlineSessionMaxLifespan":5000,"eventsEnabled":true,
                "enabledEventTypes":["USER_SESSION_DELETED"]}"#;
            let (status, body) = call_json(port, "POST", "/admin/realms", &token, realm);
            assert_eq!(status, 201, "{body}");
        },
    );

    seed_expiry_sessions(&pg);
    let seeded = expiry_outcome(&pg);
    assert_eq!(seeded.0.len(), EXPIRY_SESSIONS.len());
    oracle(&pg, &[EXPIRATION_PERIOD], &mut |_| {
        wait_for_expiry(&pg, "oracle")
    });
    let on_oracle = expiry_outcome(&pg);

    seed_expiry_sessions(&pg);
    let run = run_rs_with(
        &[rs_db_args(&pg, DB_NAME), vec![EXPIRATION_PERIOD.to_owned()]].concat(),
        &mut |_| wait_for_expiry(&pg, "keyclaw"),
    );
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let on_rs = expiry_outcome(&pg);

    assert!(
        on_oracle.0.len() < seeded.0.len(),
        "the oracle expired nothing"
    );
    assert!(
        !on_oracle.2.is_empty(),
        "the oracle stored no USER_SESSION_DELETED event"
    );
    assert_eq!(on_rs.0, on_oracle.0, "offline_user_session rows");
    assert_eq!(on_rs.1, on_oracle.1, "offline_client_session rows");
    assert_eq!(on_rs.2, on_oracle.2, "event_entity rows");
}

// ---------------------------------------------------------------------------------------------------------------
// Scheduled cleanup tasks at `scheduled.interval`
// ---------------------------------------------------------------------------------------------------------------

/// The interval both servers run the cluster-aware scheduled tasks with.
const SCHEDULED_INTERVAL: &str = "--spi-scheduled--interval=5";

/// Initial access tokens seeded in master: id, `timestamp` as seconds before now, `expiration`, `count`,
/// `remaining_count` (`NULL` allowed). `removeExpiredClientInitialAccess` deletes `expiration > 0 and timestamp +
/// expiration < now` or `remaining_count = 0`.
const CLEANUP_INITIAL_ACCESS: &[(&str, i64, i64, i64, &str)] = &[
    ("cia-expired", 1000, 100, 5, "5"),
    ("cia-used-up", 10, 100_000, 5, "0"),
    ("cia-used-up-no-expiry", 10, 0, 1, "0"),
    ("cia-valid", 10, 100_000, 5, "3"),
    ("cia-no-expiry", 100_000, 0, 5, "5"),
    ("cia-null-count", 10, 100_000, 5, "NULL"),
    ("cia-expired-null-count", 1000, 100, 5, "NULL"),
];

/// Revoked token rows: id and `expire` as seconds from now. `expireTokens` deletes `expire < now`.
const CLEANUP_REVOKED: &[(&str, i64)] = &[
    ("rt-expired", -100),
    ("rt-long-expired", -1_000_000),
    ("rt-valid", 100_000),
    ("rt-valid-soon", 600),
];

/// Replaces every `CLIENT_INITIAL_ACCESS` and `REVOKED_TOKEN` row with the seeds, aged from the database's clock.
fn seed_cleanup_rows(pg: &Pg) {
    let mut sql = String::from("DELETE FROM client_initial_access; DELETE FROM revoked_token;\n");
    for (id, age, expiration, count, remaining) in CLEANUP_INITIAL_ACCESS {
        sql.push_str(&format!(
            "INSERT INTO client_initial_access (id, realm_id, timestamp, expiration, count, remaining_count) \
             SELECT '{id}', r.id, extract(epoch FROM now())::int - {age}, {expiration}, {count}, {remaining} \
             FROM realm r WHERE r.name = 'master';\n"
        ));
    }
    for (id, from_now) in CLEANUP_REVOKED {
        sql.push_str(&format!(
            "INSERT INTO revoked_token (id, expire) VALUES ('{id}', extract(epoch FROM now())::bigint + {from_now});\n"
        ));
    }
    pg.psql(DB_NAME, &sql);
}

/// Waits (up to 120 seconds) until a run of both tasks deleted their sentinel rows, then two intervals more.
fn wait_for_cleanup(pg: &Pg, who: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let left = pg.psql(
            DB_NAME,
            "SELECT (SELECT count(*) FROM client_initial_access WHERE id = 'cia-expired') \
             + (SELECT count(*) FROM revoked_token WHERE id = 'rt-expired')",
        );
        if left.trim() == "0" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{who}: the scheduled tasks did not delete cia-expired and rt-expired"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    std::thread::sleep(Duration::from_secs(10));
}

/// The `CLIENT_INITIAL_ACCESS` ids and the `REVOKED_TOKEN` ids left, each sorted (seeded values never change).
fn cleanup_outcome(pg: &Pg) -> (Vec<String>, Vec<String>) {
    let ids = |table: &str| {
        let mut v: Vec<String> = pg
            .rows(DB_NAME, table)
            .iter()
            .map(|r| r["id"].as_str().unwrap_or_default().to_owned())
            .collect();
        v.sort();
        v
    };
    (ids("client_initial_access"), ids("revoked_token"))
}

#[test]
fn scheduled_cleanups_match_the_oracle() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("cleanup");
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |_| {},
    );

    seed_cleanup_rows(&pg);
    let seeded = cleanup_outcome(&pg);
    assert_eq!(seeded.0.len(), CLEANUP_INITIAL_ACCESS.len());
    assert_eq!(seeded.1.len(), CLEANUP_REVOKED.len());
    oracle(&pg, &[SCHEDULED_INTERVAL], &mut |_| {
        wait_for_cleanup(&pg, "oracle")
    });
    let on_oracle = cleanup_outcome(&pg);

    seed_cleanup_rows(&pg);
    let run = run_rs_with(
        &[
            rs_db_args(&pg, DB_NAME),
            vec![SCHEDULED_INTERVAL.to_owned()],
        ]
        .concat(),
        &mut |_| wait_for_cleanup(&pg, "keyclaw"),
    );
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let on_rs = cleanup_outcome(&pg);

    assert!(
        on_oracle.0.len() < seeded.0.len(),
        "the oracle deleted no initial access token"
    );
    assert!(
        on_oracle.1.len() < seeded.1.len(),
        "the oracle deleted no revoked token"
    );
    assert_eq!(on_rs.0, on_oracle.0, "client_initial_access rows");
    assert_eq!(on_rs.1, on_oracle.1, "revoked_token rows");
}

// ---------------------------------------------------------------------------------------------------------------
// Expired events purged at `scheduled.interval`
// ---------------------------------------------------------------------------------------------------------------

/// Event rows seeded in both event tables: id suffix, realm (`master` or a realm id that does not exist), age in
/// seconds (`None`: a `NULL` time). Master's `eventsExpiration` and `adminEventsExpiration` are both
/// [`PURGE_EXPIRATION`]: `ClearExpiredEvents` / `ClearExpiredAdminEvents` delete master's rows with `time < now -
/// expiration * 1000`; other realms' rows and `NULL` times stay.
const PURGE_EVENTS: &[(&str, &str, Option<i64>)] = &[
    ("expired", "master", Some(2000)),
    ("long-expired", "master", Some(10_000_000)),
    ("recent", "master", Some(10)),
    ("null-time", "master", None),
    ("other-realm", "other-realm-id", Some(10_000_000)),
];

/// Master's `eventsExpiration` and `adminEventsExpiration`, seconds.
const PURGE_EXPIRATION: i64 = 1000;

/// Sets master's expirations and replaces every `EVENT_ENTITY` and `ADMIN_EVENT_ENTITY` row with the seeds, aged from
/// the database's clock.
fn seed_purge_rows(pg: &Pg) {
    let master = "(SELECT id FROM realm WHERE name = 'master')";
    let mut sql = format!(
        "DELETE FROM event_entity; DELETE FROM admin_event_entity;\n\
         UPDATE realm SET events_expiration = {PURGE_EXPIRATION} WHERE name = 'master';\n\
         DELETE FROM realm_attribute WHERE name = 'adminEventsExpiration';\n\
         INSERT INTO realm_attribute (name, realm_id, value) \
         VALUES ('adminEventsExpiration', {master}, '{PURGE_EXPIRATION}');\n"
    );
    for (id, realm, age) in PURGE_EVENTS {
        let realm = if *realm == "master" {
            master.to_owned()
        } else {
            format!("'{realm}'")
        };
        let time = match age {
            Some(age) => {
                format!("(extract(epoch FROM now()) * 1000)::bigint - {age}::bigint * 1000")
            }
            None => "NULL".to_owned(),
        };
        sql.push_str(&format!(
            "INSERT INTO event_entity (id, realm_id, event_time, type) VALUES ('ev-{id}', {realm}, {time}, 'LOGIN');\n\
             INSERT INTO admin_event_entity (id, realm_id, admin_event_time, operation_type) \
             VALUES ('ad-{id}', {realm}, {time}, 'CREATE');\n"
        ));
    }
    pg.psql(DB_NAME, &sql);
}

/// Waits (up to 120 seconds) until a run of both tasks deleted their sentinel rows, then two intervals more.
fn wait_for_purge(pg: &Pg, who: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let left = pg.psql(
            DB_NAME,
            "SELECT (SELECT count(*) FROM event_entity WHERE id = 'ev-expired') \
             + (SELECT count(*) FROM admin_event_entity WHERE id = 'ad-expired')",
        );
        if left.trim() == "0" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{who}: the scheduled tasks did not delete ev-expired and ad-expired"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    std::thread::sleep(Duration::from_secs(10));
}

/// The `EVENT_ENTITY` ids and the `ADMIN_EVENT_ENTITY` ids left, each sorted.
fn purge_outcome(pg: &Pg) -> (Vec<String>, Vec<String>) {
    let ids = |table: &str| {
        let mut v: Vec<String> = pg
            .rows(DB_NAME, table)
            .iter()
            .map(|r| r["id"].as_str().unwrap_or_default().to_owned())
            .collect();
        v.sort();
        v
    };
    (ids("event_entity"), ids("admin_event_entity"))
}

#[test]
fn scheduled_event_purges_match_the_oracle() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("purge");
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |_| {},
    );

    seed_purge_rows(&pg);
    let seeded = purge_outcome(&pg);
    assert_eq!(seeded.0.len(), PURGE_EVENTS.len());
    assert_eq!(seeded.1.len(), PURGE_EVENTS.len());
    oracle(&pg, &[SCHEDULED_INTERVAL], &mut |_| {
        wait_for_purge(&pg, "oracle")
    });
    let on_oracle = purge_outcome(&pg);

    seed_purge_rows(&pg);
    let run = run_rs_with(
        &[
            rs_db_args(&pg, DB_NAME),
            vec![SCHEDULED_INTERVAL.to_owned()],
        ]
        .concat(),
        &mut |_| wait_for_purge(&pg, "keyclaw"),
    );
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let on_rs = purge_outcome(&pg);

    assert_eq!(on_rs.0, on_oracle.0, "event_entity rows");
    assert_eq!(on_rs.1, on_oracle.1, "admin_event_entity rows");
}

/// Introspection (by `conf`) and userinfo of one token's access token: the answers a revoked access token gets.
fn revocation_probes(port: u16, issued: &(u16, String)) -> Vec<(String, u16, String)> {
    let access = json_body(&issued.1)["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let conf = [(
        "Authorization",
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("conf:s3cr3t")
        ),
    )];
    let bearer = [("Authorization", format!("Bearer {access}"))];
    vec![
        (
            "introspect".to_owned(),
            call(
                port,
                "POST",
                &format!("{OIDC}/token/introspect"),
                HOST,
                &conf,
                &format!("token={access}"),
            ),
        ),
        (
            "userinfo".to_owned(),
            call(port, "GET", &format!("{OIDC}/userinfo"), HOST, &bearer, ""),
        ),
    ]
    .into_iter()
    .map(|(name, (status, body))| (name, status, body))
    .collect()
}

/// `/revoke` of one token's access token by the public client `admin-cli`.
fn revoke_access(port: u16, issued: &(u16, String)) -> (u16, String) {
    let access = json_body(&issued.1)["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    call(
        port,
        "POST",
        &format!("{OIDC}/revoke"),
        HOST,
        &[],
        &format!("client_id=admin-cli&token={access}"),
    )
}

/// The `jti` and `exp` of one token's access token.
fn access_claims(issued: &(u16, String)) -> (String, i64) {
    let access = json_body(&issued.1)["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let claims: Value = serde_json::from_str(&decode(access.split('.').nth(1).unwrap_or_default()))
        .unwrap_or_default();
    (
        claims["jti"].as_str().unwrap_or_default().to_owned(),
        claims["exp"].as_i64().unwrap_or_default(),
    )
}

/// The `REVOKED_TOKEN` row of one token, as its `expire` relative to the access token's `exp`; `None` without a row.
fn revoked_row(pg: &Pg, issued: &(u16, String)) -> Option<i64> {
    let (jti, exp) = access_claims(issued);
    pg.rows(DB_NAME, "revoked_token")
        .iter()
        .find(|r| r["id"].as_str() == Some(jti.as_str()))
        .map(|r| {
            let expire = r["expire"]
                .as_i64()
                .or_else(|| r["expire"].as_str().and_then(|s| s.parse().ok()))
                .unwrap_or_default();
            expire - exp
        })
}

/// Compares the answers of two runs of `revocation_probes`, after masking.
fn revocation_failures(
    label: &str,
    oracle: &[(String, u16, String)],
    rs: &[(String, u16, String)],
) -> Vec<String> {
    assert_eq!(
        (oracle.len(), rs.len()),
        (2, 2),
        "{label}: a run answered no probes"
    );
    let mut failures = Vec::new();
    for ((name, os, ob), (_, rs_status, rb)) in oracle.iter().zip(rs) {
        let (o, r) = (normalise(ob), normalise(rb));
        if os != rs_status || o != r {
            failures.push(format!(
                "{label}, {name}:\n  oracle      {os} {o}\n  keyclaw {rs_status} {r}"
            ));
        }
    }
    failures
}

/// a revoked access token stays revoked when the other server takes over the database. The oracle revokes
/// token X (`persistRevokedTokens` writes its `REVOKED_TOKEN` row); keyclaw, started on the same database, loads
/// the row and rejects X at introspection and userinfo as the oracle did. Then keyclaw revokes token Y, and the
/// oracle, started again, rejects Y as keyclaw did. Both rows are shaped alike (`id` = the token's `jti`,
/// `expire` relative to its `exp`). Opt-in: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_tokens`.
#[test]
fn revoked_tokens_stay_revoked_across_a_swap() {
    if !enabled() {
        eprintln!("skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)");
        return;
    }
    let pg = Pg::start("revoked");
    oracle(
        &pg,
        &[
            "--bootstrap-admin-username=admin",
            "--bootstrap-admin-password=admin",
        ],
        &mut |_| {},
    );
    // The confidential client `conf` for introspection, and lifespans that outlive the swaps (as in the lifecycle flow).
    pg.psql(
        DB_NAME,
        "CREATE TEMP TABLE c AS SELECT * FROM client WHERE client_id = 'admin-cli';
         UPDATE c SET id = '00000000-0000-4000-8000-0000000000c1', client_id = 'conf', public_client = false,
                      secret = 's3cr3t', client_authenticator_type = 'client-secret';
         INSERT INTO client SELECT * FROM c;
         UPDATE realm SET access_token_lifespan = 36000, sso_idle_timeout = 36000, sso_max_lifespan = 36000
           WHERE name = 'master';",
    );
    let body = grant("admin", "admin", "&scope=openid");
    let mut x = (0, String::new());
    let mut y = (0, String::new());
    let mut y_active_on_oracle = Vec::new();
    let mut x_revoked_on_oracle = Vec::new();
    let mut x_revoke = (0, String::new());
    oracle(&pg, &[], &mut |port| {
        x = post(port, &body);
        y = post(port, &body);
        wait_for_sessions(&pg, &[x.clone(), y.clone()]);
        y_active_on_oracle = revocation_probes(port, &y);
        x_revoke = revoke_access(port, &x);
        x_revoked_on_oracle = revocation_probes(port, &x);
        settled_sessions(&pg);
    });
    assert_eq!((x.0, y.0), (200, 200), "{x:?} {y:?}");
    assert_eq!(x_revoke.0, 200, "oracle revoke X: {x_revoke:?}");
    let x_row_by_oracle = revoked_row(&pg, &x);
    assert!(
        x_row_by_oracle.is_some(),
        "the oracle wrote no REVOKED_TOKEN row for X"
    );
    assert_eq!(
        revoked_row(&pg, &y),
        None,
        "the oracle wrote a REVOKED_TOKEN row for Y"
    );

    let mut x_on_rs = Vec::new();
    let mut y_active_on_rs = Vec::new();
    let mut y_revoke = (0, String::new());
    let mut y_revoked_on_rs = Vec::new();
    rs(&pg, &mut |port| {
        x_on_rs = revocation_probes(port, &x);
        y_active_on_rs = revocation_probes(port, &y);
        y_revoke = revoke_access(port, &y);
        y_revoked_on_rs = revocation_probes(port, &y);
    });
    assert_eq!(y_revoke.0, 200, "keyclaw revoke Y: {y_revoke:?}");
    let y_row_by_rs = revoked_row(&pg, &y);
    assert_eq!(
        revoked_row(&pg, &x),
        x_row_by_oracle,
        "keyclaw changed X's REVOKED_TOKEN row"
    );

    let mut x_after_swap_back = Vec::new();
    let mut y_on_oracle = Vec::new();
    oracle(&pg, &[], &mut |port| {
        x_after_swap_back = revocation_probes(port, &x);
        y_on_oracle = revocation_probes(port, &y);
    });

    let mut failures = Vec::new();
    failures.extend(revocation_failures(
        "X revoked by the oracle",
        &x_revoked_on_oracle,
        &x_on_rs,
    ));
    failures.extend(revocation_failures(
        "Y not revoked",
        &y_active_on_oracle,
        &y_active_on_rs,
    ));
    failures.extend(revocation_failures(
        "Y revoked by keyclaw",
        &y_on_oracle,
        &y_revoked_on_rs,
    ));
    failures.extend(revocation_failures(
        "X after the swap back",
        &x_revoked_on_oracle,
        &x_after_swap_back,
    ));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        y_row_by_rs, x_row_by_oracle,
        "REVOKED_TOKEN expire - exp (keyclaw's row for Y, the oracle's for X)"
    );
    // The oracle's answers are a rejection, not an active token.
    assert_eq!(
        json_body(&y_active_on_oracle[0].2)["active"],
        true,
        "{y_active_on_oracle:?}"
    );
    assert_eq!(
        json_body(&x_revoked_on_oracle[0].2)["active"],
        false,
        "{x_revoked_on_oracle:?}"
    );
    assert_eq!(x_revoked_on_oracle[1].1, 401, "{x_revoked_on_oracle:?}");
}
