//! The SQL Server counterpart of `tests/postgres_admin.rs`'s `create_sessions_offline_rows` pair: the oracle
//! runs upstream's `UserSessionProviderTest.testCreateSessions` through the remote providers and a class server on the
//! stand; the offline session rows it persists for realm `test` are the golden, and keyclaw's must equal it.
//! Included by `tests/mssql_admin.rs`. Ported from `tests/oracle/swaps_1386.rs` (a snapshot). Needs
//! `KEYCLOAK_RS_MSSQL_PROVIDERS_REMOTE` (a directory on the stand holding the remote-providers JAR) and, to record,
//! `KEYCLOAK_RS_MSSQL_RECORD=1`.

#![allow(dead_code)]

use super::*;

/// What upstream's framework does for `UserSessionProviderTest.testCreateSessions`: the managed realm
/// (`UserSessionProviderRealm`: `test`, clients `test-app` and `third-party`, `RealmConfigBuilder`'s `enabled`), the
/// `@BeforeEach` lambda, then the test body on the server. Each must answer 204 (`testing-run-on-server` answers a
/// lambda that returns normally without a body).
fn create_sessions_flow(port: u16) {
    let token = admin_token(port);
    let realm = json!({
        "realm": "test",
        "enabled": true,
        "clients": [
            { "clientId": "test-app", "enabled": true },
            { "clientId": "third-party", "enabled": true },
        ],
    });
    let (status, body) = create_realm_with(port, &token, &realm.to_string());
    assert_eq!(status, 201, "create realm: {body}");
    for (what, payload) in [
        ("before", SESSIONS_BEFORE_LAMBDA),
        ("testCreateSessions", SESSIONS_CREATE_SESSIONS),
    ] {
        let (status, body) = http(
            port,
            "POST",
            "/realms/master/testing-run-on-server?executionId=1",
            &[("Content-Type".into(), "text/plain;charset=utf-8".into())],
            Some(payload),
        );
        assert_eq!(status, 204, "{what}: {body}");
    }
}


// ---- the session rows `UserSessionProviderTest.createSessions` writes ----

/// `UserSessionProviderTest.before`'s lambda (`lambda$before$417d1c58$1`, keycloak-tests-base 26.5.3), as
/// `RunOnServerClient.run` serializes it: `user1` and `user2` added to realm `test` with their emails.
const SESSIONS_BEFORE_LAMBDA: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAHZyADBvcmcua2V5Y2xvYWsudGVzdHMubW9kZWwuVXNlclNlc3Npb25Qcm92aWRlclRlc3QAAAAAAAAAAAAAAHhwdABDb3JnL2tleWNsb2FrL3Rlc3RmcmFtZXdvcmsvcmVtb3RlL3Byb3ZpZGVycy9ydW5vbnNlcnZlci9SdW5PblNlcnZlcnQAA3J1bnQAKChMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KVZ0ADBvcmcva2V5Y2xvYWsvdGVzdHMvbW9kZWwvVXNlclNlc3Npb25Qcm92aWRlclRlc3R0ABhsYW1iZGEkYmVmb3JlJDQxN2QxYzU4JDFxAH4AC3EAfgAL";

/// `RunTestOnServer("org.keycloak.tests.model.UserSessionProviderTest", "testCreateSessions")`, as
/// `RemoteTestFrameworkExtension` serializes it.
const SESSIONS_CREATE_SESSIONS: &str = "rO0ABXNyAD1vcmcua2V5Y2xvYWsudGVzdGZyYW1ld29yay5yZW1vdGUucnVub25zZXJ2ZXIuUnVuVGVzdE9uU2VydmVyAVdhDGcctsYCAAJMAAl0ZXN0Q2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAAp0ZXN0TWV0aG9kcQB+AAF4cHQAMG9yZy5rZXljbG9hay50ZXN0cy5tb2RlbC5Vc2VyU2Vzc2lvblByb3ZpZGVyVGVzdHQAEnRlc3RDcmVhdGVTZXNzaW9ucw==";

/// The class server's JARs (`tests/fixtures/class-server/`): what `RunTestOnServer` loads the test class and its
/// imports from, as `tests/scenarios/run_on_server_classes.json` lists them.
const SESSIONS_CLASS_SERVER: [&str; 9] = [
    "keycloak-tests-base-26.5.3-tests.jar",
    "keycloak-tests-utils-26.5.3.jar",
    "keycloak-test-framework-remote-26.5.3.jar",
    "keycloak-test-framework-core-26.5.3.jar",
    "keycloak-admin-client-tests-26.5.3.jar",
    "opentest4j-1.3.0.jar",
    "junit-jupiter-api-5.13.4.jar",
    "junit-platform-commons-1.13.4.jar",
    "hamcrest-2.2.jar",
];
const REMOTE_PROVIDERS_JAR: &str = "keycloak-test-framework-remote-providers-26.5.3.jar";
const SESSIONS_GOLDEN: &str = "tests/mssql/create_sessions_offline_rows.golden.json";

/// The remote-providers directory on the stand (`KEYCLOAK_RS_MSSQL_PROVIDERS_REMOTE`: just
/// `REMOTE_PROVIDERS_JAR`), the oracle's `providers/` for the sessions flow.
fn remote_providers() -> Option<String> {
    std::env::var("KEYCLOAK_RS_MSSQL_PROVIDERS_REMOTE").ok()
}

/// A fresh directory holding exactly the class server's JARs (from this checkout's `tests/fixtures/class-server/`; the suite
/// runs on the stand), which the class server container mounts.
fn class_server_dir() -> String {
    let dir = std::env::temp_dir().join("kc1397-class-jars");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for jar in SESSIONS_CLASS_SERVER {
        std::fs::copy(
            manifest_dir().join("tests/fixtures/class-server").join(jar),
            dir.join(jar),
        )
        .unwrap();
    }
    dir.display().to_string()
}

/// Realm `test`'s `OFFLINE_USER_SESSION` and `OFFLINE_CLIENT_SESSION` rows with their foreign keys resolved: each
/// row's columns as stored, plus the username and `clientId` the ids name.
fn create_sessions_raw_rows(db: &Db) -> Value {
    let realm = db.texts("SELECT ID FROM REALM WHERE NAME = 'test'")[0].clone();
    let lookup = |table: &str, id_column: &str, name_column: &str| -> BTreeMap<String, String> {
        db.rows(table)
            .into_iter()
            .map(|r| {
                (
                    r[id_column].as_str().unwrap_or_default().to_owned(),
                    r[name_column].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    let users = lookup("USER_ENTITY", "id", "username");
    let clients = lookup("CLIENT", "id", "client_id");
    let user_sessions: Vec<Value> = db
        .rows("OFFLINE_USER_SESSION")
        .into_iter()
        .filter(|r| r["realm_id"].as_str() == Some(realm.as_str()))
        .collect();
    let ids: Vec<String> = user_sessions
        .iter()
        .map(|r| r["user_session_id"].as_str().unwrap_or_default().to_owned())
        .collect();
    json!({
        "user_sessions": user_sessions.iter().map(|r| json!({
            "row": r,
            "username": users.get(r["user_id"].as_str().unwrap_or_default()),
        })).collect::<Vec<_>>(),
        "client_sessions": db.rows("OFFLINE_CLIENT_SESSION").into_iter()
            .filter(|r| ids.iter().any(|i| r["user_session_id"].as_str() == Some(i.as_str())))
            .map(|r| json!({ "clientId": clients.get(r["client_id"].as_str().unwrap_or_default()), "row": r }))
            .collect::<Vec<_>>(),
    })
}
/// Keys of a session's `DATA` whose values are times: masked to `<time>` (the run's clock), kept when absent.
const SESSION_DATA_TIMES: [&str; 5] = [
    "started",
    "timestamp",
    "lastSessionRefresh",
    "startedAt",
    "userSessionStartedAt",
];

/// `DATA` parsed, string values with UUIDs masked, and the time-valued keys (top level and notes) masked.
fn masked_data(data: &Value) -> Value {
    let mut parsed: Value = match data.as_str() {
        Some(text) => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(uuid_masked(text)))
        }
        None => data.clone(),
    };
    fn walk(v: &mut Value) {
        match v {
            Value::String(s) => *s = uuid_masked(s),
            Value::Array(items) => items.iter_mut().for_each(walk),
            Value::Object(map) => {
                for (k, x) in map.iter_mut() {
                    if SESSION_DATA_TIMES.contains(&k.as_str()) && !x.is_null() {
                        *x = Value::String("<time>".into());
                    } else {
                        walk(x);
                    }
                }
            }
            _ => {}
        }
    }
    walk(&mut parsed);
    parsed
}

/// The rows as the golden keeps them: each user session named by its `ipAddress` (unique in `createSessions`), user
/// and client ids by username and `clientId`, the realm by name, times and `VERSION` masked, `DATA` parsed and
/// masked; sorted by those names.
fn create_sessions_rows(db: &Db) -> Value {
    let raw = create_sessions_raw_rows(db);
    let mut labels = BTreeMap::new();
    let mut user_sessions = Vec::new();
    for entry in raw["user_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let data = masked_data(&row["data"]);
        let label = format!("session:{}", data["ipAddress"].as_str().unwrap_or("?"));
        labels.insert(
            row["user_session_id"].as_str().unwrap().to_owned(),
            label.clone(),
        );
        let r = row.as_object_mut().unwrap();
        r.insert("user_session_id".into(), Value::String(label));
        r.insert(
            "user_id".into(),
            Value::String(format!(
                "user:{}",
                entry["username"].as_str().unwrap_or("?")
            )),
        );
        r.insert("realm_id".into(), Value::String("realm:test".into()));
        r.insert("data".into(), data);
        for k in ["created_on", "last_session_refresh", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        user_sessions.push(row);
    }
    let mut client_sessions = Vec::new();
    for entry in raw["client_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let r = row.as_object_mut().unwrap();
        let id = r["user_session_id"].as_str().unwrap().to_owned();
        r.insert(
            "user_session_id".into(),
            Value::String(labels.get(&id).cloned().unwrap_or(id)),
        );
        let client = format!("client:{}", entry["clientId"].as_str().unwrap_or("?"));
        // The `clientId` note names the client's internal id: shown as the client it names when it is the row's own.
        let raw_client = r["client_id"].clone();
        let mut data: Value = r["data"]
            .as_str()
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or(Value::Null);
        if data["notes"]["clientId"] == raw_client {
            data["notes"]["clientId"] = Value::String(client.clone());
        }
        let data = masked_data(&if data.is_null() {
            r["data"].clone()
        } else {
            data
        });
        r.insert("client_id".into(), Value::String(client));
        r.insert("data".into(), data);
        for k in ["timestamp", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        client_sessions.push(row);
    }
    let key = |v: &Value| format!("{}|{}", v["user_session_id"], v["client_id"]);
    user_sessions.sort_by_key(key);
    client_sessions.sort_by_key(key);
    json!({ "offline_user_session": user_sessions, "offline_client_session": client_sessions })
}

fn create_realm_with(port: u16, token: &str, body: &str) -> (u16, String) {
    http(
        port,
        "POST",
        "/admin/realms",
        &[
            ("Authorization".into(), format!("Bearer {token}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(body),
    )
}

/// The oracle with the remote providers (`testing-run-on-server`) and the class server beside it, as upstream's framework
/// starts it (working directory `/opt/keycloak/bin`); `during` gets the oracle's HTTP port.
fn run_remote_oracle(db: &Db, providers: &str, during: &mut dyn FnMut(u16)) {
    let _classes = ClassServer::start(&class_server_dir());
    oracle_full(db, &[], Some(providers), Some("/opt/keycloak/bin"), during)
}

/// `KEYCLOAK_RS_MSSQL_RECORD=1`: the oracle on SQL Server runs `UserSessionProviderTest.testCreateSessions`
/// itself (remote providers, class server); the rows it persists for realm `test` become the SQL Server golden.
#[test]
fn record_create_sessions_offline_rows_golden() {
    let Some(target) = enabled() else { return };
    let Some(providers) = remote_providers() else {
        eprintln!("skipped: set KEYCLOAK_RS_MSSQL_PROVIDERS_REMOTE");
        return;
    };
    if std::env::var_os("KEYCLOAK_RS_MSSQL_RECORD").is_none() {
        return;
    }
    let db = Db::new(target);
    let mut rows = None;
    run_remote_oracle(&db, &providers, &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&db));
    });
    let rows = rows.expect("recorded");
    let golden = json!({
        "recorded": "Keycloak 26.5.3 on SQL Server 2022 with keycloak-test-framework-remote-providers 26.5.3 and a class server: realm test's OFFLINE_USER_SESSION / OFFLINE_CLIENT_SESSION rows after UserSessionProviderTest's @BeforeEach and testCreateSessions (tests/mssql/create_sessions.rs record_create_sessions_offline_rows_golden)",
        "rows": rows,
    });
    let path = manifest_dir().join(SESSIONS_GOLDEN);
    std::fs::write(path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
}

/// keyclaw with the same provider JAR runs the same flow on SQL Server; its rows for realm `test` equal the SQL Server golden,
/// `DATA` compared as JSON (key order is not contract).
#[test]
fn create_sessions_offline_rows_equal_the_golden() {
    let Some(target) = enabled() else { return };
    let path = manifest_dir().join(SESSIONS_GOLDEN);
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("skipped: no golden {SESSIONS_GOLDEN} (record it first)");
        return;
    };
    let golden: Value = serde_json::from_str(&text).unwrap();
    let jar = std::fs::read(
        manifest_dir()
            .join("tests/fixtures/providers")
            .join(REMOTE_PROVIDERS_JAR),
    )
    .unwrap();
    let file = format!("providers/{REMOTE_PROVIDERS_JAR}");
    let db = Db::schema_only(target);
    let mut rows = None;
    rs_with_files(&db, &ADMIN, &[(&file, &jar)], &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&db));
    });
    let rows = rows.expect("rows read");
    assert!(
        rows == golden["rows"],
        "keyclaw:\n{}\ngolden:\n{}",
        serde_json::to_string_pretty(&rows).unwrap(),
        serde_json::to_string_pretty(&golden["rows"]).unwrap()
    );
}

