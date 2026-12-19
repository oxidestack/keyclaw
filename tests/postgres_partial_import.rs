//! `partialImport` store errors on PostgreSQL against the oracle: a resource created twice in one
//! body, and a client protocol mapper missing a required column. The oracle logs the failing flush with the store's
//! own driver exception (`Caused by:` the PostgreSQL driver's `BatchUpdateException` / `PSQLException`); keyclaw
//! prints the same on a PostgreSQL store (on the dev-file store the text is H2's, `admin_partial_import_*` process
//! scenarios).
//!
//! Opt-in like the swap harness: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_partial_import`. With
//! `KEYCLOAK_RS_DUMP=<dir>` the oracle's and keyclaw's masked answers and log records are written there as
//! `oracle.txt` and `rs.txt`.

mod postgres_support;

use postgres_support::*;
use serde_json::Value;

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

/// The bodies of `tests/process/admin_partial_import_duplicate_log.json` and
/// `admin_partial_import_mapper_no_protocol.json` that reach the store, run in order against realm `p`.
const BODIES: [&str; 33] = [
    r#"{"ifResourceExists": "FAIL", "clients": [{"clientId": "d1"}, {"clientId": "d1"}]}"#,
    r#"{"ifResourceExists": "FAIL", "users": [{"username": "dupe"}, {"username": "Dupe"}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "i", "providerId": "oidc"}, {"alias": "i", "providerId": "oidc"}]}"#,
    r#"{"ifResourceExists": "FAIL", "users": [{"username": "e1", "email": "a@b.c"}, {"username": "e2", "email": "a@b.c"}]}"#,
    r#"{"ifResourceExists": "FAIL", "clients": [{"clientId": "d2"}, {"clientId": "d2", "name": "N", "description": "it's", "baseUrl": "http://b", "enabled": false, "protocol": "openid-connect", "publicClient": true}]}"#,
    r#"{"ifResourceExists": "FAIL", "users": [{"username": "dupe2"}, {"username": "dupe2", "email": "x@y.z", "firstName": "F", "lastName": "L", "enabled": true, "emailVerified": true}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "j", "providerId": "oidc"}, {"alias": "j", "providerId": "oidc", "displayName": "J", "enabled": false}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k1", "providerId": "oidc"}, {"alias": "k1", "providerId": "oidc", "addReadTokenRoleOnCreate": true, "authenticateByDefault": true, "storeToken": true, "trustEmail": true, "hideOnLogin": true, "linkOnly": true}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k2", "providerId": "oidc"}, {"alias": "k2", "providerId": "oidc", "firstBrokerLoginFlowAlias": "first broker login", "postBrokerLoginFlowAlias": "browser"}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k3", "providerId": "oidc"}, {"alias": "k3", "providerId": "oidc", "firstBrokerLoginFlowAlias": "nope", "postBrokerLoginFlowAlias": "nope2"}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k4", "providerId": "oidc"}, {"alias": "k4", "providerId": "oidc", "config": {"clientId": "x", "clientSecret": "y"}, "organizationId": "o1"}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k5", "providerId": "oidc"}, {"alias": "k5", "internalId": "fixed-internal-id", "enabled": false, "hideOnLogin": false, "storeToken": false}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k6", "providerId": "oidc"}, {"alias": "k6", "providerId": "it's", "displayName": "D'isp"}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k7", "providerId": "oidc"}, {"alias": "k7", "providerId": "oidc", "firstBrokerLoginFlowAlias": "", "postBrokerLoginFlowAlias": null, "displayName": ""}]}"#,
    r#"{"ifResourceExists": "FAIL", "identityProviders": [{"alias": "k8", "providerId": "oidc", "storeToken": true}, {"alias": "k8", "providerId": "oidc", "addReadTokenRoleOnCreate": false, "trustEmail": false, "linkOnly": false, "authenticateByDefault": false}]}"#,
    r#"{"ifResourceExists":"SKIP","clients":[{"protocolMappers":[{"config":{"a":5}}]}]}"#,
    r#"{"ifResourceExists":"SKIP","clients":[{"clientId":"c1","protocolMappers":[{"config":{"a":5}}]}]}"#,
    r#"{"clients":[{"clientId":"c1","protocolMappers":[{"name":"m"}]}]}"#,
    r#"{"clients":[{"clientId":"c2","protocolMappers":[{"name":"m","protocol":"openid-connect"}]}]}"#,
    r#"{"clients":[{"clientId":"c3","protocolMappers":[{"name":"m","protocolMapper":"oidc-hardcoded-claim-mapper"}]}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[{"protocol":"openid-connect","protocolMapper":"x"}]}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"x"},{"name":"n"}]}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[{}]}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[null]}]}"#,
    r#"{"ifResourceExists":"OVERWRITE","clients":[{"clientId":"c4","protocolMappers":[{"name":"m"}]}]}"#,
    r#"{"clients":[{"clientId":"ok1"},{"clientId":"c4","protocolMappers":[{"name":"m"}]}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[{"name":"m"}]},{"clientId":"ok2"}]}"#,
    r#"{"clients":[{"clientId":"c4","protocolMappers":[{"name":"m"}]}],"users":[{"username":"u1"}]}"#,
    r#"{"clients":[{"clientId":"c5","protocol":"saml","protocolMappers":[{"name":"m"}]}]}"#,
    r#"{"clients":[{"clientId":"c6","protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"x"}]}]}"#,
    r#"{"clients":[{"clientId":"c6","protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"x"}]}]}"#,
    r#"{"ifResourceExists":"OVERWRITE","clients":[{"clientId":"c6","protocolMappers":[{"name":"m"}]}]}"#,
    r#"{"ifResourceExists":"OVERWRITE","clients":[{"clientId":"c6","protocolMappers":[{"name":"m2","protocol":"openid-connect"}]}]}"#,
];

fn masked(text: &str) -> String {
    let uuid =
        regex::Regex::new("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let millis = regex::Regex::new(r"'\d{13}'::int8").unwrap();
    millis
        .replace_all(&uuid.replace_all(text, "{{uuid}}"), "'{{millis}}'::int8")
        .into_owned()
}

/// Creates realm `p`, sends [`BODIES`], returns one line per answer (`status body`).
fn flow(port: u16) -> Vec<String> {
    let (status, body) = http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &[(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "token: {body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let headers = [
        ("Authorization".to_owned(), format!("Bearer {token}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ];
    let (status, body) = http(
        port,
        "POST",
        "/admin/realms",
        &headers,
        Some(r#"{"realm":"p","enabled":true}"#),
    );
    assert_eq!(status, 201, "realm: {body}");
    BODIES
        .iter()
        .map(|b| {
            let (status, body) = http(
                port,
                "POST",
                "/admin/realms/p/partialImport",
                &headers,
                Some(b),
            );
            masked(&format!("{status} {body}"))
        })
        .collect()
}

/// The log records of a run that name a store failure: `KC-SERVICES0036/0037` and `Uncaught server error`, with
/// their continuation lines (the exception, `Caused by:`, the statement) but not the stack frames or the blank line
/// the log prints after them; the record's
/// logger and thread are left out.
fn records(run: &Run) -> Vec<String> {
    let head =
        regex::Regex::new(r"^(ERROR|WARN|INFO|DEBUG|TRACE) +\[[^\]]*\] +\([^)]*\) ").unwrap();
    let level = regex::Regex::new(r"^(ERROR|WARN|INFO|DEBUG|TRACE) ").unwrap();
    let key = regex::Regex::new(r"/\* key:\d+ \*/").unwrap();
    let mut out: Vec<String> = Vec::new();
    let mut keep = false;
    for line in run.lines() {
        if level.is_match(&line) {
            let text = head.replace(&line, "").into_owned();
            keep = text.contains("KC-SERVICES003") || text.contains("Uncaught server error");
            if keep {
                out.push(masked(&key.replace_all(&text, "/* key:N */")));
            }
        } else if keep
            && !line.is_empty()
            && !line.starts_with("\tat ")
            && !line.starts_with("\t... ")
        {
            out.push(masked(&key.replace_all(&line, "/* key:N */")));
        }
    }
    out
}

fn render(answers: &[String], run: &Run) -> String {
    let mut s = String::new();
    for (body, answer) in BODIES.iter().zip(answers) {
        s.push_str(&format!("> {body}\n< {answer}\n"));
    }
    s.push_str("--- log records\n");
    for r in records(run) {
        s.push_str(&r);
        s.push('\n');
    }
    s
}

#[test]
fn swap_partial_import_store_errors_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let pg = Pg::start("swap-partial-import");
    pg.create_database("rs");
    let mut args = vec![
        format!("--db-url-host={}", pg.name),
        format!("--db-url-database={DB_NAME}"),
        format!("--db-username={DB_USER}"),
        format!("--db-password={DB_PASSWORD}"),
    ];
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut oracle = Vec::new();
    let run = run_oracle_with(&pg, &args, &mut |port| oracle = flow(port));
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let oracle = render(&oracle, &run);
    let mut rs = Vec::new();
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| rs = flow(port));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs = render(&rs, &run);
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("oracle.txt"), &oracle).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("rs.txt"), &rs).unwrap();
    }
    assert!(
        oracle.contains("PSQLException") || oracle.contains("org.postgresql"),
        "the oracle's PostgreSQL driver text is missing, the probe proves nothing:\n{oracle}"
    );
    assert_eq!(
        oracle, rs,
        "keyclaw's answers and store-failure records differ from the oracle's"
    );
}
