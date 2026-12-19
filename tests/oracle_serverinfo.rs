//! `connectionsJpa`'s `operationalInfo` in `GET /admin/serverinfo` on Oracle: the database URL as
//! configured, the user (Oracle's upper-case name), the product (`Oracle ` and the server's `v$version.banner_full`, which
//! is `getDatabaseProductVersion`: the banner line, a newline, `Version 23.26.4.0.0`) and the driver (`Oracle JDBC driver
//! 23.26.4.0.0`, `ojdbc17`) equal what the oracle answered on the same Oracle Database
//! (`tests/oracle/serverinfo.golden.json`, recorded by `tests/oracle/record-serverinfo.sh` on a dc-pool stand, Oracle AI
//! Database 26ai Free; 19c has no public image, see the ticket).
//!
//! Opt-in as `oracle_store.rs`: `KEYCLOAK_RS_ORACLE=1` and `KEYCLOAK_RS_ORACLE_PORT` (an Oracle Database through `ssh -L`).
//! Without them `cargo test` returns at once.

mod oracle_support;
mod postgres_support;

use oracle_support::*;
use postgres_support::*;

/// The answer's body when the server sent it chunked (`http` returns the raw body): the chunks joined.
fn dechunk(body: &str) -> String {
    if body.starts_with('{') {
        return body.to_owned();
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].trim_start_matches("\r\n");
    }
    out
}

#[test]
fn serverinfo_names_the_database_product_and_the_driver_as_the_oracle_does() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut served = None;
    let jar = stub_driver_jar();
    let run = run_rs_in_bytes(
        &db.args(),
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[("providers/ojdbc17.jar", &jar)],
        &mut |p| {
            let (_, token) = http(
                p,
                "POST",
                "/realms/master/protocol/openid-connect/token",
                &[(
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                )],
                Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
            );
            let token: serde_json::Value = serde_json::from_str(&dechunk(&token)).unwrap();
            let bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
            served = Some(http(
                p,
                "GET",
                "/admin/serverinfo",
                &[("Authorization".into(), bearer)],
                None,
            ));
        },
    );
    let banner = db.rows("SELECT banner_full FROM v$version").remove(0);
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/serverinfo: {body}");
    let got: serde_json::Value = serde_json::from_str(&dechunk(&body)).unwrap();
    let got = &got["providers"]["connectionsJpa"];

    let golden =
        std::fs::read_to_string(manifest_dir().join("tests/oracle/serverinfo.golden.json"))
            .unwrap();
    let recorded =
        std::fs::read_to_string(manifest_dir().join("tests/oracle/serverinfo-server-version.txt"))
            .unwrap()
            .lines()
            .take(3)
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n");
    let golden: serde_json::Value = serde_json::from_str(&golden).unwrap();
    let mut want = golden.to_string();
    let json = |s: &str| serde_json::to_string(s).unwrap();
    want = want
        .replace(
            &json(&recorded)[1..json(&recorded).len() - 1],
            &json(&banner)[1..json(&banner).len() - 1],
        )
        .replace("ORACLE1323", &db.name)
        .replace("//localhost:1521/", &format!("//127.0.0.1:{port}/"));
    let want: serde_json::Value = serde_json::from_str(&want).unwrap();
    assert_eq!(
        got, &want,
        "connectionsJpa of keyclaw (left) against the oracle's (right)"
    );
}
