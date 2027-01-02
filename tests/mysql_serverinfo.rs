//! `connectionsJpa`'s `operationalInfo` in `GET /admin/serverinfo` on MariaDB and MySQL: the database
//! URL the driver reports, the user, the product (`MariaDB 11.8.9-MariaDB-ubu2404`, `MySQL 8.4.13`: the product name
//! and `getDatabaseProductVersion`, the server's `VERSION()`) and the driver (`MariaDB Connector/J 3.5.6`, `MySQL
//! Connector/J mysql-connector-j-8.3.0 (Revision: ...)`) equal what the oracle answered on the same servers
//! (`tests/mysql/serverinfo-<vendor>.golden.json`, recorded by `tests/mysql/record-serverinfo.sh` on a dc-pool stand).
//!
//! Opt-in as `mssql_serverinfo.rs`: `KEYCLOAK_RS_MYSQL_SERVERINFO=1` and `KEYCLOAK_RS_MARIADB_PORT` /
//! `KEYCLOAK_RS_MYSQL_PORT` (a `mariadb:11.8` / `mysql:8.4` with root password `root` on 127.0.0.1, through `ssh -L`
//! from a stand; a vendor without a port is skipped). Without them `cargo test` returns at once.
//!
//! Also `every_recorded_shape_is_answered_as_the_oracle_does_on_<vendor>`: keyclaw's `databaseUrl` (and
//! the rest of `operationalInfo`) for every URL shape the oracle was asked (`tests/mysql/serverinfo-shapes-<vendor>.
//! golden.jsonl`, `record-serverinfo-shapes.sh`: non-default port, URL parameters and their order). The shapes name
//! the ports 3306 and 3308 literally, so opt in with `KEYCLOAK_RS_MYSQL_SHAPES=1` and a `mariadb:11.8` (or
//! `mysql:8.4`) on each of 127.0.0.1:3306 and 127.0.0.1:3308 (root password `root`; `ssh -L 3306:127.0.0.1:3306 -L
//! 3308:127.0.0.1:3308` from a stand running `record-serverinfo-shapes.sh`'s `srv` steps), one vendor at a time. The
//! shapes start in parallel, each on a database of its own.

mod postgres_support;

use mysql_async::prelude::Queryable;
use postgres_support::*;

fn port(vendor: &str) -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MYSQL_SERVERINFO")?;
    std::env::var(format!("KEYCLOAK_RS_{}_PORT", vendor.to_uppercase()))
        .ok()?
        .parse()
        .ok()
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn opts(port: u16, user: &str, database: Option<&str>) -> mysql_async::Opts {
    mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(port)
        .user(Some(user))
        .pass(Some(if user == "root" { "root" } else { "test" }))
        .public_key_retrieval(true)
        .db_name(database)
        .into()
}

/// One text value of `sql` as `user`.
fn scalar(port: u16, user: &str, database: Option<&str>, sql: &str) -> String {
    block_on(async {
        let mut c = mysql_async::Conn::new(opts(port, user, database))
            .await
            .unwrap();
        let v: Option<String> = c.query_first(sql).await.unwrap();
        c.disconnect().await.unwrap();
        v.unwrap()
    })
}

fn exec(port: u16, sql: &str) {
    block_on(async {
        let mut c = mysql_async::Conn::new(opts(port, "root", None))
            .await
            .unwrap();
        c.query_drop(sql).await.unwrap();
        c.disconnect().await.unwrap();
    })
}

/// The body when the server sent it chunked (`http` returns the raw body): the chunks joined.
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

/// keyclaw's `connectionsJpa` on `vendor` with the db-url `url_tail` after `jdbc:<vendor>://127.0.0.1:<port>/<db>`.
fn serve(vendor: &str, port: u16, tail: &str) -> (serde_json::Value, String) {
    let database = format!("kc1254_{}_{}", vendor, std::process::id());
    exec(port, &format!("CREATE DATABASE `{database}`"));
    exec(
        port,
        "CREATE USER IF NOT EXISTS 'test'@'%' IDENTIFIED BY 'test'",
    );
    exec(port, &format!("GRANT ALL ON `{database}`.* TO 'test'@'%'"));
    let args = vec![
        format!("--db={vendor}"),
        format!("--db-url=jdbc:{vendor}://127.0.0.1:{port}/{database}{tail}"),
        "--db-username=test".into(),
        "--db-password=test".into(),
    ];
    let mut served = None;
    let run = run_rs_in(
        &args,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[],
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
    exec(port, &format!("DROP DATABASE `{database}`"));
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/serverinfo: {body}");
    let got: serde_json::Value = serde_json::from_str(&dechunk(&body)).unwrap();
    (got["providers"]["connectionsJpa"].clone(), database)
}

fn golden(name: &str) -> String {
    std::fs::read_to_string(manifest_dir().join("tests/mysql").join(name)).unwrap()
}

fn check(vendor: &str) {
    let Some(port) = port(vendor) else { return };
    let (got, database) = serve(vendor, port, "");
    let version = scalar(port, "root", None, "SELECT VERSION()");
    let user = scalar(port, "test", None, "SELECT USER()");
    let recorded_version = golden(&format!("serverinfo-server-version-{vendor}.txt"))
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let mut want = golden(&format!("serverinfo-{vendor}.golden.json"))
        .replace("oracle1254", &database)
        .replace(&recorded_version, &version);
    want = if vendor == "mysql" {
        want.replace("localhost:3306", &format!("127.0.0.1:{port}"))
            .replace("test@127.0.0.1", &user)
    } else {
        want.replace("//localhost/", &format!("//127.0.0.1:{port}/"))
    };
    let want: serde_json::Value = serde_json::from_str(&want).unwrap();
    assert_eq!(
        got, want,
        "connectionsJpa of keyclaw (left) against the oracle's (right) on {vendor}"
    );
}

#[test]
fn serverinfo_names_the_database_product_and_the_driver_as_the_oracle_does_on_mariadb() {
    check("mariadb");
}

#[test]
fn serverinfo_names_the_database_product_and_the_driver_as_the_oracle_does_on_mysql() {
    check("mysql");
}

/// MariaDB Connector/J lists the URL's own parameters after `user` and `password` (recorded with
/// `?connectTimeout=5000&useSsl=false`: `useSsl` first).
#[test]
fn mariadb_url_lists_the_connection_parameters_as_the_oracle_does() {
    let Some(port) = port("mariadb") else { return };
    let (got, database) = serve("mariadb", port, "?connectTimeout=5000&useSsl=false");
    let version = scalar(port, "root", None, "SELECT VERSION()");
    let recorded_version = golden("serverinfo-server-version-mariadb.txt")
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let want = golden("serverinfo-mariadb-params.golden.json")
        .replace("oracle1254", &database)
        .replace("//localhost/", &format!("//127.0.0.1:{port}/"))
        .replace(&recorded_version, &version);
    let want: serde_json::Value = serde_json::from_str(&want).unwrap();
    assert_eq!(got["providers"]["quarkus"]["operationalInfo"], want);
}

/// keyclaw's `connectionsJpa` on `vendor` with the db-url `jdbc:<vendor>://<authority>/<database><tail>`, the database
/// created on the server listening on `server_port` (the URL's own port is part of `authority`).
fn serve_shape(
    vendor: &str,
    server_port: u16,
    authority: &str,
    database: &str,
    tail: &str,
) -> serde_json::Value {
    exec(server_port, &format!("CREATE DATABASE `{database}`"));
    exec(
        server_port,
        &format!("GRANT ALL ON `{database}`.* TO 'test'@'%'"),
    );
    let args = vec![
        format!("--db={vendor}"),
        format!("--db-url=jdbc:{vendor}://{authority}/{database}{tail}"),
        "--db-username=test".into(),
        "--db-password=test".into(),
    ];
    let mut served = None;
    let run = run_rs_in(
        &args,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[],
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
    exec(server_port, &format!("DROP DATABASE `{database}`"));
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/serverinfo: {body}");
    let got: serde_json::Value = serde_json::from_str(&dechunk(&body)).unwrap();
    got["providers"]["connectionsJpa"]["providers"]["quarkus"]["operationalInfo"].clone()
}

/// `info` with `databaseUrl`'s unknown parameters sorted: the driver lists them in Java hash order, which keyclaw does
/// not reproduce (collection order is not part of the contract, user decision 2026-10-03). The known options keep
/// their declared order; their names are `tests/mysql/mariadb-url/known-options.txt`.
fn sorted_unknown(mut info: serde_json::Value) -> serde_json::Value {
    let known: Vec<String> = golden("mariadb-url/known-options.txt")
        .lines()
        .map(str::to_owned)
        .collect();
    let url = info["databaseUrl"].as_str().unwrap().to_owned();
    if let Some((head, query)) = url.split_once('?') {
        let is_known = |p: &str| {
            known
                .iter()
                .any(|k| k == p.split_once('=').map_or(p, |(n, _)| n))
        };
        let parts: Vec<&str> = query.split('&').collect();
        let mut unknown: Vec<&str> = parts.iter().copied().filter(|p| !is_known(p)).collect();
        unknown.sort_unstable();
        let mut sorted = unknown.into_iter();
        let out: Vec<&str> = parts
            .iter()
            .map(|p| {
                if is_known(p) {
                    *p
                } else {
                    sorted.next().unwrap()
                }
            })
            .collect();
        info["databaseUrl"] = format!("{head}?{}", out.join("&")).into();
    }
    info
}

fn shapes(vendor: &str) {
    if std::env::var_os("KEYCLOAK_RS_MYSQL_SHAPES").is_none() {
        return;
    }
    let version = scalar(3306, "root", None, "SELECT VERSION()");
    let user = scalar(3306, "test", None, "SELECT USER()");
    let recorded_version = golden(&format!("serverinfo-server-version-{vendor}.txt"))
        .lines()
        .next()
        .unwrap()
        .to_owned();
    let lines = golden(&format!("serverinfo-shapes-{vendor}.golden.jsonl"));
    let mut cases = Vec::new();
    for line in lines.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["info"]["databaseUrl"].is_null() {
            continue; // a shape the oracle itself would not start with
        }
        cases.push(v);
    }
    assert!(cases.len() >= 8, "{} shapes", cases.len());
    let failures: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = cases
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let (version, user, recorded_version) = (&version, &user, &recorded_version);
                scope.spawn(move || {
                    let port = v["port"].as_str().unwrap();
                    let (server, authority) = match port {
                        "default" => (3306, "127.0.0.1".to_owned()),
                        p => (p.parse::<u16>().unwrap(), format!("127.0.0.1:{p}")),
                    };
                    let query = v["query"].as_str().unwrap();
                    let database = format!("kc1346_{}_{}_{i}", vendor, std::process::id());
                    let got = serve_shape(vendor, server, &authority, &database, query);
                    let want = v["info"]
                        .to_string()
                        .replace("kc1346", &database)
                        .replace(recorded_version.as_str(), version)
                        .replace(
                            if vendor == "mysql" {
                                "test@172.17.0.1"
                            } else {
                                "\u{0}"
                            },
                            user,
                        );
                    let want: serde_json::Value = serde_json::from_str(&want).unwrap();
                    let (got, want) = if vendor == "mariadb" {
                        (sorted_unknown(got), sorted_unknown(want))
                    } else {
                        (got, want)
                    };
                    (got != want).then(|| {
                        format!(
                            "{} ({query}): keyclaw {got} against the oracle's {want}",
                            v["name"]
                        )
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_recorded_shape_is_answered_as_the_oracle_does_on_mariadb() {
    shapes("mariadb");
}

#[test]
fn every_recorded_shape_is_answered_as_the_oracle_does_on_mysql() {
    shapes("mysql");
}
