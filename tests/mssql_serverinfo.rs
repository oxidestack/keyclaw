//! `connectionsJpa`'s `operationalInfo` in `GET /admin/serverinfo` on SQL Server: the database URL the
//! driver reports, the user, the product (`Microsoft SQL Server 16.00.4325`: the server's `ProductVersion` as
//! mssql-jdbc's `getDatabaseProductVersion` formats it) and the driver (`Microsoft JDBC Driver 13.2 for SQL Server
//! 13.2.1.0`) equal what the oracle answered on the same SQL Server 2022
//! (`tests/mssql/serverinfo.golden.json`, recorded by `tests/mssql/record-serverinfo.sh` on a dc-pool stand).
//!
//! Opt-in as `mssql_store.rs`: `KEYCLOAK_RS_MSSQL=1` and `KEYCLOAK_RS_MSSQL_PORT` (a SQL Server 2022 with `sa` /
//! `Kc_Passw0rd!x` on 127.0.0.1, through `ssh -L` from a stand). Without them `cargo test` returns at once.

mod postgres_support;

use postgres_support::*;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";

fn port() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MSSQL")?;
    std::env::var("KEYCLOAK_RS_MSSQL_PORT").ok()?.parse().ok()
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

async fn connect(port: u16) -> Client<tokio_util::compat::Compat<TcpStream>> {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(AuthMethod::sql_server("sa", SA));
    config.encryption(EncryptionLevel::Off);
    config.trust_cert();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    Client::connect(config, tcp.compat_write()).await.unwrap()
}

/// One text value of `sql` on the server's `master` database.
fn scalar(port: u16, sql: &str) -> String {
    block_on(async {
        let mut c = connect(port).await;
        let row = c
            .simple_query(sql)
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        row.get::<&str, _>(0).unwrap().to_owned()
    })
}

/// mssql-jdbc's `getDatabaseProductVersion`: `ProductVersion` `16.0.4325.4` as `16.00.4325`.
fn product_version(server_property: &str) -> String {
    let mut parts = server_property.split('.');
    let major = parts.next().unwrap();
    let minor: u32 = parts.next().unwrap().parse().unwrap();
    let build = parts.next().unwrap();
    format!("{major}.{minor:02}.{build}")
}

#[test]
fn serverinfo_names_the_database_product_and_the_driver_as_the_oracle_does() {
    let Some(port) = port() else { return };
    let database = format!("kc1296_{}", std::process::id());
    block_on(async {
        let mut c = connect(port).await;
        c.simple_query(format!("CREATE DATABASE {database}"))
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap();
    });
    let args = vec![
        "--db=mssql".to_owned(),
        format!("--db-url=jdbc:sqlserver://127.0.0.1:{port};databaseName={database};encrypt=false"),
        "--db-username=sa".into(),
        format!("--db-password={SA}"),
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
            let token: serde_json::Value = serde_json::from_str(&token).unwrap();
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
    let drop_db = || {
        block_on(async {
            let mut c = connect(port).await;
            let _ = c
                .simple_query(format!(
                    "ALTER DATABASE {database} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {database}"
                ))
                .await;
        })
    };
    let product = product_version(&scalar(
        port,
        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(64))",
    ));
    drop_db();
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/serverinfo: {body}");
    let got: serde_json::Value = serde_json::from_str(&dechunk(&body)).unwrap();
    let got = &got["providers"]["connectionsJpa"];

    let golden =
        std::fs::read_to_string(manifest_dir().join("tests/mssql/serverinfo.golden.json")).unwrap();
    let golden = golden
        .replace("oracle1296", &database)
        .replace(
            "jdbc:sqlserver://localhost:1433;",
            &format!("jdbc:sqlserver://127.0.0.1:{port};"),
        )
        .replace(
            "Microsoft SQL Server 16.00.4325",
            &format!("Microsoft SQL Server {product}"),
        );
    let want: serde_json::Value = serde_json::from_str(&golden).unwrap();
    assert_eq!(
        got, &want,
        "connectionsJpa of keyclaw (left) against the oracle's (right)"
    );
}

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

/// Starts keyclaw with `args` on a fresh database `database` (created and dropped here), and returns its
/// `connectionsJpa` (None when it did not start, with the log lines).
fn connections_jpa(
    port: u16,
    database: &str,
    args: &[String],
) -> Result<serde_json::Value, String> {
    block_on(async {
        let mut c = connect(port).await;
        c.simple_query(format!("CREATE DATABASE {database}"))
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap();
    });
    let mut served = None;
    let run = run_rs_in(
        args,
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
    block_on(async {
        let mut c = connect(port).await;
        let _ = c
            .simple_query(format!(
                "ALTER DATABASE {database} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {database}"
            ))
            .await;
    });
    if !run.started {
        return Err(format!("start: {}", run.lines().join("\n")));
    }
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/serverinfo: {body}");
    let got: serde_json::Value = serde_json::from_str(&dechunk(&body)).unwrap();
    Ok(got["providers"]["connectionsJpa"].clone())
}

/// `databaseUrl` for each URL shape the oracle was recorded with
/// (`tests/mssql/serverinfo-urls.golden.json`, `tests/mssql/record-serverinfo-urls.sh`): the oracle's normalised URL
/// with its host, port and database name replaced by this run's. Shapes the oracle did not start with have no
/// recording; the named instance needs the SQL Browser, which keyclaw never asks (docs/divergences.md), so it is
/// covered by the unit test of `metadata_url`.
#[test]
fn database_url_of_each_url_shape_is_the_oracles() {
    let Some(port) = port() else { return };
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/serverinfo-urls.golden.json"))
            .unwrap(),
    )
    .unwrap();
    let mut failures = Vec::new();
    let mut compared = 0;
    for (shape, rec) in golden.as_object().unwrap() {
        if rec["status"] != "ok" || shape == "instance" || (shape == "noport" && port != 1433) {
            continue;
        }
        let database = format!("kc1343_{shape}_{}", std::process::id());
        let recorded_db = format!("kc1343_{shape}");
        let configured = rec["configured"].as_str().unwrap();
        let mut args = vec![
            "--db=mssql".to_owned(),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ];
        if let Some(rest) = configured.strip_prefix("host=") {
            let props = rest.split_once(" properties=").unwrap().1;
            args.push("--db-url-host=127.0.0.1".into());
            args.push(format!("--db-url-port={port}"));
            args.push(format!("--db-url-database={database}"));
            args.push(format!("--db-url-properties={props}"));
        } else {
            let url = configured
                .replace("//localhost:1433", &format!("//127.0.0.1:{port}"))
                .replace("//localhost;", &format!("//127.0.0.1:{port};"))
                .replace(&recorded_db, &database);
            args.push(format!("--db-url={url}"));
        }
        let want = rec["info"]["databaseUrl"]
            .as_str()
            .unwrap()
            .replace("localhost:1433", &format!("127.0.0.1:{port}"))
            .replace(&recorded_db, &database);
        compared += 1;
        match connections_jpa(port, &database, &args) {
            Ok(got)
                if got["providers"]["quarkus"]["operationalInfo"]["databaseUrl"]
                    == want.as_str() => {}
            Ok(got) => failures.push(format!(
                "{shape}: keyclaw {}\n   oracle  {want}",
                got["providers"]["quarkus"]["operationalInfo"]["databaseUrl"]
            )),
            Err(e) => failures.push(format!("{shape}: {e}")),
        }
    }
    assert!(compared > 0, "no recorded shape");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
