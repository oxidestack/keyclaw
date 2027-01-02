//! MariaDB and MySQL connection failures and TLS: `start` against a server that cannot be reached, that
//! refuses the login or the database, that insists on TLS (`--require_secure_transport=ON`), and a `db-url` whose
//! `sslMode` the driver does not know, compared with the oracle's `ExecutionExceptionHandler` lines
//! (`tests/mysql/failures-<vendor>.golden.json`, recorded from quay.io/keycloak/keycloak:26.5.3 built for the vendor,
//! on `mariadb:11.8` and `mysql:8.4`).
//!
//! Opt-in like the other MariaDB/MySQL suites (Docker): `KEYCLOAK_RS_MYSQL=1 cargo test --test mysql_failures`; plain
//! `cargo test` returns at once. `KEYCLOAK_RS_MYSQL=1 KEYCLOAK_RS_RECORD=1` re-records the goldens from the oracle.
//!
//! The server's own host name and port, the client address in `'user'@'host'`, MariaDB's `(conn=<id>)` and
//! Connector/J's milliseconds since the last packet differ per run and are masked.
//!
//! The TLS cases run the server with `--require_secure_transport=ON`: a start with `validate` on an empty database
//! then ends at `Database not initialized, please enable database initialization` when the handshake succeeded.
//!
//! The verifying modes need a certificate that can be checked: the TLS server uses the fixed one of
//! `tests/mysql/tls/` (`ca.pem` signed `server-cert.pem`, for the name `db.keycloak-rs.test` and the address 127.0.0.1)
//! and the truststores made from its CA (`trust-ca.jks`, `trust-ca.p12`, password `changeit`) or from an unrelated one
//! (`trust-other-ca.*`). The oracle reaches the server by the network alias and the directory as `/certs`; keyclaw by
//! 127.0.0.1 and the directory's own path (masked back to `/certs`). A name the certificate does not cover is the
//! server's container name for the oracle and `localhost` for keyclaw.
//!
//! The edge cases (the `EDGE` table): the default port, the truststore read after the TCP connect,
//! a truststore holding only the server's own certificate, `BCFKS` stores, MariaDB's `ed25519`/`parsec` users, an
//! expired certificate (`expired-cert.pem`, signed by `ca2.pem`, valid for 2020-01-01 only) and a certificate with a
//! common name (`localhost`) and no alternative names (`cn-only-cert.pem`, also `ca2.pem`'s). The expired and the
//! common-name servers start only when a case needs them; the oracle reaches the common-name one through its network
//! namespace (`--network container:<server>`) as `localhost`, as keyclaw does.

mod postgres_support;

use postgres_support::*;
use serde_json::Value;
use std::time::{Duration, Instant};

/// The TLS server's name on the oracle's network, the one its certificate is for.
const ORACLE_HOST: &str = "db.keycloak-rs.test";

/// `tests/mysql/tls/`: the fixed CA, server certificate and truststores.
fn certs_dir() -> String {
    manifest_dir()
        .join("tests/mysql/tls")
        .to_string_lossy()
        .into_owned()
}

const MARIADB_IMAGE: &str = "mirror.gcr.io/mariadb:11.8";
const MYSQL_IMAGE: &str = "mirror.gcr.io/mysql:8.4";

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_MYSQL").is_some()
}

fn recording() -> bool {
    std::env::var_os("KEYCLOAK_RS_RECORD").is_some()
}

fn docker_ok(args: &[&str]) -> String {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A database server; `secure` makes it refuse plain-text connections.
struct Server {
    _guard: Container,
    name: String,
    port: u16,
}

impl Server {
    fn start(vendor: &str, kind: &str, network: Option<&str>) -> Server {
        let secure = kind != "plain";
        // The certificate the server presents: `server-cert.pem` unless the kind names another.
        let (cert, key, alias) = match kind {
            "expired" => (
                "expired-cert",
                "expired-cert-key",
                "expired.db.keycloak-rs.test",
            ),
            "cn-only" => ("cn-only-cert", "cn-only-cert-key", "cn.db.keycloak-rs.test"),
            _ => ("server-cert", "server-key", ORACLE_HOST),
        };
        let name = unique(&format!("{vendor}-{kind}"));
        let guard = Container::named(name.clone());
        let (image, env): (&str, [&str; 4]) = if vendor == "mariadb" {
            (
                MARIADB_IMAGE,
                [
                    "MARIADB_ROOT_PASSWORD=root",
                    "MARIADB_DATABASE=test",
                    "MARIADB_USER=test",
                    "MARIADB_PASSWORD=test",
                ],
            )
        } else {
            (
                MYSQL_IMAGE,
                [
                    "MYSQL_ROOT_PASSWORD=root",
                    "MYSQL_DATABASE=test",
                    "MYSQL_USER=test",
                    "MYSQL_PASSWORD=test",
                ],
            )
        };
        let certs = format!("{}:/certs:ro", certs_dir());
        let mut args = vec!["run", "-d", "--name", &name, "-p", "127.0.0.1::3306"];
        if let Some(network) = network {
            args.extend(["--network", network]);
            if secure {
                args.extend(["--network-alias", alias]);
            }
        }
        if secure {
            args.extend(["-v", &certs]);
        }
        for e in &env {
            args.extend(["-e", e]);
        }
        args.push(image);
        let (ssl_cert, ssl_key) = (
            format!("--ssl-cert=/certs/{cert}.pem"),
            format!("--ssl-key=/certs/{key}.pem"),
        );
        if secure {
            args.extend([
                "--require_secure_transport=ON",
                "--ssl-ca=/certs/ca.pem",
                &ssl_cert,
                &ssl_key,
            ]);
        }
        docker_ok(&args);
        let port: u16 = docker_ok(&["port", &name, "3306/tcp"])
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("published port");
        let server = Server {
            _guard: guard,
            name,
            port,
        };
        let client = if vendor == "mariadb" {
            "mariadb"
        } else {
            "mysql"
        };
        let started = Instant::now();
        let deadline = started + Duration::from_secs(180);
        // The server's certificate may be expired: the client in the container must not mind.
        let lax = if vendor == "mariadb" {
            "--ssl-verify-server-cert=0"
        } else {
            "--ssl-mode=PREFERRED"
        };
        // The image's init server listens on a socket only; TCP answers once the real one is up.
        loop {
            let plain = docker(&[
                "exec",
                &server.name,
                client,
                "-utest",
                "-ptest",
                "-h127.0.0.1",
                lax,
                "test",
                "-e",
                "SELECT 1",
            ]);
            if plain.status.success() {
                break;
            }
            // A secure server refuses the plain login: the root login over TLS says it is up.
            let mut last = plain;
            if secure {
                let tls = docker(&[
                    "exec",
                    &server.name,
                    client,
                    "-uroot",
                    "-proot",
                    "-h127.0.0.1",
                    lax,
                    "--ssl",
                    "-e",
                    "SELECT 1",
                ]);
                if tls.status.success() {
                    break;
                }
                last = tls;
            }
            if Instant::now() >= deadline {
                database_not_ready(&server.name, vendor, started, Some(&last));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if secure && vendor == "mariadb" {
            // `nopw`: a user without a password, nothing for the server to prove its certificate with. `ed`
            // (ed25519, password `edpw`) and `pa` (parsec, `papw`): the plugins' logins.
            docker_ok(&[
                "exec",
                &server.name,
                "mariadb",
                "-uroot",
                "-proot",
                "-h127.0.0.1",
                lax,
                "-e",
                "CREATE USER nopw@'%' IDENTIFIED BY ''; GRANT ALL ON test.* TO nopw@'%'; \
                 INSTALL SONAME 'auth_ed25519'; \
                 CREATE USER ed@'%' IDENTIFIED VIA ed25519 USING PASSWORD('edpw'); GRANT ALL ON test.* TO ed@'%'; \
                 INSTALL SONAME 'auth_parsec'; \
                 CREATE USER pa@'%' IDENTIFIED VIA parsec USING PASSWORD('papw'); GRANT ALL ON test.* TO pa@'%'",
            ]);
        }
        server
    }
}

/// The oracle image for `vendor`: the real image with `build --db=<vendor>` done, as for PostgreSQL.
fn oracle_image(vendor: &str) -> String {
    let image = format!("keycloak-rs-oracle-{vendor}:26.5.3");
    if !docker(&["image", "inspect", &image]).status.success() {
        let builder = Container::named(unique("oracle-build"));
        let base = std::env::var("KEYCLOAK_RS_ORACLE_IMAGE")
            .unwrap_or_else(|_| ORACLE_BASE_IMAGE.to_owned());
        let db = format!("--db={vendor}");
        docker_ok(&["run", "--name", &builder.name, &base, "build", &db]);
        docker_ok(&[
            "commit",
            "-c",
            r#"CMD ["start","--optimized"]"#,
            &builder.name,
            &image,
        ]);
    }
    image
}

struct Network(String);

impl Network {
    fn create() -> Network {
        let name = unique("net");
        docker_ok(&["network", "create", &name]);
        Network(name)
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        let _ = docker(&["network", "rm", &self.0]);
    }
}

/// The oracle's `start --optimized` on `network`, waited for to exit.
fn run_oracle(vendor: &str, network: &str, args: &[String]) -> Run {
    let image = oracle_image(vendor);
    let oracle = Container::named(unique("oracle"));
    let certs = format!("{}:/certs:ro", certs_dir());
    let mut cmd: Vec<&str> = vec![
        "run",
        "--name",
        &oracle.name,
        "--network",
        network,
        "-v",
        &certs,
        &image,
        "start",
        "--optimized",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend(args.iter().map(String::as_str));
    let out = docker(&cmd);
    Run {
        started: String::from_utf8_lossy(&out.stdout).contains(" started in "),
        exit: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Which server a case connects to, and how its URL is written.
struct Case {
    name: &'static str,
    /// `plain` or `tls` server.
    server: &'static str,
    /// `{host}`, `{port}`, `{unused}` and `{vendor}` are replaced.
    url: &'static str,
    user: &'static str,
    password: &'static str,
    /// Options on top, for the cases that get past the connection.
    validate: bool,
}

const CASES: &[Case] = &[
    Case {
        name: "unknown_host",
        server: "plain",
        url: "jdbc:{vendor}://nosuch-host.invalid:3306/test",
        user: "test",
        password: "test",
        validate: false,
    },
    Case {
        name: "refused",
        server: "plain",
        url: "jdbc:{vendor}://{host}:{unused}/test",
        user: "test",
        password: "test",
        validate: false,
    },
    Case {
        name: "wrong_password",
        server: "plain",
        url: "jdbc:{vendor}://{host}:{port}/test",
        user: "test",
        password: "wrong",
        validate: false,
    },
    Case {
        name: "unknown_user",
        server: "plain",
        url: "jdbc:{vendor}://{host}:{port}/test",
        user: "nobody",
        password: "test",
        validate: false,
    },
    Case {
        name: "unknown_database",
        server: "plain",
        url: "jdbc:{vendor}://{host}:{port}/nosuch",
        user: "test",
        password: "test",
        validate: false,
    },
    Case {
        name: "ssl_mode_unknown_value",
        server: "plain",
        url: "jdbc:{vendor}://{host}:{port}/test?sslMode=bogus",
        user: "test",
        password: "test",
        validate: false,
    },
    Case {
        name: "ssl_mode_disable_on_a_tls_only_server",
        server: "tls",
        url: "jdbc:{vendor}://{host}:{port}/test?sslMode=disable",
        user: "test",
        password: "test",
        validate: true,
    },
    Case {
        name: "use_ssl_false_on_a_tls_only_server",
        server: "tls",
        url: "jdbc:{vendor}://{host}:{port}/test?useSSL=false",
        user: "test",
        password: "test",
        validate: true,
    },
    Case {
        name: "default_on_a_tls_only_server",
        server: "tls",
        url: "jdbc:{vendor}://{host}:{port}/test",
        user: "test",
        password: "test",
        validate: true,
    },
    Case {
        name: "use_ssl_true_on_a_tls_only_server",
        server: "tls",
        url: "jdbc:{vendor}://{host}:{port}/test?useSSL=true",
        user: "test",
        password: "test",
        validate: true,
    },
];

/// The vendors' own spelling of an accepted mode that makes a TLS handshake without checking the certificate.
const TRUST_MODE: [(&str, &str); 2] = [("mariadb", "trust"), ("mysql", "REQUIRED")];

fn handler_lines(run: &Run) -> Vec<String> {
    const PREFIX: &str =
        "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ";
    let record = regex::Regex::new(r"^(ERROR|WARN|INFO|DEBUG|TRACE) \[").unwrap();
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for line in run.lines() {
        if let Some(text) = line.strip_prefix(PREFIX) {
            out.push(text.to_owned());
            inside = true;
        } else if record.is_match(&line) {
            inside = false;
        } else if inside && let Some(last) = out.last_mut() {
            last.push('\n');
            last.push_str(&line);
        }
    }
    out
}

fn outcome(run: &Run, mask: &[(String, &str)]) -> Value {
    let conn = regex::Regex::new(r"\(conn=\d+\)").unwrap();
    let client = regex::Regex::new(r"'([^']*)'@'[^']*'").unwrap();
    let millis = regex::Regex::new(r"was \d+ milliseconds ago").unwrap();
    let errors: Vec<String> = handler_lines(run)
        .iter()
        .map(|l| {
            let mut l = l.clone();
            for (from, to) in mask {
                l = l.replace(from.as_str(), to);
            }
            let l = conn.replace_all(&l, "(conn={{id}})");
            let l = client.replace_all(&l, "'$1'@'{{client}}'");
            millis
                .replace_all(&l, "was {{n}} milliseconds ago")
                .into_owned()
        })
        .collect();
    serde_json::json!({ "started": run.started, "exit": run.exit, "errors": errors })
}

fn golden_path(vendor: &str) -> std::path::PathBuf {
    manifest_dir().join(format!("tests/mysql/failures-{vendor}.golden.json"))
}

/// How a case's URL names the server and the fixtures, for the oracle (on its network) or for keyclaw (on the host).
struct Where {
    host: String,
    /// The name the TLS certificate covers.
    dbhost: String,
    /// A name it does not.
    badhost: String,
    certs: String,
    port: u16,
    unused: u16,
}

/// One case's options: the connection ones, and `validate` without initialising so that a handshake that succeeds
/// ends at a known line and leaves the database alone.
fn options(case: &Case, vendor: &str, at: &Where) -> Vec<String> {
    let mut args = vec![
        format!(
            "--db-url={}",
            case.url
                .replace("{vendor}", vendor)
                .replace("{dbhost}", &at.dbhost)
                .replace("{badhost}", &at.badhost)
                .replace("{host}", &at.host)
                .replace("{certs}", &at.certs)
                .replace("{port}", &at.port.to_string())
                .replace("{unused}", &at.unused.to_string())
        ),
        format!("--db-username={}", case.user),
        format!("--db-password={}", case.password),
    ];
    if case.validate {
        args.push("--spi-connections-jpa--quarkus--migration-strategy=validate".into());
        args.push("--spi-connections-jpa--quarkus--initialize-empty=false".into());
    }
    args
}

/// The verifying modes against the TLS server: `(name, MariaDB query, MySQL query)`, `{certs}` the fixtures'
/// directory, `{dbhost}` the name the certificate covers and `{badhost}` one it does not. A `None` is a case the other
/// vendor's driver has no counterpart of. Run as `test`/`test` unless the name ends in `_empty_password`.
const VERIFY: &[(&str, Option<&str>, Option<&str>)] = &[
    (
        "verify_ca_no_truststore",
        Some("{dbhost}:{port}/test?sslMode=verify-ca"),
        Some("{dbhost}:{port}/test?sslMode=VERIFY_CA"),
    ),
    (
        "verify_full_no_truststore",
        Some("{dbhost}:{port}/test?sslMode=verify-full"),
        Some("{dbhost}:{port}/test?sslMode=VERIFY_IDENTITY"),
    ),
    (
        "verify_ca_jks_truststore",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_full_p12_truststore",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-full&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.p12&trustCertificateKeyStoreType=PKCS12&trustCertificateKeyStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.p12&trustCertificateKeyStoreType=PKCS12&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_full_p12_truststore_under_the_other_type",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-full&trustStore=file:{certs}/trust-ca.p12&trustStorePassword=changeit&trustStoreType=JKS",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.p12&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_full_other_ca_truststore",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-full&trustStore={certs}/trust-other-ca.jks&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:{certs}/trust-other-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_full_other_name_with_truststore",
        Some(
            "{badhost}:{port}/test?sslMode=verify-full&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
        ),
        Some(
            "{badhost}:{port}/test?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_ca_other_name_with_truststore",
        Some(
            "{badhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
        ),
        Some(
            "{badhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "verify_full_other_name_no_truststore",
        Some("{badhost}:{port}/test?sslMode=verify-full"),
        Some("{badhost}:{port}/test?sslMode=VERIFY_IDENTITY"),
    ),
    (
        "truststore_wrong_password",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks&trustStorePassword=wrong",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStorePassword=wrong",
        ),
    ),
    (
        "truststore_p12_wrong_password",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.p12&trustStorePassword=wrong",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.p12&trustCertificateKeyStorePassword=wrong&trustCertificateKeyStoreType=PKCS12",
        ),
    ),
    (
        "truststore_no_password",
        Some("{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks"),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks",
        ),
    ),
    (
        "truststore_missing_file",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/nosuch.jks&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/nosuch.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "truststore_is_a_pem_file",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/ca.pem&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/ca.pem&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "truststore_type_pem",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/ca.pem&trustStoreType=PEM&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/ca.pem&trustCertificateKeyStoreType=PEM&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "truststore_unknown_type",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks&trustStoreType=bogus&trustStorePassword=changeit",
        ),
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStoreType=bogus&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "truststore_url_without_protocol",
        None,
        Some(
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl={certs}/trust-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
    ),
    (
        "truststore_ignored_when_not_verifying",
        None,
        Some(
            "{dbhost}:{port}/test?sslMode=REQUIRED&trustCertificateKeyStoreUrl=file:{certs}/nosuch.jks",
        ),
    ),
    (
        "server_ssl_cert",
        Some("{dbhost}:{port}/test?sslMode=verify-full&serverSslCert={certs}/ca.pem"),
        None,
    ),
    (
        "server_ssl_cert_missing_file",
        Some("{dbhost}:{port}/test?sslMode=verify-full&serverSslCert={certs}/nosuch.pem"),
        None,
    ),
    (
        "server_ssl_cert_not_a_certificate",
        Some("{dbhost}:{port}/test?sslMode=verify-ca&serverSslCert={certs}/trust-ca.jks"),
        None,
    ),
    (
        "verify_ca_no_truststore_empty_password",
        Some("{dbhost}:{port}/test?sslMode=verify-ca"),
        None,
    ),
    (
        "verify_ca_truststore_empty_password",
        Some(
            "{dbhost}:{port}/test?sslMode=verify-ca&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
        ),
        None,
    ),
];

fn verify_cases(vendor: &str) -> Vec<Case> {
    VERIFY
        .iter()
        .filter_map(|(name, mariadb, mysql)| {
            let url = if vendor == "mariadb" { mariadb } else { mysql }.as_ref()?;
            let empty = name.ends_with("_empty_password");
            let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
            Some(Case {
                name,
                server: "tls",
                url: leak(format!("jdbc:{{vendor}}://{url}")),
                user: if empty { "nopw" } else { "test" },
                password: if empty { "" } else { "test" },
                validate: true,
            })
        })
        .collect()
}

/// One edge case: the server it runs against (`plain`, `tls`, `expired`, `cn-only`, or `none` for
/// a case that reaches no server), the MariaDB login and URL tail, and the MySQL URL tail (always `test`/`test`).
/// `{host}` is the server's name, `{dbhost}` the name its certificate covers, `{badhost}` one it does not,
/// `{certs}` the fixtures' directory, `{port}` and `{unused}` ports. A `None` has no counterpart for the vendor.
struct Edge {
    name: &'static str,
    server: &'static str,
    mariadb: Option<(&'static str, &'static str, &'static str)>,
    mysql: Option<&'static str>,
}

const T: &str = "changeit";

/// MariaDB's and MySQL's spellings of the same truststore parameters, as URL tails.
fn md(mode: &str, store: &str) -> String {
    format!("?sslMode={mode}&trustStore={{certs}}/{store}&trustStorePassword={T}")
}

fn my(mode: &str, store: &str) -> String {
    format!(
        "?sslMode={mode}&trustCertificateKeyStoreUrl=file:{{certs}}/{store}&trustCertificateKeyStorePassword={T}"
    )
}

fn edge_cases() -> Vec<Edge> {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let mut v: Vec<Edge> = Vec::new();
    // MariaDB tail `a`, MySQL tail `b`, run as `test`/`test` unless the MariaDB login says otherwise.
    let mut add = |name: &'static str,
                   server: &'static str,
                   mariadb: Option<(&'static str, &'static str, String)>,
                   mysql: Option<String>| {
        v.push(Edge {
            name,
            server,
            mariadb: mariadb.map(|(u, p, t)| (u, p, leak(t))),
            mysql: mysql.map(leak),
        });
    };
    // The default port, and the truststore read only after the TCP connect.
    add(
        "default_port_refused",
        "none",
        Some(("test", "test", "localhost/test".into())),
        Some("localhost/test".into()),
    );
    add(
        "default_port_refused_verify_ca",
        "none",
        Some(("test", "test", "localhost/test?sslMode=verify-ca".into())),
        Some("localhost/test?sslMode=VERIFY_CA".into()),
    );
    add(
        "refused_before_a_missing_truststore",
        "plain",
        Some((
            "test",
            "test",
            format!("{{host}}:{{unused}}/test{}", md("verify-ca", "nosuch.jks")),
        )),
        Some(format!(
            "{{host}}:{{unused}}/test{}",
            my("VERIFY_CA", "nosuch.jks")
        )),
    );
    add(
        "refused_before_a_truststore_password",
        "plain",
        Some((
            "test",
            "test",
            format!(
                "{{host}}:{{unused}}/test?sslMode=verify-ca&trustStore={{certs}}/trust-ca.jks&trustStorePassword=wrong"
            ),
        )),
        Some(format!(
            "{{host}}:{{unused}}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{{certs}}/trust-ca.jks&trustCertificateKeyStorePassword=wrong"
        )),
    );
    add(
        "refused_before_an_unknown_truststore_type",
        "plain",
        Some((
            "test",
            "test",
            format!(
                "{{host}}:{{unused}}/test?sslMode=verify-ca&trustStore={{certs}}/trust-ca.jks&trustStoreType=bogus&trustStorePassword={T}"
            ),
        )),
        Some(format!(
            "{{host}}:{{unused}}/test?sslMode=VERIFY_CA&trustCertificateKeyStoreUrl=file:{{certs}}/trust-ca.jks&trustCertificateKeyStoreType=bogus&trustCertificateKeyStorePassword={T}"
        )),
    );
    // A truststore holding only the server's own certificate: an anchor to Java.
    for (name, store, kind) in [
        ("end_entity_truststore_jks", "trust-leaf.jks", ""),
        ("end_entity_truststore_p12", "trust-leaf.p12", "PKCS12"),
    ] {
        let type_md = if kind.is_empty() {
            String::new()
        } else {
            format!("&trustStoreType={kind}")
        };
        let type_my = if kind.is_empty() {
            String::new()
        } else {
            format!("&trustCertificateKeyStoreType={kind}")
        };
        add(
            leak(format!("{name}_verify_ca")),
            "tls",
            Some((
                "test",
                "test",
                format!(
                    "{{dbhost}}:{{port}}/test{}{type_md}",
                    md("verify-ca", store)
                ),
            )),
            Some(format!(
                "{{dbhost}}:{{port}}/test{}{type_my}",
                my("VERIFY_CA", store)
            )),
        );
        add(
            leak(format!("{name}_verify_full")),
            "tls",
            Some((
                "nopw",
                "",
                format!(
                    "{{dbhost}}:{{port}}/test{}{type_md}",
                    md("verify-full", store)
                ),
            )),
            Some(format!(
                "{{dbhost}}:{{port}}/test{}{type_my}",
                my("VERIFY_IDENTITY", store)
            )),
        );
    }
    add(
        "end_entity_truststore_other_name",
        "tls",
        Some((
            "nopw",
            "",
            format!(
                "{{badhost}}:{{port}}/test{}",
                md("verify-full", "trust-leaf.jks")
            ),
        )),
        Some(format!(
            "{{badhost}}:{{port}}/test{}",
            my("VERIFY_IDENTITY", "trust-leaf.jks")
        )),
    );
    // MariaDB's logins by `ed25519` and `parsec`.
    add(
        "ed25519_login_trust",
        "tls",
        Some(("ed", "edpw", "{host}:{port}/test?sslMode=trust".into())),
        None,
    );
    add(
        "ed25519_login_verify_ca_no_truststore",
        "tls",
        Some((
            "ed",
            "edpw",
            "{dbhost}:{port}/test?sslMode=verify-ca".into(),
        )),
        None,
    );
    add(
        "ed25519_login_verify_ca_other_ca",
        "tls",
        Some((
            "ed",
            "edpw",
            format!(
                "{{dbhost}}:{{port}}/test{}",
                md("verify-ca", "trust-other-ca.jks")
            ),
        )),
        None,
    );
    add(
        "ed25519_login_wrong_password",
        "tls",
        Some(("ed", "wrong", "{host}:{port}/test?sslMode=trust".into())),
        None,
    );
    add(
        "parsec_login_trust",
        "tls",
        Some(("pa", "papw", "{host}:{port}/test?sslMode=trust".into())),
        None,
    );
    add(
        "parsec_login_verify_ca",
        "tls",
        Some((
            "pa",
            "papw",
            "{dbhost}:{port}/test?sslMode=verify-ca".into(),
        )),
        None,
    );
    // BCFKS truststores, and the drivers' words for a file that is not one.
    let bc = |mode: &str, mode_my: &str, store: &str, ty: Option<&str>, pw: Option<&str>| {
        let md_ty = ty
            .map(|t| format!("&trustStoreType={t}"))
            .unwrap_or_default();
        let md_pw = pw
            .map(|p| format!("&trustStorePassword={p}"))
            .unwrap_or_default();
        let my_ty = ty
            .map(|t| format!("&trustCertificateKeyStoreType={t}"))
            .unwrap_or_default();
        let my_pw = pw
            .map(|p| format!("&trustCertificateKeyStorePassword={p}"))
            .unwrap_or_default();
        (
            Some((
                "test",
                "test",
                format!(
                    "{{dbhost}}:{{port}}/test?sslMode={mode}&trustStore={{certs}}/{store}{md_ty}{md_pw}"
                ),
            )),
            Some(format!(
                "{{dbhost}}:{{port}}/test?sslMode={mode_my}&trustCertificateKeyStoreUrl=file:{{certs}}/{store}{my_ty}{my_pw}"
            )),
        )
    };
    for (name, store, ty, pw) in [
        ("bcfks_truststore", "trust-ca.bcfks", Some("BCFKS"), Some(T)),
        (
            "bcfks_truststore_lower_case_type",
            "trust-ca.bcfks",
            Some("bcfks"),
            Some(T),
        ),
        (
            "bcfks_truststore_wrong_password",
            "trust-ca.bcfks",
            Some("BCFKS"),
            Some("wrong"),
        ),
        (
            "bcfks_truststore_no_password",
            "trust-ca.bcfks",
            Some("BCFKS"),
            None,
        ),
        (
            "bcfks_truststore_under_the_default_type",
            "trust-ca.bcfks",
            None,
            Some(T),
        ),
        (
            "bcfks_truststore_under_pkcs12",
            "trust-ca.bcfks",
            Some("PKCS12"),
            Some(T),
        ),
        (
            "bcfks_type_on_a_jks_file",
            "trust-ca.jks",
            Some("BCFKS"),
            Some(T),
        ),
        (
            "bcfks_type_on_a_p12_file",
            "trust-ca.p12",
            Some("BCFKS"),
            Some(T),
        ),
        ("bcfks_type_on_a_pem_file", "ca.pem", Some("BCFKS"), Some(T)),
        (
            "bcfks_type_on_a_missing_file",
            "nosuch.bcfks",
            Some("BCFKS"),
            Some(T),
        ),
    ] {
        let (a, b) = bc("verify-full", "VERIFY_IDENTITY", store, ty, pw);
        add(name, "tls", a, b);
    }
    // An expired certificate.
    add(
        "expired_trusting_mode",
        "expired",
        Some(("test", "test", "{host}:{port}/test?sslMode=trust".into())),
        Some("{host}:{port}/test?sslMode=REQUIRED".into()),
    );
    add(
        "expired_default_mode",
        "expired",
        None,
        Some("{host}:{port}/test".into()),
    );
    add(
        "expired_verify_ca_no_truststore",
        "expired",
        Some((
            "test",
            "test",
            "{host}:{port}/test?sslMode=verify-ca".into(),
        )),
        None,
    );
    add(
        "expired_verify_ca_truststore",
        "expired",
        Some((
            "test",
            "test",
            format!("{{host}}:{{port}}/test{}", md("verify-ca", "trust-ca2.jks")),
        )),
        Some(format!(
            "{{host}}:{{port}}/test{}",
            my("VERIFY_CA", "trust-ca2.jks")
        )),
    );
    add(
        "expired_verify_full_truststore",
        "expired",
        Some((
            "test",
            "test",
            format!(
                "{{host}}:{{port}}/test{}",
                md("verify-full", "trust-ca2.p12")
            ),
        )),
        Some(format!(
            "{{host}}:{{port}}/test{}",
            my("VERIFY_IDENTITY", "trust-ca2.p12")
        )),
    );
    add(
        "expired_verify_ca_truststore_empty_password",
        "expired",
        Some((
            "nopw",
            "",
            format!("{{host}}:{{port}}/test{}", md("verify-ca", "trust-ca2.jks")),
        )),
        None,
    );
    add(
        "expired_trusting_mode_empty_password",
        "expired",
        Some(("nopw", "", "{host}:{port}/test?sslMode=trust".into())),
        None,
    );
    add(
        "expired_ed25519_verify_ca_truststore",
        "expired",
        Some((
            "ed",
            "edpw",
            format!("{{host}}:{{port}}/test{}", md("verify-ca", "trust-ca2.jks")),
        )),
        None,
    );
    // A certificate with a common name and no alternative names.
    add(
        "cn_only_verify_ca",
        "cn-only",
        Some((
            "test",
            "test",
            format!(
                "{{dbhost}}:{{port}}/test{}",
                md("verify-ca", "trust-ca2.jks")
            ),
        )),
        Some(format!(
            "{{dbhost}}:{{port}}/test{}",
            my("VERIFY_CA", "trust-ca2.jks")
        )),
    );
    add(
        "cn_only_verify_full",
        "cn-only",
        Some((
            "nopw",
            "",
            format!(
                "{{dbhost}}:{{port}}/test{}",
                md("verify-full", "trust-ca2.jks")
            ),
        )),
        Some(format!(
            "{{dbhost}}:{{port}}/test{}",
            my("VERIFY_IDENTITY", "trust-ca2.jks")
        )),
    );
    add(
        "cn_only_verify_full_other_name",
        "cn-only",
        Some((
            "test",
            "test",
            format!(
                "{{badhost}}:{{port}}/test{}",
                md("verify-full", "trust-ca2.jks")
            ),
        )),
        Some(format!(
            "{{badhost}}:{{port}}/test{}",
            my("VERIFY_IDENTITY", "trust-ca2.jks")
        )),
    );
    add(
        "cn_only_verify_full_other_name_empty_password",
        "cn-only",
        Some((
            "nopw",
            "",
            format!(
                "{{badhost}}:{{port}}/test{}",
                md("verify-full", "trust-ca2.jks")
            ),
        )),
        None,
    );
    // The older options and what they select (`tests/mysql/tls-options`).
    let older = [
        (
            "older_options_untrusted",
            "{dbhost}:{port}/test?useSSL=true&trustStore={certs}/trust-other-ca.jks&trustStorePassword=changeit",
            "{dbhost}:{port}/test?verifyServerCertificate=true&trustCertificateKeyStoreUrl=file:{certs}/trust-other-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
        (
            "older_options_trusted_other_name",
            "{badhost}:{port}/test?useSSL=true&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
            "{badhost}:{port}/test?verifyServerCertificate=true&trustCertificateKeyStoreUrl=file:{certs}/trust-ca.jks&trustCertificateKeyStorePassword=changeit",
        ),
        (
            "older_options_name_unchecked",
            "{badhost}:{port}/test?useSSL=true&disableSslHostnameVerification=true&trustStore={certs}/trust-ca.jks&trustStorePassword=changeit",
            "{badhost}:{port}/test?useSSL=yes&requireSSL=true&trustCertificateKeyStoreUrl=file:{certs}/trust-other-ca.jks",
        ),
        (
            "older_options_certificate_unchecked",
            "{badhost}:{port}/test?useSSL=true&trustServerCertificate=true&sslMode=disable",
            "{badhost}:{port}/test?useSSL=false&verifyServerCertificate=true&sslMode=REQUIRED",
        ),
        (
            "older_options_value_unknown",
            "{dbhost}:{port}/test?sslMode=",
            "{dbhost}:{port}/test?useSSL=1",
        ),
        (
            "no_fallback_to_the_system_store",
            "{dbhost}:{port}/test?sslMode=verify-ca&fallbackToSystemTrustStore=false",
            "{dbhost}:{port}/test?sslMode=VERIFY_CA&fallbackToSystemTrustStore=false",
        ),
        (
            "protocol_version_not_supported",
            "{dbhost}:{port}/test?sslMode=trust&enabledSslProtocolSuites=foo",
            "{dbhost}:{port}/test?sslMode=REQUIRED&tlsVersions=TLSv1.1",
        ),
        (
            "protocol_version_given",
            "{dbhost}:{port}/test?sslMode=trust&enabledSslProtocolSuites=TLSv1.2",
            "{dbhost}:{port}/test?sslMode=REQUIRED&tlsVersions=TLSv1.3",
        ),
    ];
    for (name, mariadb, mysql) in older {
        add(
            name,
            "tls",
            Some(("test", "test", mariadb.to_owned())),
            Some(mysql.to_owned()),
        );
    }
    v
}

fn edge_cases_for(vendor: &str) -> Vec<Case> {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    edge_cases()
        .into_iter()
        .filter_map(|e| {
            let (user, password, tail) = if vendor == "mariadb" {
                e.mariadb?
            } else {
                ("test", "test", e.mysql?)
            };
            Some(Case {
                name: e.name,
                server: e.server,
                url: leak(format!("jdbc:{{vendor}}://{tail}")),
                user,
                password,
                validate: true,
            })
        })
        .collect()
}

fn failures(vendor: &'static str) {
    let net = recording().then(Network::create);
    let network = net.as_ref().map(|n| n.0.as_str());
    let mut outcomes = serde_json::Map::new();
    let mut cases: Vec<(String, Case)> = CASES
        .iter()
        .map(|c| {
            (
                c.name.to_owned(),
                Case {
                    name: c.name,
                    server: c.server,
                    url: c.url,
                    user: c.user,
                    password: c.password,
                    validate: c.validate,
                },
            )
        })
        .collect();
    // The TLS server with a mode that makes the handshake without checking the certificate.
    let trust = TRUST_MODE.iter().find(|(v, _)| *v == vendor).unwrap().1;
    cases.push((
        "trusting_mode_on_a_tls_only_server".to_owned(),
        Case {
            name: "trusting_mode_on_a_tls_only_server",
            server: "tls",
            url: Box::leak(
                format!("jdbc:{{vendor}}://{{host}}:{{port}}/test?sslMode={trust}")
                    .into_boxed_str(),
            ),
            user: "test",
            password: "test",
            validate: true,
        },
    ));
    // Without TLS the password is sent encrypted with the server's key, which the URL has to allow asking for. A wrong
    // password makes the server ask for it even when it has the user's login in its cache.
    if vendor == "mysql" {
        for (name, url, password) in [
            (
                "server_key_not_allowed",
                "jdbc:{vendor}://{host}:{port}/test?sslMode=DISABLED",
                "wrong",
            ),
            (
                "server_key_allowed_wrong_password",
                "jdbc:{vendor}://{host}:{port}/test?sslMode=DISABLED&allowPublicKeyRetrieval=true",
                "wrong",
            ),
            (
                "server_key_allowed",
                "jdbc:{vendor}://{host}:{port}/test?sslMode=DISABLED&allowPublicKeyRetrieval=true",
                "test",
            ),
        ] {
            cases.push((
                name.to_owned(),
                Case {
                    name,
                    server: "plain",
                    url,
                    user: "test",
                    password,
                    validate: true,
                },
            ));
        }
    }
    cases.extend(
        verify_cases(vendor)
            .into_iter()
            .map(|c| (c.name.to_owned(), c)),
    );
    cases.extend(
        edge_cases_for(vendor)
            .into_iter()
            .map(|c| (c.name.to_owned(), c)),
    );
    // Only the cases a filter names, for a quick look: `KEYCLOAK_RS_CASE=<substring>`.
    let only = std::env::var("KEYCLOAK_RS_CASE").ok();
    cases.retain(|(name, _)| only.as_ref().is_none_or(|o| name.contains(o.as_str())));
    // The servers the cases need, each started when first used (the expired and common-name ones are rare).
    let mut servers: std::collections::HashMap<&'static str, Server> =
        std::collections::HashMap::new();
    for (_, case) in &cases {
        if case.server != "none" && !servers.contains_key(case.server) {
            servers.insert(case.server, Server::start(vendor, case.server, network));
        }
    }
    let mut skipped: Vec<String> = Vec::new();
    for (name, case) in &cases {
        let server = servers.get(case.server);
        let run = if let Some(network) = network {
            let name_of = server.map_or_else(|| "none".to_owned(), |s| s.name.clone());
            let cn_only = case.server == "cn-only";
            let at = Where {
                host: if cn_only {
                    "localhost".to_owned()
                } else {
                    name_of.clone()
                },
                dbhost: if cn_only {
                    "localhost".to_owned()
                } else {
                    ORACLE_HOST.to_owned()
                },
                badhost: if cn_only {
                    "127.0.0.1".to_owned()
                } else {
                    name_of.clone()
                },
                certs: "/certs".to_owned(),
                port: 3306,
                unused: 3999,
            };
            let args = options(case, vendor, &at);
            // The common-name certificate is for `localhost`: the oracle shares the server's network namespace.
            let shared = format!("container:{name_of}");
            let run = run_oracle(vendor, if cn_only { &shared } else { network }, &args);
            outcome(
                &run,
                &masks(vendor, &name_of, ":3306", ":3999", &certs_dir()),
            )
        } else {
            // A case that reaches no server dials this host's port 3306: skipped when something listens there.
            if case.server == "none" && std::net::TcpStream::connect(("127.0.0.1", 3306)).is_ok() {
                eprintln!("mysql-failures case {name} on {vendor}: skipped, port 3306 is in use");
                skipped.push(name.clone());
                continue;
            }
            let unused = free_port();
            let port = server.map_or(3306, |s| s.port);
            let cn_only = case.server == "cn-only";
            let at = Where {
                host: "127.0.0.1".to_owned(),
                dbhost: if cn_only {
                    "localhost".to_owned()
                } else {
                    "127.0.0.1".to_owned()
                },
                badhost: if cn_only {
                    "127.0.0.1".to_owned()
                } else {
                    "localhost".to_owned()
                },
                certs: certs_dir(),
                port,
                unused,
            };
            let mut args = vec![format!("--db={vendor}")];
            args.extend(options(case, vendor, &at));
            let run = run_rs(&args);
            outcome(
                &run,
                &masks(
                    vendor,
                    "unused",
                    &format!(":{port}"),
                    &format!(":{unused}"),
                    &certs_dir(),
                ),
            )
        };
        // The CI job (ci/mysql-schema.sh) counts these lines: they prove the cases ran, not just that the suite passed.
        eprintln!("mysql-failures case {name} on {vendor}: ran");
        outcomes.insert(name.clone(), run);
    }
    let actual = Value::Object(outcomes);
    if recording() {
        let path = golden_path(vendor);
        // A filtered recording updates the cases it ran and keeps the rest.
        let mut all: serde_json::Map<String, Value> = if only.is_some() {
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
        } else {
            serde_json::Map::new()
        };
        for (k, v) in actual.as_object().unwrap() {
            all.insert(k.clone(), v.clone());
        }
        let text = serde_json::to_string_pretty(&Value::Object(all)).unwrap() + "\n";
        std::fs::write(path, text).unwrap();
        return;
    }
    let golden: Value =
        serde_json::from_str(&std::fs::read_to_string(golden_path(vendor)).unwrap()).unwrap();
    let mut wrong = Vec::new();
    for (name, _) in &cases {
        if skipped.contains(name) {
            continue;
        }
        if actual[name] != golden[name] {
            wrong.push(format!(
                "case {name} on {vendor}\n  actual: {}\n  golden: {}",
                actual[name], golden[name]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What differs per run or per side: every name the server answers to is the same `{{host}}`, and the fixtures'
/// directory is `/certs`, as the oracle sees it.
fn masks(
    _vendor: &str,
    container: &str,
    port: &str,
    unused: &str,
    certs: &str,
) -> Vec<(String, &'static str)> {
    vec![
        (certs.to_owned(), "/certs"),
        (container.to_owned(), "{{host}}"),
        (ORACLE_HOST.to_owned(), "{{host}}"),
        ("127.0.0.1".to_owned(), "{{host}}"),
        ("localhost".to_owned(), "{{host}}"),
        (port.to_owned(), ":{{port}}"),
        (unused.to_owned(), ":{{unused}}"),
    ]
}

#[test]
fn mariadb_failures_match_the_oracle() {
    if enabled() {
        failures("mariadb");
    }
}

#[test]
fn mysql_failures_match_the_oracle() {
    if enabled() {
        failures("mysql");
    }
}

/// MariaDB's `ed25519` plugin sends its 32-byte nonce in the authentication switch with no terminator, so
/// a nonce whose last byte is 0 (one login in 256) must still be signed whole. Many logins on one server make that
/// case all but certain to come up; each one must succeed.
#[test]
fn mariadb_ed25519_logins_sign_the_whole_nonce() {
    if !enabled() {
        return;
    }
    const LOGINS: usize = 2048;
    let server = Server::start("mariadb", "tls", None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let refused: Vec<String> = runtime.block_on(async {
        let opts: mysql_async::Opts = mysql_async::OptsBuilder::default()
            .ip_or_hostname("127.0.0.1")
            .tcp_port(server.port)
            .user(Some("ed"))
            .pass(Some("edpw"))
            .db_name(Some("test"))
            .prefer_socket(false)
            .ssl_opts(Some(
                mysql_async::SslOpts::default().with_danger_accept_invalid_certs(true),
            ))
            .into();
        let mut refused = Vec::new();
        for _ in 0..LOGINS {
            match mysql_async::Conn::new(opts.clone()).await {
                Ok(conn) => {
                    let _ = conn.disconnect().await;
                }
                Err(e) => refused.push(e.to_string()),
            }
        }
        refused
    });
    assert!(
        refused.is_empty(),
        "{} of {LOGINS} ed25519 logins refused: {:?}",
        refused.len(),
        refused
    );
}
