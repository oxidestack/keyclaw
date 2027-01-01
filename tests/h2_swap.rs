//! The dev-file swap: a `data/h2` directory one implementation wrote serves the other unchanged.
//!
//! In each direction the first implementation runs `start-dev` with a bootstrap admin, creates a realm with a user and
//! logs that user in (password grant: a persistent user session, tokens signed with the realm's keys), and stops. The
//! second implementation then runs `start-dev` on the same `data/h2/keycloakdb.mv.db` (copied out of / into the
//! oracle's container) and must:
//!
//! - run no Liquibase and create no master realm (`Initializing database schema`, `KC-SERVICES0050` absent);
//! - log the admin in with the stored password (users, credentials);
//! - serve the realm with the first run's public key (keys);
//! - accept the first run's access token at `userinfo` and its refresh token at the token endpoint (sessions, keys).
//!
//! The migration flows (`tests/swap/migrations/*.json`, see `swap/migrations.rs`) run here on dev-file
//! databases too: the first implementation imports a scenario's old realm representations, the second serves its reads
//! on the copied `data/h2` identically.
//!
//! The admin flows (`tests/swap/admin/*.json`) run the same way, both implementations' `start-dev` given
//! the flow's `build_options` (`--features=...`) on every start.
//!
//! The oracle runs live, so the test is opt-in: `KEYCLOAK_RS_SWAP=1 cargo test --test h2_swap`.

#[path = "swap/migrations.rs"]
mod migrations;
#[path = "common/port_guard.rs"]
mod port_guard;
mod postgres_support;

use postgres_support::{docker, http, install_keyclaw, manifest_dir, spawn_retrying};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
/// One issuer for every run: the tokens of the first run name it, whatever ephemeral port each run listens on.
const HOSTNAME: &str = "--hostname=http://localhost:8080";

fn startup_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(600),
    )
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

/// What the first run left for the second to accept.
#[derive(Debug)]
struct Written {
    public_key: String,
    access_token: String,
    refresh_token: String,
}

fn json_field(body: &str, field: &str) -> Option<String> {
    let re = regex::Regex::new(&format!("\"{field}\":\"([^\"]*)\"")).unwrap();
    re.captures(body).map(|c| c[1].to_owned())
}

fn form() -> Vec<(String, String)> {
    vec![(
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    )]
}

fn bearer(token: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".into(), format!("Bearer {token}")),
        ("Content-Type".into(), "application/json".into()),
    ]
}

fn admin_token(port: u16) -> String {
    let (status, body) = http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &form(),
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "admin password grant: {body}");
    json_field(&body, "access_token").expect("access_token")
}

/// The first run's steps: a realm with a user, the user's login.
fn write_steps(port: u16) -> Written {
    let admin = admin_token(port);
    let (status, body) = http(
        port,
        "POST",
        "/admin/realms",
        &bearer(&admin),
        Some(
            // Lifespans outlast an oracle start on a loaded host (minutes).
            r#"{"realm":"swap","enabled":true,"accessTokenLifespan":3600,"ssoSessionIdleTimeout":36000,"ssoSessionMaxLifespan":36000,"users":[{"username":"alice","enabled":true,"email":"alice@example.org","firstName":"Alice","lastName":"Liddell","credentials":[{"type":"password","value":"alice","temporary":false}]}]}"#,
        ),
    );
    assert_eq!(status, 201, "create realm: {body}");
    let (status, body) = http(
        port,
        "POST",
        "/realms/swap/protocol/openid-connect/token",
        &form(),
        Some("grant_type=password&client_id=admin-cli&username=alice&password=alice&scope=openid"),
    );
    assert_eq!(status, 200, "alice's password grant: {body}");
    let access_token = json_field(&body, "access_token").expect("access_token");
    let refresh_token = json_field(&body, "refresh_token").expect("refresh_token");
    let (status, body) = http(port, "GET", "/realms/swap", &[], None);
    assert_eq!(status, 200, "realm info: {body}");
    Written {
        public_key: json_field(&body, "public_key").expect("public_key"),
        access_token,
        refresh_token,
    }
}

/// The second run's checks against what the first wrote.
fn read_steps(port: u16, written: &Written, who: &str) {
    admin_token(port);
    let (status, body) = http(port, "GET", "/realms/swap", &[], None);
    assert_eq!(status, 200, "{who}: realm info: {body}");
    assert_eq!(
        json_field(&body, "public_key").as_deref(),
        Some(written.public_key.as_str()),
        "{who}: the realm's public key"
    );
    let (status, body) = http(
        port,
        "GET",
        "/realms/swap/protocol/openid-connect/userinfo",
        &[(
            "Authorization".into(),
            format!("Bearer {}", written.access_token),
        )],
        None,
    );
    assert_eq!(
        status, 200,
        "{who}: userinfo with the first run's token: {body}"
    );
    assert!(
        body.contains("\"preferred_username\":\"alice\""),
        "{who}: userinfo: {body}"
    );
    let (status, body) = http(
        port,
        "POST",
        "/realms/swap/protocol/openid-connect/token",
        &form(),
        Some(&format!(
            "grant_type=refresh_token&client_id=admin-cli&refresh_token={}",
            written.refresh_token
        )),
    );
    assert_eq!(
        status, 200,
        "{who}: refresh with the first run's token: {body}"
    );
}

fn assert_no_bootstrap(log: &str, who: &str) {
    for line in log.lines() {
        assert!(
            !line.contains("Initializing database schema")
                && !line.contains("Updating database")
                && !line.contains("KC-SERVICES0050"),
            "{who} bootstrapped a database the other implementation wrote: {line}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The oracle

struct Oracle {
    name: String,
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.name]);
    }
}

impl Oracle {
    /// A `start-dev` container with `build` (build-time options) added, not started yet.
    fn create(admin: bool, build: &[String]) -> Oracle {
        let image =
            std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.into());
        // The tests run in parallel threads: a per-process counter keeps two containers created in the same
        // millisecond apart.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = format!(
            "keycloak-rs-h2-swap-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut args = vec!["create", "--name", &name, "-p", "127.0.0.1::8080"];
        if admin {
            args.extend([
                "-e",
                "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
                "-e",
                "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
            ]);
        }
        args.extend([image.as_str(), "start-dev", HOSTNAME]);
        args.extend(build.iter().map(String::as_str));
        docker_ok(&args);
        Oracle { name }
    }

    /// Starts the container and waits for its started line; returns the host port of its HTTP listener.
    fn start(&self) -> u16 {
        docker_ok(&["start", &self.name]);
        let deadline = Instant::now() + startup_timeout();
        loop {
            if self.logs().contains(" started in ") {
                break;
            }
            let running = docker(&["inspect", "-f", "{{.State.Running}}", &self.name]);
            assert_eq!(
                String::from_utf8_lossy(&running.stdout).trim(),
                "true",
                "the oracle stopped:\n{}",
                self.logs()
            );
            assert!(
                Instant::now() < deadline,
                "the oracle did not start in time"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        docker_ok(&["port", &self.name, "8080/tcp"])
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("the oracle's HTTP port")
    }

    fn logs(&self) -> String {
        let out = docker(&["logs", &self.name]);
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn stop(&self) {
        docker_ok(&["stop", "-t", "30", &self.name]);
    }

    /// `data/h2` out of the stopped container, into `dir/h2`.
    fn copy_out(&self, dir: &Path) {
        docker_ok(&[
            "cp",
            &format!("{}:/opt/keycloak/data/h2", self.name),
            dir.to_str().unwrap(),
        ]);
    }

    /// `dir/h2` into the container's `data`, writable by the image's user (docker cp keeps the mode bits).
    fn copy_in(&self, dir: &Path) {
        let h2 = dir.join("h2");
        set_mode(&h2, 0o777);
        for entry in std::fs::read_dir(&h2).unwrap() {
            set_mode(&entry.unwrap().path(), 0o666);
        }
        docker_ok(&[
            "cp",
            h2.to_str().unwrap(),
            &format!("{}:/opt/keycloak/data/", self.name),
        ]);
    }
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// keyclaw

/// A server home shaped like `/opt/keycloak`, kept across runs.
fn rs_home(tag: &str) -> PathBuf {
    let home =
        std::env::temp_dir().join(format!("keycloak-rs-h2-swap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    std::fs::copy(
        manifest_dir().join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf"),
        home.join("conf/keycloak.conf"),
    )
    .unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// Runs keyclaw `start-dev` in `home` until it started, calls `during` with its HTTP port, stops it with SIGTERM;
/// returns its stdout and stderr.
fn run_rs(home: &Path, admin: bool, build: &[String], during: &mut dyn FnMut(u16)) -> String {
    let ports_file = PathBuf::from(format!("{}.ports", home.display()));
    let _ = std::fs::remove_file(&ports_file);
    let mut cmd = Command::new(home.join("bin/kc.sh"));
    cmd.arg("start-dev")
        .arg(HOSTNAME)
        .args(build)
        .env_clear()
        .env("KEYCLOAK_RS_BIND_PORTS", port_guard::bind_ports())
        .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if admin {
        cmd.env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin");
    }
    let mut child: Child = spawn_retrying(&mut cmd).expect("spawn keyclaw");
    let out = Arc::new(Mutex::new(String::new()));
    let drain = |stream: Box<dyn std::io::Read + Send>, sink: Arc<Mutex<String>>| {
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let mut s = sink.lock().unwrap();
                s.push_str(&line);
                s.push('\n');
            }
        })
    };
    let t1 = drain(Box::new(child.stdout.take().unwrap()), out.clone());
    let t2 = drain(Box::new(child.stderr.take().unwrap()), out.clone());
    let deadline = Instant::now() + startup_timeout();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if out.lock().unwrap().contains(" started in ") {
            let text = std::fs::read_to_string(&ports_file).expect("bound ports");
            let port = text
                .split(',')
                .find_map(|p| p.strip_prefix("http="))
                .and_then(|p| p.trim().parse().ok())
                .expect("http port");
            // The data directory keeps what this start wrote, so a stranger on keyclaw's port fails with the culprit
            // named instead of a restart.
            if let Err(strangers) = port_guard::check(&mut child, &ports_file) {
                port_guard::fail("the dev-file swap", &strangers);
            }
            during(port);
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("keyclaw did not start in time");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.wait();
    let _ = t1.join();
    let _ = t2.join();
    let _ = std::fs::remove_file(&ports_file);
    let text = out.lock().unwrap().clone();
    assert!(
        text.contains(" started in "),
        "keyclaw did not start:\n{text}"
    );
    text
}

// ---------------------------------------------------------------------------------------------------------------

fn enabled() -> bool {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        eprintln!(
            "dev-file swap skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)"
        );
        return false;
    }
    true
}

#[test]
fn keyclaw_serves_the_data_h2_the_oracle_wrote() {
    if !enabled() {
        return;
    }
    let oracle = Oracle::create(true, &[]);
    let port = oracle.start();
    let written = write_steps(port);
    oracle.stop();
    let home = rs_home("from-oracle");
    oracle.copy_out(&home.join("data"));
    drop(oracle);
    let log = run_rs(&home, false, &[], &mut |port| {
        read_steps(port, &written, "keyclaw")
    });
    assert_no_bootstrap(&log, "keyclaw");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_oracle_serves_the_data_h2_keyclaw_wrote() {
    if !enabled() {
        return;
    }
    let home = rs_home("to-oracle");
    let mut written = None;
    run_rs(&home, true, &[], &mut |port| {
        written = Some(write_steps(port))
    });
    let written = written.unwrap();
    let oracle = Oracle::create(false, &[]);
    oracle.copy_in(&home.join("data"));
    let port = oracle.start();
    read_steps(port, &written, "the oracle");
    assert_no_bootstrap(&oracle.logs(), "the oracle");
    oracle.stop();
    // What the oracle wrote on top reopens in keyclaw.
    let _ = std::fs::remove_dir_all(home.join("data/h2"));
    oracle.copy_out(&home.join("data"));
    drop(oracle);
    let log = run_rs(&home, false, &[], &mut |port| {
        read_steps(port, &written, "keyclaw after the oracle")
    });
    assert_no_bootstrap(&log, "keyclaw after the oracle");
    let _ = std::fs::remove_dir_all(&home);
}

/// One flow of `tests/swap/<dir>`, `first` = the oracle when `oracle_first`: imports on the first, reads on the
/// second. The home is the flow's own (directory, flow, direction): the tests run in parallel threads.
fn migration_direction(dir: &str, flow: &migrations::Flow, oracle_first: bool) -> Vec<u16> {
    let home = rs_home(&format!(
        "{dir}-{}-{}",
        flow.name,
        if oracle_first {
            "from-oracle"
        } else {
            "to-oracle"
        }
    ));
    let mut written = Vec::new();
    let mut read = Vec::new();
    let direction;
    if oracle_first {
        direction = "the oracle wrote, keyclaw read, H2";
        let oracle = Oracle::create(true, &flow.options);
        let port = oracle.start();
        written = migrations::send(flow, port, true);
        oracle.stop();
        oracle.copy_out(&home.join("data"));
        drop(oracle);
        let log = run_rs(&home, false, &flow.options, &mut |port| {
            read = migrations::send(flow, port, false)
        });
        migrations::assert_no_bootstrap(&log, "keyclaw");
    } else {
        direction = "keyclaw wrote, the oracle read, H2";
        run_rs(&home, true, &flow.options, &mut |port| {
            written = migrations::send(flow, port, true)
        });
        let oracle = Oracle::create(false, &flow.options);
        oracle.copy_in(&home.join("data"));
        let port = oracle.start();
        read = migrations::send(flow, port, false);
        migrations::assert_no_bootstrap(&oracle.logs(), "the oracle");
        oracle.stop();
        drop(oracle);
    }
    let _ = std::fs::remove_dir_all(&home);
    migrations::check(flow, &written, &read, direction)
}

#[test]
fn realms_imported_from_old_representations_survive_a_dev_file_swap() {
    if !enabled() {
        return;
    }
    dev_file_flows("migrations");
}

#[test]
fn admin_flows_survive_a_dev_file_swap() {
    if !enabled() {
        return;
    }
    dev_file_flows("admin");
}

/// Every flow under `tests/swap/<dir>` on dev-file databases in both directions.
fn dev_file_flows(dir: &str) {
    for flow in migrations::flows_in(dir) {
        let oracle_first = migration_direction(dir, &flow, true);
        let rs_first = migration_direction(dir, &flow, false);
        assert_eq!(rs_first, oracle_first, "{}: write statuses", flow.name);
    }
}
