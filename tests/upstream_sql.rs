//! Ports of the upstream asserts that read Hibernate's SQL statement records ("Category list"):
//! keycloak-rs prints a statement record under the category `org.hibernate.SQL` (the dev-file store's through
//! `logging::sql_statement`, tokio-postgres's through the `log` bridge). Each test is named after the upstream assert it
//! ports.
//!
//! The PostgreSQL ports below are green: tokio-postgres logs each statement through the `log` crate and
//! `src/logging/log_bridge.rs` routes it to the handlers under the alias category.
//!
//! The dev-file ports (`start-dev`, `start --db=dev-file`) are green since `src/storage/h2` logs each statement it runs through
//! `logging::sql_statement`.
//!
//! `quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/LoggingDistTest.java`:
//!
//! ```java
//! 243  @Launch({"start-dev", "--log-level=error,org.keycloak:warn,org.hibernate:debug", "--log-level-org.keycloak=trace"})
//! 244  void categoryLogLevel(CLIResult cliResult) {
//! 246    assertThat(output, containsString("DEBUG [org.hibernate"));
//! 247    assertThat(output, not(containsString("TRACE [org.hibernate")));
//! 248    assertThat(output, containsString("TRACE [org.keycloak"));
//! 249    assertThat(output, not(containsString("INFO  [io.quarkus")));
//! ```
//!
//! `StartAutoBuildDistTest.java` (`:155` `testLogLevelNotPeristed`, `:169` `testLogLevelWildcardNotPeristed`):
//! `start --db=dev-file --log-level=org.hibernate.SQL:debug ...` prints `DEBUG [org.hibernate.SQL]` (`:157`), the next run
//! without the option does not (`:163`); `start-dev --log-level-org.hibernate.SQL=debug` the same (`:171`, `:177`).

#[path = "common/port_guard.rs"]
mod port_guard;
mod postgres_support;

use postgres_support::*;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A fresh home with `bin/kc.sh` as keycloak-rs's binary, as the process scenarios lay it out.
fn home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!(
        "keycloak-rs-upstream-sql-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&home);
    for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
    std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// `dist.run(args)` in `home`: stdout and stderr once the server is up and was stopped with SIGTERM.
fn run(home: &Path, args: &[&str]) -> String {
    let ports = home.with_extension("ports");
    let _ = std::fs::remove_file(&ports);
    let mut cmd = Command::new(home.join("bin/kc.sh"));
    cmd.args(args)
        .env_clear()
        .env("KC_RUN_IN_CONTAINER", "true")
        .env("KEYCLOAK_RS_BIND_PORTS", port_guard::bind_ports())
        .env("KEYCLOAK_RS_PORTS_FILE", &ports)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_retrying(&mut cmd).expect("spawn keyclaw");
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let reader = |stream: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut text = String::new();
            for line in std::io::BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
            {
                text.push_str(&line);
                text.push('\n');
            }
            text
        })
    };
    let out = reader(Box::new(out));
    let err = reader(Box::new(err));
    let deadline = Instant::now() + Duration::from_secs(120);
    while !ports.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "keyclaw exited before it started"
        );
        assert!(Instant::now() < deadline, "keyclaw did not start in time");
        std::thread::sleep(Duration::from_millis(50));
    }
    // The home (and its dev-file data) outlives a restart, so a stranger on keyclaw's port fails the test with the
    // culprit named rather than restarting.
    if let Err(strangers) = port_guard::check(&mut child, &ports) {
        port_guard::fail(&format!("`{}`", args.join(" ")), &strangers);
    }
    std::thread::sleep(Duration::from_millis(500));
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_file(&ports);
    format!("{}{}", out.join().unwrap(), err.join().unwrap())
}

/// `LoggingDistTest.categoryLogLevel`, `:246`-`:249`.
#[test]
fn category_log_level_244() {
    let home = home("244");
    let output = run(
        &home,
        &[
            "start-dev",
            "--log-level=error,org.keycloak:warn,org.hibernate:debug",
            "--log-level-org.keycloak=trace",
        ],
    );
    let _ = std::fs::remove_dir_all(&home);
    assert!(output.contains("DEBUG [org.hibernate"), "{output}"); // :246
    assert!(!output.contains("TRACE [org.hibernate"), "{output}"); // :247
    assert!(output.contains("TRACE [org.keycloak"), "{output}"); // :248
    assert!(!output.contains("INFO  [io.quarkus"), "{output}"); // :249
}

/// `StartAutoBuildDistTest.testLogLevelNotPeristed`, `:157` and the run after it, `:163`.
#[test]
fn log_level_not_persisted_157() {
    let home = home("157");
    let common = ["--http-enabled=true", "--hostname-strict=false"];
    let with = run(
        &home,
        &[
            &[
                "start",
                "--db=dev-file",
                "--log-level=org.hibernate.SQL:debug",
            ][..],
            &common,
        ]
        .concat(),
    );
    assert!(with.contains("DEBUG [org.hibernate.SQL]"), "{with}"); // :157
    let without = run(&home, &[&["start", "--db=dev-file"][..], &common].concat());
    let _ = std::fs::remove_dir_all(&home);
    assert!(!without.contains("DEBUG [org.hibernate.SQL]"), "{without}"); // :163
}

/// `StartAutoBuildDistTest.testLogLevelWildcardNotPeristed`, `:171` and the run after it, `:177`.
#[test]
fn log_level_wildcard_not_persisted_171() {
    let home = home("171");
    let with = run(&home, &["start-dev", "--log-level-org.hibernate.SQL=debug"]);
    assert!(with.contains("DEBUG [org.hibernate.SQL]"), "{with}"); // :171
    let without = run(&home, &["start-dev"]);
    let _ = std::fs::remove_dir_all(&home);
    assert!(!without.contains("DEBUG [org.hibernate.SQL]"), "{without}"); // :177
}

/// `StartAutoBuildDistTest.testLogLevelNotPeristed`, `:157` and `:163`, on the PostgreSQL store, whose statements are
/// tokio-postgres's `log` records: the option selects them under `org.hibernate.SQL`, and a run without it does not.
#[test]
fn log_level_not_persisted_157_on_postgres() {
    let pg = Pg::start("sql157");
    wait_ready(&pg);
    let start = |extra: &[&str]| {
        let mut args = rs_db_args(&pg, DB_NAME);
        args.extend(extra.iter().map(|s| s.to_string()));
        run_rs(&args)
    };
    let with = start(&["--log-level=org.hibernate.SQL:debug"]);
    assert!(with.started, "{with:?}");
    assert!(
        with.stdout.contains("DEBUG [org.hibernate.SQL]"),
        "{}",
        with.stdout
    ); // :157
    assert!(
        !with.stdout.contains("with parameters"),
        "a statement record carries no bound parameters"
    );
    let without = start(&[]);
    assert!(without.started, "{without:?}");
    assert!(
        !without.stdout.contains("DEBUG [org.hibernate.SQL]"),
        "{}",
        without.stdout
    ); // :163
}

/// Docker mode waits for its container (`docker exec`); the external server (`KEYCLOAK_RS_POSTGRES`, CI) was waited for
/// by `Pg::start`. The ports run in both modes, so none of them skips itself.
fn wait_ready(pg: &Pg) {
    if external_server().is_none() {
        pg.wait_ready();
    }
}

/// The text of a run, as the `CLIResult` the asserts read.
struct Output {
    stdout: String,
}

/// `LoggingDistTest.categoryLogLevel`, `:246`-`:247`, on the PostgreSQL store: the namespace `org.hibernate:debug` selects
/// the statement records at `DEBUG` and no record of it prints at `TRACE`.
#[test]
fn category_log_level_244_on_postgres() {
    let pg = Pg::start("sql244");
    wait_ready(&pg);
    // As the dev-file ports: the root level `error` hides the started line, so the run is waited for by its ports file.
    let mut args = vec!["start-dev".to_owned()];
    args.extend(rs_db_args(&pg, DB_NAME));
    args.extend(
        [
            "--log-level=error,org.keycloak:warn,org.hibernate:debug",
            "--log-level-org.keycloak=trace",
        ]
        .map(String::from),
    );
    let home = home("244pg");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run(&home, &args);
    let _ = std::fs::remove_dir_all(&home);
    let run = Output { stdout: output };
    assert!(
        run.stdout.contains("DEBUG [org.hibernate"),
        "{}",
        run.stdout
    ); // :246
    assert!(
        !run.stdout.contains("TRACE [org.hibernate"),
        "{}",
        run.stdout
    ); // :247
    assert!(run.stdout.contains("TRACE [org.keycloak"), "{}", run.stdout); // :248
    assert!(!run.stdout.contains("INFO  [io.quarkus"), "{}", run.stdout); // :249
}
