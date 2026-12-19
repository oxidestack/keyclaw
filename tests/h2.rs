//! The dev-file store's schema: what Liquibase leaves in a fresh `data/h2/keycloakdb.mv.db` of Keycloak
//! 26.5.3, and keyclaw's replay of it.
//!
//! `KEYCLOAK_RS_RECORD=1 cargo test --test h2` runs the oracle `start-dev` with H2's file trace,
//! copies `data/h2` out of the container once it stopped, and writes:
//!
//! - `src/storage/h2/golden/liquibase.java`: Liquibase's JDBC program as H2's `ConvertTraceFile` recovers it (h2-rs's
//!   port), from the first connection to the release of the changelog lock after the last `DATABASECHANGELOG` insert,
//!   reduced to the calls that change the database (metadata and result-set reads dropped). keyclaw replays it on
//!   an empty database (`storage::h2::initialize`), so the objects get the oracle's names and ids;
//! - `tests/h2/schema.golden.txt`: the oracle file's schema as INFORMATION_SCHEMA shows it.
//!
//! Without `KEYCLOAK_RS_RECORD`, `a_fresh_dev_file_database_has_the_oracles_schema` checks the replay against the
//! golden schema (no docker needed).

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "common/keyclaw_home.rs"]
mod keyclaw_home;
use std::time::{Duration, Instant};

use h2database::jdbc::JdbcConnection;

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
/// The deployment id of the recorded run, replaced in the golden program by this placeholder.
const DEPLOYMENT_ID: &str = "{{deployment-id}}";
/// The JDBC URL of the recorded run without the trace settings.
const RECORDED_URL: &str = "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0";

/// The schema queries of h2-rs `tests/oracle_open.rs` (`oracle_queries`), without the row reads.
const SCHEMA_QUERIES: &[&str] = &[
    "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'PUBLIC' ORDER BY 1",
    "SELECT TABLE_NAME, COLUMN_NAME, ORDINAL_POSITION, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, IS_NULLABLE, \
     COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'PUBLIC' ORDER BY 1, 3",
    "SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE, TABLE_NAME, INDEX_NAME FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS \
     WHERE TABLE_SCHEMA = 'PUBLIC' ORDER BY 1",
    "SELECT INDEX_NAME, TABLE_NAME, INDEX_TYPE_NAME, IS_GENERATED FROM INFORMATION_SCHEMA.INDEXES \
     WHERE TABLE_SCHEMA = 'PUBLIC' ORDER BY 1",
    "SELECT INDEX_NAME, COLUMN_NAME, ORDINAL_POSITION, ORDERING_SPECIFICATION, NULL_ORDERING, IS_UNIQUE \
     FROM INFORMATION_SCHEMA.INDEX_COLUMNS WHERE TABLE_SCHEMA = 'PUBLIC' ORDER BY 1, 3",
    "SELECT CONSTRAINT_NAME, UNIQUE_CONSTRAINT_NAME, UPDATE_RULE, DELETE_RULE \
     FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS ORDER BY 1",
    "SELECT USER_NAME, IS_ADMIN FROM INFORMATION_SCHEMA.USERS",
    "SELECT SETTING_NAME, SETTING_VALUE FROM INFORMATION_SCHEMA.SETTINGS \
     WHERE SETTING_NAME IN ('CREATE_BUILD', 'DB_CLOSE_DELAY', 'MODE') ORDER BY 1",
    "SELECT ID, AUTHOR, FILENAME, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, \
     LIQUIBASE FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED",
    "SELECT ID, LOCKED, LOCKGRANTED, LOCKEDBY FROM DATABASECHANGELOGLOCK ORDER BY ID",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn golden_schema_path() -> PathBuf {
    manifest_dir().join("tests/h2/schema.golden.txt")
}

fn program_path() -> PathBuf {
    manifest_dir().join("src/storage/h2/golden/liquibase.java")
}

/// The example JPA entity provider's changelog table (`JpaUtils.getCustomChangelogTableName("example-entity-provider")`)
/// as the old suite's JAR leaves it.
const EXAMPLE_CHANGELOG_QUERY: &str = "SELECT ID, AUTHOR, FILENAME, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, \
     CONTEXTS, LABELS, LIQUIBASE FROM DATABASECHANGELOG_EXAMPLE_EN ORDER BY ORDEREXECUTED";

/// The old Arquillian suite's provider JAR, whose `ExampleJpaEntityProvider` adds `META-INF/example-changelog.xml`.
const TESTSUITE_JAR: &str =
    "tests/fixtures/providers/integration-arquillian-testsuite-providers-26.5.3.jar";

/// One recording at a time: the JAR's recording cuts its program against the master one on disk.
static RECORDING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn golden_jar_schema_path() -> PathBuf {
    manifest_dir().join("tests/h2/schema-testsuite-providers.golden.txt")
}

fn example_program_path() -> PathBuf {
    manifest_dir().join("src/storage/h2/golden/example-changelog.java")
}

/// The answers of [`SCHEMA_QUERIES`] on the database at `url`, one line per row; with `example`, also the example
/// changelog's rows.
fn schema(url: &str, example: bool) -> String {
    let conn = JdbcConnection::connect(url, "", "").expect("open the database");
    let mut st = conn.create_statement();
    let mut out = String::new();
    let mut queries: Vec<&str> = SCHEMA_QUERIES.to_vec();
    if example {
        queries.push(EXAMPLE_CHANGELOG_QUERY);
    }
    for q in queries {
        out.push_str(&format!("-- {q}\n"));
        let rs = st
            .execute_query(q)
            .unwrap_or_else(|e| panic!("{q}: {}", e.message()));
        for r in 0..rs.row_count() {
            let row: Vec<String> = (0..rs.columns().len())
                .map(|c| rs.get_string(r, c).unwrap_or_else(|| "null".into()))
                .collect();
            out.push_str(&row.join(" | "));
            out.push('\n');
        }
    }
    out
}

#[test]
fn a_fresh_dev_file_database_has_the_oracles_schema() {
    if std::env::var_os("KEYCLOAK_RS_RECORD").is_some() {
        let _one = RECORDING.lock().unwrap_or_else(|e| e.into_inner());
        record();
    }
    check_replay(false, &golden_schema_path(), "h2-schema.txt");
}

/// with the old suite's JAR in `providers/`, `QuarkusJpaUpdaterProvider.update` runs the example JPA entity
/// provider's changelog after the master one, under the same lock, into `DATABASECHANGELOG_EXAMPLE_EN`
/// (`QuarkusJpaUpdaterProvider.java:91-130`).
#[test]
fn a_fresh_dev_file_database_with_the_old_suite_jar_has_the_oracles_schema() {
    if std::env::var_os("KEYCLOAK_RS_RECORD").is_some() {
        let _one = RECORDING.lock().unwrap_or_else(|e| e.into_inner());
        record_jar();
    }
    check_replay(
        true,
        &golden_jar_schema_path(),
        "h2-schema-testsuite-providers.txt",
    );
}

/// Replays Liquibase's program (with the example changelog when `example`) on an empty file database and compares
/// its schema with `golden`.
fn check_replay(example: bool, golden: &Path, dump: &str) {
    let dir = std::env::temp_dir().join(format!(
        "keycloak-rs-h2-schema-{}-{example}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!(
        "jdbc:h2:file:{}/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0",
        dir.display()
    );
    let replayed = if example {
        keyclaw::storage::h2::initialize_with_example(&url)
    } else {
        keyclaw::storage::h2::initialize(&url)
    };
    replayed.expect("replay Liquibase's program");
    let actual = schema(&url, example);
    let _ = std::fs::remove_dir_all(&dir);
    let golden =
        std::fs::read_to_string(golden).unwrap_or_else(|e| panic!("{}: {e}", golden.display()));
    if actual != golden {
        if let Some(d) = std::env::var_os("KEYCLOAK_RS_DUMP") {
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(Path::new(&d).join(dump), &actual).unwrap();
        }
        let diff: Vec<String> = golden
            .lines()
            .zip(actual.lines())
            .filter(|(g, a)| g != a)
            .take(10)
            .map(|(g, a)| format!("- {g}\n+ {a}"))
            .collect();
        panic!(
            "the replayed schema differs from the oracle's ({} vs {} lines):\n{}",
            golden.lines().count(),
            actual.lines().count(),
            diff.join("\n")
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Recording

fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker").args(args).output().expect("docker")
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

fn record() {
    let (program, schema) = record_run(None, false);
    std::fs::create_dir_all(program_path().parent().unwrap()).unwrap();
    std::fs::write(program_path(), program).unwrap();
    std::fs::create_dir_all(golden_schema_path().parent().unwrap()).unwrap();
    std::fs::write(golden_schema_path(), schema).unwrap();
}

/// The oracle's start-dev with the old suite's JAR: the part of Liquibase's program its example changelog adds, cut
/// out of the whole against the master program (`src/storage/h2/golden/liquibase.java`): the master program is its
/// beginning and its end (the lock release), the example changelog sits in between.
fn record_jar() {
    let jar = manifest_dir().join(TESTSUITE_JAR);
    let (program, schema) = record_run(Some(&jar), true);
    let master =
        std::fs::read_to_string(program_path()).expect("the master program (record it first)");
    let segment = example_segment(&master, &program);
    std::fs::write(example_program_path(), segment).unwrap();
    std::fs::write(golden_jar_schema_path(), schema).unwrap();
}

/// The lines `whole` has in place of the master program's lock release ([`keyclaw::storage::h2::release_anchor`]): the
/// master program is `whole`'s beginning up to that point and its end from there; the example changelog's deployment
/// id replaced by a placeholder.
fn example_segment(master: &str, whole: &str) -> String {
    let m: Vec<&str> = master.lines().skip(1).collect();
    let w: Vec<&str> = whole.lines().skip(1).collect();
    let anchor = keyclaw::storage::h2::release_anchor(&m);
    let tail = m.len() - anchor;
    let first_difference = m.iter().zip(&w).position(|(a, b)| a != b);
    assert!(
        w.len() > m.len() && w[..anchor] == m[..anchor] && w[w.len() - tail..] == m[anchor..],
        "the JAR's program is the master program with lines before its lock release (line {}); master {} lines, \
         whole {}; first difference at {first_difference:?}",
        anchor + 2,
        m.len(),
        w.len(),
    );
    let segment = &w[anchor..w.len() - tail];
    let deployment = regex::Regex::new(r"'(\d{10})'\)\x22\);$").unwrap();
    let mut ids = std::collections::BTreeSet::new();
    let mut out = vec![
        "// The example JPA entity provider's part of Liquibase's JDBC program, recorded from Keycloak 26.5.3 with the old \
         suite's JAR (tests/h2.rs): it runs after the master changelog's last changeset, before the lock release."
            .to_owned(),
    ];
    for l in segment {
        let mut l = (*l).to_owned();
        if l.contains("INSERT INTO PUBLIC.DATABASECHANGELOG_EXAMPLE_EN (")
            && let Some(id) = deployment.captures(&l).map(|c| c[1].to_owned())
        {
            l = l.replace(
                &format!("'{id}')\");"),
                &format!("'{EXAMPLE_DEPLOYMENT_ID}')\");"),
            );
            ids.insert(id);
        }
        out.push(l);
    }
    assert_eq!(
        ids.len(),
        1,
        "one deployment id in the example changelog: {ids:?}"
    );
    out.join("\n") + "\n"
}

/// The deployment id of the example changelog's rows in its program.
const EXAMPLE_DEPLOYMENT_ID: &str = "{{example-deployment-id}}";

/// Runs the oracle's start-dev with H2's file trace (and `jar` in `providers/`): Liquibase's program and the schema.
fn record_run(jar: Option<&Path>, example: bool) -> (String, String) {
    let image = std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.into());
    let name = format!(
        "keycloak-rs-h2-record-{}{}",
        if jar.is_some() { "jar-" } else { "" },
        std::process::id()
    );
    let _ = docker(&["rm", "-f", &name]);
    let mount = jar.map(|j| {
        format!(
            "{}:/opt/keycloak/providers/{}:ro",
            j.display(),
            j.file_name().unwrap().to_string_lossy()
        )
    });
    let mut args = vec!["run", "-d", "--name", name.as_str()];
    if let Some(m) = &mount {
        args.extend(["-v", m.as_str()]);
    }
    args.extend([
        image.as_str(),
        "start-dev",
        // Only the trace level: H2 stores `SET TRACE_MAX_FILE_SIZE` in the database, which h2-rs does not open.
        "--db-url-properties=;TRACE_LEVEL_FILE=3",
    ]);
    docker_ok(&args);
    let timeout = std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(240);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let started = loop {
        let logs = docker(&["logs", &name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let _ = docker(&["stop", "-t", "30", &name]);
    let out = std::env::temp_dir().join(&name);
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let copied = docker(&[
        "cp",
        &format!("{name}:/opt/keycloak/data/h2"),
        out.to_str().unwrap(),
    ]);
    let _ = docker(&["rm", "-f", &name]);
    assert!(started, "the oracle did not start");
    assert!(
        copied.status.success(),
        "docker cp: {}",
        String::from_utf8_lossy(&copied.stderr)
    );
    let h2 = out.join("h2");
    // H2 renames a trace file grown past 16 MB to `.trace.db.old` and starts a new one; a start-dev trace is about
    // that size, so it may have rolled over once (the program check below catches a lost beginning).
    let mut trace = std::fs::read(h2.join("keycloakdb.trace.db.old")).unwrap_or_default();
    trace.extend(std::fs::read(h2.join("keycloakdb.trace.db")).expect("the oracle's trace file"));
    let converted = h2database::tools::convert_trace_file::convert(&trace, "Liquibase")
        .expect("ConvertTraceFile");
    let program = liquibase_program(&converted.java);
    let url = format!(
        "jdbc:h2:file:{}/keycloakdb;NON_KEYWORDS=VALUE",
        h2.display()
    );
    let schema = schema(&url, example);
    let _ = std::fs::remove_dir_all(&out);
    (program, schema)
}

/// Liquibase's part of the oracle's JDBC program, reduced to the calls that change the database: from the start to
/// the commit that follows the release of the changelog lock after the last `DATABASECHANGELOG` insert; result sets,
/// metadata, getters and queries dropped; the recorded deployment id and trace settings replaced.
fn liquibase_program(java: &str) -> String {
    let lines: Vec<&str> = java.lines().map(str::trim).collect();
    let last_insert = lines
        .iter()
        .rposition(|l| l.contains("INSERT INTO PUBLIC.DATABASECHANGELOG ("))
        .expect("Liquibase's changelog inserts");
    // Liquibase releases the lock connection (`setAutoCommit(true)`), then its own connection's commit.
    let released = (last_insert..lines.len())
        .find(|&i| lines[i].ends_with(".setAutoCommit(true);") && lines[i].starts_with("conn1."))
        .expect("the lock release");
    let end = (released..lines.len())
        .find(|&i| lines[i] == "conn0.commit();")
        .expect("the commit after the lock release");
    let deployment = regex::Regex::new(r"'(\d{10})'\)\x22\);$").unwrap();
    let assignment = regex::Regex::new(r"^(\w+) (\w+) = (\w+)\.(\w+)\(").unwrap();
    let call = regex::Regex::new(r"^(\w+)\.(\w+)\(").unwrap();
    let reader = regex::Regex::new(r"^(rs|dbMeta|rsMeta)\d").unwrap();
    let query = regex::Regex::new(r#"^\w+\.(execute|prepareStatement)\("\s*(?i:select)"#).unwrap();
    let mut dropped = std::collections::HashSet::new();
    let mut recorded_id = None;
    let mut out = vec![
        "// Liquibase's JDBC program on an empty dev-file database, recorded from Keycloak 26.5.3 (tests/h2.rs).".to_owned(),
    ];
    for l in &lines[..=end] {
        if let Some(m) = assignment.captures(l) {
            let (ty, var, receiver) = (&m[1], &m[2], &m[3]);
            if matches!(ty, "DatabaseMetaData" | "ResultSet" | "ResultSetMetaData")
                || dropped.contains(receiver)
                || reader.is_match(receiver)
                || (ty == "PreparedStatement" && query.is_match(&l[l.find('=').unwrap() + 2..]))
            {
                dropped.insert(var.to_owned());
                continue;
            }
            out.push(l.replace(
                r#""jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;TRACE_LEVEL_FILE=3;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0""#,
                &format!("\"{RECORDED_URL}\""),
            ));
            continue;
        }
        let Some(m) = call.captures(l) else {
            continue;
        };
        let (receiver, method) = (&m[1], &m[2]);
        if dropped.contains(receiver)
            || reader.is_match(receiver)
            || method.starts_with("get")
            || matches!(
                method,
                "isClosed" | "next" | "wasNull" | "clearWarnings" | "executeQuery"
            )
            || query.is_match(l)
        {
            continue;
        }
        let mut l = (*l).to_owned();
        if l.contains("INSERT INTO PUBLIC.DATABASECHANGELOG (")
            && let Some(id) = deployment.captures(&l).map(|c| c[1].to_owned())
        {
            assert!(
                recorded_id.as_ref().is_none_or(|r| *r == id),
                "one deployment id"
            );
            l = l.replace(&format!("'{id}')\");"), &format!("'{DEPLOYMENT_ID}')\");"));
            recorded_id = Some(id);
        }
        out.push(l);
    }
    assert!(recorded_id.is_some(), "the deployment id");
    assert!(
        out[2].starts_with("Connection conn0 = DriverManager.getConnection(")
            && out
                .iter()
                .any(|l| l.contains("CREATE TABLE PUBLIC.DATABASECHANGELOG (")),
        "the trace holds Liquibase's program from its first connection"
    );
    assert!(
        out.iter().any(|l| l.contains(RECORDED_URL)),
        "the connection URL as the recorder expects it"
    );
    out.join("\n") + "\n"
}

// ---------------------------------------------------------------------------------------------------------------
// The new-install bootstrap

/// `KeycloakApplication.bootstrap` runs a new install's `createMasterRealm`, startup import and
/// `createTemporaryAdmin` in one transaction (KeycloakApplication.java:139-152), so a process that dies inside it leaves
/// the dev-file database without a realm and the next start is a new install. `kc.sh import --dir` imports realm `a`,
/// then blocks reading realm `b`'s users file (a FIFO) and is killed there: neither master nor `a` may be in the file.
#[cfg(unix)]
#[test]
fn a_process_killed_inside_the_new_install_bootstrap_leaves_the_dev_file_store_empty() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let home = std::env::temp_dir().join(format!("keycloak-rs-h2-boot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let import = home.join("import");
    for dir in [
        home.join("bin"),
        home.join("conf"),
        home.join("data"),
        import.clone(),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
    std::fs::write(
        import.join("a-realm.json"),
        r#"{"realm":"a","enabled":true}"#,
    )
    .unwrap();
    std::fs::write(
        import.join("b-realm.json"),
        r#"{"realm":"b","enabled":true}"#,
    )
    .unwrap();
    let fifo = import.join("b-users-0.json");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success(), "mkfifo {}", fifo.display());

    let mut child = keyclaw_home::spawn_retrying(
        Command::new(home.join("bin/kc.sh"))
            .arg("import")
            .arg(format!("--dir={}", import.display()))
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )
    .expect("run keyclaw import");
    let stdout = child.stdout.take().unwrap();
    let (lines, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut log = Vec::new();
    let imported = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match seen.recv_timeout(left) {
            Ok(line) => {
                let done = line.contains("Realm 'a' imported");
                log.push(line);
                if done {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(imported, "realm a was not imported:\n{}", log.join("\n"));

    let url = format!(
        "jdbc:h2:file:{}/data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0",
        home.display()
    );
    let mut conn = JdbcConnection::connect(&url, "", "").expect("open the database");
    let mut counts = Vec::new();
    for table in ["REALM", "CLIENT", "USER_ENTITY", "KEYCLOAK_ROLE"] {
        let rs = conn
            .create_statement()
            .execute_query(&format!("SELECT COUNT(*) FROM {table}"))
            .unwrap_or_else(|e| panic!("{table}: {}", e.message()));
        counts.push((table, rs.get_string(0, 0).unwrap_or_default()));
    }
    let _ = conn.close();
    let _ = std::fs::remove_dir_all(&home);
    assert!(
        counts.iter().all(|(_, n)| n == "0"),
        "rows left by the killed bootstrap: {counts:?}"
    );
}
