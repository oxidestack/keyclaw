//! PostgreSQL: the golden schema snapshot keyclaw embeds, and keyclaw's behaviour on empty, current, older and
//! newer databases, compared with what the real Keycloak 26.5.3 leaves behind.
//!
//! - `cargo test --test postgres` runs keyclaw against throwaway `postgres:18.1-alpine` containers (docker needed).
//! - `KEYCLOAK_RS_POSTGRES=<host:port> cargo test --test postgres` runs it against one PostgreSQL server that is
//!   already up (CI's job service; `psql` and `pg_dump` of PostgreSQL 18 on the PATH), one database per test. The two
//!   readiness tests, which stop and pause the server, skip themselves there; recording needs Docker mode.
//! - `KEYCLOAK_RS_RECORD=1 cargo test --test postgres record_golden_snapshot` re-records the snapshot from the oracle
//!   into `src/storage/postgres/golden/`.

mod postgres_support;

use postgres_support::*;
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

fn recording() -> bool {
    std::env::var_os("KEYCLOAK_RS_RECORD").is_some()
}

/// `pg_dump` prints a random `\restrict` key per run; the snapshot keeps a fixed one.
fn fixed_restrict_key(dump: &str) -> String {
    let re = regex::Regex::new(r"(?m)^\\(un)?restrict \S+$").unwrap();
    re.replace_all(dump, "\\${1}restrict GOLDEN").into_owned()
}

fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap() + "\n").unwrap();
}

#[test]
fn record_golden_snapshot() {
    if !recording() {
        return;
    }
    let pg = Pg::start("record");
    let run = run_oracle(&pg, DB_NAME, &[]);
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let dir = golden_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("schema.sql"),
        fixed_restrict_key(&pg.schema_dump(DB_NAME)),
    )
    .unwrap();
    let changelog = pg.changelog(DB_NAME);
    assert_eq!(changelog.as_array().map(Vec::len), Some(179));
    write_json(&dir.join("databasechangelog.json"), &changelog);
    write_json(
        &dir.join("databasechangeloglock.json"),
        &pg.changelog_lock(DB_NAME),
    );
    write_json(
        &dir.join("migration_model.json"),
        &pg.migration_model(DB_NAME),
    );
}

/// The master realm's tables in an order that satisfies their foreign keys; the seed keyclaw replays.
const MASTER_REALM_TABLES: &[&str] = &[
    "realm",
    "realm_attribute",
    "realm_events_listeners",
    "realm_required_credential",
    "client",
    "client_attributes",
    "redirect_uris",
    "web_origins",
    "client_scope",
    "client_scope_attributes",
    "client_scope_client",
    "protocol_mapper",
    "protocol_mapper_config",
    "keycloak_role",
    "composite_role",
    "client_scope_role_mapping",
    "scope_mapping",
    "default_client_scope",
    "authentication_flow",
    "authentication_execution",
    "authenticator_config",
    "authenticator_config_entry",
    "required_action_provider",
    "component",
    "component_config",
    "user_entity",
    "user_attribute",
    "credential",
    "user_role_mapping",
];

/// Rows a first start writes that are not the master realm's: Liquibase's and the model version, and the
/// cluster's (JGroups discovery and certificate, M7).
const NOT_MASTER_REALM: &[&str] = &[
    "databasechangelog",
    "databasechangeloglock",
    "migration_model",
    "jgroups_ping",
    "server_config",
];

/// The bootstrap admin the master realm golden is recorded with: the temporary admin user and the temporary admin
/// service account, as upstream's test framework starts every server (`AbstractKeycloakServerSupplier`).
const GOLDEN_ADMIN: [&str; 4] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
    "--bootstrap-admin-client-id=temp-admin",
    "--bootstrap-admin-client-secret=mysecret",
];

/// The recorded keys and password hash are the oracle's per-run secrets; the golden keeps a placeholder where keyclaw
/// generates its own.
fn without_key_material(table: &str, columns: &[String], rows: Value) -> Value {
    let col = |name: &str| columns.iter().position(|c| c == name);
    let mut rows = rows;
    for row in rows.as_array_mut().unwrap() {
        let row = row.as_array_mut().unwrap();
        match table {
            "component_config" => {
                let name = row[col("name").unwrap()]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if ["privateKey", "certificate", "secret"].contains(&name.as_str()) {
                    row[col("value").unwrap()] = Value::String("{{generated}}".into());
                }
            }
            "credential" => {
                row[col("secret_data").unwrap()] = Value::String("{{generated}}".into())
            }
            _ => {}
        }
    }
    rows
}

/// Records the master realm the oracle creates on its first start, each table's rows in physical order (what a
/// sequential scan returns, so keyclaw's replay leaves the same scan order), into `src/realm/golden/master.json`.
#[test]
fn record_master_realm_golden() {
    if !recording() {
        return;
    }
    let pg = Pg::start("record-master");
    let run = run_oracle(&pg, DB_NAME, &GOLDEN_ADMIN);
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    for table in pg.tables(DB_NAME) {
        let count: usize = pg
            .psql(DB_NAME, &format!("SELECT count(*) FROM {table}"))
            .trim()
            .parse()
            .unwrap();
        assert!(
            count == 0
                || MASTER_REALM_TABLES.contains(&table.as_str())
                || NOT_MASTER_REALM.contains(&table.as_str()),
            "the oracle wrote {count} rows to {table}, which the master realm golden does not know"
        );
    }
    let mut tables = Vec::new();
    for table in MASTER_REALM_TABLES {
        let columns: Vec<String> = pg
            .psql(
                DB_NAME,
                &format!(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() \
                     AND table_name = '{table}' ORDER BY ordinal_position"
                ),
            )
            .lines()
            .map(str::to_owned)
            .collect();
        let select = columns.join(", ");
        let rows: Value = serde_json::from_str(
            pg.psql(
                DB_NAME,
                &format!(
                    "SELECT coalesce(json_agg(json_build_array({select}) ORDER BY ctid), '[]') FROM {table}"
                ),
            )
            .trim(),
        )
        .unwrap();
        let rows = without_key_material(table, &columns, rows);
        tables.push(serde_json::json!({ "name": table, "columns": columns, "rows": rows }));
    }
    let dir = manifest_dir().join("src/realm/golden");
    std::fs::create_dir_all(&dir).unwrap();
    write_json(
        &dir.join("master.json"),
        &serde_json::json!({
            "recorded": "Keycloak 26.5.3 on postgres:18.1-alpine, first start with bootstrap admin admin/admin and service account temp-admin/mysecret (tests/postgres.rs record_master_realm_golden)",
            "tables": tables,
        }),
    );
}

fn golden_json(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(golden_dir().join(name)).unwrap()).unwrap()
}

fn normalised_dump(dump: &str) -> String {
    fixed_restrict_key(dump)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The changelog rows without what differs per run (`dateexecuted`, `deployment_id`), after checking those have
/// Liquibase's shape: one ten-digit deployment id per run, execution times in execution order.
fn run_independent(changelog: &Value) -> Vec<Value> {
    let rows = changelog.as_array().expect("rows");
    let deployment = rows[0]["deployment_id"].as_str().expect("deployment_id");
    assert!(
        deployment.len() == 10 && deployment.bytes().all(|b| b.is_ascii_digit()),
        "deployment_id {deployment:?}"
    );
    let mut previous = String::new();
    rows.iter()
        .map(|r| {
            assert_eq!(r["deployment_id"], deployment, "one deployment id per run");
            let at = r["dateexecuted"].as_str().expect("dateexecuted").to_owned();
            assert!(at >= previous, "dateexecuted in execution order");
            previous = at;
            let mut r = r.clone();
            let o = r.as_object_mut().unwrap();
            o.remove("dateexecuted");
            o.remove("deployment_id");
            r
        })
        .collect()
}

fn assert_fresh_migration_model(rows: &Value) -> String {
    let rows = rows.as_array().expect("rows");
    assert_eq!(rows.len(), 1, "one MIGRATION_MODEL row: {rows:?}");
    let id = rows[0]["id"].as_str().unwrap();
    assert!(
        regex::Regex::new("^[0-9a-z]{5}$").unwrap().is_match(id),
        "id {id:?}"
    );
    assert_eq!(rows[0]["version"], "26.5.3");
    let at = rows[0]["update_time"].as_i64().unwrap();
    assert!(
        (at - unix_now()).abs() < 300,
        "update_time {at} is now, in seconds"
    );
    id.to_owned()
}

/// Every table's rows, for asserting that a start changed nothing.
fn everything(pg: &Pg) -> std::collections::BTreeMap<String, Vec<Value>> {
    contents(pg, DB_NAME, &pg.tables(DB_NAME))
}

fn rs_start(pg: &Pg, extra: &[&str]) -> Run {
    let mut args = rs_db_args(pg, DB_NAME);
    args.extend(extra.iter().map(|s| s.to_string()));
    run_rs(&args)
}

const INITIALIZING: &str = "INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml";

#[test]
fn an_empty_database_gets_the_oracles_schema_and_bookkeeping() {
    let pg = Pg::start("empty");
    let run = rs_start(&pg, &[]);
    assert!(run.started, "keyclaw did not start: {run:?}");
    assert!(run.lines().iter().any(|l| l == INITIALIZING), "{run:?}");

    let golden = std::fs::read_to_string(golden_dir().join("schema.sql")).unwrap();
    let actual = normalised_dump(&pg.schema_dump(DB_NAME));
    assert!(
        actual == golden,
        "pg_dump --schema-only differs from the oracle's:\n{}",
        first_difference(&golden, &actual)
    );
    assert_eq!(
        run_independent(&pg.changelog(DB_NAME)),
        run_independent(&golden_json("databasechangelog.json"))
    );
    assert_eq!(
        pg.changelog_lock(DB_NAME),
        golden_json("databasechangeloglock.json")
    );
    assert_fresh_migration_model(&pg.migration_model(DB_NAME));
}

/// The old Arquillian suite's provider JAR, whose `ExampleJpaEntityProvider` adds `META-INF/example-changelog.xml`
const TESTSUITE_JAR: &str = "integration-arquillian-testsuite-providers-26.5.3.jar";

fn testsuite_jar() -> std::path::PathBuf {
    manifest_dir()
        .join("tests/fixtures/providers")
        .join(TESTSUITE_JAR)
}

/// `pg_dump --schema-only` of an empty database the oracle initialised with the JAR in `providers/`.
fn jar_schema_golden() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/schema-testsuite-providers.golden.sql")
}

const INITIALIZING_EXAMPLE: &str = "INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/example-changelog.xml";

/// The rows of the example changelog's table, in execution order.
fn example_changelog(pg: &Pg) -> Value {
    serde_json::from_str(
        pg.psql(
            DB_NAME,
            "SELECT coalesce(json_agg(t ORDER BY orderexecuted), '[]') FROM databasechangelog_example_en t",
        )
        .trim(),
    )
    .expect("psql returned JSON")
}

/// A dump's DDL statements as `src/storage/postgres/snapshot.rs` splits them: comments, psql meta-commands and `SET`s
/// dropped.
fn dump_statements(dump: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in dump.lines() {
        let trimmed = line.trim_start();
        if current.is_empty()
            && (trimmed.is_empty()
                || trimmed.starts_with("--")
                || trimmed.starts_with('\\')
                || trimmed.starts_with("SET ")
                || trimmed.starts_with("SELECT pg_catalog.set_config"))
        {
            continue;
        }
        current.push_str(line);
        current.push('\n');
        if line.trim_end().ends_with(';') {
            out.push(current.trim().to_owned());
            current.clear();
        }
    }
    out
}

/// Records, from the oracle `start` (built with the JAR, so not `--optimized`) on an empty database with the old
/// suite's JAR in `providers/`: the whole schema dump (`tests/postgres/schema-testsuite-providers.golden.sql`), the
/// statements it adds to the master snapshot (`src/storage/postgres/golden/example-schema.sql`, in dump order) and the
/// example changelog's rows (`databasechangelog_example_en.json`).
#[test]
fn record_golden_example_changelog() {
    if !recording() {
        return;
    }
    let pg = Pg::start("record-example");
    let image =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_BASE_IMAGE.to_owned());
    let oracle = Container::named(unique("oracle-jar"));
    let mount = format!(
        "{}:/opt/keycloak/providers/{TESTSUITE_JAR}:ro",
        testsuite_jar().display()
    );
    let host = format!("--db-url-host={}", pg.name);
    let database = format!("--db-url-database={DB_NAME}");
    let user = format!("--db-username={DB_USER}");
    let password = format!("--db-password={DB_PASSWORD}");
    let out = docker(&[
        "run",
        "-d",
        "--name",
        &oracle.name,
        "--network",
        &pg.network,
        "-v",
        &mount,
        &image,
        "start",
        "--db=postgres",
        "--http-enabled=true",
        "--hostname-strict=false",
        &host,
        &database,
        &user,
        &password,
    ]);
    assert!(
        out.status.success(),
        "docker run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let deadline = Instant::now() + startup_timeout();
    let logs = loop {
        let logs = String::from_utf8_lossy(&docker(&["logs", &oracle.name]).stdout).into_owned();
        if logs.contains(" started in ") {
            break logs;
        }
        assert!(
            Instant::now() < deadline,
            "the oracle did not start:\n{logs}"
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    let _ = docker(&["stop", "-t", "30", &oracle.name]);
    drop(oracle);
    assert!(
        logs.contains("Using changelog META-INF/example-changelog.xml"),
        "{logs}"
    );
    let dump = fixed_restrict_key(&pg.schema_dump(DB_NAME));
    std::fs::write(jar_schema_golden(), &dump).unwrap();
    let master =
        dump_statements(&std::fs::read_to_string(golden_dir().join("schema.sql")).unwrap());
    let whole = dump_statements(&dump);
    assert!(
        master.iter().all(|m| whole.contains(m)),
        "the JAR's dump holds every statement of the master snapshot"
    );
    let added: Vec<&String> = whole.iter().filter(|w| !master.contains(w)).collect();
    assert!(!added.is_empty(), "the JAR adds statements");
    let text = added.iter().map(|s| format!("{s}\n\n")).collect::<String>();
    std::fs::write(golden_dir().join("example-schema.sql"), text).unwrap();
    let rows = example_changelog(&pg);
    assert_eq!(rows.as_array().map(Vec::len), Some(1), "{rows}");
    write_json(
        &golden_dir().join("databasechangelog_example_en.json"),
        &rows,
    );
}

/// with the old suite's JAR, `QuarkusJpaUpdaterProvider.update` runs the example JPA entity provider's
/// changelog after the master one under the same lock, into `databasechangelog_example_en`
/// (`QuarkusJpaUpdaterProvider.java:91-130`).
#[test]
fn an_empty_database_with_the_old_suite_jar_gets_the_oracles_schema() {
    let pg = Pg::start("empty-jar");
    let jar = std::fs::read(testsuite_jar()).unwrap();
    let path = format!("providers/{TESTSUITE_JAR}");
    let run = run_rs_in_bytes(
        &rs_db_args(&pg, DB_NAME),
        &[],
        &[(&path, &jar)],
        &mut |_| {},
    );
    assert!(run.started, "keyclaw did not start: {run:?}");
    let lines = run.lines();
    let master = lines.iter().position(|l| l == INITIALIZING);
    let example = lines.iter().position(|l| l == INITIALIZING_EXAMPLE);
    assert!(
        matches!((master, example), (Some(m), Some(e)) if m < e),
        "both changelogs' lines, master first: {run:?}"
    );
    let golden = std::fs::read_to_string(jar_schema_golden()).unwrap();
    let actual = normalised_dump(&pg.schema_dump(DB_NAME));
    assert!(
        actual == golden,
        "pg_dump --schema-only differs from the oracle's:\n{}",
        first_difference(&golden, &actual)
    );
    assert_eq!(
        run_independent(&pg.changelog(DB_NAME)),
        run_independent(&golden_json("databasechangelog.json"))
    );
    assert_eq!(
        run_independent(&example_changelog(&pg)),
        run_independent(&golden_json("databasechangelog_example_en.json"))
    );
    // The JAR added to a database created without it: the example changelog alone, then nothing.
    let pg = Pg::start("added-jar");
    assert!(rs_start(&pg, &[]).started);
    let run = run_rs_in_bytes(
        &rs_db_args(&pg, DB_NAME),
        &[],
        &[(&path, &jar)],
        &mut |_| {},
    );
    assert!(run.started, "{run:?}");
    assert!(!run.lines().iter().any(|l| l == INITIALIZING), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l == INITIALIZING_EXAMPLE),
        "{run:?}"
    );
    assert_eq!(normalised_dump(&pg.schema_dump(DB_NAME)), golden);
    let before = everything(&pg);
    let run = run_rs_in_bytes(
        &rs_db_args(&pg, DB_NAME),
        &[],
        &[(&path, &jar)],
        &mut |_| {},
    );
    assert!(run.started, "{run:?}");
    assert!(
        !run.lines().iter().any(|l| l.contains("database schema")),
        "{run:?}"
    );
    assert_eq!(everything(&pg), before);
}

fn first_difference(expected: &str, actual: &str) -> String {
    for (i, (e, a)) in expected.lines().zip(actual.lines()).enumerate() {
        if e != a {
            return format!("line {}:\n- {e}\n+ {a}", i + 1);
        }
    }
    format!(
        "lengths differ: {} vs {} lines",
        expected.lines().count(),
        actual.lines().count()
    )
}

#[test]
fn a_current_database_is_left_untouched() {
    let pg = Pg::start("current");
    assert!(rs_start(&pg, &[]).started);
    let before = everything(&pg);
    let run = rs_start(&pg, &[]);
    assert!(run.started, "{run:?}");
    assert!(!run.lines().iter().any(|l| l.contains("database schema")));
    assert_eq!(everything(&pg), before);
}

#[test]
fn a_newer_database_gets_keycloaks_warning_and_is_not_written() {
    let pg = Pg::start("newer");
    assert!(rs_start(&pg, &[]).started);
    pg.psql(
        DB_NAME,
        "INSERT INTO migration_model VALUES ('zzzzz', '26.6.0', 2000000000)",
    );
    let before = everything(&pg);
    let run = rs_start(&pg, &[]);
    assert!(run.started, "{run:?}");
    assert!(
        run.lines().iter().any(|l| l == "WARN  [org.keycloak.storage.datastore.DefaultMigrationManager] (main) Possibly incorrect state of migration. You are trying to run server version '26.5.3' against database, which was already migrated to newer version '26.6.0'."),
        "{run:?}"
    );
    assert_eq!(everything(&pg), before);
}

/// What the oracle prints when it refuses a database a snapshot migrated (`DefaultMigrationManager.java:169-172`, the
/// oracle's own run).
const SNAPSHOT_REFUSAL: [&str; 3] = [
    "ERROR: Failed to start server in (production) mode",
    "ERROR: Incorrect state of migration. You are trying to run server version '26.5.3' against a database which was migrated to snapshot version '999.0.0'. Databases that have been migrated to a snapshot version can't be migrated to a released version of Keycloak or to a more recent snapshot version.",
    "For more details run the same command passing the '--verbose' option. Also you can use '--help' to see the details about the usage of the particular command.",
];

/// A database a snapshot migrated (a `999.0.0-SNAPSHOT` MIGRATION_MODEL row) is refused at startup with exit 1 and
/// left as it was. keyclaw runs always; with `KEYCLOAK_RS_RECORD=1` (Docker mode) the oracle runs the
/// same steps on its own database and is held to the same lines, so the expectation stays the oracle's.
#[test]
fn a_snapshot_database_is_refused() {
    let pg = Pg::start("snapshot");
    let start = |pg: &Pg| {
        if recording() {
            run_oracle(pg, DB_NAME, &[])
        } else {
            rs_start(pg, &[])
        }
    };
    let first = start(&pg);
    assert!(first.started, "{first:?}");
    pg.psql(
        DB_NAME,
        "INSERT INTO migration_model VALUES ('zzzzz', '999.0.0-SNAPSHOT', 2000000000)",
    );
    let before = everything(&pg);
    let run = start(&pg);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert_eq!(handler_lines(&run), SNAPSHOT_REFUSAL, "{run:?}");
    assert_eq!(everything(&pg), before);
}

#[test]
fn an_older_database_with_the_whole_changelog_gets_a_new_version_row() {
    // What a 26.5.0-26.5.2 database looks like: the same 179 changesets, an older MIGRATION_MODEL row.
    let pg = Pg::start("older");
    assert!(rs_start(&pg, &[]).started);
    pg.psql(
        DB_NAME,
        "UPDATE migration_model SET version = '26.5.2', update_time = update_time - 3600",
    );
    let run = rs_start(&pg, &[]);
    assert!(run.started, "{run:?}");
    let rows = pg.migration_model(DB_NAME);
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["version"], "26.5.2");
    assert_eq!(rows[1]["version"], "26.5.3");
    assert_ne!(rows[0]["id"], rows[1]["id"]);
}

fn handler_lines(run: &Run) -> Vec<String> {
    run.lines()
        .iter()
        .filter_map(|l| {
            l.strip_prefix(
                "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ",
            )
            .map(str::to_owned)
        })
        .collect()
}

/// A 26.5.2 database that lacks the two 26.6.0 change sets of the 26.5.3 changelog is updated, as Keycloak 26.5.3 updates
/// it by default (`tests/postgres_upgrade.rs` compares whole databases with the oracle's): the change sets
/// run, their rows come back, and the stored model moves to 26.5.3. The refusal that still holds, a model older than
/// 26.0.0, is `postgres_upgrade::a_model_older_than_26_0_0_is_still_refused`.
#[test]
fn a_database_missing_changesets_is_updated() {
    let pg = Pg::start("outdated");
    assert!(rs_start(&pg, &[]).started);
    let changesets = "SELECT count(*) FROM databasechangelog WHERE filename = 'META-INF/jpa-changelog-26.6.0.xml'";
    let full = pg.psql(DB_NAME, changesets).trim().to_owned();
    assert_eq!(full, "2");
    pg.psql(
        DB_NAME,
        "DELETE FROM databasechangelog WHERE filename = 'META-INF/jpa-changelog-26.6.0.xml'; \
         DELETE FROM migration_model; \
         INSERT INTO migration_model (id, version, update_time) VALUES ('aaaaaaaaaaaaaaaaaaaaa', '26.5.2', 0)",
    );
    assert_eq!(pg.psql(DB_NAME, changesets).trim(), "0");
    let run = rs_start(&pg, &[]);
    assert!(run.started, "keyclaw did not update the database: {run:?}");
    assert!(
        run.lines().iter().any(|l| l.ends_with(
            "(main) Updating database. Using changelog META-INF/jpa-changelog-master.xml"
        )),
        "{run:?}"
    );
    assert_eq!(pg.psql(DB_NAME, changesets).trim(), "2");
    assert_eq!(
        pg.psql(
            DB_NAME,
            "SELECT version FROM migration_model ORDER BY update_time DESC LIMIT 1"
        )
        .trim(),
        "26.5.3"
    );
    // A second start changes nothing.
    let before = everything(&pg);
    assert!(rs_start(&pg, &[]).started);
    assert_eq!(everything(&pg), before);
}

/// Startup failures: each case's options, with `{host}`, `{port}`, `{database}` and `{unused-port}` standing for where the server
/// reaches PostgreSQL (the container name and 5432 for the oracle, 127.0.0.1 and the mapped port for keyclaw).
const FAILURES: &[(&str, &[&str])] = &[
    (
        "wrong_password",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-username=keycloak",
            "--db-password=wrong",
        ],
    ),
    (
        "unknown_database",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-url-database=nosuch",
            "--db-username=keycloak",
            "--db-password=password",
        ],
    ),
    (
        "refused",
        &[
            "--db-url-host={host}",
            "--db-url-port={unused-port}",
            "--db-username=keycloak",
            "--db-password=password",
        ],
    ),
    (
        "unknown_host",
        &[
            "--db-url-host=nosuch-host.invalid",
            "--db-username=keycloak",
            "--db-password=password",
        ],
    ),
    (
        "no_password",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-username=keycloak",
        ],
    ),
    (
        "missing_schema",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-username=keycloak",
            "--db-password=password",
            "--db-url-database={database}",
            "--db-schema=nosuch",
        ],
    ),
    (
        "full_url_wrong_password",
        &["--db-url=jdbc:postgresql://{host}:{port}/{database}?user=keycloak&password=wrong"],
    ),
    // on a new database the boot holds four pool connections at once (`migrateModel`'s lock and session,
    // the cache container's JDBC_PING and `crt_jgroups`), so with
    // three the fourth waits Agroal's acquisition timeout and the boot fails. A database of its own, new.
    (
        "pool_too_small_for_the_boot",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-username=keycloak",
            "--db-password=password",
            "--db-url-database={new-database}",
            "--db-pool-max-size=3",
        ],
    ),
    // Last: Liquibase's validation creates its tables on the way.
    (
        "validate_strategy_on_an_empty_database",
        &[
            "--db-url-host={host}",
            "--db-url-port={port}",
            "--db-username=keycloak",
            "--db-password=password",
            "--db-url-database={database}",
            "--spi-connections-jpa--quarkus--initialize-empty=false",
            "--spi-connections-jpa--quarkus--migration-strategy=validate",
        ],
    ),
];

/// The database of [`FAILURES`]' cases that need one nothing has initialised.
const NEW_DATABASE: &str = "failures_new";

fn failure_golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/startup_failures.golden.json")
}

fn failure_outcome(run: &Run) -> Value {
    let refused = regex::Regex::new(r"Connection to \S+:\d+ refused").unwrap();
    serde_json::json!({
        "started": run.started,
        "exit": run.exit,
        "errors": handler_lines(run)
            .iter()
            .map(|l| refused.replace(l, "Connection to {{host}}:{{port}} refused").into_owned())
            .collect::<Vec<_>>(),
    })
}

#[test]
fn startup_failures_match_the_oracle() {
    let pg = Pg::start("failures");
    pg.create_database(NEW_DATABASE);
    let mut outcomes = serde_json::Map::new();
    for (name, args) in FAILURES {
        let run = if recording() {
            let args: Vec<String> = args
                .iter()
                .map(|a| {
                    a.replace("{host}", &pg.name)
                        .replace("{database}", DB_NAME)
                        .replace("{new-database}", NEW_DATABASE)
                        .replace("{unused-port}", "5999")
                        .replace("{port}", "5432")
                })
                .collect();
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_oracle_args(&pg, &refs)
        } else {
            let unused = free_port().to_string();
            let mut all = vec!["--db=postgres".to_owned()];
            all.extend(args.iter().map(|a| {
                a.replace("{host}", &pg.connect_host())
                    .replace("{database}", &pg.db(DB_NAME))
                    .replace("{new-database}", &pg.db(NEW_DATABASE))
                    .replace("{unused-port}", &unused)
                    .replace("{port}", &pg.port.to_string())
            }));
            run_rs(&all)
        };
        outcomes.insert(name.to_string(), failure_outcome(&run));
    }
    let actual = Value::Object(outcomes);
    if recording() {
        write_json(&failure_golden_path(), &actual);
        return;
    }
    let golden: Value =
        serde_json::from_str(&std::fs::read_to_string(failure_golden_path()).unwrap()).unwrap();
    for (name, _) in FAILURES {
        assert_eq!(actual[name], golden[name], "case {name}");
    }
}

/// `migration-strategy=manual` on an empty database: the options both servers get on top of the
/// connection options; the export file is `--spi-connections-jpa--quarkus--migration-export=<file>`.
const MANUAL: [&str; 2] = [
    "--spi-connections-jpa--quarkus--migration-strategy=manual",
    "--spi-connections-jpa--quarkus--initialize-empty=false",
];

/// Where the oracle writes the export: its home's `data/` (the image's working directory `/opt/keycloak` is not
/// writable, where the default `keycloak-database-update.sql` fails with `Permission denied`).
const ORACLE_EXPORT: &str = "/opt/keycloak/data/keycloak-database-update.sql";

fn manual_golden_path(ext: &str) -> std::path::PathBuf {
    manifest_dir().join(format!("tests/postgres/manual_export.golden.{ext}"))
}

/// The export with what Liquibase writes per run replaced by placeholders, after checking each has its shape:
/// `-- Ran at:` (Java's SHORT/SHORT en_US date and time), `-- Against:` (`against`, the user at the JDBC URL the
/// server connected with) and the one ten-digit deployment id of every `DATABASECHANGELOG` insert.
fn masked_export(script: &str, against: &str) -> String {
    let ran_at =
        regex::Regex::new(r"^\d{1,2}/\d{1,2}/\d{2}, \d{1,2}:\d{2}\x{202F}(AM|PM)$").unwrap();
    let deployment = regex::Regex::new(r"'(\d{10})'\);$").unwrap();
    let mut id: Option<String> = None;
    let mut out = String::new();
    for line in script.split_inclusive('\n') {
        let (text, end) = match line.strip_suffix('\n') {
            Some(text) => (text, "\n"),
            None => (line, ""),
        };
        if let Some(at) = text.strip_prefix("-- Ran at: ") {
            assert!(ran_at.is_match(at), "Ran at {at:?}");
            out.push_str("-- Ran at: {{ran-at}}");
        } else if let Some(url) = text.strip_prefix("-- Against: ") {
            assert_eq!(url, against, "Against");
            out.push_str("-- Against: {{against}}");
        } else if text.starts_with("INSERT INTO ")
            && text.contains("databasechangelog (")
            && let Some(c) = deployment.captures(text)
        {
            let found = c[1].to_owned();
            assert_eq!(
                id.get_or_insert_with(|| found.clone()),
                &found,
                "one deployment id per export"
            );
            out.push_str(&deployment.replace(text, "'{{deployment-id}}');"));
        } else {
            out.push_str(text);
        }
        out.push_str(end);
    }
    assert!(id.is_some(), "no DATABASECHANGELOG insert in the export");
    out
}

/// What a manual run leaves besides the script: exit, the handler's error lines (the export's path as `{{export}}`),
/// whether it logged Liquibase's `Initializing database schema`, the tables and the lock rows.
fn manual_outcome(pg: &Pg, run: &Run, export: &str) -> Value {
    serde_json::json!({
        "started": run.started,
        "exit": run.exit,
        "initializing": run.lines().iter().any(|l| l == INITIALIZING),
        "errors": handler_lines(run)
            .iter()
            .map(|l| l.replace(export, "{{export}}"))
            .collect::<Vec<_>>(),
        "tables": pg.tables(DB_NAME),
        "databasechangeloglock": pg.changelog_lock(DB_NAME),
    })
}

/// The oracle's manual run: `start --optimized` on `pg`'s network, waited for to exit, its export copied out before
/// the container is removed. Returns the run and the script.
fn oracle_manual_run(pg: &Pg) -> (Run, String) {
    let image = oracle_image();
    let oracle = Container::named(unique("oracle-manual"));
    let host = format!("--db-url-host={}", pg.name);
    let export = format!("--spi-connections-jpa--quarkus--migration-export={ORACLE_EXPORT}");
    let mut args: Vec<&str> = vec![
        "run",
        "--name",
        &oracle.name,
        "--network",
        &pg.network,
        &image,
        "start",
        "--optimized",
        "--http-enabled=true",
        "--hostname-strict=false",
        &host,
        "--db-url-database=keycloak",
        "--db-username=keycloak",
        "--db-password=password",
        &export,
    ];
    args.extend_from_slice(&MANUAL);
    let out = docker(&args);
    let copy = std::env::temp_dir().join(unique("oracle-export"));
    let source = format!("{}:{ORACLE_EXPORT}", oracle.name);
    let copied = docker(&["cp", &source, copy.to_str().unwrap()]);
    assert!(
        copied.status.success(),
        "docker cp: {}\n{}",
        String::from_utf8_lossy(&copied.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let script = std::fs::read_to_string(&copy).unwrap();
    let _ = std::fs::remove_file(&copy);
    let run = Run {
        started: String::from_utf8_lossy(&out.stdout).contains(" started in "),
        exit: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    (run, script)
}

/// Runs `script` through `psql` in pieces cut after a statement's closing `;` (one argument of the whole script would
/// pass Linux's 128 KiB limit for one `exec` argument).
fn apply_script(pg: &Pg, script: &str) {
    let mut chunk = String::new();
    for line in script.lines() {
        chunk.push_str(line);
        chunk.push('\n');
        if line.ends_with(';') && chunk.len() > 32 * 1024 {
            pg.psql(DB_NAME, &chunk);
            chunk.clear();
        }
    }
    if !chunk.trim().is_empty() {
        pg.psql(DB_NAME, &chunk);
    }
}

/// `migration-strategy=manual` with `initialize-empty=false` on an empty database: the server writes Liquibase's
/// creation script to `migration-export`, leaves only Liquibase's two tables, exits 1 with `Database not initialized,
/// please initialize database with <absolute path>`; the script applied, the server starts with `validate`.
#[test]
fn a_manual_strategy_on_an_empty_database_exports_the_oracles_script() {
    let pg = Pg::start("manual");
    if recording() {
        let (run, script) = oracle_manual_run(&pg);
        let against = format!("{DB_USER}@jdbc:postgresql://{}:5432/{DB_NAME}", pg.name);
        std::fs::write(manual_golden_path("sql"), masked_export(&script, &against)).unwrap();
        write_json(
            &manual_golden_path("json"),
            &manual_outcome(&pg, &run, ORACLE_EXPORT),
        );
        return;
    }
    let dir = std::env::temp_dir().join(unique("manual-export"));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("update.sql");
    let file_text = file.to_str().unwrap().to_owned();
    let export = format!("--spi-connections-jpa--quarkus--migration-export={file_text}");
    let mut extra: Vec<&str> = MANUAL.to_vec();
    extra.push(&export);
    let run = rs_start(&pg, &extra);
    let script = std::fs::read_to_string(&file);
    let _ = std::fs::remove_dir_all(&dir);
    let script = script.unwrap_or_else(|e| panic!("no export at {file_text}: {e}\n{run:?}"));

    let golden: Value =
        serde_json::from_str(&std::fs::read_to_string(manual_golden_path("json")).unwrap())
            .unwrap();
    assert_eq!(manual_outcome(&pg, &run, &file_text), golden, "{run:?}");
    let against = format!(
        "{DB_USER}@jdbc:postgresql://{}:{}/{}",
        pg.connect_host(),
        pg.port,
        pg.db(DB_NAME)
    );
    let expected = std::fs::read_to_string(manual_golden_path("sql")).unwrap();
    let actual = masked_export(&script, &against);
    assert!(
        actual == expected,
        "the export differs from the oracle's:\n{}",
        first_difference(&expected, &actual)
    );

    apply_script(&pg, &script);
    let run = rs_start(
        &pg,
        &["--spi-connections-jpa--quarkus--migration-strategy=validate"],
    );
    assert!(
        run.started,
        "keyclaw did not start on the applied script: {run:?}"
    );
}

const SCHEMA_OPTION: &str = "kc_schema";

fn schema_option_golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/schema_option.golden.sql")
}

/// `db-schema` names an existing schema: everything, Liquibase's tables included, lands there.
#[test]
fn the_schema_option_places_everything_in_that_schema() {
    let pg = Pg::start("schema");
    pg.psql(DB_NAME, &format!("CREATE SCHEMA {SCHEMA_OPTION}"));
    let option = format!("--db-schema={SCHEMA_OPTION}");
    let run = if recording() {
        run_oracle(&pg, DB_NAME, &[&option])
    } else {
        rs_start(&pg, &[&option])
    };
    assert!(run.started, "{run:?}");
    let dump = normalised_dump(&pg.schema_dump(DB_NAME));
    if recording() {
        std::fs::write(schema_option_golden_path(), dump).unwrap();
        return;
    }
    let golden = std::fs::read_to_string(schema_option_golden_path()).unwrap();
    assert!(dump == golden, "{}", first_difference(&golden, &dump));
    assert_eq!(
        pg.psql(
            DB_NAME,
            &format!("SELECT count(*) FROM {SCHEMA_OPTION}.databasechangelog")
        )
        .trim(),
        "179"
    );
}

/// The loggers of the JPA start (`QuarkusJpaConnectionProviderFactory`, `QuarkusJpaUpdaterProvider`) and of the
/// Liquibase DB lock (`LiquibaseDBLockProvider`, `CustomLockService`, ...), at DEBUG for the start records check.
const JPA_START_CATEGORIES: &[&str] = &[
    "org.keycloak.quarkus.runtime.storage.database",
    "org.keycloak.connections.jpa.updater.liquibase.lock",
];

fn jpa_start_golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/jpa_start_records.golden.json")
}

/// The records of [`JPA_START_CATEGORIES`] a run printed, as `LEVEL text` (level and text, not the
/// envelope); the JDBC URL's host and port, which differ between the oracle's network and the host, masked.
fn jpa_start_records(pg: &Pg, run: &Run) -> Vec<String> {
    let record =
        regex::Regex::new(r"^(TRACE|DEBUG|INFO|WARN|ERROR)\s+\[([^\]]+)\] \([^)]*\) (.*)$")
            .unwrap();
    let url = regex::Regex::new(r"jdbc:postgresql://[^/,}]+/").unwrap();
    run.lines()
        .iter()
        .filter_map(|l| {
            let c = record.captures(l)?;
            JPA_START_CATEGORIES
                .iter()
                .any(|p| c[2].starts_with(p))
                .then(|| {
                    let text = url.replace_all(&c[3], "jdbc:postgresql://{{host}}/");
                    // The external mode's database name carries a suffix.
                    let text = text.replace(&pg.db(DB_NAME), DB_NAME);
                    format!("{} {text}", &c[1])
                })
        })
        .collect()
}

/// `Database info`, the validation and update records, `Calling migrateModel` and the `DATABASE` lock's records of a
/// start on PostgreSQL: a new install, a restart on the current database, and a start on a database an older 26.5.x
/// migrated (the whole changelog, an older `MIGRATION_MODEL` row).
#[test]
fn jpa_start_records_match_the_oracle() {
    let pg = Pg::start("jpa-records");
    let level = format!(
        "--log-level=info,{}",
        JPA_START_CATEGORIES
            .iter()
            .map(|c| format!("{c}:debug"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let start = || {
        if recording() {
            run_oracle(&pg, DB_NAME, &[&level])
        } else {
            rs_start(&pg, &[&level])
        }
    };
    let mut outcomes = serde_json::Map::new();
    let mut record = |name: &str, run: Run| {
        assert!(run.started, "{name}: {run:?}");
        outcomes.insert(
            name.to_owned(),
            serde_json::json!(jpa_start_records(&pg, &run)),
        );
    };
    record("new_install", start());
    record("restart", start());
    pg.psql(
        DB_NAME,
        "UPDATE migration_model SET version = '26.5.2', update_time = update_time - 3600",
    );
    record("older_model", start());
    let actual = Value::Object(outcomes);
    if recording() {
        write_json(&jpa_start_golden_path(), &actual);
        return;
    }
    let golden: Value =
        serde_json::from_str(&std::fs::read_to_string(jpa_start_golden_path()).unwrap()).unwrap();
    for name in ["new_install", "restart", "older_model"] {
        assert_eq!(
            serde_json::to_string_pretty(&actual[name]).unwrap(),
            serde_json::to_string_pretty(&golden[name]).unwrap(),
            "case {name}"
        );
    }
}

fn slow_query_golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/slow_query_and_jpql.golden.json")
}

/// The threshold the slow-query case sets, and how long it holds `user_entity` locked: well above it, below the
/// 10000 ms default.
const SLOW_QUERY_THRESHOLD_MS: u64 = 300;
const SLOW_QUERY_HOLD: Duration = Duration::from_millis(1500);

/// The SQL of a session that locks `tables` in ACCESS EXCLUSIVE mode and keeps them until [`release_table_lock`]
/// cancels its sleep (its transaction then rolls back). The test times the hold from when it sees the lock, not from
/// when the session began: a fixed `pg_sleep` hold was eaten by a slow `docker exec psql` on a loaded host, and a
/// short one came and went between two polls ("the lock was not taken").
fn table_lock_sql(tables: &str) -> String {
    format!("BEGIN; LOCK TABLE {tables} IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(600); COMMIT;")
}

/// Waits until `relation` of `db` is locked in ACCESS EXCLUSIVE mode (by [`table_lock_sql`]'s session).
fn wait_until_locked(pg: &Pg, db: &str, relation: &str) {
    let held = format!(
        "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation \
         WHERE c.relname = '{relation}' AND l.mode = 'AccessExclusiveLock' AND l.granted"
    );
    // Bounds only the session's start (a `docker exec`); the hold no longer depends on it.
    let deadline = Instant::now() + Duration::from_secs(120);
    while pg.psql(db, &held).trim() == "0" {
        assert!(Instant::now() < deadline, "the lock was not taken");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Frees the lock of [`table_lock_sql`]'s session on `db`: cancels its `pg_sleep`, so its transaction rolls back.
fn release_table_lock(pg: &Pg, db: &str) {
    let cancelled = pg.psql(
        db,
        "SELECT count(*) FROM (SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid() \
         AND query LIKE '%IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(600)%') c",
    );
    assert_eq!(cancelled.trim(), "1", "one lock holder to release");
}

/// The lock holder's `psql` ended by [`release_table_lock`], not by itself: the hold lasted until the test let go.
fn assert_released(out: std::process::Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("canceling statement due to user request"),
        "the lock holder ended before its release: {out:?}"
    );
}

/// An admin search for `admin` while `user_entity` is locked for [`SLOW_QUERY_HOLD`], so the user query waits on
/// PostgreSQL: the answer's status and whether it waited for the lock.
fn users_search_behind_a_lock(pg: &Pg, port: u16) -> Value {
    let form = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let (status, body) = http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &form,
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "{body}");
    let token: Value = serde_json::from_str(&body).unwrap();
    let bearer = [(
        "Authorization".to_owned(),
        format!("Bearer {}", token["access_token"].as_str().unwrap()),
    )];
    std::thread::scope(|s| {
        let holder = s.spawn(|| pg.psql_raw(DB_NAME, &table_lock_sql("user_entity")));
        wait_until_locked(pg, DB_NAME, "user_entity");
        let search = s.spawn(|| {
            let started = Instant::now();
            let (status, body) = http(
                port,
                "GET",
                "/admin/realms/master/users?username=admin",
                &bearer,
                None,
            );
            (status, body, started.elapsed())
        });
        std::thread::sleep(SLOW_QUERY_HOLD);
        release_table_lock(pg, DB_NAME);
        let (status, body, took) = search.join().unwrap();
        assert_released(holder.join().unwrap());
        assert_eq!(status, 200, "{body}");
        serde_json::json!({
            "status": status,
            "waited above the threshold": took > Duration::from_millis(SLOW_QUERY_THRESHOLD_MS * 2),
        })
    })
}

/// What the two options would change in a run's log (level, category and text, not the envelope): the
/// records under `org.hibernate.SQL_SLOW` or reporting a slow query, and of the `org.hibernate.SQL` statement records
/// (on, so `db-debug-jpql`'s comments would show), whether there were any and how many begin with a `/* ... */`
/// comment.
fn slow_query_and_jpql_records(run: &Run) -> Value {
    let record =
        regex::Regex::new(r"^(TRACE|DEBUG|INFO|WARN|ERROR)\s+\[([^\]]+)\] \([^)]*\) (.*)$")
            .unwrap();
    let slow = regex::Regex::new(r"(?i)slow ?query").unwrap();
    let mut slow_records = Vec::new();
    let mut statements = 0;
    let mut commented = 0;
    for line in run.lines() {
        let Some(c) = record.captures(&line) else {
            if slow.is_match(&line) {
                slow_records.push(line.clone());
            }
            continue;
        };
        if &c[2] == "org.hibernate.SQL" {
            statements += 1;
            if c[3].trim_start().starts_with("/*") {
                commented += 1;
            }
        } else if c[2].starts_with("org.hibernate.SQL_SLOW") || slow.is_match(&c[3]) {
            slow_records.push(format!("{} [{}] {}", &c[1], &c[2], &c[3]));
        }
    }
    serde_json::json!({
        "slow query records": slow_records,
        "statements logged": statements > 0,
        "statements with a comment": commented,
    })
}

/// `db-log-slow-queries-threshold` and `db-debug-jpql`. On 26.5.3 both reach Hibernate only in a build
/// step (`KeycloakProcessor.java:604-612`, `:640-645`), and as run time options a build ignores them
/// (`Picocli.java:309-311`): a query that waits five times the threshold logs no `org.hibernate.SQL_SLOW` record, and
/// no statement carries a JPQL comment (probed: `start`, `start --optimized`,
/// `build` with the options, `start-dev`). keyclaw must log neither either.
#[test]
fn slow_query_threshold_and_jpql_comments_log_as_the_oracle() {
    let pg = Pg::start("slow-query");
    let options = [
        "--bootstrap-admin-username=admin",
        "--bootstrap-admin-password=admin",
        &format!("--db-log-slow-queries-threshold={SLOW_QUERY_THRESHOLD_MS}"),
        "--db-debug-jpql=true",
        "--log-level=info,org.hibernate.SQL:debug",
    ]
    .map(str::to_owned);
    let mut search = Value::Null;
    let mut during = |port| search = users_search_behind_a_lock(&pg, port);
    let run = if recording() {
        let mut args = vec![
            format!("--db-url-host={}", pg.name),
            format!("--db-url-database={DB_NAME}"),
            format!("--db-username={DB_USER}"),
            format!("--db-password={DB_PASSWORD}"),
        ];
        args.extend(options.iter().cloned());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_oracle_with(&pg, &args, &mut during)
    } else {
        let mut args = rs_db_args(&pg, DB_NAME);
        args.extend(options.iter().cloned());
        run_rs_with(&args, &mut during)
    };
    assert!(run.started, "{run:?}");
    let actual = serde_json::json!({
        "users search": search,
        "records": slow_query_and_jpql_records(&run),
    });
    if recording() {
        write_json(&slow_query_golden_path(), &actual);
        return;
    }
    let golden: Value =
        serde_json::from_str(&std::fs::read_to_string(slow_query_golden_path()).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&actual).unwrap(),
        serde_json::to_string_pretty(&golden).unwrap(),
        "{run:?}"
    );
}

/// The master realm golden as table contents: rows as objects, keyed by column.
fn master_realm_golden() -> std::collections::BTreeMap<String, Vec<Value>> {
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("src/realm/golden/master.json")).unwrap(),
    )
    .unwrap();
    golden["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let columns: Vec<&str> = t["columns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
                .collect();
            let rows = t["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    Value::Object(
                        columns
                            .iter()
                            .zip(r.as_array().unwrap())
                            .map(|(c, v)| (c.to_string(), v.clone()))
                            .collect(),
                    )
                })
                .collect();
            (t["name"].as_str().unwrap().to_owned(), rows)
        })
        .collect()
}

/// Checks what keyclaw generated has Keycloak's formats, then puts the golden's placeholders in its place.
fn masked_generated(
    mut tables: std::collections::BTreeMap<String, Vec<Value>>,
    password: Option<&str>,
) -> std::collections::BTreeMap<String, Vec<Value>> {
    use keyclaw::crypto;
    let now = unix_now() * 1000;
    let generated = Value::String("{{generated}}".into());
    for row in tables.get_mut("component_config").into_iter().flatten() {
        let value = row["value"].as_str().unwrap_or_default().to_owned();
        if value == "{{generated}}" {
            continue;
        }
        match row["name"].as_str().unwrap_or_default() {
            "privateKey" => {
                assert!(value.starts_with("MIIE"), "PKCS#1 private key: {value}");
                assert!(crypto::RsaKey::from_stored(&value).is_some());
                row["value"] = generated.clone();
            }
            "certificate" => {
                let der = crypto::b64_decode(&value).expect("base64 certificate");
                assert!(crypto::der::certificate_spki(&der).is_some(), "{value}");
                assert!(
                    value.starts_with("MIICmzCCAYMCBgG"),
                    "X.509 v1 layout: {value}"
                );
                row["value"] = generated.clone();
            }
            "secret" => {
                assert!(
                    [22, 171].contains(&value.len()) && crypto::b64url_decode(&value).is_some(),
                    "secret {value}"
                );
                row["value"] = generated.clone();
            }
            _ => {}
        }
    }
    for row in tables.get_mut("credential").into_iter().flatten() {
        if let Some(password) = password {
            let secret: Value = serde_json::from_str(row["secret_data"].as_str().unwrap()).unwrap();
            let hash = crypto::b64_decode(secret["value"].as_str().unwrap()).unwrap();
            let salt = crypto::b64_decode(secret["salt"].as_str().unwrap()).unwrap();
            assert!(
                crypto::argon2_verify(password, &hash, &salt),
                "argon2 hash of the password"
            );
        }
        row["secret_data"] = generated.clone();
    }
    for (table, column) in [
        ("user_entity", "created_timestamp"),
        ("credential", "created_date"),
    ] {
        for row in tables.get_mut(table).into_iter().flatten() {
            if let Some(at) = row[column].as_i64()
                && password.is_some()
            {
                assert!((at - now).abs() < 300_000, "{table}.{column} {at} is now");
            }
            row[column] = Value::String("{{time}}".into());
        }
    }
    tables
}

#[test]
fn a_first_start_creates_the_oracles_master_realm() {
    let pg = Pg::start("master");
    let run = rs_start(&pg, &GOLDEN_ADMIN);
    assert!(run.started, "{run:?}");
    let lines = run.lines();
    let services: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("[org.keycloak.services]"))
        .collect();
    assert_eq!(
        services,
        [
            "INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm",
            "INFO  [org.keycloak.services] (main) KC-SERVICES0077: Created temporary admin user with username admin",
            "INFO  [org.keycloak.services] (main) KC-SERVICES0078: Created temporary admin service account with client id temp-admin",
        ]
    );
    let tables: Vec<String> = MASTER_REALM_TABLES.iter().map(|t| t.to_string()).collect();
    let actual = masked_generated(contents(&pg, DB_NAME, &tables), Some("admin"));
    let expected = masked_generated(master_realm_golden(), None);
    let actual = canonical_ids(&actual, MASTER_REALM_TABLES);
    let expected = canonical_ids(&expected, MASTER_REALM_TABLES);
    let unnamed = serde_json::to_string(&expected)
        .unwrap()
        .matches("{{uuid}}")
        .count();
    assert_eq!(
        unnamed, 0,
        "ids the normalisation could not name structurally"
    );
    for table in MASTER_REALM_TABLES {
        assert_eq!(
            actual.get(*table),
            expected.get(*table),
            "{table} differs from the oracle's master realm"
        );
    }
    // Nothing else beyond the bookkeeping: the cluster tables stay empty until M7.
    for table in pg.tables(DB_NAME) {
        if !MASTER_REALM_TABLES.contains(&table.as_str())
            && !NOT_MASTER_REALM.contains(&table.as_str())
        {
            assert_eq!(
                pg.psql(DB_NAME, &format!("SELECT count(*) FROM {table}"))
                    .trim(),
                "0",
                "{table}"
            );
        }
    }

    // A second start finds the master realm and writes nothing, whatever the bootstrap options say.
    let before = everything(&pg);
    let again = rs_start(
        &pg,
        &[
            "--bootstrap-admin-username=other",
            "--bootstrap-admin-password=x",
        ],
    );
    assert!(again.started, "{again:?}");
    assert!(
        !again.lines().iter().any(|l| l.contains("KC-SERVICES")),
        "{again:?}"
    );
    assert_eq!(everything(&pg), before);
}

#[test]
fn without_a_bootstrap_password_no_admin_is_created() {
    let pg = Pg::start("noadmin");
    // Without a password the username option is refused (`BootstrapAdminPropertyMappers`), so none is given.
    let run = rs_start(&pg, &[]);
    assert!(run.started, "{run:?}");
    assert!(
        run.lines().iter().any(|l| l
            == "INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm")
    );
    assert!(
        !run.lines()
            .iter()
            .any(|l| l.contains("KC-SERVICES0077") || l.contains("KC-SERVICES0078"))
    );
    assert_eq!(
        pg.psql(DB_NAME, "SELECT count(*) FROM user_entity").trim(),
        "0"
    );
    assert_eq!(
        pg.psql(
            DB_NAME,
            "SELECT count(*) FROM client WHERE client_id = 'temp-admin'"
        )
        .trim(),
        "0"
    );
    assert_eq!(pg.psql(DB_NAME, "SELECT count(*) FROM realm").trim(), "1");
}

#[test]
fn the_rsa_key_size_spi_option_is_honoured() {
    let pg = Pg::start("keysize");
    let run = rs_start(&pg, &["--spi-keys--rsa-generated--key-size=4096"]);
    assert!(run.started, "{run:?}");
    let bits = |provider: &str| {
        let stored = pg.psql(
            DB_NAME,
            &format!(
                "SELECT cc.value FROM component_config cc JOIN component c ON c.id = cc.component_id \
                 WHERE c.provider_id = '{provider}' AND cc.name = 'privateKey'"
            ),
        );
        keyclaw::crypto::RsaKey::from_stored(stored.trim())
            .unwrap()
            .bits()
    };
    assert_eq!(bits("rsa-generated"), 4096);
    assert_eq!(bits("rsa-enc-generated"), 2048);
}

/// `kc.sh import --file` of `realm` on `pg` with the `KC_*` variables `env`, run to its exit from a throwaway home.
fn rs_import(pg: &Pg, realm: &str, env: &[(&str, &str)]) -> Run {
    let home = std::env::temp_dir().join(unique("import-home"));
    for dir in ["bin", "conf", "data"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    let file = home.join("data/realm.json");
    std::fs::write(&file, realm).unwrap();
    let out = output_retrying(
        std::process::Command::new(home.join("bin/kc.sh"))
            .arg("import")
            .arg(format!("--file={}", file.display()))
            .args(rs_db_args(pg, DB_NAME))
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .envs(env.iter().copied()),
    )
    .expect("run keyclaw import");
    let _ = std::fs::remove_dir_all(&home);
    Run {
        started: false,
        exit: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// on a new install `KeycloakApplication.bootstrap` imports master and creates the temporary admin in one
/// transaction, so `createTemporaryAdmin`'s abort leaves the database without a realm, a user or a client, whether it
/// aborts on the user or on the service account after creating the user; the next start is a new install. The dev-file
/// store's side is the process scenario `bootstrap_admin_abort_rollback`, recorded from 26.5.3.
#[test]
fn a_temporary_admin_abort_rolls_the_new_install_back() {
    let pg = Pg::start("abort");
    let master = r#"{"realm":"master","enabled":true,"users":[{"username":"admin","enabled":true}],"clients":[{"clientId":"temp-admin","enabled":true}]}"#;
    let empty = |pg: &Pg| {
        for table in ["realm", "user_entity", "client", "credential"] {
            assert_eq!(
                pg.psql(DB_NAME, &format!("SELECT count(*) FROM {table}"))
                    .trim(),
                "0",
                "{table}"
            );
        }
    };
    let aborted = |run: &Run, what: &str| {
        assert_eq!(run.exit, Some(1), "{run:?}");
        let message = format!(
            "ERROR: Aborting startup and the creation of the master realm, because the temporary admin {what} could not \
             be created."
        );
        assert!(
            handler_lines(run).contains(&message),
            "{:?}",
            handler_lines(run)
        );
    };
    let run = rs_import(
        &pg,
        master,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "pw"),
        ],
    );
    aborted(&run, "user account");
    empty(&pg);
    let run = rs_import(
        &pg,
        master,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "boss"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "pw"),
            ("KC_BOOTSTRAP_ADMIN_CLIENT_SECRET", "s3cret"),
        ],
    );
    assert!(
        run.lines().iter().any(|l| l.contains("KC-SERVICES0077")),
        "{run:?}"
    );
    aborted(&run, "service account");
    empty(&pg);
    let run = rs_start(&pg, &[]);
    assert!(run.started, "{run:?}");
    assert!(
        run.lines().iter().any(|l| l
            == "INFO  [org.keycloak.services] (main) KC-SERVICES0050: Initializing master realm"),
        "{run:?}"
    );
    assert_eq!(pg.psql(DB_NAME, "SELECT count(*) FROM realm").trim(), "1");
}

/// the PostgreSQL side of the process scenario `import_failure_new_install` (recorded from 26.5.3 on
/// dev-file). On a new install the master realm and the import share the bootstrap transaction
/// (KeycloakApplication.java:139-152, `ExportImportConfig.setSingleTransaction(true)`), so an import that fails
/// part-way leaves nothing behind: `kc.sh import --dir` of a realm whose users file names another realm, then
/// `start --import-realm` with master and such a realm (master is imported first, DirImportProvider), and the start
/// after both is a new install again that holds only master and its bootstrap admin.
#[test]
fn an_import_failure_on_a_new_install_rolls_the_new_install_back() {
    let pg = Pg::start("import-fail");
    let empty = |pg: &Pg, step: &str| {
        for table in [
            "realm",
            "user_entity",
            "client",
            "keycloak_role",
            "credential",
        ] {
            assert_eq!(
                pg.psql(DB_NAME, &format!("SELECT count(*) FROM {table}"))
                    .trim(),
                "0",
                "{step}: rows left in {table}"
            );
        }
    };
    let failed = |run: &Run, realm: &str, mode: &str| {
        assert_eq!(run.exit, Some(1), "{run:?}");
        let lines = handler_lines(run);
        for message in [
            format!("ERROR: Failed to start server in ({mode}) mode"),
            format!(
                "ERROR: Trying to import users into invalid realm. Realm name: {realm}, Expected realm name: elsewhere"
            ),
        ] {
            assert!(lines.contains(&message), "{message:?} not in {lines:?}");
        }
    };

    let home = std::env::temp_dir().join(unique("import-fail-home"));
    let given = home.join("data/given");
    for dir in [home.join("bin"), home.join("conf"), given.clone()] {
        std::fs::create_dir_all(dir).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    std::fs::write(
        given.join("app2-realm.json"),
        "{\"realm\":\"app2\",\"enabled\":true}\n",
    )
    .unwrap();
    std::fs::write(
        given.join("app2-users-0.json"),
        "{\"realm\":\"elsewhere\",\"users\":[{\"username\":\"u2\",\"enabled\":true}]}\n",
    )
    .unwrap();
    let out = output_retrying(
        std::process::Command::new(home.join("bin/kc.sh"))
            .arg("import")
            .arg(format!("--dir={}", given.display()))
            .args(rs_db_args(&pg, DB_NAME))
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true"),
    )
    .expect("run keyclaw import");
    let _ = std::fs::remove_dir_all(&home);
    let run = Run {
        started: false,
        exit: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    failed(&run, "app2", "nonserver");
    empty(&pg, "kc.sh import");

    let admin = [
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
    ];
    let mut args = rs_db_args(&pg, DB_NAME);
    args.push("--import-realm".into());
    let run = run_rs_in(
        &args,
        &admin,
        &[
            (
                "data/import/master-realm.json",
                "{\"realm\":\"master\",\"enabled\":true}\n",
            ),
            (
                "data/import/app-realm.json",
                "{\"realm\":\"app\",\"enabled\":true}\n",
            ),
            (
                "data/import/app-users-0.json",
                "{\"realm\":\"elsewhere\",\"users\":[{\"username\":\"u1\",\"enabled\":true}]}\n",
            ),
        ],
        &mut |_| {},
    );
    assert!(!run.started, "{run:?}");
    assert!(
        run.lines().iter().any(|l| l
            == "INFO  [org.keycloak.exportimport.util.ImportUtils] (main) Realm 'master' imported"),
        "{run:?}"
    );
    failed(&run, "app", "production");
    empty(&pg, "start --import-realm");

    let mut answers = Vec::new();
    let run = run_rs_in(&rs_db_args(&pg, DB_NAME), &admin, &[], &mut |port| {
        let form = [(
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )];
        let (status, body) = http(
            port,
            "POST",
            "/realms/master/protocol/openid-connect/token",
            &form,
            Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
        );
        assert_eq!(status, 200, "{body}");
        let token: Value = serde_json::from_str(&body).unwrap();
        let bearer = [(
            "Authorization".to_owned(),
            format!("Bearer {}", token["access_token"].as_str().unwrap()),
        )];
        for (path, headers) in [
            ("/admin/realms?briefRepresentation=true", &bearer[..]),
            ("/realms/app", &[][..]),
            ("/realms/app2", &[][..]),
            ("/admin/realms/master/users/count", &bearer[..]),
        ] {
            let (status, body) = http(port, "GET", path, headers, None);
            answers.push((path, status, body));
        }
    });
    assert!(run.started, "{run:?}");
    for code in [
        "KC-SERVICES0050: Initializing master realm",
        "KC-SERVICES0077: Created temporary admin user with username admin",
    ] {
        assert!(
            run.lines().iter().any(|l| l.ends_with(code)),
            "{code} missing: {run:?}"
        );
    }
    let realms: Value = serde_json::from_str(&answers[0].2).unwrap();
    let names: Vec<&str> = realms
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["realm"].as_str().unwrap())
        .collect();
    assert_eq!((answers[0].1, names), (200, vec!["master"]), "{answers:?}");
    assert_eq!(answers[1].1, 404, "{answers:?}");
    assert_eq!(answers[2].1, 404, "{answers:?}");
    assert_eq!(
        (answers[3].1, answers[3].2.as_str()),
        (200, "1"),
        "{answers:?}"
    );
    assert_eq!(pg.psql(DB_NAME, "SELECT name FROM realm").trim(), "master");
    assert_eq!(
        pg.psql(DB_NAME, "SELECT username FROM user_entity").trim(),
        "admin"
    );
}

/// `KeycloakApplication.bootstrap` runs a new install's `createMasterRealm`, startup import and
/// `createTemporaryAdmin` in one transaction (KeycloakApplication.java:139-152), so a process that dies inside it leaves
/// PostgreSQL without a realm and the next start is a new install. `kc.sh import --dir` imports realm `a`, then blocks
/// reading realm `b`'s users file (a FIFO) and is killed there: neither master nor `a` may be in the database. The
/// dev-file store's side is `tests/h2.rs`
/// `a_process_killed_inside_the_new_install_bootstrap_leaves_the_dev_file_store_empty`.
#[cfg(unix)]
#[test]
fn a_process_killed_inside_the_new_install_bootstrap_leaves_postgres_empty() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let pg = Pg::start("boot-kill");
    let home = std::env::temp_dir().join(unique("boot-kill-home"));
    let import = home.join("import");
    for dir in [
        home.join("bin"),
        home.join("conf"),
        home.join("data"),
        import.clone(),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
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

    let mut child = spawn_retrying(
        Command::new(home.join("bin/kc.sh"))
            .arg("import")
            .arg(format!("--dir={}", import.display()))
            .args(rs_db_args(&pg, DB_NAME))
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
    let _ = std::fs::remove_dir_all(&home);
    assert!(imported, "realm a was not imported:\n{}", log.join("\n"));

    let counts: Vec<(&str, String)> = ["realm", "client", "user_entity", "keycloak_role"]
        .into_iter()
        .map(|table| {
            let n = pg.psql(DB_NAME, &format!("SELECT count(*) FROM {table}"));
            (table, n.trim().to_owned())
        })
        .collect();
    assert!(
        counts.iter().all(|(_, n)| n == "0"),
        "rows left by the killed bootstrap: {counts:?}"
    );
}

/// One management answer as both targets are compared: the status line, the headers (the content length checked
/// against the body, then masked, since the oracle's body carries the cluster check), and the body with the checks of
/// later tickets dropped and each distinct `Failing since` value numbered in order of appearance.
struct HealthLog {
    sinces: Vec<String>,
}

/// Health checks dropped from the oracle's answers: `docs/divergences.md` "Readiness check of the cluster" (M7).
const LATER_HEALTH_CHECKS: &[&str] = &["Keycloak cluster health check"];

impl HealthLog {
    fn summary(&mut self, raw: &str) -> Value {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("").to_owned();
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(": ").unwrap_or((line, ""));
            if name.eq_ignore_ascii_case("content-length") {
                assert_eq!(value.parse::<usize>().ok(), Some(body.len()), "{raw}");
                headers.push(serde_json::json!([name, "{{length}}"]));
            } else {
                headers.push(serde_json::json!([name, value]));
            }
        }
        let mut body: Value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {raw}"))
        };
        if let Some(checks) = body["checks"].as_array_mut() {
            checks.retain(|c| !LATER_HEALTH_CHECKS.contains(&c["name"].as_str().unwrap_or("")));
            for check in checks.iter_mut() {
                let Some(since) = check["data"]["Failing since"].as_str().map(str::to_owned) else {
                    continue;
                };
                let format = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}$").unwrap();
                assert!(format.is_match(&since), "{raw}");
                // The image's zone is UTC: the value is a recent wall-clock time there.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                let then = utc_seconds(&since);
                assert!(
                    (now - then).abs() < 600,
                    "Failing since {since} is not now in UTC"
                );
                let n = match self.sinces.iter().position(|s| *s == since) {
                    Some(n) => n,
                    None => {
                        self.sinces.push(since);
                        self.sinces.len() - 1
                    }
                };
                check["data"]["Failing since"] = Value::String(format!("{{{{since#{n}}}}}"));
            }
        }
        serde_json::json!({ "status": status_line, "headers": headers, "body": body })
    }
}

/// Seconds since the epoch of `yyyy-MM-dd HH:mm:ss,SSS` read as UTC.
fn utc_seconds(text: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| text[r].parse::<i64>().unwrap();
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

/// One request on its own connection; the raw answer (empty when none came within `timeout`) and how long it took.
fn management_request(
    port: u16,
    method: &str,
    path: &str,
    timeout: Duration,
) -> (String, Duration) {
    use std::io::{Read, Write};
    let started = Instant::now();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(timeout)).unwrap();
    // No `Connection: close`: the answer ends at its length (a HEAD answer at its head).
    let head = format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().ok())?
                })
                .unwrap_or(0);
            if method == "HEAD" || body.len() >= length {
                break;
            }
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    (
        String::from_utf8_lossy(&raw).into_owned(),
        started.elapsed(),
    )
}

/// How long an answer took: at once, after Agroal's 5 s acquisition timeout, or held until the database came back.
fn latency(took: Duration) -> &'static str {
    match took.as_secs_f64() {
        t if t < 3.0 => "prompt",
        t if t < 12.0 => "acquisition timeout",
        _ => "slow",
    }
}

/// [`latency`] while the database is stopped: a check that has to open a new connection fails as fast as reaching
/// the host fails, which depends on how the harness addresses it (the oracle by the stopped container's name, whose
/// lookup Docker's resolver answers after seconds; keyclaw on a refused host port), not on the server. The
/// server's part is the bound: within Agroal's acquisition timeout.
fn latency_stopped(took: Duration) -> &'static str {
    if took.as_secs_f64() < 12.0 {
        "within the acquisition timeout"
    } else {
        "slow"
    }
}

/// Waits until the server's pool has no connection in use (`agroal_active_count` on `/metrics` is 0), the state each
/// database phase starts from. `KeycloakReadyHealthCheck.call()` (`KeycloakReadyHealthCheck.java:77`, `:89-91`)
/// answers UP without touching the database while a connection is in use and none is invalid, so a connection other
/// work holds when the database is paused or stopped (the oracle's scheduled tasks, e.g. a `REALM` scan seen holding
/// one just after an unpause) would put the probes of that phase in another state.
/// Bounded: a pool that never comes idle is a failure of its own, not a readiness answer.
fn wait_pool_idle(port: u16, before: &str) {
    let deadline = Instant::now() + Duration::from_secs(120);
    let active =
        regex::Regex::new(r#"(?m)^agroal_active_count\{datasource="default"\} (\S+)$"#).unwrap();
    loop {
        let (raw, _) = management_request(port, "GET", "/metrics", Duration::from_secs(60));
        let count = active
            .captures(&raw)
            .and_then(|c| c[1].parse::<f64>().ok())
            .unwrap_or_else(|| panic!("no agroal_active_count before {before}:\n{raw}"));
        if count == 0.0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{count} connections still in use before {before}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The phases against a started server whose management interface is on `port` and whose database is
/// `pg`: up; paused with a fresh pool; stopped; started again; paused after a connection was found invalid.
fn readiness_phases(port: u16, pg: &Pg) -> Vec<Value> {
    let mut log = HealthLog { sinces: Vec::new() };
    let mut steps = Vec::new();
    let short = Duration::from_secs(60);
    let mut record = |log: &mut HealthLog,
                      phase: &str,
                      method: &str,
                      path: &str,
                      raw: &str,
                      took: &str| {
        steps.push(serde_json::json!({
            "phase": phase, "request": format!("{method} {path}"), "latency": took, "answer": log.summary(raw),
        }));
    };
    let plain = |log: &mut HealthLog,
                 record: &mut dyn FnMut(&mut HealthLog, &str, &str, &str, &str, &str),
                 phase: &str,
                 method: &str,
                 path: &str| {
        let (raw, took) = management_request(port, method, path, short);
        let class = if phase == "stopped" {
            latency_stopped(took)
        } else {
            latency(took)
        };
        let label = format!("{class} ({:.2} s)", took.as_secs_f64());
        record(log, phase, method, path, &raw, &label);
    };
    // A probe that the paused database holds: sent from a thread, answered (or not) once the database is back.
    let held_probe = || {
        std::thread::spawn(move || {
            management_request(port, "GET", "/health/ready", Duration::from_secs(300))
        })
    };
    let phases_paused = |log: &mut HealthLog,
                         record: &mut dyn FnMut(&mut HealthLog, &str, &str, &str, &str, &str),
                         phase: &str| {
        wait_pool_idle(port, phase);
        docker(&["pause", &pg.name]);
        let first = held_probe();
        std::thread::sleep(Duration::from_secs(3));
        let held_before_unpause = !first.is_finished();
        let (raw, took) = management_request(port, "GET", "/health/ready", short);
        record(log, phase, "GET", "/health/ready", &raw, latency(took));
        let held_after_second = !first.is_finished();
        docker(&["unpause", &pg.name]);
        let (raw, _) = first.join().unwrap();
        let held = if held_before_unpause && held_after_second {
            "held until the database came back"
        } else {
            "answered while paused"
        };
        record(log, phase, "GET", "/health/ready (first probe)", &raw, held);
    };
    for path in [
        "/health/ready",
        "/health",
        "/health/live",
        "/health/started",
    ] {
        plain(&mut log, &mut record, "up", "GET", path);
    }
    plain(&mut log, &mut record, "up", "HEAD", "/health/ready");
    phases_paused(&mut log, &mut record, "paused, pool never invalid");
    wait_pool_idle(port, "stopped");
    docker(&["stop", &pg.name]);
    for path in [
        "/health/ready",
        "/health/ready",
        "/health",
        "/health/live",
        "/health/started",
    ] {
        plain(&mut log, &mut record, "stopped", "GET", path);
    }
    plain(&mut log, &mut record, "stopped", "HEAD", "/health/ready");
    docker(&["start", &pg.name]);
    pg.wait_ready();
    // The check runs on every probe and caches nothing: the first probe after the database accepts is UP.
    let back = Instant::now();
    let (raw, took) = loop {
        let (raw, took) = management_request(port, "GET", "/health/ready", short);
        if raw.starts_with("HTTP/1.1 200") || back.elapsed() > Duration::from_secs(60) {
            break (raw, took);
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let recovered = if back.elapsed() < Duration::from_secs(10) {
        "within 10 s"
    } else {
        "late"
    };
    record(
        &mut log,
        "started again",
        "GET",
        "/health/ready",
        &raw,
        recovered,
    );
    let _ = took;
    plain(&mut log, &mut record, "started again", "GET", "/health");
    phases_paused(&mut log, &mut record, "paused after an invalid connection");
    plain(&mut log, &mut record, "unpaused", "GET", "/health/ready");
    steps
}

/// `/health/ready` and `/health` follow the database as the oracle's `KeycloakReadyHealthCheck` does
/// (503 DOWN with `Failing since` while PostgreSQL is gone, UP on the first probe once it is back, the in-use shortcut
/// and the acquisition timeout while it is paused); `/health/live` and `/health/started` never look at it.
///
/// The oracle runs with the production default cache `ispn`: every readiness probe also runs
/// `KeycloakClusterReadyHealthCheck`, which queries `JGROUPS_PING` through the pool on a background executor
/// (`JdbcPingClusterHealthImpl.java:84-91`, `KEYCLOAK_JDBC_PING2.java:268`). While the database is paused that query
/// hangs holding a connection, which is what makes the oracle's second paused probe take the in-use shortcut. The same
/// query also races the probe's own database check for the first probe after a pause or a stop; see the comparison.
#[test]
fn readiness_follows_the_database_as_the_oracle() {
    readiness_case(false);
}

/// as [`readiness_follows_the_database_as_the_oracle`], with `--cache=local` (`start-dev`'s default) on
/// both targets. There is no transport, so no cluster check and no `JGROUPS_PING` query: while the database is paused
/// nothing holds a pool connection, Agroal's `activeCount` stays 0
/// and the second probe validates a connection too (`KeycloakReadyHealthCheck.java:77-78`), held like the first.
#[test]
fn readiness_with_cache_local_follows_the_database_as_the_oracle() {
    readiness_case(true);
}

/// One readiness probe before the phases on both targets, not recorded: on a loaded host the oracle's first probe
/// after its start took 8 s with `local` (a cold JVM's first run of the check) and 6.2 s with `ispn`
/// (load ~80), which is no readiness answer.
fn warm_up(port: u16) {
    let _ = management_request(port, "GET", "/health/ready", Duration::from_secs(60));
}

/// The two readiness tests: the oracle's phases recorded, then keyclaw's, compared step by step.
fn readiness_case(cache_local: bool) {
    if needs_docker(
        "the readiness comparison (it pauses and stops the server beside an oracle container)",
    ) {
        return;
    }
    let mut flags = vec!["--health-enabled=true", "--metrics-enabled=true"];
    if cache_local {
        flags.push("--cache=local");
    }
    let tag = if cache_local { "ready-local" } else { "ready" };

    let pg = Pg::start_pinned(&format!("{tag}-oracle"));
    let base =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_BASE_IMAGE.to_owned());
    let oracle = Container::named(unique(&format!("{tag}-oracle-kc")));
    let name = &oracle.name;
    let host = format!("--db-url-host={}", pg.name);
    let user = format!("--db-username={DB_USER}");
    let password = format!("--db-password={DB_PASSWORD}");
    // The oracle reaches PostgreSQL by the container's name, keyclaw by 127.0.0.1 (no lookup). While the container
    // is stopped Docker's resolver fails the name, and the JVM caches that failure for
    // `networkaddress.cache.negative.ttl=10` s (the image's `java.security`), so the oracle's first UP after the
    // restart came anywhere from at once to ~10 s late, depending on when its last failed lookup fell (probed). That cache is a JVM setting, not Keycloak's answer:
    // the oracle runs without it, so a lookup is retried on every connection attempt, as keyclaw's would be. The
    // security property outranks the `sun.net.inetaddr.negative.ttl` system property (still ~9 s late with that one,
    // `oracle-aligned-negttl0.txt`), so it is overridden by a properties file (`oracle-aligned-secfile.txt`).
    let mut cmd = vec![
        "create",
        "--name",
        name,
        "--network",
        &pg.network,
        "-e",
        "JAVA_OPTS_APPEND=-Djava.security.properties=/tmp/negative-dns-cache-off.security",
        "-p",
        "127.0.0.1::9000",
        &base,
        "start",
        "--db=postgres",
        &host,
        &user,
        &password,
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend_from_slice(&flags);
    assert!(docker(&cmd).status.success());
    let security = std::env::temp_dir().join(format!("{name}.security"));
    std::fs::write(&security, "networkaddress.cache.negative.ttl=0\n").unwrap();
    let copied = docker(&[
        "cp",
        security.to_str().unwrap(),
        &format!("{name}:/tmp/negative-dns-cache-off.security"),
    ]);
    let _ = std::fs::remove_file(&security);
    assert!(copied.status.success(), "{copied:?}");
    assert!(docker(&["start", name]).status.success());
    let deadline = Instant::now() + startup_timeout();
    loop {
        let logs = docker(&["logs", name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break;
        }
        assert!(Instant::now() < deadline, "the oracle did not start");
        std::thread::sleep(Duration::from_millis(500));
    }
    let mapping =
        String::from_utf8_lossy(&docker(&["port", &name, "9000/tcp"]).stdout).into_owned();
    let port: u16 = mapping
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("mapped management port");
    warm_up(port);
    let expected = readiness_phases(port, &pg);
    drop(oracle);
    drop(pg);

    let pg = Pg::start_pinned(&format!("{tag}-rs"));
    let mut args = rs_db_args(&pg, DB_NAME);
    args.extend(flags.iter().map(|f| f.to_string()));
    let mut actual = Vec::new();
    let run = run_rs_ports(&args, &[], &[], &mut |_, management| {
        warm_up(management);
        actual = readiness_phases(management, &pg);
    });
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let dump = if cache_local {
            "readiness-local"
        } else {
            "readiness"
        };
        let dir = Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        write_json(
            &dir.join(format!("{dump}.oracle.json")),
            &Value::Array(expected.clone()),
        );
        write_json(
            &dir.join(format!("{dump}.rs.json")),
            &Value::Array(actual.clone()),
        );
    }
    // The measured seconds in a latency label are for the dump only.
    let classes = |steps: &[Value]| -> Vec<Value> {
        let seconds = regex::Regex::new(r" \(\d+\.\d+ s\)$").unwrap();
        steps
            .iter()
            .map(|s| {
                let mut s = s.clone();
                let label = seconds
                    .replace(s["latency"].as_str().unwrap_or(""), "")
                    .into_owned();
                s["latency"] = Value::String(label);
                s
            })
            .collect()
    };
    let (mut expected, mut actual) = (classes(&expected), classes(&actual));
    // The first probe after a pause or a stop starts the oracle's cluster check (a `JGROUPS_PING` query on another
    // thread) and its database check together. When the query has a connection out of the pool before the database
    // check reads Agroal's `activeCount` (`KeycloakReadyHealthCheck.java:75-77`), that probe takes the in-use shortcut
    // and answers UP at once; it wins more often the more loaded the host (every recorded failure was this,
    // on the oracle's side). The probes after it are not affected: while paused the query is held and the usual case
    // takes the shortcut too, and once stopped the query's failure counts as invalid, which ends the shortcut. The
    // oracle's answer in the usual case is then known from its own run, and keyclaw is held to that answer.
    let at = |steps: &[Value], phase: &str, request: &str, nth: usize| {
        steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s["phase"] == phase && s["request"] == request)
            .nth(nth)
            .map(|(i, _)| i)
    };
    // Only `ispn` has the cluster check, so only `ispn` races (with `local` both sides are compared as
    // recorded).
    let paused = "paused, pool never invalid";
    // Paused with a fresh pool: the usual first probe is held until the database is back and then answers UP, the same
    // answer as the shortcut's.
    if !cache_local
        && let Some(e) = at(&expected, paused, "GET /health/ready (first probe)", 0)
        && expected[e]["latency"] == "answered while paused"
        && expected[e]["answer"]["status"] == "HTTP/1.1 200 OK"
    {
        expected[e]["latency"] = Value::String("held until the database came back".to_owned());
    }
    // Stopped: the usual first probe is DOWN, the same answer as the second (`Failing since` is kept between them).
    if !cache_local
        && let (Some(first), Some(next)) = (
            at(&expected, "stopped", "GET /health/ready", 0),
            at(&expected, "stopped", "GET /health/ready", 1),
        )
        && expected[first]["answer"]["status"] == "HTTP/1.1 200 OK"
        && expected[next]["answer"]["status"] == "HTTP/1.1 503 Service Unavailable"
    {
        expected[first] = expected[next].clone();
    }
    // Paused after a connection was found invalid (`invalidCount > 0` closes the in-use shortcut, so every probe
    // validates a pool connection, `KeycloakReadyHealthCheck.java:77-79`): the oracle's pool usually holds two idle
    // connections there, the first probe's validation takes one and its `JGROUPS_PING` query the other, so the first
    // probe is held until the database is back and then UP, as with a fresh pool (probed). When the query gets the last idle connection first, the
    // validation has to open one to the paused database and answers DOWN at Agroal's acquisition timeout
    // (observed). That usual answer is the fresh-pool phase's first probe
    // from the oracle's own run; keyclaw is held to it.
    let invalid = "paused after an invalid connection";
    if !cache_local
        && let (Some(e), Some(usual)) = (
            at(&expected, invalid, "GET /health/ready (first probe)", 0),
            at(&expected, paused, "GET /health/ready (first probe)", 0),
        )
        && expected[e]["latency"] == "answered while paused"
        && expected[e]["answer"]["status"] == "HTTP/1.1 503 Service Unavailable"
        && expected[usual]["latency"] == "held until the database came back"
        && expected[usual]["answer"]["status"] == "HTTP/1.1 200 OK"
    {
        let mut held = expected[usual].clone();
        held["phase"] = Value::String(invalid.to_owned());
        expected[e] = held;
    }
    // While the database is paused after a connection was found invalid, the oracle's second probe depends on its pool
    // at that moment, which its background work decides: with no idle connection it waits Agroal's acquisition
    // timeout and answers DOWN (the usual case, and keyclaw's, whose store is one connection: `docs/divergences.md`
    // row `db-pool-*`); with another idle connection it validates that one and hangs like the first probe. A pool of
    // one would make it deterministic, but the oracle does not start with `db-pool-max-size=1`. In the second case
    // keyclaw is held to the first case's answer instead.
    let second = |s: &Value| {
        s["phase"] == "paused after an invalid connection" && s["request"] == "GET /health/ready"
    };
    if let (Some(e), Some(a)) = (
        expected.iter().position(second),
        actual.iter().position(second),
    ) && expected[e]["answer"]["status"] == ""
    {
        assert_eq!(
            actual[a]["latency"], "acquisition timeout",
            "{:#}",
            actual[a]
        );
        assert_eq!(
            actual[a]["answer"]["status"], "HTTP/1.1 503 Service Unavailable",
            "{:#}",
            actual[a]
        );
        actual[a] = expected[e].clone();
    }
    for (i, (e, a)) in expected.iter().zip(&actual).enumerate() {
        assert_eq!(a, e, "step {i} differs\nexpected {e:#}\nactual {a:#}");
    }
    assert_eq!(actual.len(), expected.len());
}

/// the cases of [`pool_sizes_follow_the_db_pool_options_as_the_oracle`], each on a fresh database of its
/// own: the options on top of the connection options, and whether the case locks the tables while it loads the server.
type PoolCase = (&'static str, &'static [&'static str], bool);

const POOL_CASES: [PoolCase; 2] = [
    ("min-size 7", &["--db-pool-min-size=7"], false),
    ("initial-size 9", &["--db-pool-initial-size=9"], false),
];

/// The case of [`an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle`].
const EXHAUSTED_POOL_CASES: [PoolCase; 1] =
    [("max-size 4, exhausted", &["--db-pool-max-size=4"], true)];

fn pool_golden_path(metrics: bool) -> std::path::PathBuf {
    manifest_dir().join(if metrics {
        "tests/postgres/agroal_metrics.golden.json"
    } else {
        "tests/postgres/pool_sizes.golden.json"
    })
}

/// [`agroal_scrape`] again and again until `done` holds of it (a scrape within 15 s that never does is the result).
fn agroal_scrape_until(management: u16, done: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let scrape = agroal_scrape(management);
        if done(&scrape) || Instant::now() >= deadline {
            return scrape;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The `agroal_*` series of one scrape of the management port: the counts and gauges as they are, the timing
/// families and the acquisitions as whether they have moved.
fn agroal_scrape(management: u16) -> Value {
    let (raw, _) = management_request(management, "GET", "/metrics", Duration::from_secs(60));
    let series =
        regex::Regex::new(r#"(?m)^(agroal_\w+?)(?:_total)?\{datasource="default"\} (\S+)$"#)
            .unwrap();
    let mut out = serde_json::Map::new();
    for c in series.captures_iter(&raw) {
        let name = c[1].to_owned();
        let value: f64 = c[2].parse().unwrap_or(f64::NAN);
        // The acquisitions are Hibernate's (the oracle's boot makes 22), the milliseconds the run's own.
        let shown = if name.contains("_milliseconds") || name == "agroal_acquire_count" {
            Value::Bool(value > 0.0)
        } else {
            Value::from(value as i64)
        };
        out.insert(name, shown);
    }
    assert!(!out.is_empty(), "no agroal series in:\n{raw}");
    Value::Object(out)
}

/// The server's connections to `db` (`psql`'s own, the lock holder's included, left out).
fn server_connections(pg: &Pg, db: &str) -> usize {
    pg.psql(
        "postgres",
        &format!(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = '{}' AND application_name <> 'psql'",
            pg.db(db)
        ),
    )
    .trim()
    .parse()
    .expect("a count")
}

/// What a case shows: the connections once the started server has settled; with `lock`, eight concurrent realm
/// creations while `realm`, `user_entity` and `client` are locked for 15 s:
/// the connections while they wait, and each answer's status, body and latency (at once, after Agroal's 5 s
/// acquisition timeout, or held until the lock went).
fn pool_outcome(
    pg: &Pg,
    db: &str,
    (port, management): (u16, Option<u16>),
    initial: Option<usize>,
    lock: bool,
) -> Value {
    std::thread::sleep(Duration::from_secs(5));
    let idle = server_connections(pg, db);
    let mut outcome = serde_json::Map::new();
    match initial {
        Some(n) => outcome.insert(format!("idle at least {n}"), Value::Bool(idle >= n)),
        None => outcome.insert("idle".into(), idle.into()),
    };
    if let Some(m) = management {
        outcome.insert("agroal idle".into(), agroal_scrape(m));
    }
    if !lock {
        return Value::Object(outcome);
    }
    let form = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let (status, body) = http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &form,
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "{body}");
    let token: Value = serde_json::from_str(&body).unwrap();
    let headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", token["access_token"].as_str().unwrap()),
        ),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ];
    let locker = {
        std::thread::scope(|s| {
            let holder = s.spawn(|| pg.psql_raw(db, &table_lock_sql("realm, user_entity, client")));
            wait_until_locked(pg, db, "realm");
            let locked = Instant::now();
            let creators: Vec<_> = (0..8)
                .map(|i| {
                    let headers = headers.clone();
                    s.spawn(move || {
                        let started = Instant::now();
                        // A request held through the lock answers 15 s plus its own work after it starts, which on a
                        // loaded host has passed `http`'s 30 s; 120 s still fails a request that is
                        // never answered.
                        let (status, body) = http_within(
                            Duration::from_secs(120),
                            port,
                            "POST",
                            "/admin/realms",
                            &headers,
                            Some(&format!("{{\"realm\":\"pooled{i}\",\"enabled\":true}}")),
                        );
                        let took = started.elapsed().as_secs_f64();
                        // Shown when the case fails: a status 0 at 120 s is a request never answered.
                        eprintln!("creator {i}: status {status} after {took:.2} s");
                        let latency = if took < 3.0 {
                            "prompt"
                        } else if took < 10.0 {
                            "acquisition timeout"
                        } else {
                            "after the lock"
                        };
                        serde_json::json!({"status": status, "body": body, "latency": latency})
                    })
                })
                .collect();
            // Four requests hold a connection each, the others wait for one: scraped once four are waiting (the oracle
            // also showed five, for a task of the server's own that wanted a connection meanwhile).
            let waiting_scrape = management.map(|m| {
                let mut scrape =
                    agroal_scrape_until(m, |s| s["agroal_awaiting_count"].as_u64() >= Some(4));
                let waiting = scrape["agroal_awaiting_count"].as_u64().unwrap();
                scrape["agroal_awaiting_count"] = Value::Bool(waiting >= 4);
                scrape
            });
            if management.is_none() {
                std::thread::sleep(Duration::from_secs(9));
            }
            let waiting = server_connections(pg, db);
            // The waiters past the acquisition timeout have gone, the holders still hold.
            let timed_out_scrape = management.map(|m| {
                agroal_scrape_until(m, |s| s["agroal_awaiting_count"].as_u64() == Some(0))
            });
            // The 15 s hold, from when the lock was seen.
            std::thread::sleep(Duration::from_secs(15).saturating_sub(locked.elapsed()));
            release_table_lock(pg, db);
            let mut answers: Vec<Value> = creators.into_iter().map(|c| c.join().unwrap()).collect();
            answers.sort_by_key(|a| a.to_string());
            assert_released(holder.join().unwrap());
            (waiting, answers, waiting_scrape, timed_out_scrape)
        })
    };
    if let Some(m) = management {
        outcome.insert("agroal while waiting".into(), locker.2.clone().unwrap());
        outcome.insert("agroal after the timeout".into(), locker.3.clone().unwrap());
        outcome.insert("agroal after".into(), agroal_scrape(m));
    }
    outcome.insert("connections while locked".into(), locker.0.into());
    outcome.insert("answers".into(), Value::Array(locker.1));
    Value::Object(outcome)
}

/// The oracle `start --optimized` on `pg`/`db` with `args`, the bootstrap admin from the environment (its password
/// has no command-line form); calls `during` with the HTTP port once started.
fn oracle_pool_run(pg: &Pg, db: &str, args: &[&str], during: &mut dyn FnMut(u16)) {
    oracle_pool_run_ports(pg, db, args, &mut |http, _| during(http));
}

/// [`oracle_pool_run`] with the management port too (metrics are served there).
fn oracle_pool_run_ports(pg: &Pg, db: &str, args: &[&str], during: &mut dyn FnMut(u16, u16)) {
    let oracle = Container::named(unique("pool-oracle"));
    let name = &oracle.name;
    let host = format!("--db-url-host={}", pg.name);
    let database = format!("--db-url-database={db}");
    let user = format!("--db-username={DB_USER}");
    let password = format!("--db-password={DB_PASSWORD}");
    let image = oracle_image();
    let mut cmd: Vec<&str> = vec![
        "run",
        "-d",
        "--name",
        name,
        "--network",
        &pg.network,
        "-p",
        "127.0.0.1::8080",
        "-p",
        "127.0.0.1::9000",
        "-e",
        "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
        "-e",
        "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
        &image,
        "start",
        // The image is built for PostgreSQL without metrics (a build option): a run that turns them on builds again.
        if args.contains(&"--metrics-enabled=true") {
            "--db=postgres"
        } else {
            "--optimized"
        },
        "--http-enabled=true",
        "--hostname-strict=false",
        &host,
        &database,
        &user,
        &password,
    ];
    cmd.extend_from_slice(args);
    let out = docker(&cmd);
    assert!(out.status.success(), "{out:?}");
    let deadline = Instant::now() + startup_timeout();
    loop {
        let logs = docker(&["logs", name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break;
        }
        assert!(Instant::now() < deadline, "the oracle did not start");
        std::thread::sleep(Duration::from_millis(500));
    }
    let mapping = String::from_utf8_lossy(&docker(&["port", name, "8080/tcp"]).stdout).into_owned();
    let port = mapping
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("mapped HTTP port");
    let mapping = String::from_utf8_lossy(&docker(&["port", name, "9000/tcp"]).stdout).into_owned();
    let management = mapping
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("mapped management port");
    during(port, management);
}

/// Runs `cases` on the oracle (recording: their outcomes merged into the golden) or on keyclaw (compared with it).
fn pool_cases(tag: &str, cases: &[PoolCase], metrics: bool) {
    if needs_docker("the pool comparison (it locks tables beside an oracle container)") {
        return;
    }
    let pg = Pg::start(tag);
    let mut outcomes = serde_json::Map::new();
    for (i, (name, args, lock)) in cases.iter().enumerate() {
        let db = format!("pool{i}");
        pg.create_database(&db);
        let initial = args
            .iter()
            .find_map(|a| a.strip_prefix("--db-pool-initial-size="))
            .map(|n| n.parse().unwrap());
        let mut outcome = Value::Null;
        if recording() {
            let mut args = args.to_vec();
            if metrics {
                args.push("--metrics-enabled=true");
            }
            oracle_pool_run_ports(&pg, &db, &args, &mut |port, management| {
                outcome = pool_outcome(
                    &pg,
                    &db,
                    (port, metrics.then_some(management)),
                    initial,
                    *lock,
                );
            });
        } else {
            let mut all = rs_db_args(&pg, &db);
            all.extend(args.iter().map(|a| a.to_string()));
            let admin = [
                ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
                ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
            ];
            if metrics {
                all.push("--metrics-enabled=true".to_owned());
            }
            let run = run_rs_ports(&all, &admin, &[], &mut |port, management| {
                outcome = pool_outcome(
                    &pg,
                    &db,
                    (port, metrics.then_some(management)),
                    initial,
                    *lock,
                );
            });
            assert!(run.started, "{run:?}");
            // Shown when the case fails: what keyclaw logged about a request that failed or was dropped.
            for line in run
                .lines()
                .iter()
                .filter(|l| l.contains("ERROR") || l.contains("panicked"))
            {
                eprintln!("rs: {line}");
            }
        }
        outcomes.insert(name.to_string(), outcome);
    }
    let path = pool_golden_path(metrics);
    let mut golden: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| Value::Object(Default::default()));
    if recording() {
        let all = golden.as_object_mut().unwrap();
        all.extend(outcomes);
        write_json(&path, &golden);
        return;
    }
    for (name, _, _) in cases {
        assert_eq!(outcomes[*name], golden[*name], "case {name}");
    }
}

/// the store's pool is sized by `db-pool-initial-size` and `db-pool-min-size` as Agroal's is on the
/// oracle, seen as the server's connections in `pg_stat_activity`: `min-size` connections once started, and at least
/// `initial-size`.
#[test]
fn pool_sizes_follow_the_db_pool_options_as_the_oracle() {
    pool_cases("pool", &POOL_CASES, false);
}

/// with `db-pool-max-size=4` the oracle never has more than four connections, serves four requests that
/// hold theirs, and fails the others after Agroal's 5 s acquisition timeout with its 500; once started on a new
/// database it holds four (the boot's peak).
#[test]
fn an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle() {
    pool_cases("pool-exhausted", &EXHAUSTED_POOL_CASES, false);
}

/// the `agroal_*` families carry the pool's live counts as the oracle's Agroal reports them: after a start (the
/// boot's connections created, none in use), and with `db-pool-max-size=4` while four requests hold a connection and
/// four wait for one, after the waiters timed out, and once the holders are done.
#[test]
fn agroal_metrics_follow_the_pool_as_the_oracle() {
    pool_cases(
        "pool-agroal",
        &[
            ("defaults", &[], false),
            ("max-size 4, exhausted", &["--db-pool-max-size=4"], true),
        ],
        true,
    );
}

/// The server's TLS set-up a TLS case runs against. The cases are ordered by it; each set-up is made once, in this
/// order, on the one server of the test.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TlsServer {
    /// No TLS; `pg_hba.conf` accepts any connection with a password.
    Plain,
    /// TLS with the server certificate `server.crt`; no client certificate asked for.
    Tls,
    /// TLS with `server-expired.crt`, a certificate of the same CA whose validity ended in 2020.
    Expired,
    /// TLS, client certificates asked for (`ssl_ca_file` is the test CA) and required by `pg_hba.conf`
    /// (`hostssl ... clientcert=verify-full`, no other entry).
    ClientCert,
    /// TLS; `pg_hba.conf` has only a `hostssl` entry, so a connection without TLS is refused.
    HostSslOnly,
    /// TLS; `pg_hba.conf` has only a `hostnossl` entry, so a connection with TLS is refused.
    HostNoSslOnly,
    /// TLS with `server-future.crt`, a certificate of the same CA whose validity starts in 2099.
    NotYetValid,
    /// TLS with `server-v1.crt`, a version 1 server certificate of the test CA (no subject alternative name).
    ServerV1,
    /// TLS with `server-v1ca.crt`, a certificate of the version 1 root `ca-v1.crt`.
    ServerV1Root,
    /// TLS with `server-v1ca-expired.crt`, a certificate of the version 1 root whose validity ended in 2020.
    ServerV1RootExpired,
    /// TLS with `server-v1mid.crt`, issued by a version 1 certificate of the test CA used as a CA, which the server
    /// sends along.
    ServerV1Issuer,
    /// TLS with `server-v1.crt` and nothing above TLS 1.2.
    ServerV1Tls12,
    /// TLS with `server-v1-expired.crt`, a version 1 certificate of the test CA whose validity ended in 2020.
    ServerV1Expired,
    /// TLS with `server-v1-v1ca.crt`, a version 1 certificate of the version 1 root.
    ServerV1OfV1Root,
    /// TLS with `server-v1-name.crt`, a version 1 certificate of the test CA for another name.
    ServerV1Name,
    /// TLS with `server-v1-nc.crt`, a version 1 certificate of `ca-nc.crt`, a root whose name constraints do not
    /// permit the server's name.
    ServerV1Constrained,
    /// TLS with `<name>.crt` and `<name>.key` (see [`tls_review_certificates`]).
    Leaf(&'static str),
}

/// TLS to PostgreSQL: each case's JDBC URL properties, the host it connects to (`name`: the
/// server's name, which its certificate carries; `address`: an address it does not carry), the server set-up it runs
/// against and whether the user home holds pgjdbc's default client files (`.postgresql/postgresql.crt` and
/// `postgresql.pk8`). `{certs}` is the directory of the test's certificates as each side sees it.
const TLS_CASES: &[(&str, &str, &str, TlsServer, bool)] = &[
    ("plain_prefer", "", "name", TlsServer::Plain, false),
    (
        "plain_require",
        "?sslmode=require",
        "name",
        TlsServer::Plain,
        false,
    ),
    (
        "plain_prefer_bad_callback",
        "?sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Plain,
        false,
    ),
    (
        "plain_require_bad_callback",
        "?sslmode=require&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Plain,
        false,
    ),
    (
        "plain_disable_bad_callback",
        "?sslmode=disable&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Plain,
        false,
    ),
    ("prefer", "", "name", TlsServer::Tls, false),
    ("disable", "?sslmode=disable", "name", TlsServer::Tls, false),
    ("allow", "?sslmode=allow", "name", TlsServer::Tls, false),
    ("require", "?sslmode=require", "name", TlsServer::Tls, false),
    (
        "invalid_mode",
        "?sslmode=bogus",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "verify_ca_default_root",
        "?sslmode=verify-ca",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "ssl_true_default_root",
        "?ssl=true",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "ssl_true",
        "?ssl=true&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "verify_full_other_root",
        "?sslmode=verify-full&sslrootcert={certs}/other.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "verify_full_other_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "verify_ca_other_name",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "missing_root",
        "?sslmode=verify-ca&sslrootcert={certs}/missing.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "client_cert_not_asked_for",
        "?sslmode=require&sslcert={certs}/missing.crt&sslkey={certs}/missing.pk8",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "sslfactory_non_validating",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.NonValidatingFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "sslfactory_non_validating_other_name",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "sslfactory_libpq",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.LibPQFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "sslfactory_unknown",
        "?sslmode=require&sslfactory=org.example.NoSuchFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "sslfactory_with_disable",
        "?sslmode=disable&sslfactory=org.example.NoSuchFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "direct_require",
        "?sslmode=require&sslnegotiation=direct",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "direct_prefer",
        "?sslnegotiation=direct",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "direct_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslnegotiation=direct",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "direct_disable",
        "?sslmode=disable&sslnegotiation=direct",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "negotiation_other_case",
        "?sslmode=require&sslnegotiation=DIRECT",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "expired_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Expired,
        false,
    ),
    (
        "expired_require",
        "?sslmode=require",
        "name",
        TlsServer::Expired,
        false,
    ),
    (
        "client_cert_der",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslcert={certs}/client.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_default_files",
        "?sslmode=require",
        "name",
        TlsServer::ClientCert,
        true,
    ),
    (
        "client_cert_none",
        "?sslmode=require",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_none_prefer",
        "",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_encrypted",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_encrypted_no_password",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_encrypted_wrong_password",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpassword=wrong",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_pem_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client.key",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_missing_cert",
        "?sslmode=require&sslcert={certs}/missing.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_missing_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/missing.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_other_issuer",
        "?sslmode=require&sslcert={certs}/other-client.crt&sslkey={certs}/other-client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_non_validating_factory",
        "?sslmode=require&sslfactory=org.postgresql.ssl.NonValidatingFactory&sslcert={certs}/client.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    ("hostssl_prefer", "", "name", TlsServer::HostSslOnly, false),
    (
        "hostssl_allow",
        "?sslmode=allow",
        "name",
        TlsServer::HostSslOnly,
        false,
    ),
    (
        "hostssl_disable",
        "?sslmode=disable",
        "name",
        TlsServer::HostSslOnly,
        false,
    ),
    (
        "hostnossl_prefer",
        "",
        "name",
        TlsServer::HostNoSslOnly,
        false,
    ),
    (
        "hostnossl_allow",
        "?sslmode=allow",
        "name",
        TlsServer::HostNoSslOnly,
        false,
    ),
    (
        "hostnossl_require",
        "?sslmode=require",
        "name",
        TlsServer::HostNoSslOnly,
        false,
    ),
    // PKCS#12 client keys, the other pgjdbc SSL factories and callbacks (pgjdbc's other SSL classes and callbacks).
    (
        "p12_key",
        "?sslmode=require&sslkey={certs}/client.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_with_cert_property",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "pfx_key",
        "?sslmode=require&sslkey={certs}/client.pfx&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_no_password",
        "?sslmode=require&sslkey={certs}/client.p12",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_wrong_password",
        "?sslmode=require&sslkey={certs}/client.p12&sslpassword=wrong",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_missing",
        "?sslmode=require&sslkey={certs}/missing.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_other_issuer",
        "?sslmode=require&sslkey={certs}/other-client.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_garbage",
        "?sslmode=require&sslkey={certs}/garbage.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_pkcs8_content",
        "?sslmode=require&sslkey={certs}/pkcs8.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_empty_password",
        "?sslmode=require&sslkey={certs}/client.p12&sslpassword=",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_key_upper_case",
        "?sslmode=require&sslkey={certs}/client-upper.P12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_garbage_cert",
        "?sslmode=require&sslcert={certs}/garbage.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_empty_cert",
        "?sslmode=require&sslcert={certs}/empty.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_garbage_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/garbage.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_empty_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/empty.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_der_sequence_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/sequence.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_truncated_key",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/truncated.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_cert_pem_cert_garbage_tail",
        "?sslmode=require&sslcert={certs}/pem-bad.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_unknown",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_unknown_unused",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client.pk8&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_default_class",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpasswordcallback=org.postgresql.ssl.jdbc4.LibPQFactory",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "hostname_verifier_unknown",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.example.NoSuchVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_unknown_require",
        "?sslmode=require&sslhostnameverifier=org.example.NoSuchVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_unknown_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.example.NoSuchVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_not_a_verifier",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=java.lang.String",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_unknown_other_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.example.NoSuchVerifier",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_require",
        "?sslmode=require&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_verify_ca",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_verify_full",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_prefer",
        "?sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_ssl_true",
        "?ssl=true&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "default_java_factory_client_cert",
        "?sslmode=require&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory&sslcert={certs}/client.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "single_cert_factory_ca",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_require",
        "?sslmode=require&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_verify_full",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_other_name",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_server_cert",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/server.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_other_ca",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/other.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_no_arg",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_empty_arg",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_missing_file",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/missing.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_garbage_file",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/garbage.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_bad_scheme",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=bogus:{certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_classpath_missing",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=classpath:missing.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_env_unset",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=env:KEYCLOAK_RS_NO_SUCH_VARIABLE",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_sys_unset",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=sys:keycloak.rs.no.such.property",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_client_cert",
        "?sslmode=require&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt&sslcert={certs}/client.crt&sslkey={certs}/client.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "factory_arg_without_arg_class",
        "?sslmode=require&sslfactory=org.postgresql.ssl.NonValidatingFactory&sslfactoryarg=anything",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "factory_arg_libpq",
        "?sslmode=require&sslfactoryarg=anything",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "not_yet_valid_require",
        "?sslmode=require",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "not_yet_valid_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "not_yet_valid_single_cert",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "not_yet_valid_default_java",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "root_cert_garbage",
        "?sslmode=verify-ca&sslrootcert={certs}/garbage.crt",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "root_cert_empty",
        "?sslmode=verify-ca&sslrootcert={certs}/empty.crt",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "root_cert_pem_bad",
        "?sslmode=verify-ca&sslrootcert={certs}/pem-bad.crt",
        "name",
        TlsServer::NotYetValid,
        false,
    ),
    (
        "p12_user_alias",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslkey={certs}/client-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_other_issuer",
        "?sslmode=require&sslkey={certs}/other-client-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_no_password",
        "?sslmode=require&sslkey={certs}/client-user.p12",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_wrong_password",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpassword=wrong",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_empty_password",
        "?sslmode=require&sslkey={certs}/client-user-empty.p12&sslpassword=",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_legacy_encryption",
        "?sslmode=require&sslkey={certs}/client-user-legacy.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_pfx",
        "?sslmode=require&sslkey={certs}/client-user.pfx&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_cert_property_ignored",
        "?sslmode=require&sslcert={certs}/missing.crt&sslkey={certs}/client-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_user_alias_client_cert_not_asked",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpassword=secret",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_garbage_not_asked",
        "?sslmode=require&sslkey={certs}/garbage.p12&sslpassword=secret",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_missing_not_asked",
        "?sslmode=require&sslkey={certs}/missing.p12&sslpassword=secret",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_no_password_not_asked",
        "?sslmode=require&sslkey={certs}/client-user.p12",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_wrong_password_not_asked",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpassword=wrong",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_user_alias_non_validating_factory",
        "?sslmode=require&sslfactory=org.postgresql.ssl.NonValidatingFactory&sslkey={certs}/client-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_unknown_not_asked",
        "?sslmode=require&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "password_callback_unknown_with_p12",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_unknown_disable",
        "?sslmode=disable&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "password_callback_unknown_non_validating",
        "?sslmode=require&sslfactory=org.postgresql.ssl.NonValidatingFactory&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "password_callback_with_password",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpassword=secret&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "password_callback_console_handler",
        "?sslmode=require&sslcert={certs}/client.crt&sslkey={certs}/client-enc.pk8&sslpasswordcallback=org.postgresql.ssl.ConsoleCallbackHandler",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "hostname_verifier_pgjdbc",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.postgresql.ssl.PGjdbcHostnameVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_apache_noop",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.NoopHostnameVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_apache_noop_other_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.NoopHostnameVerifier",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_apache_default",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_apache_default_other_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_object",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=java.lang.Object",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_empty",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_non_validating_factory",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory&sslhostnameverifier=org.example.NoSuchVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_single_cert_other_name",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.NoopHostnameVerifier",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_require_other_ca",
        "?sslmode=require&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/other.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_verify_ca_other_name",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_prefer",
        "?sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/other.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_disable",
        "?sslmode=disable&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_expired",
        "?sslmode=require&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.crt",
        "name",
        TlsServer::Expired,
        false,
    ),
    (
        "default_java_factory_expired",
        "?sslmode=require&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "name",
        TlsServer::Expired,
        false,
    ),
    (
        "default_java_factory_other_name",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_missing_no_password",
        "?sslmode=require&sslkey={certs}/missing.p12",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_garbage_no_password",
        "?sslmode=require&sslkey={certs}/garbage.p12",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "p12_pkcs8_content_alias_password_missing",
        "?sslmode=require&sslkey={certs}/pkcs8.p12&sslpassword=",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "single_cert_factory_empty_file",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/empty.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_pem_with_bad_tail",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pem-bad.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_inline",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg={ca-pem}",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_inline_garbage",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=-----BEGIN%20CERTIFICATE-----%0AAAAA%0A-----END%20CERTIFICATE-----%0A",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_der_file",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca.der",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_file_prefix_case",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=FILE:{certs}/ca.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_directory",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "single_cert_factory_two_certs",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/both.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "root_cert_der",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.der",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "root_cert_directory",
        "?sslmode=verify-ca&sslrootcert={certs}",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "hostname_verifier_pgjdbc_other_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.postgresql.ssl.PGjdbcHostnameVerifier",
        "address",
        TlsServer::Tls,
        false,
    ),
    (
        "password_callback_unknown_missing_root",
        "?sslmode=verify-ca&sslrootcert={certs}/missing.crt&sslpasswordcallback=org.example.NoSuchCallback",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "p12_user_alias_unused_verifier",
        "?sslmode=require&sslkey={certs}/client-user.p12&sslpassword=secret&sslhostnameverifier=org.example.NoSuchVerifier",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "client_v1_cert",
        "?sslmode=require&sslcert={certs}/client-v1.crt&sslkey={certs}/client-v1.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_v1_cert_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslcert={certs}/client-v1.crt&sslkey={certs}/client-v1.pk8",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "client_v1_p12",
        "?sslmode=require&sslkey={certs}/client-v1-user.p12&sslpassword=secret",
        "name",
        TlsServer::ClientCert,
        false,
    ),
    (
        "root_v1_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-v1.crt",
        "name",
        TlsServer::ServerV1Root,
        false,
    ),
    (
        "root_v1_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca-v1.crt",
        "name",
        TlsServer::ServerV1Root,
        false,
    ),
    (
        "root_v1_der",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-v1.der",
        "name",
        TlsServer::ServerV1Root,
        false,
    ),
    (
        "root_v1_single_cert_factory",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/ca-v1.crt",
        "name",
        TlsServer::ServerV1Root,
        false,
    ),
    (
        "root_v1_expired_server",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-v1.crt",
        "name",
        TlsServer::ServerV1RootExpired,
        false,
    ),
    (
        "root_v1_other_server",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-v1.crt",
        "name",
        TlsServer::Tls,
        false,
    ),
    (
        "root_v1_untrusted",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Root,
        false,
    ),
    (
        "server_v1_require",
        "?sslmode=require",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    ("server_v1_prefer", "", "name", TlsServer::ServerV1, false),
    (
        "server_v1_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_other_root",
        "?sslmode=verify-ca&sslrootcert={certs}/other.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_single_cert",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/server-v1.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "v1_issuer_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Issuer,
        false,
    ),
    (
        "v1_issuer_require",
        "?sslmode=require",
        "name",
        TlsServer::ServerV1Issuer,
        false,
    ),
    (
        "server_v1_verify_full_other_address",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "address",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_twin_root",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-twin.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_both_roots",
        "?sslmode=verify-ca&sslrootcert={certs}/both-twin.crt",
        "name",
        TlsServer::ServerV1,
        false,
    ),
    (
        "server_v1_tls12_require",
        "?sslmode=require",
        "name",
        TlsServer::ServerV1Tls12,
        false,
    ),
    (
        "server_v1_tls12_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Tls12,
        false,
    ),
    (
        "server_v1_expired_require",
        "?sslmode=require",
        "name",
        TlsServer::ServerV1Expired,
        false,
    ),
    (
        "server_v1_expired_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Expired,
        false,
    ),
    (
        "server_v1_expired_other_root",
        "?sslmode=verify-ca&sslrootcert={certs}/other.crt",
        "name",
        TlsServer::ServerV1Expired,
        false,
    ),
    (
        "server_v1_of_v1_root",
        "?sslmode=verify-full&sslrootcert={certs}/ca-v1.crt",
        "name",
        TlsServer::ServerV1OfV1Root,
        false,
    ),
    (
        "server_v1_other_name_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Name,
        false,
    ),
    (
        "server_v1_other_name_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::ServerV1Name,
        false,
    ),
    (
        "server_v1_constrained_root",
        "?sslmode=verify-full&sslrootcert={certs}/ca-nc.crt",
        "name",
        TlsServer::ServerV1Constrained,
        false,
    ),
    (
        "anchor_noca_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-noca.crt",
        "name",
        TlsServer::Leaf("server-noca-v1"),
        false,
    ),
    (
        "anchor_noca_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-noca.crt",
        "name",
        TlsServer::Leaf("server-noca-v3"),
        false,
    ),
    (
        "anchor_kunosign_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-kunosign.crt",
        "name",
        TlsServer::Leaf("server-kunosign-v1"),
        false,
    ),
    (
        "anchor_kunosign_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-kunosign.crt",
        "name",
        TlsServer::Leaf("server-kunosign-v3"),
        false,
    ),
    (
        "anchor_nobc_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-nobc.crt",
        "name",
        TlsServer::Leaf("server-nobc-v1"),
        false,
    ),
    (
        "anchor_nobc_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-nobc.crt",
        "name",
        TlsServer::Leaf("server-nobc-v3"),
        false,
    ),
    (
        "anchor_noca_beside_ca_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/both-noca.crt",
        "name",
        TlsServer::Leaf("server-noca-v1"),
        false,
    ),
    (
        "anchor_noca_beside_ca_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/both-noca.crt",
        "name",
        TlsServer::Leaf("server-noca-v3"),
        false,
    ),
    (
        "anchor_noca_expired_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-noca.crt",
        "name",
        TlsServer::Leaf("server-noca-expired-v1"),
        false,
    ),
    (
        "pinned_self_ca_false",
        "?sslmode=verify-full&sslrootcert={certs}/pin-noca.crt",
        "name",
        TlsServer::Leaf("pin-noca"),
        false,
    ),
    (
        "pinned_self_ca_true",
        "?sslmode=verify-full&sslrootcert={certs}/pin-ca.crt",
        "name",
        TlsServer::Leaf("pin-ca"),
        false,
    ),
    (
        "pinned_self_no_key_cert_sign",
        "?sslmode=verify-full&sslrootcert={certs}/pin-kunosign.crt",
        "name",
        TlsServer::Leaf("pin-kunosign"),
        false,
    ),
    (
        "pinned_signed_leaf",
        "?sslmode=verify-full&sslrootcert={certs}/server.crt",
        "name",
        TlsServer::Leaf("server"),
        false,
    ),
    (
        "pinned_self_v1",
        "?sslmode=verify-full&sslrootcert={certs}/pin-v1.crt",
        "name",
        TlsServer::Leaf("pin-v1"),
        false,
    ),
    (
        "v1_future_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("server-v1-future"),
        false,
    ),
    (
        "cn_dots",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-dots"),
        false,
    ),
    (
        "cn_longer",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-longer"),
        false,
    ),
    (
        "cn_longest_first",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-longest_first"),
        false,
    ),
    (
        "cn_tie_last",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-tie_last"),
        false,
    ),
    (
        "cn_tie_first",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-tie_first"),
        false,
    ),
    (
        "cn_country",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-country"),
        false,
    ),
    (
        "cn_email",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-email"),
        false,
    ),
    (
        "cn_serial",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-serial"),
        false,
    ),
    (
        "cn_two_in_one",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-two_in_one"),
        false,
    ),
    (
        "cn_locality",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-locality"),
        false,
    ),
    (
        "cn_bmp",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("cn-bmp"),
        false,
    ),
    (
        "cn_dots_apache_verifier",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("cn-dots"),
        false,
    ),
    (
        "cn_two_in_one_apache_verifier",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("cn-two_in_one"),
        false,
    ),
    (
        "anchor_longnoca_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-longnoca.crt",
        "name",
        TlsServer::Leaf("server-longnoca-v1"),
        false,
    ),
    (
        "anchor_longnoca_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-longnoca.crt",
        "name",
        TlsServer::Leaf("server-longnoca-v3"),
        false,
    ),
    (
        "anchor_longca_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-longca.crt",
        "name",
        TlsServer::Leaf("server-longca-v1"),
        false,
    ),
    (
        "anchor_longca_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-longca.crt",
        "name",
        TlsServer::Leaf("server-longca-v3"),
        false,
    ),
    (
        "anchor_badku_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-badku.crt",
        "name",
        TlsServer::Leaf("server-badku-v1"),
        false,
    ),
    (
        "anchor_badku_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-badku.crt",
        "name",
        TlsServer::Leaf("server-badku-v3"),
        false,
    ),
    (
        "anchor_badbc_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-badbc.crt",
        "name",
        TlsServer::Leaf("server-badbc-v1"),
        false,
    ),
    (
        "anchor_badbc_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-badbc.crt",
        "name",
        TlsServer::Leaf("server-badbc-v3"),
        false,
    ),
    (
        "anchor_softku_v1",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-softku.crt",
        "name",
        TlsServer::Leaf("server-softku-v1"),
        false,
    ),
    (
        "anchor_softku_v3",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-softku.crt",
        "name",
        TlsServer::Leaf("server-softku-v3"),
        false,
    ),
    (
        "pinned_long_serial",
        "?sslmode=verify-ca&sslrootcert={certs}/pin-long.crt",
        "name",
        TlsServer::Leaf("pin-long"),
        false,
    ),
    (
        "pinned_ca_true_client_eku",
        "?sslmode=verify-ca&sslrootcert={certs}/pin-ca-eku.crt",
        "name",
        TlsServer::Leaf("pin-ca-eku"),
        false,
    ),
    // Version 3 certificates without a dNSName, trusted server certificates that are expired or for clients only, and
    // certificates of unusual shapes.
    (
        "shape_nosan_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_nosan_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_nosan_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_nosan_wrong_name",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-wrong"),
        false,
    ),
    (
        "shape_nosan_expired",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-expired"),
        false,
    ),
    (
        "shape_nosan_foreign_root",
        "?sslmode=verify-full&sslrootcert={certs}/other.crt",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_nosan_bad_signature",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-broken"),
        false,
    ),
    (
        "shape_nosan_address",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "address",
        TlsServer::Leaf("nosan-address"),
        false,
    ),
    (
        "shape_san_email_cn",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("san-email"),
        false,
    ),
    (
        "shape_san_email_cn_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("san-email"),
        false,
    ),
    (
        "shape_san_ip_cn",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("san-ip"),
        false,
    ),
    (
        "shape_san_ip_cn_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("san-ip"),
        false,
    ),
    (
        "shape_san_dns_other_cn",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("san-other"),
        false,
    ),
    (
        "shape_san_dns_other_cn_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("san-other"),
        false,
    ),
    (
        "shape_nosan_intermediate",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-mid"),
        false,
    ),
    (
        "shape_nosan_constrained_intermediate",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-ncmid"),
        false,
    ),
    (
        "shape_nosan_constrained_intermediate_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("nosan-ncmid"),
        false,
    ),
    (
        "shape_nosan_constrained_root",
        "?sslmode=verify-full&sslrootcert={certs}/anchor-nc.crt",
        "name",
        TlsServer::Leaf("nosan-ncroot"),
        false,
    ),
    (
        "shape_v3_twin_root",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-twin.crt",
        "name",
        TlsServer::Leaf("server"),
        false,
    ),
    (
        "shape_v1_intermediate_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("v1-mid"),
        false,
    ),
    (
        "shape_v1_intermediate_verify_full",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("v1-mid"),
        false,
    ),
    (
        "shape_pinned_expired",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_pinned_expired_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_pinned_not_yet_valid",
        "?sslmode=verify-full&sslrootcert={certs}/pin-future.crt",
        "name",
        TlsServer::Leaf("pin-future"),
        false,
    ),
    (
        "shape_pinned_client_eku",
        "?sslmode=verify-full&sslrootcert={certs}/pin-eku.crt",
        "name",
        TlsServer::Leaf("pin-eku"),
        false,
    ),
    (
        "shape_pinned_expired_v1",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired-v1.crt",
        "name",
        TlsServer::Leaf("pin-expired-v1"),
        false,
    ),
    (
        "shape_pinned_expired_signed",
        "?sslmode=verify-full&sslrootcert={certs}/server-expired.crt",
        "name",
        TlsServer::Leaf("server-expired"),
        false,
    ),
    (
        "shape_pinned_expired_wrong_name",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired-name.crt",
        "name",
        TlsServer::Leaf("pin-expired-name"),
        false,
    ),
    (
        "shape_pinned_expired_other_key",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired-other"),
        false,
    ),
    (
        "shape_pinned_expired_same_key",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired-renewed"),
        false,
    ),
    (
        "shape_pinned_expired_bad_signature",
        "?sslmode=verify-full&sslrootcert={certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired-broken"),
        false,
    ),
    (
        "shape_pinned_expired_foreign_root",
        "?sslmode=verify-full&sslrootcert={certs}/other.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_factory_pinned_expired",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_factory_pinned_client_eku",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-eku.crt",
        "name",
        TlsServer::Leaf("pin-eku"),
        false,
    ),
    (
        "shape_factory_pinned_expired_other",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired-other"),
        false,
    ),
    (
        "shape_issuer_case",
        "?sslmode=verify-ca&sslrootcert={certs}/anchor-case.crt",
        "name",
        TlsServer::Leaf("issuer-case"),
        false,
    ),
    (
        "shape_version_2",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("version-2"),
        false,
    ),
    (
        "shape_version_4",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("version-4"),
        false,
    ),
    (
        "shape_version_2_bare",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("version-2-bare"),
        false,
    ),
    (
        "shape_version_4_bare",
        "?sslmode=verify-ca&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("version-4-bare"),
        false,
    ),
    (
        "shape_v3_twin_root_no_aki",
        "?sslmode=verify-ca&sslrootcert={certs}/ca-twin.crt",
        "name",
        TlsServer::Leaf("no-aki"),
        false,
    ),
    (
        "shape_nosan_constrained_anchor",
        "?sslmode=verify-full&sslrootcert={certs}/ncmid.crt",
        "name",
        TlsServer::Leaf("nosan-ncanchor"),
        false,
    ),
    (
        "shape_nosan_constrained_anchor_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/ncmid.crt",
        "name",
        TlsServer::Leaf("nosan-ncanchor"),
        false,
    ),
    (
        "shape_factory_pinned_expired_prefer",
        "?sslmode=prefer&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_factory_pinned_expired_require",
        "?sslmode=require&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_factory_pinned_expired_verify_ca",
        "?sslmode=verify-ca&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/pin-expired.crt",
        "name",
        TlsServer::Leaf("pin-expired"),
        false,
    ),
    (
        "shape_pinned_client_eku_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/pin-eku.crt",
        "name",
        TlsServer::Leaf("pin-eku"),
        false,
    ),
    (
        "shape_pinned_not_yet_valid_verify_ca",
        "?sslmode=verify-ca&sslrootcert={certs}/pin-future.crt",
        "name",
        TlsServer::Leaf("pin-future"),
        false,
    ),
    (
        "shape_nosan_non_validating",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_factory_pinned_nosan",
        "?sslmode=verify-full&sslfactory=org.postgresql.ssl.SingleCertValidatingFactory&sslfactoryarg=file:{certs}/nosan.crt",
        "name",
        TlsServer::Leaf("nosan"),
        false,
    ),
    (
        "shape_two_cn_server_last",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("two-cn-last"),
        false,
    ),
    (
        "shape_two_cn_server_last_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("two-cn-last"),
        false,
    ),
    (
        "shape_two_cn_server_first",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("two-cn-first"),
        false,
    ),
    (
        "shape_two_cn_server_first_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("two-cn-first"),
        false,
    ),
    (
        "shape_san_uri_cn",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "name",
        TlsServer::Leaf("san-uri"),
        false,
    ),
    (
        "shape_san_uri_cn_apache",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt&sslhostnameverifier=org.apache.http.conn.ssl.DefaultHostnameVerifier",
        "name",
        TlsServer::Leaf("san-uri"),
        false,
    ),
    (
        "shape_san_other_address_cn",
        "?sslmode=verify-full&sslrootcert={certs}/ca.crt",
        "address",
        TlsServer::Leaf("address-other-ip"),
        false,
    ),
    // Back to a server without TLS after every TLS set-up above.
    ("plain_again_prefer", "", "name", TlsServer::Plain, false),
    (
        "plain_again_require",
        "?sslmode=require",
        "name",
        TlsServer::Plain,
        false,
    ),
];

/// The cases keyclaw knowingly answers otherwise than the oracle (docs/divergences.md), so that the replay holds it
/// to its own answer: `None`, it starts; `Some`, it refuses with a line containing this.
const TLS_OTHERWISE: &[(&str, Option<&str>)] = &[
    (
        "shape_nosan_constrained_intermediate",
        Some("could not be verified by hostnameverifier"),
    ),
    ("shape_nosan_constrained_intermediate_ca", None),
    (
        "shape_san_other_address_cn",
        Some("could not be verified by hostnameverifier"),
    ),
    (
        "shape_v1_intermediate_verify_ca",
        Some("unable to find valid certification path"),
    ),
    (
        "shape_v1_intermediate_verify_full",
        Some("unable to find valid certification path"),
    ),
    (
        "shape_issuer_case",
        Some("unable to find valid certification path"),
    ),
    ("shape_version_2", Some("UnsupportedCertVersion")),
    ("shape_version_4", Some("UnsupportedCertVersion")),
    ("shape_version_2_bare", Some("UnsupportedCertVersion")),
    ("shape_version_4_bare", Some("UnsupportedCertVersion")),
];

/// Where the oracle's container gets the certificates (copied in before it starts).
const ORACLE_CERTS: &str = "/opt/keycloak/conf/pg-tls";

/// The oracle's `user.home` (pgjdbc's default `sslrootcert` and client files are under it).
const ORACLE_USER_HOME: &str = "/opt/keycloak";

fn tls_golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/postgres/tls.golden.json")
}

fn openssl(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("openssl on the PATH");
    assert!(
        out.status.success(),
        "openssl {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A self-signed CA `<name>.crt`/`<name>.key`.
fn tls_ca(dir: &Path, name: &str, cn: &str) {
    let (key, crt) = (format!("{name}.key"), format!("{name}.crt"));
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &crt,
            "-days",
            "2",
            "-subj",
            &format!("/CN={cn}"),
        ],
    );
}

/// `<name>.crt` for `cn`, signed by the CA `<ca>.crt`, with `extra` arguments to `openssl x509` (validity, SAN), and
/// its key `<name>.key` (PEM PKCS#8).
fn tls_signed(dir: &Path, name: &str, cn: &str, ca: &str, extra: &[&str]) {
    let (key, csr, crt) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.crt"),
    );
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &csr,
            "-subj",
            &format!("/CN={cn}"),
        ],
    );
    let (ca_crt, ca_key) = (format!("{ca}.crt"), format!("{ca}.key"));
    let mut args = vec![
        "x509",
        "-req",
        "-in",
        &csr,
        "-CA",
        &ca_crt,
        "-CAkey",
        &ca_key,
        "-CAcreateserial",
        "-out",
        &crt,
    ];
    args.extend_from_slice(extra);
    openssl(dir, &args);
}

/// `<name>.crt` for `cn` like [`tls_signed`], valid from `start` to `end` (`YYYYMMDDHHMMSSZ`) and carrying the SAN
/// of `ca.cnf`'s `ext` section. `x509 -not_before/-not_after` needs OpenSSL 3.4, so this goes through `openssl ca`,
/// whose `-startdate`/`-enddate` are older (the runner has 3.0), with the minimal `ca.cnf` that [`tls_certificates`] writes.
fn tls_signed_dated(dir: &Path, name: &str, cn: &str, ca: &str, start: &str, end: &str) {
    let (key, csr, crt) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.crt"),
    );
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &csr,
            "-subj",
            &format!("/CN={cn}"),
        ],
    );
    let (ca_crt, ca_key) = (format!("{ca}.crt"), format!("{ca}.key"));
    openssl(
        dir,
        &[
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-extensions",
            "ext",
            "-cert",
            &ca_crt,
            "-keyfile",
            &ca_key,
            "-startdate",
            start,
            "-enddate",
            end,
            "-in",
            &csr,
            "-out",
            &crt,
        ],
    );
}

/// Rewrites `<name>.crt` as a version 1 certificate (no extensions), signed again with `<ca>.key`: which version
/// `openssl` itself writes depends on its release.
fn tls_to_v1(dir: &Path, name: &str, ca: &str) {
    tls_to_v1_named(dir, name, ca, None);
}

/// [`tls_to_v1`], with `subject` in place of the certificate's own when given.
fn tls_to_v1_named(dir: &Path, name: &str, ca: &str, subject: Option<x509_cert::name::Name>) {
    use base64::Engine;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use x509_cert::der::{Decode, Encode, asn1::BitString};
    let path = dir.join(format!("{name}.crt"));
    let der = CertificateDer::from_pem_file(&path).unwrap();
    let mut cert = x509_cert::Certificate::from_der(&der).unwrap();
    cert.tbs_certificate.version = x509_cert::Version::V1;
    cert.tbs_certificate.extensions = None;
    if let Some(subject) = subject {
        cert.tbs_certificate.subject = subject;
    }
    std::fs::write(dir.join("tbs.der"), cert.tbs_certificate.to_der().unwrap()).unwrap();
    let key = format!("{ca}.key");
    openssl(
        dir,
        &[
            "dgst", "-sha256", "-sign", &key, "-out", "tbs.sig", "tbs.der",
        ],
    );
    cert.signature = BitString::from_bytes(&std::fs::read(dir.join("tbs.sig")).unwrap()).unwrap();
    let base64 = base64::engine::general_purpose::STANDARD.encode(cert.to_der().unwrap());
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(
        path,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        ),
    )
    .unwrap();
}

/// The version 1 certificates of [`tls_certificates`]: the root `ca-v1.crt` with a server certificate and an expired
/// one, a server certificate and a client certificate of the test CA (`client-v1`), and a version 1 certificate of
/// the test CA that issues `server-v1mid.crt`.
fn tls_v1_certificates(dir: &Path, server: &str) {
    let version_3 = ["-days", "2", "-extfile", "ext.cnf"];
    tls_ca(dir, "ca-v1", "keycloak-rs v1 CA");
    tls_to_v1(dir, "ca-v1", "ca-v1");
    openssl(
        dir,
        &[
            "x509",
            "-in",
            "ca-v1.crt",
            "-outform",
            "DER",
            "-out",
            "ca-v1.der",
        ],
    );
    tls_signed(dir, "server-v1ca", server, "ca-v1", &version_3);
    tls_signed_dated(
        dir,
        "server-v1ca-expired",
        server,
        "ca-v1",
        "20200101000000Z",
        "20200102000000Z",
    );
    tls_signed(dir, "server-v1", server, "ca", &["-days", "2"]);
    tls_to_v1(dir, "server-v1", "ca");
    tls_signed(dir, "v1mid", "keycloak-rs v1 issuer", "ca", &["-days", "2"]);
    tls_to_v1(dir, "v1mid", "ca");
    tls_signed(dir, "server-v1mid", server, "v1mid", &version_3);
    let chain = ["server-v1mid.crt", "v1mid.crt"]
        .map(|f| std::fs::read_to_string(dir.join(f)).unwrap())
        .concat();
    std::fs::write(dir.join("server-v1mid.crt"), chain).unwrap();
    tls_signed_dated(
        dir,
        "server-v1-expired",
        server,
        "ca",
        "20200101000000Z",
        "20200102000000Z",
    );
    tls_to_v1(dir, "server-v1-expired", "ca");
    tls_signed(dir, "server-v1-v1ca", server, "ca-v1", &["-days", "2"]);
    tls_to_v1(dir, "server-v1-v1ca", "ca-v1");
    tls_signed(
        dir,
        "server-v1-name",
        "other.invalid",
        "ca",
        &["-days", "2"],
    );
    tls_to_v1(dir, "server-v1-name", "ca");
    let (crt, key) = ("ca-nc.crt", "ca-nc.key");
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            crt,
            "-days",
            "2",
            "-subj",
            "/CN=keycloak-rs constrained CA",
            "-addext",
            "nameConstraints=critical,permitted;DNS:other.invalid",
        ],
    );
    tls_signed(dir, "server-v1-nc", server, "ca-nc", &["-days", "2"]);
    tls_to_v1(dir, "server-v1-nc", "ca-nc");
    // The test CA's name with another key, alone and beside the test CA.
    tls_ca(dir, "ca-twin", "keycloak-rs test CA");
    let both = ["ca-twin.crt", "ca.crt"]
        .map(|f| std::fs::read_to_string(dir.join(f)).unwrap())
        .concat();
    std::fs::write(dir.join("both-twin.crt"), both).unwrap();
    tls_signed(dir, "client-v1", DB_USER, "ca", &["-days", "2"]);
    tls_to_v1(dir, "client-v1", "ca");
    openssl(
        dir,
        &[
            "pkcs8",
            "-topk8",
            "-inform",
            "PEM",
            "-outform",
            "DER",
            "-in",
            "client-v1.key",
            "-out",
            "client-v1.pk8",
            "-nocrypt",
        ],
    );
    openssl(
        dir,
        &[
            "pkcs12",
            "-export",
            "-name",
            "user",
            "-in",
            "client-v1.crt",
            "-inkey",
            "client-v1.key",
            "-out",
            "client-v1-user.p12",
            "-passout",
            "pass:secret",
        ],
    );
}

/// A subject from its RDNs in DER order, each a set of `(attribute OID, string type, value bytes)`.
fn tls_subject(rdns: &[&[(&str, x509_cert::der::Tag, &[u8])]]) -> x509_cert::name::Name {
    use x509_cert::attr::AttributeTypeAndValue;
    use x509_cert::der::asn1::{Any, ObjectIdentifier, SetOfVec};
    use x509_cert::name::{RdnSequence, RelativeDistinguishedName};
    let rdn = |attributes: &&[(&str, x509_cert::der::Tag, &[u8])]| {
        let attributes: Vec<AttributeTypeAndValue> = attributes
            .iter()
            .map(|(oid, tag, value)| AttributeTypeAndValue {
                oid: ObjectIdentifier::new_unwrap(oid),
                value: Any::new(*tag, *value).unwrap(),
            })
            .collect();
        RelativeDistinguishedName(SetOfVec::try_from(attributes).unwrap())
    };
    RdnSequence(rdns.iter().map(rdn).collect())
}

/// A self-signed certificate `<name>.crt` for `cn` with the extensions `ext` (a `-extfile` section).
fn tls_self_signed(dir: &Path, name: &str, cn: &str, ext: &str) {
    let (key, csr, crt, cnf) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.crt"),
        format!("{name}.ext"),
    );
    std::fs::write(dir.join(&cnf), ext).unwrap();
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &csr,
            "-subj",
            &format!("/CN={cn}"),
        ],
    );
    openssl(
        dir,
        &[
            "x509", "-req", "-in", &csr, "-signkey", &key, "-days", "2", "-extfile", &cnf, "-out",
            &crt,
        ],
    );
}

/// A serial number of 24 bytes, longer than RFC 5280 allows and than `x509-cert` reads.
const LONG_SERIAL: &str = "0x0102030405060708090a0b0c0d0e0f101112131415161718";

/// [`tls_self_signed`] with [`LONG_SERIAL`].
fn tls_long_serial(dir: &Path, name: &str, cn: &str, ext: &str) {
    tls_self_signed(dir, name, cn, ext);
    let (key, csr, crt, cnf) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.crt"),
        format!("{name}.ext"),
    );
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-signkey",
            &key,
            "-set_serial",
            LONG_SERIAL,
            "-days",
            "2",
            "-extfile",
            &cnf,
            "-out",
            &crt,
        ],
    );
}

/// The anchors `x509-cert` cannot read in full, each with a version 1 and a version 3 server certificate, and the
/// pinned certificates of the same kind.
fn tls_unusual_certificates(dir: &Path, server: &str) {
    let san = std::fs::read_to_string(dir.join("ext.cnf")).unwrap();
    let version_3 = ["-days", "2", "-extfile", "ext.cnf"];
    let (no_ca, is_ca) = (
        "basicConstraints=critical,CA:FALSE\n",
        "basicConstraints=critical,CA:TRUE\n",
    );
    let anchors = ["longnoca", "longca", "badku", "badbc", "softku"];
    for anchor in anchors {
        let name = format!("anchor-{anchor}");
        let cn = format!("{anchor} anchor");
        match anchor {
            "longnoca" => tls_long_serial(dir, &name, &cn, no_ca),
            "longca" => tls_long_serial(dir, &name, &cn, is_ca),
            // An OCTET STRING where the extension holds a BIT STRING or a SEQUENCE.
            "badku" => tls_self_signed(
                dir,
                &name,
                &cn,
                &format!("{is_ca}2.5.29.15=critical,DER:04:01:00\n"),
            ),
            "badbc" => tls_self_signed(dir, &name, &cn, "2.5.29.19=critical,DER:04:01:00\n"),
            // The key usage extension again, not critical.
            _ => tls_self_signed(dir, &name, &cn, &format!("{is_ca}2.5.29.15=DER:04:01:00\n")),
        }
        let v1 = format!("server-{anchor}-v1");
        tls_signed(dir, &v1, server, &name, &["-days", "2"]);
        tls_to_v1(dir, &v1, &name);
        let v3 = format!("server-{anchor}-v3");
        tls_signed(dir, &v3, server, &name, &version_3);
    }
    tls_long_serial(dir, "pin-long", server, &format!("{no_ca}{san}"));
    tls_self_signed(
        dir,
        "pin-ca-eku",
        server,
        &format!("{is_ca}extendedKeyUsage=clientAuth\n{san}"),
    );
}

/// The certificates of the anchor, pinned-certificate and common name cases: anchors that are no CA with a version 1
/// and a version 3 server certificate each, self-signed server certificates a root file pins, and version 1 server
/// certificates of the test CA with the subjects `PGjdbcHostnameVerifier` picks a common name from.
fn tls_review_certificates(dir: &Path, server: &str) {
    let san = std::fs::read_to_string(dir.join("ext.cnf")).unwrap();
    let version_3 = ["-days", "2", "-extfile", "ext.cnf"];
    for (anchor, ext) in [
        ("noca", "basicConstraints=critical,CA:FALSE\n"),
        (
            "kunosign",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n",
        ),
        ("nobc", "subjectKeyIdentifier=hash\n"),
    ] {
        let name = format!("anchor-{anchor}");
        // Two attributes, for the order the JDK prints a subject in. The JDK's message with it is recorded in the
        // golden, so no word in it may read as a credential's name to gitleaks (`key`, `auth`, `token`).
        let subject = format!("{anchor} anchor/O=test anchors");
        tls_self_signed(dir, &name, &subject, ext);
        let v1 = format!("server-{anchor}-v1");
        tls_signed(dir, &v1, server, &name, &["-days", "2"]);
        tls_to_v1(dir, &v1, &name);
        let v3 = format!("server-{anchor}-v3");
        tls_signed(dir, &v3, server, &name, &version_3);
    }
    let both = ["ca.crt", "anchor-noca.crt"]
        .map(|f| std::fs::read_to_string(dir.join(f)).unwrap())
        .concat();
    std::fs::write(dir.join("both-noca.crt"), both).unwrap();
    tls_signed_dated(
        dir,
        "server-noca-expired-v1",
        server,
        "anchor-noca",
        "20200101000000Z",
        "20200102000000Z",
    );
    tls_to_v1(dir, "server-noca-expired-v1", "anchor-noca");
    for (name, ext) in [
        ("pin-noca", "basicConstraints=critical,CA:FALSE\n"),
        ("pin-ca", "basicConstraints=critical,CA:TRUE\n"),
        (
            "pin-kunosign",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n",
        ),
    ] {
        tls_self_signed(dir, name, server, &format!("{ext}{san}"));
    }
    tls_self_signed(dir, "pin-v1", server, "subjectKeyIdentifier=hash\n");
    tls_to_v1(dir, "pin-v1", "pin-v1");
    tls_signed_dated(
        dir,
        "server-v1-future",
        server,
        "ca",
        "20990101000000Z",
        "20990102000000Z",
    );
    tls_to_v1(dir, "server-v1-future", "ca");

    use x509_cert::der::Tag;
    const CN: &str = "2.5.4.3";
    let utf8 = Tag::Utf8String;
    let host = server.as_bytes();
    let longer = format!("longer-{server}");
    let other = "x".repeat(server.len());
    let bmp: Vec<u8> = server.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let cn_host: (&str, Tag, &[u8]) = (CN, utf8, host);
    let dotted: (&str, Tag, &[u8]) = (CN, utf8, b"a.b.c.example.com");
    let tie: (&str, Tag, &[u8]) = (CN, utf8, other.as_bytes());
    let subjects: [(&str, &[&[(&str, Tag, &[u8])]]); 11] = [
        ("dots", &[&[dotted], &[cn_host]]),
        ("longer", &[&[(CN, utf8, longer.as_bytes())], &[cn_host]]),
        ("longest_first", &[&[cn_host], &[(CN, utf8, b"x")]]),
        ("tie_last", &[&[tie], &[cn_host]]),
        ("tie_first", &[&[cn_host], &[tie]]),
        (
            "country",
            &[&[("2.5.4.6", Tag::PrintableString, b"US"), cn_host]],
        ),
        (
            "email",
            &[&[("1.2.840.113549.1.9.1", Tag::Ia5String, b"a@b.c"), cn_host]],
        ),
        (
            "serial",
            &[&[("2.5.4.5", Tag::PrintableString, b"1"), cn_host]],
        ),
        ("two_in_one", &[&[(CN, utf8, b"aa.other"), cn_host]]),
        ("locality", &[&[("2.5.4.7", utf8, b"x"), cn_host]]),
        ("bmp", &[&[(CN, Tag::BmpString, &bmp)]]),
    ];
    for (name, rdns) in subjects {
        let name = format!("cn-{name}");
        tls_signed(dir, &name, server, "ca", &["-days", "2"]);
        tls_to_v1_named(dir, &name, "ca", Some(tls_subject(rdns)));
    }
}

/// `<name>.csr` for `cn`, with the key `<key>.key`, which is made when it is not there yet.
fn tls_request(dir: &Path, name: &str, cn: &str, key: &str) {
    let (key, csr) = (format!("{key}.key"), format!("{name}.csr"));
    let subject = format!("/CN={cn}");
    let mut args = vec!["req", "-new", "-out", &csr, "-subj", &subject];
    if dir.join(&key).exists() {
        args.extend_from_slice(&["-key", &key]);
    } else {
        args.extend_from_slice(&["-newkey", "rsa:2048", "-nodes", "-keyout", &key]);
    }
    openssl(dir, &args);
}

/// A self-signed `<name>.crt` for `cn` with the extensions `ext`, valid from `start` to `end`, of the key `<key>.key`.
fn tls_dated_self_signed(
    dir: &Path,
    name: &str,
    cn: &str,
    key: &str,
    ext: &str,
    (start, end): (&str, &str),
) {
    tls_request(dir, name, cn, key);
    let (keyfile, csr, crt, cnf) = (
        format!("{key}.key"),
        format!("{name}.csr"),
        format!("{name}.crt"),
        format!("{name}.ext"),
    );
    std::fs::write(dir.join(&cnf), format!("[ext]\n{ext}")).unwrap();
    openssl(
        dir,
        &[
            "ca",
            "-selfsign",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-keyfile",
            &keyfile,
            "-in",
            &csr,
            "-extfile",
            &cnf,
            "-extensions",
            "ext",
            "-startdate",
            start,
            "-enddate",
            end,
            "-out",
            &crt,
        ],
    );
    if name != key {
        std::fs::copy(dir.join(&keyfile), dir.join(format!("{name}.key"))).unwrap();
    }
}

/// `<name>.crt` for `cn` with exactly the extensions `ext`, signed by `<ca>.crt`.
fn tls_with_extensions(dir: &Path, name: &str, cn: &str, ca: &str, ext: &str) {
    let cnf = format!("{name}.ext");
    std::fs::write(dir.join(&cnf), ext).unwrap();
    tls_signed(dir, name, cn, ca, &["-days", "2", "-extfile", &cnf]);
}

fn tls_write_certificate(path: &Path, der: &[u8]) {
    use base64::Engine;
    let base64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    );
    std::fs::write(path, pem).unwrap();
}

/// `<to>.crt` and `<to>.key`: the certificate `<from>.crt` with one bit of its signature flipped.
fn tls_broken_signature(dir: &Path, from: &str, to: &str) {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::from_pem_file(dir.join(format!("{from}.crt"))).unwrap();
    let mut der = der.to_vec();
    *der.last_mut().unwrap() ^= 1;
    tls_write_certificate(&dir.join(format!("{to}.crt")), &der);
    std::fs::copy(
        dir.join(format!("{from}.key")),
        dir.join(format!("{to}.key")),
    )
    .unwrap();
}

/// `<name>.crt` for `cn` of the CA `ca`, whose version field says `version`.
fn tls_of_version(dir: &Path, name: &str, cn: &str, ca: &str, version: u8, bare: bool) {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use x509_cert::der::{Decode, Encode, asn1::BitString};
    tls_signed(dir, name, cn, ca, &["-days", "2", "-extfile", "ext.cnf"]);
    let path = dir.join(format!("{name}.crt"));
    let der = CertificateDer::from_pem_file(&path).unwrap();
    let cert = x509_cert::Certificate::from_der(&der).unwrap();
    let mut tbs = cert.tbs_certificate;
    if bare {
        tbs.extensions = None;
    }
    let mut tbs = tbs.to_der().unwrap();
    // `[0] { INTEGER 2 }`, version 3, right after the sequence's four bytes of header.
    assert_eq!(tbs[4..9], [0xa0, 3, 2, 1, 2]);
    tbs[8] = version - 1;
    std::fs::write(dir.join("tbs.der"), &tbs).unwrap();
    let key = format!("{ca}.key");
    openssl(
        dir,
        &[
            "dgst", "-sha256", "-sign", &key, "-out", "tbs.sig", "tbs.der",
        ],
    );
    let signature = BitString::from_bytes(&std::fs::read(dir.join("tbs.sig")).unwrap()).unwrap();
    let mut content = tbs;
    content.extend(cert.signature_algorithm.to_der().unwrap());
    content.extend(signature.to_der().unwrap());
    let mut whole = vec![0x30, 0x82];
    whole.extend(u16::try_from(content.len()).unwrap().to_be_bytes());
    whole.extend(content);
    tls_write_certificate(&path, &whole);
}

/// Appends `<ca>.crt` to `<name>.crt`, so that the server sends it along.
fn tls_send_with(dir: &Path, name: &str, ca: &str) {
    let chain = [name, ca]
        .map(|f| std::fs::read_to_string(dir.join(format!("{f}.crt"))).unwrap())
        .concat();
    std::fs::write(dir.join(format!("{name}.crt")), chain).unwrap();
}

/// The certificates of the `shape_` cases: version 3 server certificates without a dNSName, trusted server
/// certificates that are expired or for clients only, and certificates of unusual shapes.
fn tls_shape_certificates(dir: &Path, server: &str, address: &str) {
    const PLAIN: &str = "basicConstraints=critical,CA:FALSE\n";
    const CA: &str = "basicConstraints=critical,CA:TRUE\n";
    const CONSTRAINED: &str =
        "basicConstraints=critical,CA:TRUE\nnameConstraints=critical,permitted;DNS:other.invalid\n";
    const PAST: (&str, &str) = ("20200101000000Z", "20200102000000Z");
    const FUTURE: (&str, &str) = ("20990101000000Z", "20990102000000Z");
    let san = std::fs::read_to_string(dir.join("ext.cnf")).unwrap();

    tls_with_extensions(dir, "nosan", server, "ca", PLAIN);
    tls_with_extensions(dir, "nosan-wrong", "other.invalid", "ca", PLAIN);
    tls_with_extensions(dir, "nosan-address", address, "ca", PLAIN);
    tls_broken_signature(dir, "nosan", "nosan-broken");
    // `ca.cnf`'s `ext` section names the server, so this one has its own.
    tls_request(dir, "nosan-expired", server, "nosan-expired");
    std::fs::write(dir.join("nosan-expired.ext"), format!("[ext]\n{PLAIN}")).unwrap();
    openssl(
        dir,
        &[
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-cert",
            "ca.crt",
            "-keyfile",
            "ca.key",
            "-in",
            "nosan-expired.csr",
            "-extfile",
            "nosan-expired.ext",
            "-extensions",
            "ext",
            "-startdate",
            PAST.0,
            "-enddate",
            PAST.1,
            "-out",
            "nosan-expired.crt",
        ],
    );
    for (name, names) in [
        ("san-email", "email:db@example.invalid"),
        ("san-ip", "IP:192.0.2.1"),
        ("san-other", "DNS:other.invalid"),
    ] {
        let ext = format!("{PLAIN}subjectAltName={names}\n");
        tls_with_extensions(dir, name, server, "ca", &ext);
    }
    for (mid, ext) in [("mid", CA), ("ncmid", CONSTRAINED)] {
        tls_with_extensions(dir, mid, &format!("keycloak-rs {mid}"), "ca", ext);
        let leaf = format!("nosan-{mid}");
        tls_with_extensions(dir, &leaf, server, mid, PLAIN);
        tls_send_with(dir, &leaf, mid);
    }
    // The same leaf without its issuer behind it: the issuer is then `sslrootcert` itself.
    tls_with_extensions(dir, "nosan-ncanchor", server, "ncmid", PLAIN);
    // Two common names, the server's last and first in the subject.
    let last = format!("other.invalid/CN={server}");
    let first = format!("{server}/CN=a");
    tls_with_extensions(dir, "two-cn-last", &last, "ca", PLAIN);
    tls_with_extensions(dir, "two-cn-first", &first, "ca", PLAIN);
    let uri = format!("{PLAIN}subjectAltName=URI:https://db.example.invalid\n");
    tls_with_extensions(dir, "san-uri", server, "ca", &uri);
    let other_address = format!("{PLAIN}subjectAltName=IP:192.0.2.1\n");
    tls_with_extensions(dir, "address-other-ip", address, "ca", &other_address);
    tls_self_signed(dir, "anchor-nc", "constrained anchor", CONSTRAINED);
    tls_with_extensions(dir, "nosan-ncroot", server, "anchor-nc", PLAIN);
    tls_ca(dir, "ca-twin", "keycloak-rs test CA");
    tls_signed(dir, "v1-mid", server, "mid", &["-days", "2"]);
    tls_to_v1(dir, "v1-mid", "mid");
    tls_send_with(dir, "v1-mid", "mid");

    let pinned = format!("{PLAIN}{san}");
    let eku = format!("{PLAIN}extendedKeyUsage=clientAuth\n{san}");
    let elsewhere = format!("{PLAIN}subjectAltName=DNS:other.invalid\n");
    for (name, key, ext, dates) in [
        ("pin-expired", "pin-expired", &pinned, PAST),
        ("pin-future", "pin-future", &pinned, FUTURE),
        ("pin-expired-name", "pin-expired-name", &elsewhere, PAST),
        ("pin-expired-other", "pin-expired-other", &pinned, PAST),
        // The pinned certificate's name and key, other bytes.
        (
            "pin-expired-renewed",
            "pin-expired",
            &pinned,
            ("20200101000000Z", "20200103000000Z"),
        ),
    ] {
        tls_dated_self_signed(dir, name, server, key, ext, dates);
    }
    tls_self_signed(dir, "pin-eku", server, &eku);
    tls_dated_self_signed(
        dir,
        "pin-expired-v1",
        server,
        "pin-expired-v1",
        &pinned,
        PAST,
    );
    tls_to_v1(dir, "pin-expired-v1", "pin-expired-v1");
    tls_broken_signature(dir, "pin-expired", "pin-expired-broken");

    tls_self_signed(dir, "anchor-case", "Case anchor", CA);
    std::fs::copy(dir.join("anchor-case.key"), dir.join("case-lower.key")).unwrap();
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "case-lower.key",
            "-days",
            "2",
            "-subj",
            "/CN=case anchor",
            "-out",
            "case-lower.crt",
        ],
    );
    tls_with_extensions(dir, "issuer-case", server, "case-lower", &pinned);
    tls_of_version(dir, "version-2", server, "ca", 2, false);
    tls_of_version(dir, "version-4", server, "ca", 4, false);
    tls_of_version(dir, "version-2-bare", server, "ca", 2, true);
    tls_of_version(dir, "version-4-bare", server, "ca", 4, true);
    let unnamed_issuer_key = format!("authorityKeyIdentifier=none\n{pinned}");
    tls_with_extensions(dir, "no-aki", server, "ca", &unnamed_issuer_key);
}

/// The test's certificates in `dir`: a CA, a server certificate it signs for the DNS names `names` (no address, so
/// that a connection to an address names a host the certificate does not carry), an expired one, an unrelated CA, a
/// client certificate for the database user from each CA, and the client key as pgjdbc reads it (DER PKCS#8
/// `client.pk8`, the same encrypted with the password `secret` in `client-enc.pk8`) and as PEM (`client.key`).
fn tls_certificates(dir: &Path, names: &[&str], address: &str) {
    std::fs::create_dir_all(dir).unwrap();
    tls_ca(dir, "ca", "keycloak-rs test CA");
    tls_ca(dir, "other", "keycloak-rs other CA");
    let san: Vec<String> = names.iter().map(|n| format!("DNS:{n}")).collect();
    std::fs::write(
        dir.join("ext.cnf"),
        format!("subjectAltName={}\n", san.join(",")),
    )
    .unwrap();
    std::fs::write(
        dir.join("ca.cnf"),
        format!(
            "[ca]\ndefault_ca=dflt\n[dflt]\ndatabase=index.txt\nnew_certs_dir=.\nserial=serial.txt\n\
             default_md=sha256\npolicy=any\nunique_subject=no\n[any]\ncommonName=supplied\n\
             [ext]\nsubjectAltName={}\n",
            san.join(",")
        ),
    )
    .unwrap();
    std::fs::write(dir.join("index.txt"), "").unwrap();
    std::fs::write(dir.join("serial.txt"), "01\n").unwrap();
    tls_signed(
        dir,
        "server",
        names[0],
        "ca",
        &["-days", "2", "-extfile", "ext.cnf"],
    );
    tls_signed_dated(
        dir,
        "server-expired",
        names[0],
        "ca",
        "20200101000000Z",
        "20200102000000Z",
    );
    tls_signed_dated(
        dir,
        "server-future",
        names[0],
        "ca",
        "20990101000000Z",
        "20990102000000Z",
    );
    // Version 3 certificates whatever OpenSSL makes them: before 3.2 `x509 -req` without extensions wrote version 1,
    // which rustls' parser refuses (and keyclaw with it) while the JDK reads it.
    std::fs::write(dir.join("client-ext.cnf"), "basicConstraints=CA:FALSE\n").unwrap();
    let client_args = ["-days", "2", "-extfile", "client-ext.cnf"];
    tls_signed(dir, "client", DB_USER, "ca", &client_args);
    tls_signed(dir, "other-client", DB_USER, "other", &client_args);
    for (from, to, encrypt) in [
        ("client.key", "client.pk8", false),
        ("client.key", "client-enc.pk8", true),
        ("other-client.key", "other-client.pk8", false),
    ] {
        let mut args = vec![
            "pkcs8", "-topk8", "-inform", "PEM", "-outform", "DER", "-in", from, "-out", to,
        ];
        if encrypt {
            args.extend_from_slice(&["-passout", "pass:secret"]);
        } else {
            args.push("-nocrypt");
        }
        openssl(dir, &args);
    }
    // PKCS#12 client keys (password `secret`), and malformed files.
    for (from_crt, from_key, to) in [
        ("client.crt", "client.key", "client.p12"),
        ("client.crt", "client.key", "client-upper.P12"),
        ("other-client.crt", "other-client.key", "other-client.p12"),
    ] {
        openssl(
            dir,
            &[
                "pkcs12",
                "-export",
                "-in",
                from_crt,
                "-inkey",
                from_key,
                "-out",
                to,
                "-passout",
                "pass:secret",
            ],
        );
    }
    // The alias pgjdbc's `PKCS12KeyManager` looks the key up by is `user`.
    for (from_crt, from_key, to, pass, extra) in [
        (
            "client.crt",
            "client.key",
            "client-user.p12",
            "pass:secret",
            &[][..],
        ),
        (
            "other-client.crt",
            "other-client.key",
            "other-client-user.p12",
            "pass:secret",
            &[][..],
        ),
        (
            "client.crt",
            "client.key",
            "client-user-empty.p12",
            "pass:",
            &[][..],
        ),
        (
            "client.crt",
            "client.key",
            "client-user-legacy.p12",
            "pass:secret",
            &[
                "-keypbe",
                "PBE-SHA1-3DES",
                "-certpbe",
                "PBE-SHA1-3DES",
                "-macalg",
                "sha1",
            ][..],
        ),
    ] {
        let mut args = vec![
            "pkcs12", "-export", "-name", "user", "-in", from_crt, "-inkey", from_key, "-out", to,
            "-passout", pass,
        ];
        args.extend_from_slice(extra);
        openssl(dir, &args);
    }
    std::fs::copy(dir.join("client-user.p12"), dir.join("client-user.pfx")).unwrap();
    std::fs::copy(dir.join("client.p12"), dir.join("client.pfx")).unwrap();
    std::fs::copy(dir.join("client.pk8"), dir.join("pkcs8.p12")).unwrap();
    openssl(
        dir,
        &["x509", "-in", "ca.crt", "-outform", "DER", "-out", "ca.der"],
    );
    let (ca_pem, other_pem) = (
        std::fs::read_to_string(dir.join("ca.crt")).unwrap(),
        std::fs::read_to_string(dir.join("other.crt")).unwrap(),
    );
    std::fs::write(dir.join("both.crt"), format!("{ca_pem}{other_pem}")).unwrap();
    std::fs::write(dir.join("garbage.p12"), b"this is not a keystore\n").unwrap();
    std::fs::write(dir.join("garbage.crt"), b"this is not a certificate\n").unwrap();
    std::fs::write(dir.join("garbage.pk8"), b"this is not a key\n").unwrap();
    std::fs::write(dir.join("empty.crt"), b"").unwrap();
    std::fs::write(dir.join("empty.pk8"), b"").unwrap();
    // A DER SEQUENCE of one integer: a well-formed element that is no key.
    std::fs::write(dir.join("sequence.pk8"), [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    let pk8 = std::fs::read(dir.join("client.pk8")).unwrap();
    std::fs::write(dir.join("truncated.pk8"), &pk8[..pk8.len() / 2]).unwrap();
    let crt = std::fs::read_to_string(dir.join("ca.crt")).unwrap();
    std::fs::write(
        dir.join("pem-bad.crt"),
        format!(
            "{}\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            crt.trim_end()
        ),
    )
    .unwrap();
    // A version 1 certificate names one host, in its CN: the name this run connects to (the container's on the
    // oracle's network, `localhost` from the host).
    tls_v1_certificates(dir, names[usize::from(!recording())]);
    tls_review_certificates(dir, names[usize::from(!recording())]);
    tls_unusual_certificates(dir, names[usize::from(!recording())]);
    tls_shape_certificates(dir, names[usize::from(!recording())], address);
    // Readable by the oracle's user once copied into its container.
    for entry in std::fs::read_dir(dir).unwrap() {
        use std::os::unix::fs::PermissionsExt;
        let path = entry.unwrap().path();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

/// Runs `docker args`, failing the test on an error.
fn docker_checked(args: &[&str]) {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Puts `dir`'s `files` into `pg`'s `/etc/pg-tls`, owned by the server's user.
fn copy_server_files(pg: &Pg, dir: &Path, files: &[&str]) {
    docker_checked(&["exec", "-u", "0", &pg.name, "mkdir", "-p", "/etc/pg-tls"]);
    for file in files {
        let from = dir.join(file);
        docker_checked(&[
            "cp",
            from.to_str().unwrap(),
            &format!("{}:/etc/pg-tls/{file}", pg.name),
        ]);
    }
    docker_checked(&[
        "exec",
        "-u",
        "0",
        &pg.name,
        "chown",
        "-R",
        "postgres:postgres",
        "/etc/pg-tls",
    ]);
    docker_checked(&[
        "exec",
        "-u",
        "0",
        &pg.name,
        "sh",
        "-c",
        "chmod 600 /etc/pg-tls/*.key",
    ]);
}

/// Sets `pg`'s server up as `server` says (a configuration reload, no restart). `pg_hba.conf` keeps trusting the
/// local socket, which the test's own `psql` uses.
fn configure_tls_server(pg: &Pg, dir: &Path, server: TlsServer) {
    if server == TlsServer::Plain {
        // Back to a server without TLS, whatever the previous set-up was.
        if pg.psql("postgres", "SHOW ssl").trim() != "off" {
            pg.psql("postgres", "ALTER SYSTEM SET ssl = off");
            pg.psql("postgres", "SELECT pg_reload_conf()");
            let deadline = Instant::now() + Duration::from_secs(60);
            while pg.psql("postgres", "SHOW ssl").trim() != "off" {
                assert!(Instant::now() < deadline, "the plain set-up did not apply");
                std::thread::sleep(Duration::from_millis(250));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        return;
    }
    copy_server_files(
        pg,
        dir,
        &[
            "server.crt",
            "server.key",
            "server-expired.crt",
            "server-expired.key",
            "server-future.crt",
            "server-future.key",
            "server-v1.crt",
            "server-v1.key",
            "server-v1ca.crt",
            "server-v1ca.key",
            "server-v1ca-expired.crt",
            "server-v1ca-expired.key",
            "server-v1mid.crt",
            "server-v1mid.key",
            "server-v1-expired.crt",
            "server-v1-expired.key",
            "server-v1-v1ca.crt",
            "server-v1-v1ca.key",
            "server-v1-name.crt",
            "server-v1-name.key",
            "server-v1-nc.crt",
            "server-v1-nc.key",
            "ca.crt",
        ],
    );
    let leaf;
    if let TlsServer::Leaf(name) = server {
        copy_server_files(pg, dir, &[&format!("{name}.crt"), &format!("{name}.key")]);
    }
    let (cert, key) = match server {
        TlsServer::Expired => ("server-expired.crt", "server-expired.key"),
        TlsServer::NotYetValid => ("server-future.crt", "server-future.key"),
        TlsServer::ServerV1 | TlsServer::ServerV1Tls12 => ("server-v1.crt", "server-v1.key"),
        TlsServer::ServerV1Expired => ("server-v1-expired.crt", "server-v1-expired.key"),
        TlsServer::ServerV1OfV1Root => ("server-v1-v1ca.crt", "server-v1-v1ca.key"),
        TlsServer::ServerV1Name => ("server-v1-name.crt", "server-v1-name.key"),
        TlsServer::ServerV1Constrained => ("server-v1-nc.crt", "server-v1-nc.key"),
        TlsServer::ServerV1Root => ("server-v1ca.crt", "server-v1ca.key"),
        TlsServer::ServerV1RootExpired => ("server-v1ca-expired.crt", "server-v1ca-expired.key"),
        TlsServer::ServerV1Issuer => ("server-v1mid.crt", "server-v1mid.key"),
        TlsServer::Leaf(name) => {
            leaf = (format!("{name}.crt"), format!("{name}.key"));
            (leaf.0.as_str(), leaf.1.as_str())
        }
        _ => ("server.crt", "server.key"),
    };
    let ca = if server == TlsServer::ClientCert {
        "/etc/pg-tls/ca.crt"
    } else {
        ""
    };
    let hba = match server {
        TlsServer::ClientCert => "hostssl all all all scram-sha-256 clientcert=verify-full",
        TlsServer::HostSslOnly => "hostssl all all all scram-sha-256",
        TlsServer::HostNoSslOnly => "hostnossl all all all scram-sha-256",
        _ => "host all all all scram-sha-256",
    };
    let hba_contents = format!("local all all trust\n{hba}\n");
    let hba_file = pg.psql("postgres", "SHOW hba_file").trim().to_owned();
    // Written through `exec`, not `docker cp`: with the data directory on a tmpfs (KEYCLOAK_RS_PG_TMPFS=1, CI) `cp`
    // cannot see the mount and fails with "Could not find the file".
    let mut writer = std::process::Command::new("docker")
        .args([
            "exec",
            "-i",
            "-u",
            "0",
            &pg.name,
            "sh",
            "-c",
            "cat > \"$0\" && chown postgres:postgres \"$0\"",
            &hba_file,
        ])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("docker exec");
    {
        use std::io::Write;
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(hba_contents.as_bytes())
            .unwrap();
    }
    let written = writer.wait_with_output().unwrap();
    assert!(
        written.status.success(),
        "writing {hba_file}: {}",
        String::from_utf8_lossy(&written.stderr)
    );
    // A server that cannot load the new files keeps its old certificate, whatever `SHOW` answers.
    let not_reloaded = || {
        let logs = docker(&["logs", &pg.name]);
        String::from_utf8_lossy(&logs.stderr)
            .matches("SSL configuration was not reloaded")
            .count()
    };
    let refused_before = not_reloaded();
    pg.psql(
        "postgres",
        &format!("ALTER SYSTEM SET ssl_cert_file = '/etc/pg-tls/{cert}'"),
    );
    pg.psql(
        "postgres",
        &format!("ALTER SYSTEM SET ssl_key_file = '/etc/pg-tls/{key}'"),
    );
    pg.psql(
        "postgres",
        &format!("ALTER SYSTEM SET ssl_ca_file = '{ca}'"),
    );
    let max_protocol = if server == TlsServer::ServerV1Tls12 {
        "TLSv1.2"
    } else {
        ""
    };
    pg.psql(
        "postgres",
        &format!("ALTER SYSTEM SET ssl_max_protocol_version = '{max_protocol}'"),
    );
    pg.psql("postgres", "ALTER SYSTEM SET ssl = on");
    pg.psql("postgres", "SELECT pg_reload_conf()");
    let deadline = Instant::now() + Duration::from_secs(60);
    while pg.psql("postgres", "SHOW ssl").trim() != "on"
        || pg.psql("postgres", "SHOW ssl_cert_file").trim() != format!("/etc/pg-tls/{cert}")
        || pg.psql("postgres", "SHOW ssl_ca_file").trim() != ca
        || pg.psql("postgres", "SHOW ssl_max_protocol_version").trim() != max_protocol
    {
        assert!(
            Instant::now() < deadline,
            "the TLS set-up {server:?} did not apply"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    // The reload reaches new backends through the postmaster; give it a moment past the settings' visibility.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        not_reloaded(),
        refused_before,
        "the server did not load {cert}"
    );
}

/// Whether the server's connections to `db` other than this query's use TLS: the distinct `pg_stat_ssl.ssl` values.
fn tls_in_use(pg: &Pg, db: &str) -> Vec<bool> {
    let out = pg.psql(
        "postgres",
        &format!(
            "SELECT DISTINCT s.ssl FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) \
             WHERE a.datname = '{db}' AND a.pid <> pg_backend_pid() ORDER BY 1"
        ),
    );
    out.lines().map(|l| l.trim() == "t").collect()
}

/// The oracle on `pg`'s network with `args`, the files of `dir` copied to [`ORACLE_CERTS`] and, when given, those of
/// `home` to [`ORACLE_USER_HOME`] before it starts; `during` runs once it has started.
fn run_oracle_with_certs(
    pg: &Pg,
    dir: &Path,
    home: Option<&Path>,
    args: &[&str],
    during: &mut dyn FnMut(),
) -> Run {
    let oracle = Container::named(unique("oracle-tls"));
    let image = oracle_image();
    let mut cmd: Vec<&str> = vec![
        "create",
        "--name",
        &oracle.name,
        "--network",
        &pg.network,
        &image,
        "start",
        "--optimized",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend_from_slice(args);
    assert!(docker(&cmd).status.success(), "docker create");
    let from = format!("{}/.", dir.to_str().unwrap());
    let to = format!("{}:{ORACLE_CERTS}", oracle.name);
    assert!(docker(&["cp", &from, &to]).status.success(), "docker cp");
    if let Some(home) = home {
        let from = format!("{}/.", home.to_str().unwrap());
        let to = format!("{}:{ORACLE_USER_HOME}", oracle.name);
        assert!(docker(&["cp", &from, &to]).status.success(), "docker cp");
    }
    assert!(
        docker(&["start", &oracle.name]).status.success(),
        "docker start"
    );
    let deadline = Instant::now() + startup_timeout();
    let started = loop {
        let logs = docker(&["logs", &oracle.name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break true;
        }
        let running = docker(&["inspect", "-f", "{{.State.Running}}", &oracle.name]);
        if String::from_utf8_lossy(&running.stdout).trim() != "true" {
            break false;
        }
        assert!(
            Instant::now() < deadline,
            "the oracle did not start in time"
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    if started {
        during();
        let _ = docker(&["stop", "-t", "30", &oracle.name]);
    }
    let waited = docker(&["wait", &oracle.name]);
    let exit = String::from_utf8_lossy(&waited.stdout).trim().parse().ok();
    let logs = docker(&["logs", &oracle.name]);
    Run {
        started,
        exit,
        stdout: String::from_utf8_lossy(&logs.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&logs.stderr).into_owned(),
    }
}

/// TLS to PostgreSQL follows pgjdbc's SSL properties as the oracle's driver does (`sslmode`, `ssl`, `sslrootcert`,
/// the client certificate and key properties and their defaults under the user home, `sslfactory`, `sslnegotiation`,
/// `prefer`'s and `allow`'s second attempt): whether the connections use TLS, and the failures' lines (the certificate
/// directory, the user home and the hosts masked). `KEYCLOAK_RS_TLS_CASE=<substring>` runs (or records) only the
/// matching cases (a comma separates alternatives); the server is still set up through every stage.
#[test]
fn tls_follows_the_ssl_options_as_the_oracle() {
    if needs_docker("the TLS comparison (it turns TLS on in its own server)") {
        return;
    }
    let only = std::env::var("KEYCLOAK_RS_TLS_CASE").unwrap_or_default();
    let pg = Pg::start("tls");
    let certs = std::env::temp_dir().join(unique("tls-certs"));
    let _ = std::fs::remove_dir_all(&certs);
    let address_of_server = if recording() {
        docker_inspect_address(&pg.name)
    } else {
        "127.0.0.1".to_owned()
    };
    tls_certificates(&certs, &[&pg.name, "localhost"], &address_of_server);
    let address = regex::Regex::new(r"The hostname \S+ could not").unwrap();
    let hba_host = regex::Regex::new(r#"host "[^"]*""#).unwrap();
    // The CA certificate as a URL-encoded value (`{ca-pem}`), for `sslfactoryarg`'s inline form.
    let ca_pem: String = std::fs::read(certs.join("ca.crt"))
        .unwrap()
        .iter()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => (*b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect();
    let mut outcomes = serde_json::Map::new();
    let mut server = TlsServer::Plain;
    for (name, properties, host, case_server, home_files) in TLS_CASES {
        if *case_server != server {
            configure_tls_server(&pg, &certs, *case_server);
            server = *case_server;
        }
        if !only.split(',').any(|part| name.contains(part)) {
            continue;
        }
        // A fresh user home per case: pgjdbc's defaults under it are part of the case.
        let user_home = std::env::temp_dir().join(unique("tls-home"));
        std::fs::create_dir_all(&user_home).unwrap();
        if *home_files {
            let dot = user_home.join(".postgresql");
            std::fs::create_dir_all(&dot).unwrap();
            std::fs::copy(certs.join("client.crt"), dot.join("postgresql.crt")).unwrap();
            std::fs::copy(certs.join("client.pk8"), dot.join("postgresql.pk8")).unwrap();
        }
        let mut in_use = Vec::new();
        let (run, certs_seen, home_seen) = if recording() {
            let host = if *host == "name" {
                pg.name.clone()
            } else {
                docker_inspect_address(&pg.name)
            };
            let url = format!(
                "--db-url=jdbc:postgresql://{host}:5432/{DB_NAME}{}",
                properties
                    .replace("{certs}", ORACLE_CERTS)
                    .replace("{ca-pem}", &ca_pem)
            );
            let args = [
                url.as_str(),
                "--db-username=keycloak",
                "--db-password=password",
            ];
            let home = home_files.then_some(user_home.as_path());
            let run = run_oracle_with_certs(&pg, &certs, home, &args, &mut || {
                in_use = tls_in_use(&pg, DB_NAME)
            });
            (run, ORACLE_CERTS.to_owned(), ORACLE_USER_HOME.to_owned())
        } else {
            let host = if *host == "name" {
                "localhost"
            } else {
                "127.0.0.1"
            };
            let certs_dir = certs.to_str().unwrap().to_owned();
            let url = format!(
                "--db-url=jdbc:postgresql://{host}:{}/{}{}",
                pg.port,
                pg.db(DB_NAME),
                properties
                    .replace("{certs}", &certs_dir)
                    .replace("{ca-pem}", &ca_pem)
            );
            let args = vec![
                "--db=postgres".to_owned(),
                url,
                "--db-username=keycloak".to_owned(),
                "--db-password=password".to_owned(),
            ];
            let home = user_home.to_str().unwrap().to_owned();
            let run = run_rs_in(&args, &[("HOME", home.as_str())], &[], &mut |_| {
                in_use = tls_in_use(&pg, &pg.db(DB_NAME))
            });
            (run, certs_dir, home)
        };
        let _ = std::fs::remove_dir_all(&user_home);
        let errors: Vec<String> = handler_lines(&run)
            .iter()
            .map(|l| {
                let l = l
                    .replace(&certs_seen, "{{certs}}")
                    .replace(&home_seen, "{{user-home}}");
                let l = address.replace(&l, "The hostname {{host}} could not");
                hba_host.replace(&l, "host \"{{host}}\"").into_owned()
            })
            .collect();
        outcomes.insert(
            name.to_string(),
            serde_json::json!({
                "started": run.started,
                "exit": run.exit,
                "errors": errors,
                "tls": in_use,
            }),
        );
    }
    let _ = std::fs::remove_dir_all(&certs);
    let path = tls_golden_path();
    let mut golden: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| Value::Object(Default::default()));
    if recording() {
        golden.as_object_mut().unwrap().extend(outcomes);
        write_json(&path, &golden);
        return;
    }
    let mut failed = Vec::new();
    for (name, outcome) in &outcomes {
        if let Some((_, refusal)) = TLS_OTHERWISE.iter().find(|(case, _)| case == name) {
            assert_ne!(
                *outcome, golden[name],
                "case {name} answers as the oracle now"
            );
            let lines = outcome["errors"].to_string();
            if outcome["started"] != serde_json::json!(refusal.is_none())
                || refusal.is_some_and(|text| !lines.contains(text))
            {
                failed.push(format!("case {name}:\n  actual   {outcome}"));
            }
        } else if *outcome != golden[name] {
            failed.push(format!(
                "case {name}:\n  expected {}\n  actual   {outcome}",
                golden[name]
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The container's address on its network (a host name its certificate does not carry).
fn docker_inspect_address(name: &str) -> String {
    let out = docker(&[
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        name,
    ]);
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}
