//! Updating an outdated MariaDB or MySQL schema, against throwaway `mariadb:11.8` and `mysql:8.4`
//! containers. The fixtures `tests/mysql/old-<version>-<vendor>.sql` are dumps of databases Keycloak 25.0.6, 26.0.8 and 26.2.5
//! initialised; the goldens `tests/mysql/upgrade-<version>-<vendor>.golden.txt` are what the oracle
//! (`quay.io/keycloak/keycloak:26.5.3`, default `update` strategy) leaves of them (recorded by `probe.sh` of the
//! item, same dump format as `src/storage/mysql/golden/record.sh`). keyclaw's start on a restored fixture ends with
//! the same schema, changelog rows (order, checksums) and model versions. With `manual` it writes the oracle's
//! incremental script (`tests/mysql/manual-<version>-<vendor>.golden.sql`).
//!
//! Opt-in (needs Docker): `KEYCLOAK_RS_MYSQL=1 cargo test --test mysql_upgrade`; plain `cargo test` returns at once.

mod postgres_support;

use postgres_support::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_MYSQL").is_some()
}

const MARIADB_IMAGE: &str = "mirror.gcr.io/mariadb:11.8";
const MYSQL_IMAGE: &str = "mirror.gcr.io/mysql:8.4";

struct Server {
    _guard: Container,
    name: String,
    vendor: &'static str,
    port: u16,
}

impl Server {
    fn start(vendor: &'static str) -> Server {
        let name = format!(
            "keycloak-rs-1218-t-{vendor}-{}-{}",
            std::process::id(),
            free_port()
        );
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
        let mut args = vec!["run", "-d", "--name", &name, "-p", "127.0.0.1::3306"];
        for e in &env {
            args.extend(["-e", e]);
        }
        args.push(image);
        let out = docker(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let port: u16 = String::from_utf8_lossy(&docker(&["port", &name, "3306/tcp"]).stdout)
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("published port");
        let server = Server {
            _guard: guard,
            name,
            vendor,
            port,
        };
        let started = Instant::now();
        let deadline = started + Duration::from_secs(180);
        loop {
            let probe = server.sql_raw("SELECT 1");
            if probe.status.success() {
                break;
            }
            if Instant::now() >= deadline {
                database_not_ready(&server.name, vendor, started, Some(&probe));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        server
    }

    fn client(&self) -> &'static str {
        if self.vendor == "mariadb" {
            "mariadb"
        } else {
            "mysql"
        }
    }

    fn sql_raw(&self, sql: &str) -> std::process::Output {
        Command::new("docker")
            .args([
                "exec",
                &self.name,
                self.client(),
                "-uroot",
                "-proot",
                "-h127.0.0.1",
                "-N",
                "-B",
                "test",
                "-e",
                sql,
            ])
            .output()
            .expect("docker exec")
    }

    fn sql(&self, sql: &str) -> String {
        let out = self.sql_raw(sql);
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() || !text.contains("no space left on device"),
            "{sql}: the Docker VM's disk is full (free space on its root, e.g. `df -h /` inside the VM): {text}"
        );
        assert!(
            out.status.success(),
            "{sql}: exec {:?}\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// Loads a dump of a database Keycloak initialised into `test`.
    fn restore(&self, fixture: &str) {
        let file = manifest_dir().join("tests/mysql").join(fixture);
        let mut child = Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.name,
                self.client(),
                "-uroot",
                "-proot",
                "-h127.0.0.1",
                "test",
            ])
            .stdin(Stdio::from(std::fs::File::open(&file).expect("fixture")))
            .stderr(Stdio::piped())
            .spawn()
            .expect("docker exec");
        let status = child.wait().expect("restore");
        assert!(status.success(), "restoring {fixture}");
    }

    fn args(&self) -> Vec<String> {
        vec![
            format!("--db={}", self.vendor),
            format!(
                "--db-url=jdbc:{}://127.0.0.1:{}/test",
                self.vendor, self.port
            ),
            "--db-username=test".into(),
            "--db-password=test".into(),
        ]
    }
}

fn run(server: &Server, extra: &[&str]) -> Run {
    let mut args = server.args();
    args.extend(extra.iter().map(|s| s.to_string()));
    run_rs(&args)
}

/// The canonical text of the database, in the format of `record.sh` (random model tags dropped).
fn dump(server: &Server) -> String {
    let mut out = String::new();
    let mut tables: Vec<String> = server
        .sql("SHOW TABLES")
        .lines()
        .map(str::to_owned)
        .collect();
    tables.sort();
    let auto = regex::Regex::new(r" AUTO_INCREMENT=\d+").unwrap();
    for t in tables {
        out.push_str(&format!("-- {t}\n"));
        let create = server.sql(&format!("SHOW CREATE TABLE `{t}`"));
        let create = create.split_once('\t').map_or(create.as_str(), |(_, c)| c);
        out.push_str(&auto.replace_all(&create.replace("\\n", "\n"), ""));
        out.push_str("\n\n");
    }
    out.push_str("-- DATABASECHANGELOG\n");
    out.push_str(&server.sql("SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,IFNULL(CONTEXTS,'NULL'),IFNULL(LABELS,'NULL'),LIQUIBASE,IFNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED"));
    out.push_str("\n-- DATABASECHANGELOGLOCK\n");
    out.push_str(
        &server
            .sql("SELECT ID,LOCKED,IFNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID"),
    );
    // The user profile components, as the oracle leaves them (the 24.0.0 migrator writes the NAME NULL).
    out.push_str("\n-- USER_PROFILE_COMPONENT\n");
    out.push_str(&server.sql("SELECT IFNULL(NAME,'NULL'),PROVIDER_ID,IFNULL(SUB_TYPE,'NULL') FROM COMPONENT WHERE PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider' ORDER BY REALM_ID,ID"));
    out.push_str("\n-- MIGRATION_MODEL\n");
    out.push_str(&format!(
        "{}\n",
        server.sql("SELECT VERSION FROM MIGRATION_MODEL ORDER BY VERSION")
    ));
    out
}

/// A golden of `record.sh`, its model rows `<tag>\t<version>` reduced to the versions.
fn golden(file: &str) -> String {
    let text = std::fs::read_to_string(manifest_dir().join("tests/mysql").join(file)).unwrap();
    let (head, tail) = text.rsplit_once("-- MIGRATION_MODEL\n").unwrap();
    let mut versions: Vec<&str> = tail.lines().filter_map(|l| l.rsplit('\t').next()).collect();
    versions.sort();
    format!("{head}-- MIGRATION_MODEL\n{}\n", versions.join("\n"))
}

fn first_difference(a: &str, b: &str) -> String {
    for (n, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}:\n  keyclaw: {x}\n  oracle:  {y}", n + 1);
        }
    }
    format!(
        "lengths {} vs {} lines",
        a.lines().count(),
        b.lines().count()
    )
}

fn upgrade(vendor: &'static str, old: &str) {
    let server = Server::start(vendor);
    server.restore(&format!("old-{old}-{vendor}.sql"));
    let started = run(&server, &[]);
    assert!(started.started, "{started:?}");
    let after = dump(&server);
    let want = golden(&format!("upgrade-{old}-{vendor}.golden.txt"));
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("upgrade-{old}-{vendor}.actual.txt")),
            &after,
        );
    }
    assert!(
        after == want,
        "{vendor} from {old}: schema differs: {}",
        first_difference(&after, &want)
    );
    // The data migrators of 26.1.0 and 26.3.0 ran on every realm.
    let realms = server.sql("SELECT COUNT(*) FROM REALM");
    assert_eq!(
        server.sql("SELECT COUNT(*) FROM CLIENT_SCOPE WHERE NAME = 'service_account'"),
        realms
    );
    assert_eq!(
        server.sql("SELECT COUNT(*) FROM REQUIRED_ACTION_PROVIDER WHERE ALIAS = 'idp_link'"),
        realms
    );
    assert_eq!(
        server.sql(
            "SELECT COUNT(*) FROM PROTOCOL_MAPPER_CONFIG WHERE PROTOCOL_MAPPER_ID IN \
             (SELECT m.ID FROM PROTOCOL_MAPPER m JOIN CLIENT_SCOPE s ON s.ID = m.CLIENT_SCOPE_ID \
              WHERE s.NAME = 'service_account')"
        ),
        (6 * 3 * realm_count(&realms)).to_string()
    );
    // The 26.0.0 migrator: the admin console and admin CLI clients of every realm take the lightweight token.
    assert_eq!(
        server.sql(
            "SELECT COUNT(*) FROM CLIENT_ATTRIBUTES a JOIN CLIENT c ON c.ID = a.CLIENT_ID \
             WHERE a.NAME = 'client.use.lightweight.access.token.enabled' AND a.VALUE = 'true' \
             AND c.CLIENT_ID IN ('security-admin-console', 'admin-cli') AND c.FULL_SCOPE_ALLOWED = 1"
        ),
        (2 * realm_count(&realms)).to_string()
    );
    // The 25.0.0 migrator (from a model older than 25): every realm has the `basic` scope, a default scope of the
    // realm and of the OpenID Connect clients that are not bearer-only.
    if old.starts_with("24.") || old.starts_with("23.") {
        assert_eq!(
            server.sql("SELECT COUNT(*) FROM CLIENT_SCOPE WHERE NAME = 'basic'"),
            realms
        );
        assert_eq!(
            server.sql(
                "SELECT COUNT(*) FROM CLIENT c WHERE c.PROTOCOL = 'openid-connect' AND c.BEARER_ONLY = 0 \
                 AND NOT EXISTS (SELECT 1 FROM CLIENT_SCOPE_CLIENT x JOIN CLIENT_SCOPE s ON s.ID = x.SCOPE_ID \
                 WHERE x.CLIENT_ID = c.ID AND s.NAME = 'basic' AND x.DEFAULT_SCOPE = 1)"
            ),
            "0"
        );
    }
    // The 24.0.0 migrator: the oracle leaves the NAME of the user profile component NULL (the PostgreSQL goldens
    // show the same). Only a model older than 24 runs the migrator.
    if old.starts_with("23.") {
        let user_profile =
            "FROM COMPONENT WHERE PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider'";
        assert_eq!(
            server.sql(&format!(
                "SELECT COUNT(*) {user_profile} AND NAME IS NOT NULL"
            )),
            "0",
            "{vendor}: the user profile component of a 23.x upgrade has a name"
        );
        assert_eq!(
            server.sql(&format!("SELECT COUNT(*) {user_profile} AND NAME IS NULL")),
            realms
        );
    }
    let second = run(&server, &[]);
    assert!(second.started, "{second:?}");
    assert!(
        dump(&server) == want,
        "{vendor}: a second start changed the database"
    );
}

fn realm_count(n: &str) -> usize {
    n.parse().unwrap()
}

/// The recorded script with the per-run fields blanked and the database named alike.
fn masked(script: &str, database: &str) -> String {
    let deployment = regex::Regex::new(r"'\d{10}'\);$").unwrap();
    script
        .replace("kc.", &format!("{database}."))
        .lines()
        .map(|l| {
            if l.starts_with("--  Ran at: ") {
                "--  Ran at: {{ran-at}}".to_owned()
            } else if l.starts_with("--  Against: ") {
                "--  Against: {{against}}".to_owned()
            } else {
                deployment.replace(l, "'{{deployment}}');").into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn manual(vendor: &'static str, old: &str) {
    manual_of(vendor, old, "", &[]);
}

/// Duplicate `MIGRATION_MODEL` rows the 26.2.6 change sets delete: two older rows of the stored version, and two
/// rows of one `UPDATE_TIME`.
fn duplicate_rows(old: &str) -> Vec<String> {
    [
        ("BBBBB", old, 10),
        ("CCCCC", old, 20),
        ("DDDDD", "24.0.5", 5),
        ("EEEEE", "24.0.4", 5),
    ]
    .iter()
    .map(|(id, version, shift)| {
        format!(
            "INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) \
             SELECT '{id}', '{version}', UPDATE_TIME - {shift} FROM MIGRATION_MODEL \
             WHERE ID NOT IN ('BBBBB', 'CCCCC', 'DDDDD', 'EEEEE')"
        )
    })
    .collect()
}

/// 45 rows older than the stored one with the stored version: the 26.2.6 change set deletes them in chunks of 20, the
/// ids in the iteration order of its `HashSet` (recorded from the oracle, `dups45.sh`).
fn many_duplicate_rows() -> Vec<String> {
    (1..=45)
        .map(|i| {
            format!(
                "INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) \
                 SELECT 'D{i:04}', '25.0.6', UPDATE_TIME - {i} FROM \
                 (SELECT UPDATE_TIME FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC LIMIT 1) t"
            )
        })
        .collect()
}

/// Identity providers of Keycloak 25 keep the organization id and the hide-on-login flags in their config.
fn legacy_idp_rows() -> Vec<String> {
    vec![
        "INSERT INTO IDENTITY_PROVIDER (INTERNAL_ID, PROVIDER_ALIAS, PROVIDER_ID, REALM_ID) \
         SELECT 'idp-1', 'a', 'oidc', ID FROM REALM UNION ALL SELECT 'idp-2', 'b', 'oidc', ID FROM REALM \
         UNION ALL SELECT 'idp-3', 'c', 'oidc', ID FROM REALM"
            .into(),
        "INSERT INTO IDENTITY_PROVIDER_CONFIG (IDENTITY_PROVIDER_ID, VALUE, NAME) VALUES \
         ('idp-1','org-1','kc.org'),('idp-1','true','hideOnLoginPage'),('idp-2','true','kc.org.broker.public'),\
         ('idp-2','it''s','kc.org'),('idp-3','false','kc.org.broker.public'),('idp-3','false','hideOnLoginPage')"
            .into(),
    ]
}

/// `golden_kind` names the golden (`manual-<old>-<kind>…`); `setup` runs on the restored fixture first.
fn manual_of(vendor: &'static str, old: &str, golden_kind: &str, setup: &[String]) {
    let server = Server::start(vendor);
    server.restore(&format!("old-{old}-{vendor}.sql"));
    for sql in setup {
        server.sql(sql);
    }
    let before = server.sql("SELECT COUNT(*) FROM DATABASECHANGELOG");
    let dir = std::env::temp_dir().join(unique("mysql-upgrade-export"));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("update.sql");
    let export = format!(
        "--spi-connections-jpa-quarkus-migration-export={}",
        file.display()
    );
    let run = run(
        &server,
        &[
            "--spi-connections-jpa-quarkus-migration-strategy=manual",
            &export,
        ],
    );
    let script = std::fs::read_to_string(&file);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l == &format!(
            "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ERROR: Database not up-to-date, please migrate database with {}",
            file.display()
        )),
        "{run:?}"
    );
    let script = script.unwrap_or_else(|e| panic!("no export: {e}\n{run:?}"));
    let want = std::fs::read_to_string(manifest_dir().join(format!(
        "tests/mysql/manual-{old}-{golden_kind}{vendor}.golden.sql"
    )))
    .unwrap();
    let (expected, actual) = (masked(&want, "test"), masked(&script, "test"));
    if let Some((n, (e, a))) = expected
        .lines()
        .zip(actual.lines())
        .enumerate()
        .find(|(_, (e, a))| e != a)
    {
        panic!(
            "{vendor} from {old}: line {}: oracle {e:.300}\nkeyclaw {a:.300}",
            n + 1
        );
    }
    assert_eq!(expected.lines().count(), actual.lines().count());
    // Nothing of the script ran.
    assert_eq!(server.sql("SELECT COUNT(*) FROM DATABASECHANGELOG"), before);
}

#[test]
fn mariadb_26_0_8_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mariadb", "26.0.8");
    }
}

#[test]
fn mariadb_26_2_5_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mariadb", "26.2.5");
    }
}

#[test]
fn mysql_26_0_8_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mysql", "26.0.8");
    }
}

#[test]
fn mysql_26_2_5_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mysql", "26.2.5");
    }
}

#[test]
fn mariadb_26_0_8_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mariadb", "26.0.8");
    }
}

#[test]
fn mariadb_26_2_5_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mariadb", "26.2.5");
    }
}

#[test]
fn mysql_26_0_8_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mysql", "26.0.8");
    }
}

#[test]
fn mysql_26_2_5_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mysql", "26.2.5");
    }
}

#[test]
fn mariadb_25_0_6_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mariadb", "25.0.6");
    }
}

#[test]
fn mariadb_25_0_6_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mariadb", "25.0.6");
    }
}

#[test]
fn mysql_25_0_6_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mysql", "25.0.6");
    }
}

#[test]
fn mysql_25_0_6_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mysql", "25.0.6");
    }
}

#[test]
fn mariadb_24_0_5_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mariadb", "24.0.5");
    }
}

#[test]
fn mariadb_24_0_5_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mariadb", "24.0.5");
    }
}

#[test]
fn mysql_24_0_5_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mysql", "24.0.5");
    }
}

#[test]
fn mysql_24_0_5_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mysql", "24.0.5");
    }
}

#[test]
fn mariadb_23_0_7_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mariadb", "23.0.7");
    }
}

#[test]
fn mariadb_23_0_7_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mariadb", "23.0.7");
    }
}

#[test]
fn mysql_23_0_7_upgrades_to_the_oracles_schema() {
    if enabled() {
        upgrade("mysql", "23.0.7");
    }
}

#[test]
fn mysql_23_0_7_manual_export_equals_the_oracles() {
    if enabled() {
        manual("mysql", "23.0.7");
    }
}

#[test]
fn mariadb_25_0_6_manual_export_deletes_duplicate_model_rows_as_the_oracle() {
    if enabled() {
        manual_of("mariadb", "25.0.6", "dups-", &duplicate_rows("25.0.6"));
    }
}

#[test]
fn mysql_25_0_6_manual_export_deletes_duplicate_model_rows_as_the_oracle() {
    if enabled() {
        manual_of("mysql", "25.0.6", "dups-", &duplicate_rows("25.0.6"));
    }
}

#[test]
fn mariadb_25_0_6_manual_export_chunks_45_duplicate_model_rows_as_the_oracle() {
    if enabled() {
        manual_of("mariadb", "25.0.6", "dups45-", &many_duplicate_rows());
    }
}

#[test]
fn mariadb_25_0_6_manual_export_moves_identity_provider_attributes_as_the_oracle() {
    if enabled() {
        manual_of("mariadb", "25.0.6", "idp-", &legacy_idp_rows());
    }
}

#[test]
fn mariadb_25_0_6_update_moves_identity_provider_attributes_as_the_oracle() {
    if enabled() {
        idp_update("mariadb");
    }
}

#[test]
fn mysql_25_0_6_manual_export_chunks_45_duplicate_model_rows_as_the_oracle() {
    if enabled() {
        manual_of("mysql", "25.0.6", "dups45-", &many_duplicate_rows());
    }
}

#[test]
fn mysql_25_0_6_manual_export_moves_identity_provider_attributes_as_the_oracle() {
    if enabled() {
        manual_of("mysql", "25.0.6", "idp-", &legacy_idp_rows());
    }
}

#[test]
fn mysql_25_0_6_update_moves_identity_provider_attributes_as_the_oracle() {
    if enabled() {
        idp_update("mysql");
    }
}

/// The oracle's update of the rows of `legacy_idp_rows` (probe `idp.sh`): the organization id and the flags end on
/// `IDENTITY_PROVIDER`, the three config names are gone.
fn idp_update(vendor: &'static str) {
    let server = Server::start(vendor);
    server.restore(&format!("old-25.0.6-{vendor}.sql"));
    for sql in legacy_idp_rows() {
        server.sql(&sql);
    }
    let started = run(&server, &[]);
    assert!(started.started, "{started:?}");
    assert_eq!(
        server.sql(
            "SELECT INTERNAL_ID, IFNULL(ORGANIZATION_ID, 'NULL'), HIDE_ON_LOGIN FROM IDENTITY_PROVIDER \
             WHERE INTERNAL_ID LIKE 'idp-%' ORDER BY 1"
        ),
        "idp-1\torg-1\t1\nidp-2\tit's\t0\nidp-3\tNULL\t1"
    );
    assert_eq!(
        server.sql(
            "SELECT COUNT(*) FROM IDENTITY_PROVIDER_CONFIG WHERE IDENTITY_PROVIDER_ID LIKE 'idp-%'"
        ),
        "0"
    );
}
