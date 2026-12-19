//! Initialising and validating the schema on MariaDB and MySQL: Liquibase's `update` on an empty database,
//! replaced by the oracle's recorded creation script (`golden/update-script-<vendor>.sql`: the schema is
//! contract), and `listUnrunChangeSets` against the change sets that script records.
//!
//! The script is Liquibase's `updateSQL` of the whole master changelog: DDL and one `DATABASECHANGELOG` insert per
//! change set. Run statement by statement it leaves the schema the oracle's own start leaves (`tests/mysql_schema.rs`
//! compares both with `golden/schema-<vendor>.txt`). MySQL commits every DDL statement on its own, so the `DATABASE`
//! lock is held on a connection of its own, as `CustomLockService` does.

use std::collections::HashSet;

use mysql_async::prelude::Queryable;

use super::export::{create_tables, render, sql_failure};
use super::url::Datasource;
use crate::logging;
use crate::storage::model_upgrade;
use crate::storage::postgres::{
    CHANGELOG, DATABASE_LOCK, Failure, LATEST_MIGRATOR, ModelVersion, Status, UPDATER, VERSION,
    debug, now_millis, random_tag,
};

/// The statements of a rendered script: comment lines dropped, split at the `;` that ends a line outside quotes.
pub(crate) fn statements(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for line in script.split_inclusive('\n') {
        if quote.is_none()
            && current.is_empty()
            && (line.starts_with("--") || line.trim().is_empty())
        {
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            current.push(c);
            match quote {
                Some(q) if c == '\\' && q == '\'' => {
                    if let Some(n) = chars.next() {
                        current.push(n);
                    }
                }
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '\'' || c == '`' => quote = Some(c),
                None if c == ';' && chars.peek().is_none_or(|n| *n == '\n') => {
                    let s = current.trim().trim_end_matches(';').trim().to_owned();
                    if !s.is_empty() {
                        out.push(s);
                    }
                    current.clear();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                None => {}
            }
        }
    }
    let rest = current.trim();
    if !rest.is_empty() {
        out.push(rest.to_owned());
    }
    out
}

/// A change set as `DATABASECHANGELOG` records it: `(ID, AUTHOR, FILENAME)`.
type ChangeSet = (String, String, String);

/// What the oracle recorded for a change set (`golden/schema-<vendor>.txt`), without its run time and deployment id.
pub(crate) struct Row {
    key: ChangeSet,
    order: i32,
    md5: String,
    description: String,
    comments: String,
    exectype: String,
    contexts: Option<String>,
    labels: Option<String>,
    liquibase: String,
    tag: Option<String>,
}

const MARIADB_SCHEMA: &str = include_str!("golden/schema-mariadb.txt");
const MYSQL_SCHEMA: &str = include_str!("golden/schema-mysql.txt");

/// The oracle's `DATABASECHANGELOG` rows on `vendor`, in execution order.
pub(crate) fn rows(vendor: &str) -> Vec<Row> {
    let text = if vendor == "mariadb" {
        MARIADB_SCHEMA
    } else {
        MYSQL_SCHEMA
    };
    // The data section is the one whose header is not followed by a `CREATE TABLE`.
    let start = text
        .match_indices("-- DATABASECHANGELOG\n")
        .map(|(i, _)| i)
        .find(|i| !text[*i..].starts_with("-- DATABASECHANGELOG\nCREATE"))
        .expect("golden changelog section");
    let body = &text[start + "-- DATABASECHANGELOG\n".len()..];
    let body = body
        .split("-- DATABASECHANGELOGLOCK")
        .next()
        .unwrap_or(body);
    let null = |f: &str| (f != "NULL").then(|| f.to_owned());
    body.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Row {
                key: (f[0].into(), f[1].into(), f[2].into()),
                order: f[3].parse().expect("order"),
                md5: f[4].into(),
                description: f[5].into(),
                comments: f[6].into(),
                exectype: f[7].into(),
                contexts: null(f[8]),
                labels: null(f[9]),
                liquibase: f[10].into(),
                tag: null(f[11]),
            }
        })
        .collect()
}

/// The change sets of the master changelog on `vendor`, in execution order.
pub(crate) fn changesets(vendor: &str) -> Vec<ChangeSet> {
    rows(vendor).into_iter().map(|r| r.key).collect()
}

/// `(ID, AUTHOR, FILENAME)` of a `DATABASECHANGELOG` insert statement of the script.
fn insert_key(statement: &str) -> Option<ChangeSet> {
    if !statement.starts_with("INSERT INTO ") || !statement.contains("DATABASECHANGELOG (") {
        return None;
    }
    let (_, values) = statement.split_once(" VALUES (")?;
    let mut fields = Vec::new();
    let mut rest = values;
    for _ in 0..3 {
        let r = rest.strip_prefix('\'')?;
        let bytes = r.as_bytes();
        let mut i = 0;
        let end = loop {
            match bytes.get(i)? {
                b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                b'\'' => break i,
                _ => i += 1,
            }
        };
        fields.push(r[..end].replace("''", "'"));
        rest = r[end + 1..].trim_start_matches([',', ' ']);
    }
    let mut it = fields.into_iter();
    Some((it.next()?, it.next()?, it.next()?))
}

/// What Liquibase does for a change set when its precondition holds on the database it runs against. `updateSQL`
/// evaluates preconditions against the database as it is before the script, so the empty-database script marks these
/// `MARK_RAN` and writes nothing for them, while a real run (the oracle's `start`) executes them one change set after
/// the other; the recorded schema shows which. Each is run just before its change set's row is recorded, when
/// [`holds`]; table names are under `q`.
pub(crate) fn precondition_changes(id: &str, q: &str) -> Vec<String> {
    let drop = |index: &str, table: &str| vec![format!("DROP INDEX {index} ON {q}{table}")];
    match id {
        "24.0.0-26618-drop-index-if-present" => {
            drop("IDX_CLIENT_ATT_BY_NAME_VALUE", "CLIENT_ATTRIBUTES")
        }
        "25.0.0-28265-index-cleanup-uss-createdon" => {
            drop("IDX_OFFLINE_USS_CREATEDON", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-uss-preload" => {
            drop("IDX_OFFLINE_USS_PRELOAD", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-uss-by-usersess" => {
            drop("IDX_OFFLINE_USS_BY_USERSESS", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-css-preload" => {
            drop("IDX_OFFLINE_CSS_PRELOAD", "OFFLINE_CLIENT_SESSION")
        }
        "26.0.0-32583-drop-redundant-index-on-client-session" => {
            drop("IDX_US_SESS_ID_ON_CL_SESS", "OFFLINE_CLIENT_SESSION")
        }
        // `JpaUpdate26_0_0_OrganizationGroupType`: generated against the database it runs on (MySQL-family text).
        "26.0.0-org-group" => vec![format!(
            "UPDATE {q}KEYCLOAK_GROUP SET TYPE = 1 WHERE CONVERT(NAME USING utf8) IN (SELECT CONVERT(ID USING utf8) FROM {q}ORG)"
        )],
        "26.5.0-remove-workflow-provider-id-column" => vec![
            format!("DROP INDEX IDX_WORKFLOW_STATE_PROVIDER ON {q}WORKFLOW_STATE"),
            format!("CREATE INDEX IDX_WORKFLOW_STATE_PROVIDER ON {q}WORKFLOW_STATE(RESOURCE_ID)"),
            format!("ALTER TABLE {q}WORKFLOW_STATE DROP COLUMN WORKFLOW_PROVIDER_ID"),
        ],
        "26.5.0-drop-sess-refresh-idx" => drop(
            "IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH",
            "OFFLINE_USER_SESSION",
        ),
        _ => Vec::new(),
    }
}

/// `JpaUpdate25_0_0_MySQL_ConsentConstraints` (change set `unique-consentuser-mysql`): the duplicate consent rows the
/// new unique constraints would refuse go before the constraints are added. The statements as the oracle's script
/// writes them; table names of the script under `@Q@`.
const CONSENT_CONSTRAINT_STATEMENTS: [&str; 10] = [
    r#"DELETE FROM @Q@USER_CONSENT_CLIENT_SCOPE WHERE USER_CONSENT_ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_ID = max_dates.CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE)"#,
    r#"CREATE TABLE TEMP_USER_CONSENT_IDS AS SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_ID = max_dates.CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE"#,
    r#"ALTER TABLE TEMP_USER_CONSENT_IDS ADD PRIMARY KEY (ID)"#,
    r#"DELETE FROM @Q@USER_CONSENT WHERE ID IN (SELECT ID FROM TEMP_USER_CONSENT_IDS)"#,
    r#"DROP TABLE IF EXISTS TEMP_USER_CONSENT_IDS"#,
    r#"DELETE FROM @Q@USER_CONSENT_CLIENT_SCOPE WHERE USER_CONSENT_ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_STORAGE_PROVIDER = max_dates.CLIENT_STORAGE_PROVIDER AND uc.EXTERNAL_CLIENT_ID = max_dates.EXTERNAL_CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE )"#,
    r#"CREATE TABLE TEMP_USER_CONSENT_IDS2 AS SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_STORAGE_PROVIDER = max_dates.CLIENT_STORAGE_PROVIDER AND uc.EXTERNAL_CLIENT_ID = max_dates.EXTERNAL_CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE"#,
    r#"ALTER TABLE TEMP_USER_CONSENT_IDS2 ADD PRIMARY KEY (ID)"#,
    r#"DELETE FROM @Q@USER_CONSENT WHERE ID IN (SELECT ID FROM TEMP_USER_CONSENT_IDS2)"#,
    r#"DROP TABLE IF EXISTS TEMP_USER_CONSENT_IDS2"#,
];

/// [`CONSENT_CONSTRAINT_STATEMENTS`] with the table names under `q`.
pub(crate) fn consent_constraint_statements(q: &str) -> Vec<String> {
    CONSENT_CONSTRAINT_STATEMENTS
        .iter()
        .map(|s| s.replace("@Q@", q))
        .collect()
}

/// `JpaUpdate26_0_0_IdentityProviderAttributesMigration` (change set `26.0.0-idps-for-login`): the organization id and
/// the hide-on-login flags move from `IDENTITY_PROVIDER_CONFIG` to `IDENTITY_PROVIDER`, then the three config names
/// are deleted. Generated from the rows as they are, in the order of the oracle's own queries; table names under `q`.
pub(crate) async fn idps_for_login_statements(
    conn: &mut mysql_async::Conn,
    q: &str,
) -> Result<Vec<String>, mysql_async::Error> {
    let literal = |v: &str| format!("'{}'", v.replace('\'', "''"));
    let mut out = Vec::new();
    // (config name, the column it sets, whether the stored boolean is inverted)
    for (name, column, inverted) in [
        ("kc.org", "ORGANIZATION_ID", false),
        ("hideOnLoginPage", "HIDE_ON_LOGIN", false),
        ("kc.org.broker.public", "HIDE_ON_LOGIN", true),
    ] {
        let rows: Vec<(String, Option<String>)> = conn
            .query(format!(
                "SELECT c.IDENTITY_PROVIDER_ID, c.VALUE FROM IDENTITY_PROVIDER_CONFIG c WHERE c.NAME = '{name}'"
            ))
            .await?;
        for (id, value) in rows {
            let new = if column == "ORGANIZATION_ID" {
                value.as_deref().map_or("NULL".to_owned(), literal)
            } else {
                let flag = value.is_some_and(|v| v.eq_ignore_ascii_case("true")) != inverted;
                if flag { "1" } else { "0" }.to_owned()
            };
            out.push(format!(
                "UPDATE {q}IDENTITY_PROVIDER SET {column} = {new} WHERE INTERNAL_ID={}",
                literal(&id)
            ));
        }
        out.push(format!(
            "DELETE FROM {q}IDENTITY_PROVIDER_CONFIG WHERE NAME={}",
            literal(name)
        ));
    }
    Ok(out)
}

/// `JpaUpdate26_5_0_OrgTablesSetDefaultCharsetAndCollation` (change set `26.5.0-mysql-mariadb-default-charset-collation`):
/// `ORG.ID` and `ORG_INVITATION` take the database's default character set and collation. The statements, with table
/// names under `qualifier` (`kc.` in a script, nothing when run); none when the `ORG` table does not exist.
pub(crate) async fn charset_statements(
    conn: &mut mysql_async::Conn,
    qualifier: &str,
) -> Result<Vec<String>, mysql_async::Error> {
    if !table_exists(conn, "ORG").await? {
        return Ok(Vec::new());
    }
    let defaults: Option<(String, String)> = conn
        .query_first(
            "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA \
             WHERE SCHEMA_NAME = DATABASE()",
        )
        .await?;
    let Some((charset, collation)) = defaults else {
        return Ok(Vec::new());
    };
    let invitations = table_exists(conn, "ORG_INVITATION").await?;
    let org = format!("{qualifier}ORG");
    let inv = format!("{qualifier}ORG_INVITATION");
    let mut out = vec!["SET FOREIGN_KEY_CHECKS=0".to_owned()];
    if invitations {
        out.push(format!(
            "ALTER TABLE {inv} DROP FOREIGN KEY FK_ORG_INVITATION_ORG"
        ));
        out.push(format!(
            "ALTER TABLE {inv} CONVERT TO CHARACTER SET {charset} COLLATE {collation}"
        ));
    }
    out.push(format!(
        "ALTER TABLE {org} MODIFY ID VARCHAR(255) CHARACTER SET {charset} COLLATE {collation} NOT NULL"
    ));
    if invitations {
        out.push(format!(
            "ALTER TABLE {inv} ADD CONSTRAINT FK_ORG_INVITATION_ORG FOREIGN KEY (ORGANIZATION_ID) REFERENCES {org} (ID)"
        ));
    }
    out.push("SET FOREIGN_KEY_CHECKS=1".to_owned());
    Ok(out)
}

async fn table_exists(
    conn: &mut mysql_async::Conn,
    table: &str,
) -> Result<bool, mysql_async::Error> {
    let n: Option<i64> = conn
        .exec_first(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
            (table,),
        )
        .await?;
    Ok(n.unwrap_or(0) > 0)
}

async fn index_exists(
    conn: &mut mysql_async::Conn,
    table: &str,
    index: &str,
) -> Result<bool, mysql_async::Error> {
    let n: Option<i64> = conn
        .exec_first(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?",
            (table, index),
        )
        .await?;
    Ok(n.unwrap_or(0) > 0)
}

async fn column_exists(
    conn: &mut mysql_async::Conn,
    table: &str,
    column: &str,
) -> Result<bool, mysql_async::Error> {
    let n: Option<i64> = conn
        .exec_first(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
            (table, column),
        )
        .await?;
    Ok(n.unwrap_or(0) > 0)
}

/// `JpaUpdate24_0_2_FederatedTermsAndConditionsRequiredAction` (change set `24.0.2-27228`): the legacy lower-case
/// action alias of federated users, as upper case; table name under `q`. Applies only to a database that holds a
/// realm ([`realms_exist`]).
pub(crate) fn federated_terms_statement(q: &str) -> String {
    format!(
        "UPDATE {q}FED_USER_REQUIRED_ACTION SET REQUIRED_ACTION = 'TERMS_AND_CONDITIONS' WHERE REQUIRED_ACTION='terms_and_conditions'"
    )
}

/// `CustomKeycloakTask.isApplicable`: `SELECT ID FROM REALM` returns a row.
pub(crate) async fn realms_exist(conn: &mut mysql_async::Conn) -> Result<bool, mysql_async::Error> {
    let id: Option<String> = conn.query_first("SELECT ID FROM REALM LIMIT 1").await?;
    Ok(id.is_some())
}

/// One check of a change set's `<preConditions>` that depends on the database.
pub(crate) enum Atom {
    Index(&'static str, &'static str),
    Column(&'static str, &'static str),
    Table(&'static str),
    /// `changeSetExecuted`: id and changelog file (the author is always `keycloak`).
    Executed(&'static str, &'static str),
}

/// A change set's `<preConditions onFail="MARK_RAN">` on MariaDB and MySQL, as the conjunction of `(negated, check)`
/// (the `dbms` parts are constants of the vendor, already in the recorded rows). `in_script` is `onSqlOutput="TEST"`:
/// without it `updateSQL` ignores the precondition and writes the change set's statements whatever the database holds.
pub(crate) struct Precondition {
    pub(crate) atoms: &'static [(bool, Atom)],
    pub(crate) in_script: bool,
}

const FILE_20: &str = "META-INF/jpa-changelog-20.0.0.xml";
const FILE_22: &str = "META-INF/jpa-changelog-22.0.0.xml";
const FILE_26_5: &str = "META-INF/jpa-changelog-26.5.0.xml";

/// The preconditions of the change sets 18.0.15 on that depend on the database (`jpa-changelog-*.xml`).
pub(crate) fn precondition(id: &str) -> Option<Precondition> {
    use Atom::*;
    let test = |atoms: &'static [(bool, Atom)]| {
        Some(Precondition {
            atoms,
            in_script: true,
        })
    };
    match id {
        "18.0.15-30992-index-consent" => test(&[(
            true,
            Index("USER_CONSENT_CLIENT_SCOPE", "IDX_USCONSENT_SCOPE_ID"),
        )]),
        "client-attributes-string-accomodation-fixed-pre-drop-index"
        | "client-attributes-string-accomodation-fixed-post-create-index" => test(&[(
            true,
            Executed("client-attributes-string-accomodation-fixed", FILE_20),
        )]),
        "22.0.0-17484-updated" => test(&[(true, Executed("22.0.0-17484", FILE_22))]),
        "22.0.5-24031" => test(&[(false, Executed("22.0.0-17484", FILE_22))]),
        "24.0.0-26618-drop-index-if-present" => test(&[(
            false,
            Index("CLIENT_ATTRIBUTES", "IDX_CLIENT_ATT_BY_NAME_VALUE"),
        )]),
        "25.0.0-28265-index-cleanup-uss-createdon" => test(&[(
            false,
            Index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_CREATEDON"),
        )]),
        "25.0.0-28265-index-cleanup-uss-preload" => test(&[(
            false,
            Index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_PRELOAD"),
        )]),
        "25.0.0-28265-index-cleanup-uss-by-usersess" => test(&[(
            false,
            Index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_BY_USERSESS"),
        )]),
        "25.0.0-28265-index-cleanup-css-preload" => test(&[(
            false,
            Index("OFFLINE_CLIENT_SESSION", "IDX_OFFLINE_CSS_PRELOAD"),
        )]),
        "26.0.0-32583-drop-redundant-index-on-client-session" => test(&[(
            false,
            Index("OFFLINE_CLIENT_SESSION", "IDX_US_SESS_ID_ON_CL_SESS"),
        )]),
        "26.1.0-34013" => Some(Precondition {
            atoms: &[(true, Column("ADMIN_EVENT_ENTITY", "DETAILS_JSON"))],
            in_script: false,
        }),
        "26.5.0-index-offline-css-by-client" => test(&[(
            true,
            Index("OFFLINE_CLIENT_SESSION", "IDX_OFFLINE_CSS_BY_CLIENT"),
        )]),
        "26.5.0-index-offline-css-by-client-storage-provider" => test(&[(
            true,
            Index(
                "OFFLINE_CLIENT_SESSION",
                "IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER",
            ),
        )]),
        "26.5.0-remove-workflow-provider-id-column" => test(&[
            (false, Column("WORKFLOW_STATE", "WORKFLOW_PROVIDER_ID")),
            (
                false,
                Index("WORKFLOW_STATE", "IDX_WORKFLOW_STATE_PROVIDER"),
            ),
        ]),
        "26.5.0-add-remember-me" => test(&[(true, Column("OFFLINE_USER_SESSION", "REMEMBER_ME"))]),
        "26.5.0-add-sess-refresh-idx" => test(&[(
            true,
            Index(
                "OFFLINE_USER_SESSION",
                "IDX_USER_SESSION_EXPIRATION_CREATED",
            ),
        )]),
        "26.5.0-add-sess-create-idx" => test(&[(
            true,
            Index(
                "OFFLINE_USER_SESSION",
                "IDX_USER_SESSION_EXPIRATION_LAST_REFRESH",
            ),
        )]),
        "26.5.0-drop-sess-refresh-idx" => test(&[(
            false,
            Index(
                "OFFLINE_USER_SESSION",
                "IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH",
            ),
        )]),
        "26.5.0-mysql-mariadb-default-charset-collation" => {
            test(&[(true, Executed("26.5.0-invitations-table", FILE_26_5))])
        }
        "26.5.0-invitations-table-fixed2" => test(&[(true, Table("ORG_INVITATION"))]),
        "26.6.0-45009-broker-link-user-id" => {
            test(&[(true, Index("BROKER_LINK", "IDX_BROKER_LINK_USER_ID"))])
        }
        "26.6.0-45009-broker-link-identity-provider" => test(&[(
            true,
            Index("BROKER_LINK", "IDX_BROKER_LINK_IDENTITY_PROVIDER"),
        )]),
        _ => None,
    }
}

/// Whether `precondition` holds on the database as it is, `executed` being the change sets Liquibase counts as run.
pub(crate) async fn holds(
    conn: &mut mysql_async::Conn,
    precondition: &Precondition,
    executed: &HashSet<ChangeSet>,
) -> Result<bool, mysql_async::Error> {
    for (negated, atom) in precondition.atoms {
        let value = match atom {
            Atom::Index(t, i) => index_exists(conn, t, i).await?,
            Atom::Column(t, c) => column_exists(conn, t, c).await?,
            Atom::Table(t) => table_exists(conn, t).await?,
            Atom::Executed(id, file) => {
                executed.contains(&((*id).to_owned(), "keycloak".to_owned(), (*file).to_owned()))
            }
        };
        if value == *negated {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `listUnrunChangeSets` over what `DATABASECHANGELOG` records (`classpath:` dropped, extra rows ignored).
pub(crate) async fn judge(conn: &mut mysql_async::Conn, vendor: &str) -> Status {
    let ran = ran_changesets(conn).await;
    let all = changesets(vendor);
    let unrun: Vec<&ChangeSet> = all.iter().filter(|c| !ran.contains(*c)).collect();
    if unrun.is_empty() {
        Status::Valid
    } else if unrun.len() == all.len() {
        Status::Empty
    } else {
        Status::Outdated {
            first_unrun: unrun[0].0.clone(),
            unrun: unrun.len(),
        }
    }
}

/// `MigrationModelAdapter.getStoredVersions`: the newest row of `MIGRATION_MODEL`, if the table exists.
pub(crate) async fn latest_migration(conn: &mut mysql_async::Conn) -> Option<(String, String)> {
    conn.query_first("SELECT ID, VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC")
        .await
        .ok()
        .flatten()
}

/// A `DATABASECHANGELOGLOCK` row lock (`DATABASE` by default): a row lock on a connection of its own, released by committing.
pub(crate) struct Lock {
    conn: mysql_async::Conn,
}

impl Lock {
    pub(crate) async fn acquire(ds: &Datasource) -> Result<Lock, Failure> {
        Self::acquire_namespace(ds, DATABASE_LOCK).await
    }

    /// The row lock of `namespace` (`DATABASE` or `KEYCLOAK_BOOT`, `DBLockProvider.Namespace`).
    pub(crate) async fn acquire_namespace(
        ds: &Datasource,
        namespace: i32,
    ) -> Result<Lock, Failure> {
        let mut conn = super::connect::open(ds).await?;
        create_tables(&mut conn, ds)
            .await
            .map_err(|e| sql_failure(&e))?;
        conn.query_drop("START TRANSACTION")
            .await
            .map_err(|e| sql_failure(&e))?;
        conn.query_drop(format!(
            "SELECT ID FROM DATABASECHANGELOGLOCK WHERE ID={namespace} FOR UPDATE"
        ))
        .await
        .map_err(|e| sql_failure(&e))?;
        Ok(Lock { conn })
    }

    pub(crate) async fn release(mut self) -> Result<(), Failure> {
        self.conn
            .query_drop("COMMIT")
            .await
            .map_err(|e| sql_failure(&e))?;
        let _ = self.conn.disconnect().await;
        Ok(())
    }
}

/// A change set of the creation script: its key and the script text from its `--  Changeset` line on.
pub(crate) struct Block {
    pub(crate) key: ChangeSet,
    pub(crate) text: String,
}

/// The creation script split at its `--  Changeset <file>::<id>::<author>` lines: the text before the first, and the
/// change sets in execution order.
pub(crate) fn blocks(script: &str) -> (String, Vec<Block>) {
    let mut header = String::new();
    let mut out: Vec<Block> = Vec::new();
    for line in script.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("--  Changeset ") {
            let mut parts = rest.trim_end().split("::");
            let (file, id, author) = (
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            );
            out.push(Block {
                key: (id.to_owned(), author.to_owned(), file.to_owned()),
                text: String::new(),
            });
        }
        match out.last_mut() {
            Some(b) => b.text.push_str(line),
            None => header.push_str(line),
        }
    }
    (header, out)
}

/// The change sets `DATABASECHANGELOG` records (`classpath:` dropped).
pub(crate) async fn ran_changesets(conn: &mut mysql_async::Conn) -> HashSet<ChangeSet> {
    conn.query::<(String, String, String), _>("SELECT ID, AUTHOR, FILENAME FROM DATABASECHANGELOG")
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, author, file)| {
            let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
            (id, author, file)
        })
        .collect()
}

/// `ORDEREXECUTED` of the next change set run: one past the newest recorded.
pub(crate) async fn next_order(conn: &mut mysql_async::Conn) -> i32 {
    let max: Option<Option<i32>> = conn
        .query_first("SELECT MAX(ORDEREXECUTED) FROM DATABASECHANGELOG")
        .await
        .unwrap_or_default();
    max.flatten().unwrap_or(0) + 1
}

/// Liquibase `update` on an empty database: the DDL and the changelog rows, with the deployment id of this run.
pub(crate) async fn initialize(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Result<usize, Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {CHANGELOG}"),
    );
    run_changesets(conn, ds, &HashSet::new()).await
}

/// Liquibase `update` on a database whose changelog is behind: the change sets that have not run, after what
/// `DATABASECHANGELOG` itself needs (its primary key, which older changelog tables lack). Returns the change sets run
/// and the ones the changelog already knew.
pub(crate) async fn update(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Result<(usize, usize), Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Updating database. Using changelog {CHANGELOG}"),
    );
    let has_key = index_exists(conn, "DATABASECHANGELOG", "PRIMARY")
        .await
        .map_err(|e| sql_failure(&e))?;
    if !has_key {
        conn.query_drop("ALTER TABLE DATABASECHANGELOG ADD PRIMARY KEY (ID, AUTHOR, FILENAME)")
            .await
            .map_err(|e| sql_failure(&e))?;
    }
    let ran = ran_changesets(conn).await;
    let known = changesets(&ds.vendor);
    let previously = known.iter().filter(|c| ran.contains(*c)).count();
    let run = run_changesets(conn, ds, &ran).await?;
    Ok((run, previously))
}

/// Runs the change sets of the script that `ran` does not hold, in order, and records each as the oracle's run did.
async fn run_changesets(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
    ran: &HashSet<ChangeSet>,
) -> Result<usize, Failure> {
    // The tables exist: taking the lock created them (and `create_tables`' insert would wait for the lock's own row).
    let script = render(&ds.vendor, &ds.database, "", "", "0");
    let mut recorded: std::collections::HashMap<ChangeSet, Row> = rows(&ds.vendor)
        .into_iter()
        .map(|r| (r.key.clone(), r))
        .collect();
    let deployment = crate::storage::postgres::deployment_id();
    let mut order = next_order(conn).await;
    let mut run = 0;
    let mut executed = ran.clone();
    let (_, blocks) = blocks(&script);
    for block in blocks {
        if ran.contains(&block.key) {
            continue;
        }
        let key = block.key;
        let Some(mut r) = recorded.remove(&key) else {
            return Err(Failure(vec![format!(
                "Failed to update database.\nchange set {} is not in the recorded changelog",
                key.0
            )]));
        };
        // A run evaluates the precondition against what the earlier change sets left.
        let pre = precondition(&key.0);
        let holds = match &pre {
            Some(p) => holds(conn, p, &executed)
                .await
                .map_err(|e| sql_failure(&e))?,
            None => true,
        };
        if pre.is_some() {
            r.exectype = if holds { "EXECUTED" } else { "MARK_RAN" }.into();
        }
        if holds {
            // The custom change runs before the generated statements of its change set.
            if key.0 == "unique-consentuser-mysql" {
                for sql in consent_constraint_statements("") {
                    conn.query_drop(sql).await.map_err(|e| sql_failure(&e))?;
                }
            }
            for statement in statements(&block.text) {
                if insert_key(&statement).is_none() {
                    conn.query_drop(&statement)
                        .await
                        .map_err(|e| sql_failure(&e))?;
                }
            }
            for sql in precondition_changes(&key.0, "") {
                conn.query_drop(sql).await.map_err(|e| sql_failure(&e))?;
            }
        }
        match key.0.as_str() {
            _ if !holds => {}
            "26.5.0-mysql-mariadb-default-charset-collation" => {
                for sql in charset_statements(conn, "")
                    .await
                    .map_err(|e| sql_failure(&e))?
                {
                    conn.query_drop(sql).await.map_err(|e| sql_failure(&e))?;
                }
            }
            "26.0.0-idps-for-login" => {
                for sql in idps_for_login_statements(conn, "")
                    .await
                    .map_err(|e| sql_failure(&e))?
                {
                    conn.query_drop(sql).await.map_err(|e| sql_failure(&e))?;
                }
            }
            "26.2.6-39866-duplicate" => {
                let ids = older_duplicate_versions(conn)
                    .await
                    .map_err(|e| sql_failure(&e))?;
                delete_migration_models(conn, &ids)
                    .await
                    .map_err(|e| sql_failure(&e))?
            }
            "26.2.6-40088-duplicate" => {
                let ids = duplicate_update_times(conn)
                    .await
                    .map_err(|e| sql_failure(&e))?;
                delete_migration_models(conn, &ids)
                    .await
                    .map_err(|e| sql_failure(&e))?
            }
            "24.0.2-27228" if realms_exist(conn).await.map_err(|e| sql_failure(&e))? => {
                conn.query_drop(federated_terms_statement(""))
                    .await
                    .map_err(|e| sql_failure(&e))?;
            }
            "26.4.0-40933-saml-encryption-attributes"
                if realms_exist(conn).await.map_err(|e| sql_failure(&e))? =>
            {
                for sql in model_upgrade::saml_statements("") {
                    conn.query_drop(sql).await.map_err(|e| sql_failure(&e))?;
                }
            }
            _ => {}
        }
        // The oracle's row: its checksum and `EXECTYPE`, not `updateSQL`'s; the order continues the table's.
        conn.exec_drop(
            "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, \
             COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) \
             VALUES (?, ?, ?, NOW(), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            mysql_async::Params::Positional(vec![
                r.key.0.clone().into(),
                r.key.1.clone().into(),
                r.key.2.clone().into(),
                order.into(),
                r.md5.clone().into(),
                r.description.clone().into(),
                r.comments.clone().into(),
                r.exectype.clone().into(),
                r.contexts.clone().into(),
                r.labels.clone().into(),
                r.liquibase.clone().into(),
                deployment.clone().into(),
                r.tag.clone().into(),
            ]),
        )
        .await
        .map_err(|e| sql_failure(&e))?;
        order += 1;
        run += 1;
        executed.insert(key);
    }
    Ok(run)
}

async fn delete_migration_models(
    conn: &mut mysql_async::Conn,
    ids: &[String],
) -> Result<(), mysql_async::Error> {
    for chunk in ids.chunks(20) {
        let marks = vec!["?"; chunk.len()].join(",");
        conn.exec_drop(
            format!("DELETE FROM MIGRATION_MODEL WHERE ID IN ({marks})"),
            chunk.to_vec(),
        )
        .await?;
    }
    Ok(())
}

/// `JpaUpdate26_2_6_RemoveDuplicateMigrationModelVersion`: of the rows with one `VERSION`, the newest (by
/// `UPDATE_TIME`, then `ID`) stays. The ids in the order of the change set's `HashSet`.
pub(crate) async fn older_duplicate_versions(
    conn: &mut mysql_async::Conn,
) -> Result<Vec<String>, mysql_async::Error> {
    let ids: Vec<String> = conn
        .query(
            "SELECT m1.ID FROM MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM MIGRATION_MODEL m2 \
             WHERE m2.VERSION = m1.VERSION AND (m2.UPDATE_TIME > m1.UPDATE_TIME \
             OR (m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID > m1.ID)))",
        )
        .await?;
    Ok(model_upgrade::java_hash_order(ids, |id| id.as_str()))
}

/// `JpaUpdate26_2_6_RemoveDuplicateMigrationModelTime`: of the rows sharing an `UPDATE_TIME` with another, all but the
/// one of the highest version go; the first of the change set's `HashMap` order wins a tie.
pub(crate) async fn duplicate_update_times(
    conn: &mut mysql_async::Conn,
) -> Result<Vec<String>, mysql_async::Error> {
    let rows: Vec<(String, String)> = conn
        .query(
            "SELECT m1.ID, m1.VERSION FROM MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM MIGRATION_MODEL m2 \
             WHERE m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID <> m1.ID)",
        )
        .await?;
    Ok(model_upgrade::duplicate_time_removals(rows))
}

/// `MigrationModelAdapter.setStoredVersion`: a fresh 5-character tag, unique in the table, and the time in seconds.
async fn store_version(conn: &mut mysql_async::Conn) -> Result<String, Failure> {
    let mut tag = random_tag();
    loop {
        let taken: Option<i32> = conn
            .exec_first("SELECT 1 FROM MIGRATION_MODEL WHERE ID = ?", (&tag,))
            .await
            .map_err(|e| sql_failure(&e))?;
        if taken.is_none() {
            break;
        }
        tag = random_tag();
    }
    let now = (now_millis() / 1000) as i64;
    conn.exec_drop(
        "INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) VALUES (?, ?, ?)",
        (&tag, VERSION, now),
    )
    .await
    .map_err(|e| sql_failure(&e))?;
    Ok(tag)
}

/// The oldest stored model version whose data keyclaw migrates: the `MigrateTo*` migrators that follow 23.0.0.
const FIRST_SUPPORTED: ModelVersion = ModelVersion(23, 0, 0);

/// The migrators after 23.0.0 (`DefaultMigrationManager.java:90-135`), in order, with the version they name.
const MIGRATORS: [(ModelVersion, &str); 9] = [
    (ModelVersion(24, 0, 0), "24.0.0"),
    (ModelVersion(24, 0, 3), "24.0.3"),
    (ModelVersion(25, 0, 0), "25.0.0"),
    (ModelVersion(26, 0, 0), "26.0.0"),
    (ModelVersion(26, 1, 0), "26.1.0"),
    (ModelVersion(26, 2, 0), "26.2.0"),
    (ModelVersion(26, 3, 0), "26.3.0"),
    (ModelVersion(26, 4, 0), "26.4.0"),
    (ModelVersion(26, 4, 3), "26.4.3"),
];

const MIGRATION_MANAGER: &str = "org.keycloak.storage.datastore.DefaultMigrationManager";
const REALM_MIGRATION: &str = "org.keycloak.migration.migrators.RealmMigration";

/// The `MigrateTo*` migrators newer than `stored`, on every realm of the database:
/// - 24.0.0 drops the `userProfileEnabled` realm attribute and, for a realm that did not have it set, adds the user
///   profile with unmanaged attributes enabled, moves the LDAP `useTruststoreSpi` value `ldapsOnly` to `always`,
///   adds the `hmac-generated-hs512` key provider and binds the `first broker login` flow
///   (`MigrateTo24_0_0.migrateRealm`);
/// - 24.0.3 adds the `delete_credential` required action (`DefaultRequiredActions.addDeleteCredentialAction`);
/// - 25.0.0 adds the `basic` client scope to every realm and its OpenID Connect clients (`MigrateTo25_0_0.migrateRealm`);
/// - 26.0.0 gives the admin console and admin CLI clients full scope and the lightweight access token attribute
///   (`MigrateTo26_0_0.migrateRealm`); its session-store migration touches nothing a database holds;
/// - 26.1.0 adds the `service_account` client scope (`OIDCLoginProtocolFactory.addServiceAccountClientScope`);
/// - 26.3.0 adds the `idp_link` required action (`DefaultRequiredActions.addIdpLink`);
/// - 26.2.0 and 26.4.0 change nothing a database holds (`xXSSProtection` stays among the realm attributes, as the
///   oracle leaves it; sessions are not stored with a model version);
/// - 26.4.3 resets the admin permissions client's scopes, which keyclaw does not carry out: a realm with admin
///   permissions enabled is refused.
async fn migrate_data(conn: &mut mysql_async::Conn, stored: ModelVersion) -> Result<(), Failure> {
    let realms: Vec<(String, String)> = conn
        .query("SELECT ID, NAME FROM REALM ORDER BY NAME")
        .await
        .map_err(|e| sql_failure(&e))?;
    for (version, text) in MIGRATORS {
        if stored >= version {
            continue;
        }
        logging::info(
            MIGRATION_MANAGER,
            "main",
            &format!("Migrating older model to {text}"),
        );
        for (id, name) in &realms {
            match text {
                "24.0.0" => migrate_to_24_0_0(conn, id, name, stored).await?,
                "24.0.3" => add_delete_credential(conn, id)
                    .await
                    .map_err(|e| sql_failure(&e))?,
                "25.0.0" => add_basic_scope(conn, id)
                    .await
                    .map_err(|e| sql_failure(&e))?,
                "26.0.0" => lightweight_admin_clients(conn, id)
                    .await
                    .map_err(|e| sql_failure(&e))?,
                "26.1.0" => add_service_account_scope(conn, id)
                    .await
                    .map_err(|e| sql_failure(&e))?,
                "26.3.0" => add_idp_link(conn, id).await.map_err(|e| sql_failure(&e))?,
                "26.4.3" => {
                    let enabled: Option<String> = conn
                        .exec_first(
                            "SELECT VALUE FROM REALM_ATTRIBUTE WHERE REALM_ID = ? AND NAME = 'adminPermissionsClientId'",
                            (id,),
                        )
                        .await
                        .map_err(|e| sql_failure(&e))?;
                    if enabled.is_some() {
                        return Err(crate::storage::postgres::unsupported_model_migration(
                            &format!(
                                "{}.{}.{} (realm '{name}' has admin permissions)",
                                stored.0, stored.1, stored.2
                            ),
                        ));
                    }
                }
                _ => {}
            }
            logging::info(
                REALM_MIGRATION,
                "main",
                &format!("migrated realm {name} to {text}"),
            );
        }
    }
    Ok(())
}

/// `MigrateTo24_0_0.migrateRealm` on the rows of one realm.
async fn migrate_to_24_0_0(
    conn: &mut mysql_async::Conn,
    realm: &str,
    name: &str,
    stored: ModelVersion,
) -> Result<(), Failure> {
    let e = |e: mysql_async::Error| sql_failure(&e);
    // `updateUserProfileSettings`: the attribute goes; without it set to true, unmanaged attributes stay enabled.
    let enabled: Option<String> = conn
        .exec_first(
            "SELECT VALUE FROM REALM_ATTRIBUTE WHERE REALM_ID = ? AND NAME = 'userProfileEnabled'",
            (realm,),
        )
        .await
        .map_err(e)?;
    conn.exec_drop(
        "DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = ? AND NAME = 'userProfileEnabled'",
        (realm,),
    )
    .await
    .map_err(e)?;
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        let component: Option<String> = conn
            .exec_first(
                "SELECT ID FROM COMPONENT WHERE REALM_ID = ? AND PARENT_ID = ? AND PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider'",
                (realm, realm),
            )
            .await
            .map_err(e)?;
        if component.is_some() {
            // Rewriting a stored configuration as Jackson prints it is not carried out.
            return Err(crate::storage::postgres::unsupported_model_migration(
                &format!(
                    "{}.{}.{} (realm '{name}' has a user profile configuration)",
                    stored.0, stored.1, stored.2
                ),
            ));
        }
        let id = crate::crypto::uuid_v4();
        conn.exec_drop(
            "INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES (?, NULL, ?, 'declarative-user-profile', 'org.keycloak.userprofile.UserProfileProvider', ?, NULL)",
            (&id, realm, realm),
        )
        .await
        .map_err(e)?;
        conn.exec_drop(
            "INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES (?, ?, 'kc.user.profile.config', ?)",
            (crate::crypto::uuid_v4(), &id, model_upgrade::UNMANAGED_USER_PROFILE),
        )
        .await
        .map_err(e)?;
    }
    // `updateLdapProviderConfig`.
    conn.exec_drop(
        "UPDATE COMPONENT_CONFIG SET VALUE = 'always' WHERE NAME = 'useTruststoreSpi' AND VALUE = 'ldapsOnly' \
         AND COMPONENT_ID IN (SELECT ID FROM COMPONENT WHERE PARENT_ID = ? AND PROVIDER_TYPE = 'org.keycloak.storage.UserStorageProvider')",
        (realm,),
    )
    .await
    .map_err(e)?;
    // `createHS512ComponentModelKey`: `DefaultKeyProviders.createSecretProvider`, unless the realm has one.
    let hs512: Option<String> = conn
        .exec_first(
            "SELECT c.ID FROM COMPONENT c JOIN COMPONENT_CONFIG a ON a.COMPONENT_ID = c.ID AND a.NAME = 'algorithm' AND a.VALUE = 'HS512' \
             WHERE c.PARENT_ID = ? AND c.PROVIDER_TYPE = 'org.keycloak.keys.KeyProvider' AND c.PROVIDER_ID = 'hmac-generated'",
            (realm,),
        )
        .await
        .map_err(e)?;
    if hs512.is_none() {
        let id = crate::crypto::uuid_v4();
        conn.exec_drop(
            "INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES (?, 'hmac-generated-hs512', ?, 'hmac-generated', 'org.keycloak.keys.KeyProvider', ?, NULL)",
            (&id, realm, realm),
        )
        .await
        .map_err(e)?;
        // The provider's `onCreate`: a 128-byte secret and its key id, after the configured priority and algorithm.
        let secret = crate::crypto::b64url(&crate::crypto::random_bytes(128));
        for (key, value) in [
            ("priority", "100".to_owned()),
            ("algorithm", "HS512".to_owned()),
            ("secret", secret),
            ("kid", crate::crypto::uuid_v4()),
        ] {
            conn.exec_drop(
                "INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES (?, ?, ?, ?)",
                (crate::crypto::uuid_v4(), &id, key, value),
            )
            .await
            .map_err(e)?;
        }
    }
    // `bindFirstBrokerLoginFlow`.
    let flow: Option<String> = conn
        .exec_first(
            "SELECT ID FROM AUTHENTICATION_FLOW WHERE REALM_ID = ? AND ALIAS = 'first broker login'",
            (realm,),
        )
        .await
        .map_err(e)?;
    if let Some(flow) = flow {
        conn.exec_drop(
            "DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = ? AND NAME = 'firstBrokerLoginFlowId'",
            (realm,),
        )
        .await
        .map_err(e)?;
        conn.exec_drop(
            "INSERT INTO REALM_ATTRIBUTE (NAME, REALM_ID, VALUE) VALUES ('firstBrokerLoginFlowId', ?, ?)",
            (realm, flow),
        )
        .await
        .map_err(e)?;
    }
    Ok(())
}

/// `DefaultRequiredActions.addDeleteCredentialAction`, unless the realm has the action.
async fn add_delete_credential(
    conn: &mut mysql_async::Conn,
    realm: &str,
) -> Result<(), mysql_async::Error> {
    let present: Option<String> = conn
        .exec_first(
            "SELECT ID FROM REQUIRED_ACTION_PROVIDER WHERE REALM_ID = ? AND ALIAS = 'delete_credential'",
            (realm,),
        )
        .await?;
    if present.is_none() {
        conn.exec_drop(
            "INSERT INTO REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES (?, 'delete_credential', 'Delete Credential', ?, 1, 0, 'delete_credential', 110)",
            (crate::crypto::uuid_v4(), realm),
        )
        .await?;
    }
    Ok(())
}

/// `MigrateTo25_0_0.migrateRealm`: `OIDCLoginProtocolFactory.addBasicClientScope` (the scope with its `auth_time` and
/// `sub` mappers, a default scope of the realm) and the scope as a default one of every OpenID Connect client that
/// is not bearer-only; nothing when the realm has a scope of that name.
async fn add_basic_scope(
    conn: &mut mysql_async::Conn,
    realm: &str,
) -> Result<(), mysql_async::Error> {
    let present: Option<String> = conn
        .exec_first(
            "SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = ? AND NAME = 'basic'",
            (realm,),
        )
        .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = crate::crypto::uuid_v4();
    conn.exec_drop(
        "INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES (?, 'basic', ?, 'OpenID Connect scope for add all basic claims to the token', 'openid-connect')",
        (&scope, realm),
    )
    .await?;
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        conn.exec_drop(
            "INSERT INTO CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES (?, ?, ?)",
            (&scope, value, name),
        )
        .await?;
    }
    for (name, kind, config) in model_upgrade::BASIC_SCOPE_MAPPERS {
        let mapper = crate::crypto::uuid_v4();
        conn.exec_drop(
            "INSERT INTO PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES (?, ?, 'openid-connect', ?, NULL, ?)",
            (&mapper, name, kind, &scope),
        )
        .await?;
        for (key, value) in config {
            conn.exec_drop(
                "INSERT INTO PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES (?, ?, ?)",
                (&mapper, value, key),
            )
            .await?;
        }
    }
    conn.exec_drop(
        "INSERT INTO DEFAULT_CLIENT_SCOPE (REALM_ID, SCOPE_ID, DEFAULT_SCOPE) VALUES (?, ?, 1)",
        (realm, &scope),
    )
    .await?;
    conn.exec_drop(
        "INSERT INTO CLIENT_SCOPE_CLIENT (CLIENT_ID, SCOPE_ID, DEFAULT_SCOPE) \
         SELECT ID, ?, 1 FROM CLIENT WHERE REALM_ID = ? AND BEARER_ONLY = 0 AND PROTOCOL = 'openid-connect'",
        (&scope, realm),
    )
    .await?;
    Ok(())
}

/// `MigrateTo26_0_0.migrateRealm`: `FULL_SCOPE_ALLOWED` and the lightweight access token attribute on the realm's
/// `security-admin-console` and `admin-cli` clients.
async fn lightweight_admin_clients(
    conn: &mut mysql_async::Conn,
    realm: &str,
) -> Result<(), mysql_async::Error> {
    let clients: Vec<String> = conn
        .exec(
            "SELECT ID FROM CLIENT WHERE REALM_ID = ? AND CLIENT_ID IN ('security-admin-console', 'admin-cli') \
             ORDER BY CLIENT_ID",
            (realm,),
        )
        .await?;
    for id in clients {
        conn.exec_drop(
            "UPDATE CLIENT SET FULL_SCOPE_ALLOWED = 1 WHERE ID = ?",
            (&id,),
        )
        .await?;
        conn.exec_drop(
            "DELETE FROM CLIENT_ATTRIBUTES WHERE CLIENT_ID = ? AND NAME = 'client.use.lightweight.access.token.enabled'",
            (&id,),
        )
        .await?;
        conn.exec_drop(
            "INSERT INTO CLIENT_ATTRIBUTES (CLIENT_ID, NAME, VALUE) VALUES (?, 'client.use.lightweight.access.token.enabled', 'true')",
            (&id,),
        )
        .await?;
    }
    Ok(())
}

/// `OIDCLoginProtocolFactory.addServiceAccountClientScope`, unless the realm has the scope.
async fn add_service_account_scope(
    conn: &mut mysql_async::Conn,
    realm: &str,
) -> Result<(), mysql_async::Error> {
    let present: Option<String> = conn
        .exec_first(
            "SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = ? AND NAME = 'service_account'",
            (realm,),
        )
        .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = crate::crypto::uuid_v4();
    conn.exec_drop(
        "INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES (?, 'service_account', ?, 'Specific scope for a client enabled for service accounts', 'openid-connect')",
        (&scope, realm),
    )
    .await?;
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        conn.exec_drop(
            "INSERT INTO CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES (?, ?, ?)",
            (&scope, value, name),
        )
        .await?;
    }
    // `UserSessionNoteMapper.createClaimMapper(name, note, claim, "String", true, true, true)`.
    for (name, claim) in [
        ("Client ID", "client_id"),
        ("Client Host", "clientHost"),
        ("Client IP Address", "clientAddress"),
    ] {
        let mapper = crate::crypto::uuid_v4();
        conn.exec_drop(
            "INSERT INTO PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES (?, ?, 'openid-connect', 'oidc-usersessionmodel-note-mapper', NULL, ?)",
            (&mapper, name, &scope),
        )
        .await?;
        for (key, value) in [
            ("user.session.note", claim),
            ("claim.name", claim),
            ("jsonType.label", "String"),
            ("id.token.claim", "true"),
            ("access.token.claim", "true"),
            ("introspection.token.claim", "true"),
        ] {
            conn.exec_drop(
                "INSERT INTO PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES (?, ?, ?)",
                (&mapper, value, key),
            )
            .await?;
        }
    }
    Ok(())
}

/// `DefaultRequiredActions.addIdpLink`, unless the realm has the action.
async fn add_idp_link(conn: &mut mysql_async::Conn, realm: &str) -> Result<(), mysql_async::Error> {
    let present: Option<String> = conn
        .exec_first(
            "SELECT ID FROM REQUIRED_ACTION_PROVIDER WHERE REALM_ID = ? AND ALIAS = 'idp_link'",
            (realm,),
        )
        .await?;
    if present.is_none() {
        conn.exec_drop(
            "INSERT INTO REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES (?, 'idp_link', 'Linking Identity Provider', ?, 1, 0, 'idp_link', 120)",
            (crate::crypto::uuid_v4(), realm),
        )
        .await?;
    }
    Ok(())
}

/// `DefaultMigrationManager.migrate`, for the cases keyclaw carries out; returns the resource tag.
pub(crate) async fn migrate_model(conn: &mut mysql_async::Conn) -> Result<String, Failure> {
    use crate::storage::postgres::{newer_model, unsupported_model_migration};
    let latest = latest_migration(conn).await;
    let stored = latest.as_ref().and_then(|(_, v)| ModelVersion::parse(v));
    let current = ModelVersion::parse(VERSION).unwrap_or(ModelVersion(0, 0, 0));
    match stored {
        None => {
            let realms: Option<i64> = conn
                .query_first("SELECT COUNT(*) FROM REALM")
                .await
                .map_err(|e| sql_failure(&e))?;
            if realms.unwrap_or(0) > 0 {
                return Err(unsupported_model_migration("none"));
            }
        }
        // Keycloak 24.0.0's data needs the migrators after it only (`migrate_data`).
        Some(v) if v < FIRST_SUPPORTED => {
            return Err(unsupported_model_migration(&latest.unwrap().1));
        }
        Some(v) if v < LATEST_MIGRATOR => migrate_data(conn, v).await?,
        Some(v) if current < v => newer_model(&latest.as_ref().unwrap().1)?,
        Some(_) => {}
    }
    if stored.is_none_or(|v| v < current) {
        store_version(conn).await
    } else {
        Ok(latest.map(|(id, _)| id).unwrap_or_default())
    }
}

pub(crate) fn log_completed() {
    debug(UPDATER, || {
        format!("Completed database update for changelog {CHANGELOG}")
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_split_outside_quotes_and_skip_comments() {
        let s = statements("--  c\nINSERT INTO t VALUES ('a;\nb', 'it''s');\n\n-- x\nSELECT 1;\n");
        assert_eq!(s, ["INSERT INTO t VALUES ('a;\nb', 'it''s')", "SELECT 1"]);
    }

    #[test]
    fn the_scripts_record_179_change_sets_in_order() {
        for v in ["mariadb", "mysql"] {
            let c = changesets(v);
            assert_eq!(c.len(), 179, "{v}");
            assert_eq!(c[0].0, "1.0.0.Final-KEYCLOAK-5461");
            assert_eq!(c[178].0, "26.6.0-45009-broker-link-identity-provider");
            // The script writes one insert per recorded row, in the same order.
            let script = render(v, "x", "", "", "0");
            let keys: Vec<ChangeSet> = statements(&script)
                .iter()
                .filter_map(|s| insert_key(s))
                .collect();
            assert_eq!(keys, c, "{v}");
        }
    }
}
