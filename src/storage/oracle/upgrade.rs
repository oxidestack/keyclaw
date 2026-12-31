//! Updating an outdated Oracle schema: Liquibase's `update` on a database whose changelog is behind, and the
//! `MigrateTo*` data migrators that follow. As on the other vendors the change sets that have not run are taken from the
//! oracle's recorded creation script ([`super::init::blocks`]); what Liquibase evaluates against the database at run time
//! (preconditions) is evaluated here against the data dictionary, and the custom changes (`CustomKeycloakTask`s) are carried
//! out by the code below with the oracle's semantics. The shared logic is `storage::model_upgrade`; the SQL Server module
//! (`storage::mssql::upgrade`) is the precedent.

use std::collections::HashSet;

use oracledb::Connection;

use super::init::{
    ChangeSet, Row, blocks, checksum, drop_changes, literal, nullable, ran_changesets, rows, run,
    script, sql_failure, statements,
};
use crate::logging;
use crate::storage::model_upgrade;
use crate::storage::postgres::{CHANGELOG, Failure, ModelVersion, UPDATER};

const FILE_20: &str = "META-INF/jpa-changelog-20.0.0.xml";
const FILE_22: &str = "META-INF/jpa-changelog-22.0.0.xml";

/// What a precondition looks at.
enum Atom {
    Index(&'static str, &'static str),
    Column(&'static str, &'static str),
    Table(&'static str),
    Executed(&'static str, &'static str),
}

/// A precondition: every atom must hold (`true`) or must not hold (`false`).
type Precondition = &'static [(bool, Atom)];

/// The preconditions of the change sets that apply to Oracle and read the database (the `dbms` ones are settled in the
/// recorded `EXECTYPE`).
fn precondition(id: &str) -> Option<Precondition> {
    use Atom::*;
    let index = |t, i| Some::<Precondition>(Box::leak(Box::new([(true, Index(t, i))])));
    let no_index = |t, i| Some::<Precondition>(Box::leak(Box::new([(false, Index(t, i))])));
    match id {
        "18.0.15-30992-index-consent" => {
            no_index("USER_CONSENT_CLIENT_SCOPE", "IDX_USCONSENT_SCOPE_ID")
        }
        "client-attributes-string-accomodation-fixed-pre-drop-index"
        | "client-attributes-string-accomodation-fixed-post-create-index" => Some(&[(
            false,
            Executed("client-attributes-string-accomodation-fixed", FILE_20),
        )]),
        "22.0.0-17484-updated" => Some(&[(false, Executed("22.0.0-17484", FILE_22))]),
        "22.0.5-24031" => Some(&[(true, Executed("22.0.0-17484", FILE_22))]),
        "25.0.0-28265-index-cleanup-uss-createdon" => {
            index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_CREATEDON")
        }
        "25.0.0-28265-index-cleanup-uss-preload" => {
            index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_PRELOAD")
        }
        "25.0.0-28265-index-cleanup-uss-by-usersess" => {
            index("OFFLINE_USER_SESSION", "IDX_OFFLINE_USS_BY_USERSESS")
        }
        "25.0.0-28265-index-cleanup-css-preload" => {
            index("OFFLINE_CLIENT_SESSION", "IDX_OFFLINE_CSS_PRELOAD")
        }
        "26.0.0-32583-drop-redundant-index-on-client-session" => {
            index("OFFLINE_CLIENT_SESSION", "IDX_US_SESS_ID_ON_CL_SESS")
        }
        "26.1.0-34013" => Some(&[(false, Column("ADMIN_EVENT_ENTITY", "DETAILS_JSON"))]),
        "26.5.0-index-offline-css-by-client" => {
            no_index("OFFLINE_CLIENT_SESSION", "IDX_OFFLINE_CSS_BY_CLIENT")
        }
        "26.5.0-index-offline-css-by-client-storage-provider" => no_index(
            "OFFLINE_CLIENT_SESSION",
            "IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER",
        ),
        "26.5.0-remove-workflow-provider-id-column" => Some(&[
            (true, Column("WORKFLOW_STATE", "WORKFLOW_PROVIDER_ID")),
            (true, Index("WORKFLOW_STATE", "IDX_WORKFLOW_STATE_PROVIDER")),
        ]),
        "26.5.0-add-remember-me" => Some(&[(false, Column("OFFLINE_USER_SESSION", "REMEMBER_ME"))]),
        "26.5.0-add-sess-refresh-idx" => no_index(
            "OFFLINE_USER_SESSION",
            "IDX_USER_SESSION_EXPIRATION_CREATED",
        ),
        "26.5.0-add-sess-create-idx" => no_index(
            "OFFLINE_USER_SESSION",
            "IDX_USER_SESSION_EXPIRATION_LAST_REFRESH",
        ),
        "26.5.0-drop-sess-refresh-idx" => index(
            "OFFLINE_USER_SESSION",
            "IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH",
        ),
        "26.5.0-invitations-table-fixed2" => Some(&[(false, Table("ORG_INVITATION"))]),
        "26.6.0-45009-broker-link-user-id" => no_index("BROKER_LINK", "IDX_BROKER_LINK_USER_ID"),
        "26.6.0-45009-broker-link-identity-provider" => {
            no_index("BROKER_LINK", "IDX_BROKER_LINK_IDENTITY_PROVIDER")
        }
        _ => None,
    }
}

fn count(conn: &Connection, sql: &str) -> Result<bool, Failure> {
    Ok(one(conn, sql)?.is_some_and(|n| n != "0"))
}

fn holds(
    conn: &Connection,
    precondition: Precondition,
    executed: &HashSet<ChangeSet>,
) -> Result<bool, Failure> {
    for (wanted, atom) in precondition {
        let value = match atom {
            Atom::Index(t, i) => count(
                conn,
                &format!(
                    "SELECT COUNT(*) FROM user_indexes WHERE table_name = {} AND index_name = {}",
                    literal(t),
                    literal(i)
                ),
            )?,
            Atom::Column(t, c) => count(
                conn,
                &format!(
                    "SELECT COUNT(*) FROM user_tab_columns WHERE table_name = {} AND column_name = {}",
                    literal(t),
                    literal(c)
                ),
            )?,
            Atom::Table(t) => count(
                conn,
                &format!(
                    "SELECT COUNT(*) FROM user_tables WHERE table_name = {}",
                    literal(t)
                ),
            )?,
            Atom::Executed(id, file) => {
                executed.contains(&((*id).to_owned(), "keycloak".to_owned(), (*file).to_owned()))
            }
        };
        if value != *wanted {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The first column of the first row as text (`None` for no row or NULL).
pub(crate) fn one(conn: &Connection, sql: &str) -> Result<Option<String>, Failure> {
    Ok(table(conn, sql)?
        .into_iter()
        .next()
        .and_then(|mut r| r.swap_remove(0)))
}

/// All rows of `sql` as columns of text (numbers are `TO_CHAR`ed by the callers' queries).
fn table(conn: &Connection, sql: &str) -> Result<Vec<Vec<Option<String>>>, Failure> {
    let cursor = conn.query(sql, &[]).map_err(|e| sql_failure(&e))?;
    let mut out = Vec::new();
    for row in cursor {
        let row = row.map_err(|e| sql_failure(&e))?;
        let n = row.columns().len();
        out.push(
            (0..n)
                .map(|i| row.get::<Option<String>>(i).ok().flatten())
                .collect(),
        );
    }
    Ok(out)
}

fn column(conn: &Connection, sql: &str) -> Result<Vec<String>, Failure> {
    Ok(table(conn, sql)?
        .into_iter()
        .filter_map(|mut r| r.swap_remove(0))
        .collect())
}

/// `ORDEREXECUTED` of the next change set run: one past the newest recorded.
fn next_order(conn: &Connection) -> Result<i32, Failure> {
    Ok(one(
        conn,
        "SELECT TO_CHAR(MAX(ORDEREXECUTED)) FROM DATABASECHANGELOG",
    )?
    .and_then(|n| n.parse::<i32>().ok())
    .unwrap_or(0)
        + 1)
}

fn realms_exist(conn: &Connection) -> Result<bool, Failure> {
    Ok(one(conn, "SELECT ID FROM REALM FETCH FIRST 1 ROWS ONLY")?.is_some())
}

/// `idps-for-login`'s custom change: the organization id and the hide-on-login flags move from the provider config into the
/// columns the change set added.
fn idps_for_login_statements(conn: &Connection, q: &str) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    // (config name, the column it sets, whether the stored boolean is inverted)
    for (name, column, inverted) in [
        ("kc.org", "ORGANIZATION_ID", false),
        ("hideOnLoginPage", "HIDE_ON_LOGIN", false),
        ("kc.org.broker.public", "HIDE_ON_LOGIN", true),
    ] {
        let rows = table(
            conn,
            &format!(
                "SELECT c.IDENTITY_PROVIDER_ID, DBMS_LOB.SUBSTR(c.VALUE, 4000, 1) FROM {q}IDENTITY_PROVIDER_CONFIG c WHERE c.NAME = '{name}'"
            ),
        )?;
        for r in rows {
            let id = r[0].clone().unwrap_or_default();
            let value = r[1].clone();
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

/// The change sets whose custom change runs after their generated statements.
fn has_custom(id: &str) -> bool {
    matches!(
        id,
        "26.0.0-org-group"
            | "26.0.0-idps-for-login"
            | "24.0.2-27228"
            | "26.4.0-40933-saml-encryption-attributes"
            | "26.2.6-39866-duplicate"
            | "26.2.6-40088-duplicate"
    )
}

/// The custom change of a change set (after its generated statements): the statements it executes. `q` is the schema
/// qualifier of the tables in a written script (none when run).
fn custom_statements(conn: &Connection, id: &str, q: &str) -> Result<Vec<String>, Failure> {
    // Like every `CustomKeycloakTask`, the first four apply only to a database that holds a realm.
    if matches!(
        id,
        "26.0.0-org-group"
            | "26.0.0-idps-for-login"
            | "24.0.2-27228"
            | "26.4.0-40933-saml-encryption-attributes"
    ) && !realms_exist(conn)?
    {
        return Ok(Vec::new());
    }
    Ok(match id {
        "26.0.0-org-group" => vec![format!(
            "UPDATE {q}KEYCLOAK_GROUP SET TYPE = 1 WHERE NAME IN (SELECT ID FROM {q}ORG)"
        )],
        "26.0.0-idps-for-login" => idps_for_login_statements(conn, q)?,
        "24.0.2-27228" => vec![format!(
            "UPDATE {q}FED_USER_REQUIRED_ACTION SET REQUIRED_ACTION = 'TERMS_AND_CONDITIONS' WHERE REQUIRED_ACTION='terms_and_conditions'"
        )],
        "26.4.0-40933-saml-encryption-attributes" => model_upgrade::saml_statements(q),
        "26.2.6-39866-duplicate" => {
            // `JpaUpdate26_2_6_RemoveDuplicateMigrationModelVersion`: of the rows with one `VERSION`, the newest stays.
            let ids = column(
                conn,
                &format!(
                    "SELECT m1.ID FROM {q}MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM {q}MIGRATION_MODEL m2 \
                     WHERE m2.VERSION = m1.VERSION AND (m2.UPDATE_TIME > m1.UPDATE_TIME \
                     OR (m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID > m1.ID)))"
                ),
            )?;
            let ids = model_upgrade::java_hash_order(ids, |id| id.as_str());
            return Ok(delete_models(ids, q));
        }
        "26.2.6-40088-duplicate" => {
            let rows = table(
                conn,
                &format!(
                    "SELECT m1.ID, m1.VERSION FROM {q}MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM {q}MIGRATION_MODEL m2 \
                     WHERE m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID <> m1.ID)"
                ),
            )?;
            let rows: Vec<(String, String)> = rows
                .into_iter()
                .map(|r| {
                    (
                        r[0].clone().unwrap_or_default(),
                        r[1].clone().unwrap_or_default(),
                    )
                })
                .collect();
            return Ok(delete_models(
                model_upgrade::duplicate_time_removals(rows),
                q,
            ));
        }
        _ => Vec::new(),
    })
}

/// The deletes of the 26.2.6 change sets, in chunks of 20 ids.
fn delete_models(ids: Vec<String>, q: &str) -> Vec<String> {
    ids.chunks(20)
        .map(|chunk| {
            let list: Vec<String> = chunk.iter().map(|i| literal(i)).collect();
            format!(
                "DELETE FROM {q}MIGRATION_MODEL WHERE ID IN ({})",
                list.join(",")
            )
        })
        .collect()
}

fn insert_changelog(r: &Row, exectype: &str, order: i32, deployment: &str, schema: &str) -> String {
    format!(
        "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) VALUES ({}, {}, {}, SYSTIMESTAMP, {order}, {}, {}, {}, {}, {}, {}, {}, {}, {})",
        literal(&r.key.0),
        literal(&r.key.1),
        literal(&r.key.2),
        literal(&checksum(r, schema)),
        literal(&r.description),
        literal(&r.comments),
        literal(exectype),
        nullable(&r.contexts),
        nullable(&r.labels),
        literal(&r.liquibase),
        literal(deployment),
        nullable(&r.tag),
    )
}

/// Liquibase `update` on a database whose changelog is behind: the change sets that have not run, in order, each with its
/// `DATABASECHANGELOG` row. Returns the change sets run and the ones the changelog knew.
pub(crate) fn update(conn: &Connection, schema: &str) -> Result<(usize, usize), Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Updating database. Using changelog {CHANGELOG}"),
    );
    let ran = ran_changesets(conn);
    let known = super::init::changesets();
    let previously = known.iter().filter(|c| ran.contains(*c)).count();
    let mut recorded: std::collections::HashMap<ChangeSet, Row> =
        rows().into_iter().map(|r| (r.key.clone(), r)).collect();
    let deployment = crate::storage::postgres::deployment_id();
    let mut order = next_order(conn)?;
    let mut executed = ran.clone();
    let mut run_count = 0;
    let (_, blocks) = blocks(script());
    for block in blocks {
        if ran.contains(&block.key) {
            continue;
        }
        let key = block.key.clone();
        let Some(mut r) = recorded.remove(&key) else {
            return Err(Failure(vec![format!(
                "Failed to update database.\nchange set {} is not in the recorded changelog",
                key.0
            )]));
        };
        let pre = precondition(&key.0);
        let holds = match pre {
            Some(p) => holds(conn, p, &executed)?,
            None => true,
        };
        if pre.is_some() {
            r.exectype = if holds { "EXECUTED" } else { "MARK_RAN" }.into();
        }
        let drops = drop_changes(&key.0, schema);
        let result = change_set(
            conn,
            &block.text,
            &key.0,
            &r,
            holds,
            &drops,
            order,
            &deployment,
            schema,
        );
        if let Err(f) = result {
            let _ = conn.rollback();
            return Err(f);
        }
        order += 1;
        run_count += 1;
        executed.insert(key);
    }
    Ok((run_count, previously))
}

#[allow(clippy::too_many_arguments)]
fn change_set(
    conn: &Connection,
    text: &str,
    id: &str,
    r: &Row,
    holds: bool,
    drops: &[String],
    order: i32,
    deployment: &str,
    schema: &str,
) -> Result<(), Failure> {
    // One round trip per change set: its statements and the changelog row run in one anonymous block (each DDL statement
    // commits on its own). A custom change reads rows, so it runs between two blocks.
    let mut sql = String::from("BEGIN\n");
    let mut custom = Vec::new();
    if holds {
        let body = if r.exectype == "EXECUTED" || !drops.is_empty() {
            statements(text, schema)
        } else {
            Vec::new()
        };
        for stmt in body.into_iter().chain(drops.iter().cloned()) {
            sql.push_str(&format!("EXECUTE IMMEDIATE {};\n", literal(&stmt)));
        }
        if has_custom(id) {
            if sql.len() > "BEGIN\n".len() {
                sql.push_str("END;");
                run(conn, &sql)?;
                sql = String::from("BEGIN\n");
            }
            custom = custom_statements(conn, id, "")?;
        }
    }
    for statement in custom {
        sql.push_str(&format!("EXECUTE IMMEDIATE {};\n", literal(&statement)));
    }
    sql.push_str(&format!(
        "EXECUTE IMMEDIATE {};\nCOMMIT;\nEND;",
        literal(&insert_changelog(r, &r.exectype, order, deployment, schema))
    ));
    run(conn, &sql)
}

/// The update script of a database whose changelog is behind: the creation script's change sets that have not run, in
/// order, as Liquibase's `updateSQL` writes them against that database (`full` is the rendered creation script, naming
/// `schema`). Preconditions are evaluated against the database as it is (nothing of the script has run; `changeSetExecuted`
/// counts the change sets earlier in the script), `ORDEREXECUTED` continues the table's, and the custom changes' statements
/// are written from the rows as they are.
pub(crate) fn incremental(conn: &Connection, full: &str, schema: &str) -> Result<String, Failure> {
    let (header, blocks) = blocks(full);
    // The update script's banner, without the creation script's.
    let lines: Vec<&str> = header.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .position(|l| *l == "-- Update Database Script\n")
        .map_or(0, |i| i.saturating_sub(1));
    let mut out: String = lines[at..].concat();
    let ran = ran_changesets(conn);
    let mut order = next_order(conn)?;
    let mut executed = ran.clone();
    let q = format!("{schema}.");
    for block in blocks {
        if ran.contains(&block.key) {
            continue;
        }
        let key = block.key.clone();
        let id = key.0.clone();
        let pre = precondition(&id);
        // Only the preconditions marked `onSqlOutput="TEST"` are evaluated when a script is written.
        let holds = match pre {
            Some(p) if id != "26.1.0-34013" => holds(conn, p, &executed)?,
            _ => true,
        };
        executed.insert(key);
        let mut statements: Vec<String> = Vec::new();
        let mut text = block.text;
        if !holds {
            text = without_statements(&text)
                .replace("', 'EXECUTED', NULL, NULL", "', 'MARK_RAN', NULL, NULL");
        } else {
            let drops = drop_changes(&id, schema);
            if !drops.is_empty() {
                statements.extend(drops);
                text = text.replace("', 'MARK_RAN', NULL, NULL", "', 'EXECUTED', NULL, NULL");
            }
            statements.extend(custom_statements(conn, &id, &q)?);
            text = with_statements(&text, &statements);
        }
        out.push_str(&set_order(&text, order));
        order += 1;
    }
    Ok(out)
}

/// `text` as a change set that did not run is written: its comments and its `DATABASECHANGELOG` insert only.
fn without_statements(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.starts_with("--") {
            out.push_str(line);
        } else if line.contains(".DATABASECHANGELOG (") && line.starts_with("INSERT INTO ") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// `text` with `statements` written, each followed by a blank line, before its `DATABASECHANGELOG` insert.
fn with_statements(text: &str, statements: &[String]) -> String {
    if statements.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 256);
    for line in text.split_inclusive('\n') {
        if line.starts_with("INSERT INTO ") && line.contains(".DATABASECHANGELOG (") {
            for s in statements {
                out.push_str(&format!("{s};\n\n"));
            }
        }
        out.push_str(line);
    }
    out
}

/// `text` with the `ORDEREXECUTED` of its `DATABASECHANGELOG` insert (the number after `SYSTIMESTAMP, `) set to `order`.
fn set_order(text: &str, order: i32) -> String {
    let Some(at) = text.find("SYSTIMESTAMP, ") else {
        return text.to_owned();
    };
    let from = at + "SYSTIMESTAMP, ".len();
    let digits = text[from..].bytes().take_while(u8::is_ascii_digit).count();
    format!("{}{order}{}", &text[..from], &text[from + digits..])
}

/// The oldest stored model version whose data keyclaw migrates: the `MigrateTo*` migrators that follow 23.0.0.
pub(crate) const FIRST_SUPPORTED: ModelVersion = ModelVersion(23, 0, 0);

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

/// The `MigrateTo*` migrators newer than `stored`, on every realm of the database (as `mssql::upgrade::migrate_data`; 26.4.3's
/// admin permissions reset is refused, not carried out).
pub(crate) fn migrate_data(conn: &Connection, stored: ModelVersion) -> Result<(), Failure> {
    let realms: Vec<(String, String)> = table(conn, "SELECT ID, NAME FROM REALM ORDER BY NAME")?
        .into_iter()
        .map(|r| {
            (
                r[0].clone().unwrap_or_default(),
                r[1].clone().unwrap_or_default(),
            )
        })
        .collect();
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
                "24.0.0" => migrate_to_24_0_0(conn, id, name, stored)?,
                "24.0.3" => add_delete_credential(conn, id)?,
                "25.0.0" => add_basic_scope(conn, id)?,
                "26.0.0" => lightweight_admin_clients(conn, id)?,
                "26.1.0" => add_service_account_scope(conn, id)?,
                "26.3.0" => add_idp_link(conn, id)?,
                "26.4.3" => {
                    let enabled = one(
                        conn,
                        &format!(
                            "SELECT DBMS_LOB.SUBSTR(VALUE, 4000, 1) FROM REALM_ATTRIBUTE WHERE REALM_ID = {} AND NAME = 'adminPermissionsClientId'",
                            literal(id)
                        ),
                    )?;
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

fn uuid() -> String {
    crate::crypto::uuid_v4()
}

/// `MigrateTo24_0_0.migrateRealm` on the rows of one realm.
fn migrate_to_24_0_0(
    conn: &Connection,
    realm: &str,
    name: &str,
    stored: ModelVersion,
) -> Result<(), Failure> {
    let r = literal(realm);
    // `updateUserProfileSettings`: the attribute goes; without it set to true, unmanaged attributes stay enabled.
    let enabled = one(
        conn,
        &format!(
            "SELECT DBMS_LOB.SUBSTR(VALUE, 4000, 1) FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'userProfileEnabled'"
        ),
    )?;
    run(
        conn,
        &format!(
            "DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'userProfileEnabled'"
        ),
    )?;
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        let component = one(
            conn,
            &format!(
                "SELECT ID FROM COMPONENT WHERE REALM_ID = {r} AND PARENT_ID = {r} AND PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider'"
            ),
        )?;
        if component.is_some() {
            // Rewriting a stored configuration as Jackson prints it is not carried out.
            return Err(crate::storage::postgres::unsupported_model_migration(
                &format!(
                    "{}.{}.{} (realm '{name}' has a user profile configuration)",
                    stored.0, stored.1, stored.2
                ),
            ));
        }
        let id = uuid();
        run(
            conn,
            &format!(
                "INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ({}, NULL, {r}, 'declarative-user-profile', 'org.keycloak.userprofile.UserProfileProvider', {r}, NULL)",
                literal(&id)
            ),
        )?;
        run(
            conn,
            &format!(
                "INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ({}, {}, 'kc.user.profile.config', {})",
                literal(&uuid()),
                literal(&id),
                literal(model_upgrade::UNMANAGED_USER_PROFILE)
            ),
        )?;
    }
    // `updateLdapProviderConfig`.
    run(
        conn,
        &format!(
            "UPDATE COMPONENT_CONFIG SET VALUE = 'always' WHERE NAME = 'useTruststoreSpi' AND DBMS_LOB.COMPARE(VALUE, 'ldapsOnly') = 0 AND COMPONENT_ID IN (SELECT ID FROM COMPONENT WHERE PARENT_ID = {r} AND PROVIDER_TYPE = 'org.keycloak.storage.UserStorageProvider')"
        ),
    )?;
    // `createHS512ComponentModelKey`: `DefaultKeyProviders.createSecretProvider`, unless the realm has one.
    let hs512 = one(
        conn,
        &format!(
            "SELECT c.ID FROM COMPONENT c JOIN COMPONENT_CONFIG a ON a.COMPONENT_ID = c.ID AND a.NAME = 'algorithm' AND DBMS_LOB.COMPARE(a.VALUE, 'HS512') = 0 WHERE c.PARENT_ID = {r} AND c.PROVIDER_TYPE = 'org.keycloak.keys.KeyProvider' AND c.PROVIDER_ID = 'hmac-generated'"
        ),
    )?;
    if hs512.is_none() {
        let id = uuid();
        run(
            conn,
            &format!(
                "INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ({}, 'hmac-generated-hs512', {r}, 'hmac-generated', 'org.keycloak.keys.KeyProvider', {r}, NULL)",
                literal(&id)
            ),
        )?;
        // The provider's `onCreate`: a 128-byte secret and its key id, after the configured priority and algorithm.
        let secret = crate::crypto::b64url(&crate::crypto::random_bytes(128));
        for (key, value) in [
            ("priority", "100".to_owned()),
            ("algorithm", "HS512".to_owned()),
            ("secret", secret),
            ("kid", uuid()),
        ] {
            run(
                conn,
                &format!(
                    "INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ({}, {}, {}, {})",
                    literal(&uuid()),
                    literal(&id),
                    literal(key),
                    literal(&value)
                ),
            )?;
        }
    }
    // `bindFirstBrokerLoginFlow`.
    let flow = one(
        conn,
        &format!(
            "SELECT ID FROM AUTHENTICATION_FLOW WHERE REALM_ID = {r} AND ALIAS = 'first broker login'"
        ),
    )?;
    if let Some(flow) = flow {
        run(
            conn,
            &format!(
                "DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'firstBrokerLoginFlowId'"
            ),
        )?;
        run(
            conn,
            &format!(
                "INSERT INTO REALM_ATTRIBUTE (NAME, REALM_ID, VALUE) VALUES ('firstBrokerLoginFlowId', {r}, {})",
                literal(&flow)
            ),
        )?;
    }
    Ok(())
}

fn add_required_action(
    conn: &Connection,
    realm: &str,
    alias: &str,
    name: &str,
    priority: i32,
) -> Result<(), Failure> {
    let present = one(
        conn,
        &format!(
            "SELECT ID FROM REQUIRED_ACTION_PROVIDER WHERE REALM_ID = {} AND ALIAS = '{alias}'",
            literal(realm)
        ),
    )?;
    if present.is_none() {
        run(
            conn,
            &format!(
                "INSERT INTO REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES ({}, '{alias}', '{name}', {}, 1, 0, '{alias}', {priority})",
                literal(&uuid()),
                literal(realm)
            ),
        )?;
    }
    Ok(())
}

/// `DefaultRequiredActions.addDeleteCredentialAction`, unless the realm has the action.
fn add_delete_credential(conn: &Connection, realm: &str) -> Result<(), Failure> {
    add_required_action(conn, realm, "delete_credential", "Delete Credential", 110)
}

/// `DefaultRequiredActions.addIdpLink`, unless the realm has the action.
fn add_idp_link(conn: &Connection, realm: &str) -> Result<(), Failure> {
    add_required_action(conn, realm, "idp_link", "Linking Identity Provider", 120)
}

fn scope_attributes(conn: &Connection, scope: &str) -> Result<(), Failure> {
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        run(
            conn,
            &format!(
                "INSERT INTO CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES ({}, {}, {})",
                literal(scope),
                literal(value),
                literal(name)
            ),
        )?;
    }
    Ok(())
}

fn mapper(
    conn: &Connection,
    scope: &str,
    name: &str,
    kind: &str,
    config: &[(&str, &str)],
) -> Result<(), Failure> {
    let id = uuid();
    run(
        conn,
        &format!(
            "INSERT INTO PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES ({}, {}, 'openid-connect', {}, NULL, {})",
            literal(&id),
            literal(name),
            literal(kind),
            literal(scope)
        ),
    )?;
    for (key, value) in config {
        run(
            conn,
            &format!(
                "INSERT INTO PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES ({}, {}, {})",
                literal(&id),
                literal(value),
                literal(key)
            ),
        )?;
    }
    Ok(())
}

/// `MigrateTo25_0_0.migrateRealm`: `OIDCLoginProtocolFactory.addBasicClientScope` (the scope with its `auth_time` and
/// `sub` mappers, a default scope of the realm) and the scope as a default one of every OpenID Connect conn that
/// is not bearer-only; nothing when the realm has a scope of that name.
fn add_basic_scope(conn: &Connection, realm: &str) -> Result<(), Failure> {
    let r = literal(realm);
    let present = one(
        conn,
        &format!("SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = {r} AND NAME = 'basic'"),
    )?;
    if present.is_some() {
        return Ok(());
    }
    let scope = uuid();
    run(
        conn,
        &format!(
            "INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ({}, 'basic', {r}, 'OpenID Connect scope for add all basic claims to the token', 'openid-connect')",
            literal(&scope)
        ),
    )?;
    scope_attributes(conn, &scope)?;
    for (name, kind, config) in model_upgrade::BASIC_SCOPE_MAPPERS {
        mapper(conn, &scope, name, kind, config)?;
    }
    run(
        conn,
        &format!(
            "INSERT INTO DEFAULT_CLIENT_SCOPE (REALM_ID, SCOPE_ID, DEFAULT_SCOPE) VALUES ({r}, {}, 1)",
            literal(&scope)
        ),
    )?;
    run(
        conn,
        &format!(
            "INSERT INTO CLIENT_SCOPE_CLIENT (CLIENT_ID, SCOPE_ID, DEFAULT_SCOPE) SELECT ID, {}, 1 FROM CLIENT WHERE REALM_ID = {r} AND BEARER_ONLY = 0 AND PROTOCOL = 'openid-connect'",
            literal(&scope)
        ),
    )
}

/// `MigrateTo26_0_0.migrateRealm`: `FULL_SCOPE_ALLOWED` and the lightweight access token attribute on the realm's
/// `security-admin-console` and `admin-cli` clients.
fn lightweight_admin_clients(conn: &Connection, realm: &str) -> Result<(), Failure> {
    let clients = column(
        conn,
        &format!(
            "SELECT ID FROM CLIENT WHERE REALM_ID = {} AND CLIENT_ID IN ('security-admin-console', 'admin-cli') ORDER BY CLIENT_ID",
            literal(realm)
        ),
    )?;
    for id in clients {
        let i = literal(&id);
        run(
            conn,
            &format!("UPDATE CLIENT SET FULL_SCOPE_ALLOWED = 1 WHERE ID = {i}"),
        )?;
        run(
            conn,
            &format!(
                "DELETE FROM CLIENT_ATTRIBUTES WHERE CLIENT_ID = {i} AND NAME = 'client.use.lightweight.access.token.enabled'"
            ),
        )?;
        run(
            conn,
            &format!(
                "INSERT INTO CLIENT_ATTRIBUTES (CLIENT_ID, NAME, VALUE) VALUES ({i}, 'client.use.lightweight.access.token.enabled', 'true')"
            ),
        )?;
    }
    Ok(())
}

/// `OIDCLoginProtocolFactory.addServiceAccountClientScope`, unless the realm has the scope.
fn add_service_account_scope(conn: &Connection, realm: &str) -> Result<(), Failure> {
    let r = literal(realm);
    let present = one(
        conn,
        &format!("SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = {r} AND NAME = 'service_account'"),
    )?;
    if present.is_some() {
        return Ok(());
    }
    let scope = uuid();
    run(
        conn,
        &format!(
            "INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ({}, 'service_account', {r}, 'Specific scope for a conn enabled for service accounts', 'openid-connect')",
            literal(&scope)
        ),
    )?;
    scope_attributes(conn, &scope)?;
    // `UserSessionNoteMapper.createClaimMapper(name, note, claim, "String", true, true, true)`.
    for (name, claim) in [
        ("Client ID", "client_id"),
        ("Client Host", "clientHost"),
        ("Client IP Address", "clientAddress"),
    ] {
        mapper(
            conn,
            &scope,
            name,
            "oidc-usersessionmodel-note-mapper",
            &[
                ("user.session.note", claim),
                ("claim.name", claim),
                ("jsonType.label", "String"),
                ("id.token.claim", "true"),
                ("access.token.claim", "true"),
                ("introspection.token.claim", "true"),
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_precondition_names_a_change_set_of_the_script() {
        let ids: Vec<String> = super::super::init::changesets()
            .into_iter()
            .map(|c| c.0)
            .collect();
        for id in [
            "25.0.0-28265-index-cleanup-uss-createdon",
            "26.1.0-34013",
            "26.5.0-remove-workflow-provider-id-column",
            "26.5.0-add-remember-me",
            "26.5.0-invitations-table-fixed2",
            "26.6.0-45009-broker-link-identity-provider",
        ] {
            assert!(ids.contains(&id.to_owned()), "{id}");
            assert!(precondition(id).is_some(), "{id}");
        }
        assert!(precondition("1.0.0").is_none());
    }

    #[test]
    fn every_custom_change_is_a_change_set_of_the_script() {
        let ids: Vec<String> = super::super::init::changesets()
            .into_iter()
            .map(|c| c.0)
            .collect();
        for id in [
            "26.0.0-org-group",
            "26.0.0-idps-for-login",
            "24.0.2-27228",
            "26.2.6-39866-duplicate",
        ] {
            assert!(ids.contains(&id.to_owned()) && has_custom(id), "{id}");
        }
    }
}
