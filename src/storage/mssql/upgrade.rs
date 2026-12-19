//! Updating an outdated SQL Server schema: Liquibase's `update` on a database whose changelog is behind,
//! and the `MigrateTo*` data migrators that follow. As on the other vendors the change sets that have not run are taken
//! from the oracle's recorded creation script ([`super::init::blocks`]); what Liquibase evaluates against the database
//! at run time (preconditions) is evaluated here, and the custom changes (`CustomKeycloakTask`s) are carried out by
//! the code below with the oracle's semantics. The shared logic is `storage::model_upgrade`.

use std::collections::HashSet;

use super::connect::Client;
use super::init::{
    ChangeSet, Row, batches, blocks, drop_changes, literal, nullable, ran_changesets, rows, run,
    script, sql_failure,
};
use crate::logging;
use crate::storage::model_upgrade;
use crate::storage::postgres::{CHANGELOG, Failure, ModelVersion, UPDATER};

const FILE_20: &str = "META-INF/jpa-changelog-20.0.0.xml";
const FILE_22: &str = "META-INF/jpa-changelog-22.0.0.xml";
const FILE_26_5: &str = "META-INF/jpa-changelog-26.5.0.xml";

/// What a precondition looks at.
enum Atom {
    Index(&'static str, &'static str),
    Column(&'static str, &'static str),
    Table(&'static str),
    Executed(&'static str, &'static str),
}

/// A precondition: every atom must hold (`true`) or must not hold (`false`).
type Precondition = &'static [(bool, Atom)];

/// The preconditions of the change sets that apply to SQL Server and read the database (the `dbms` ones are settled in
/// the recorded `EXECTYPE`).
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
        "26.5.0-idp-config-allow-null-fixed-drop-mssql-index"
        | "26.5.0-idp-config-allow-null-fixed-create-mssql-index" => {
            Some(&[(false, Executed("26.5.0-idp-config-allow-null", FILE_26_5))])
        }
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

async fn count(client: &mut Client, sql: &str) -> Result<bool, Failure> {
    Ok(one(client, sql).await?.is_some_and(|n| n != "0"))
}

async fn holds(
    client: &mut Client,
    precondition: Precondition,
    executed: &HashSet<ChangeSet>,
) -> Result<bool, Failure> {
    for (wanted, atom) in precondition {
        let value = match atom {
            Atom::Index(t, i) => count(
                client,
                &format!(
                    "SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID({}) AND name = {}",
                    literal(t),
                    literal(i)
                ),
            )
            .await?,
            Atom::Column(t, c) => count(
                client,
                &format!(
                    "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID({}) AND name = {}",
                    literal(t),
                    literal(c)
                ),
            )
            .await?,
            Atom::Table(t) => count(
                client,
                &format!("SELECT COUNT(*) FROM sys.tables WHERE name = {}", literal(t)),
            )
            .await?,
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

/// The first column of the first row as text (`None` for no row or NULL); integers are printed.
pub(crate) async fn one(client: &mut Client, sql: &str) -> Result<Option<String>, Failure> {
    let rows = client
        .simple_query(sql)
        .await
        .map_err(|e| sql_failure(&e))?
        .into_first_result()
        .await
        .map_err(|e| sql_failure(&e))?;
    Ok(rows.first().and_then(|r| text(r, 0)))
}

fn text(row: &tiberius::Row, i: usize) -> Option<String> {
    match row.try_get::<&str, _>(i) {
        Ok(v) => return v.map(str::to_owned),
        Err(_) => {}
    }
    match row.try_get::<i32, _>(i) {
        Ok(v) => return v.map(|n| n.to_string()),
        Err(_) => {}
    }
    row.try_get::<i64, _>(i)
        .ok()
        .flatten()
        .map(|n| n.to_string())
}

/// All rows of `sql` as columns of text.
async fn table(client: &mut Client, sql: &str) -> Result<Vec<Vec<Option<String>>>, Failure> {
    let rows = client
        .simple_query(sql)
        .await
        .map_err(|e| sql_failure(&e))?
        .into_first_result()
        .await
        .map_err(|e| sql_failure(&e))?;
    Ok(rows
        .iter()
        .map(|r| (0..r.len()).map(|i| text(r, i)).collect())
        .collect())
}

async fn column(client: &mut Client, sql: &str) -> Result<Vec<String>, Failure> {
    Ok(table(client, sql)
        .await?
        .into_iter()
        .filter_map(|mut r| r.swap_remove(0))
        .collect())
}

/// `ORDEREXECUTED` of the next change set run: one past the newest recorded.
async fn next_order(client: &mut Client) -> Result<i32, Failure> {
    Ok(
        one(client, "SELECT MAX(ORDEREXECUTED) FROM DATABASECHANGELOG")
            .await?
            .and_then(|n| n.parse::<i32>().ok())
            .unwrap_or(0)
            + 1,
    )
}

async fn realms_exist(client: &mut Client) -> Result<bool, Failure> {
    Ok(one(client, "SELECT TOP 1 ID FROM REALM").await?.is_some())
}

/// `idps-for-login`'s custom change: the organization id and the hide-on-login flags move from the provider config
/// into the columns the change set added.
/// A script writes its literals plain (`'x'`); a run sends them as `N'x'` so that no character is lost.
async fn idps_for_login_statements(
    client: &mut Client,
    script: bool,
) -> Result<Vec<String>, Failure> {
    let literal = |v: &str| {
        if script {
            format!("'{}'", v.replace('\'', "''"))
        } else {
            literal(v)
        }
    };
    let mut out = Vec::new();
    // (config name, the column it sets, whether the stored boolean is inverted)
    for (name, column, inverted) in [
        ("kc.org", "ORGANIZATION_ID", false),
        ("hideOnLoginPage", "HIDE_ON_LOGIN", false),
        ("kc.org.broker.public", "HIDE_ON_LOGIN", true),
    ] {
        let rows = table(
            client,
            &format!(
                "SELECT c.IDENTITY_PROVIDER_ID, c.VALUE FROM IDENTITY_PROVIDER_CONFIG c WHERE c.NAME = '{name}'"
            ),
        )
        .await?;
        for r in rows {
            let id = r[0].clone().unwrap_or_default();
            let value = r[1].clone();
            let new = if column == "ORGANIZATION_ID" {
                value.as_deref().map_or("NULL".to_owned(), &literal)
            } else {
                let flag = value.is_some_and(|v| v.eq_ignore_ascii_case("true")) != inverted;
                if flag { "1" } else { "0" }.to_owned()
            };
            out.push(format!(
                "UPDATE IDENTITY_PROVIDER SET {column} = {new} WHERE INTERNAL_ID={}",
                literal(&id)
            ));
        }
        out.push(format!(
            "DELETE FROM IDENTITY_PROVIDER_CONFIG WHERE NAME={}",
            literal(name)
        ));
    }
    Ok(out)
}

/// The custom change of a change set (after its generated statements): the statements it executes.
/// `q` is the schema qualifier the statements of `getTableName` carry in a written script (`dbo.`; none when run).
async fn custom_statements(client: &mut Client, id: &str, q: &str) -> Result<Vec<String>, Failure> {
    Ok(match id {
        "26.0.0-org-group" => vec![format!(
            "UPDATE {q}KEYCLOAK_GROUP SET TYPE = 1 WHERE NAME IN (SELECT ID FROM {q}ORG)"
        )],
        "26.0.0-idps-for-login" => idps_for_login_statements(client, !q.is_empty()).await?,
        "24.0.2-27228" if realms_exist(client).await? => vec![
            "UPDATE FED_USER_REQUIRED_ACTION SET REQUIRED_ACTION = 'TERMS_AND_CONDITIONS' WHERE REQUIRED_ACTION='terms_and_conditions'".into(),
        ],
        "26.4.0-40933-saml-encryption-attributes" if realms_exist(client).await? => {
            model_upgrade::saml_statements(q)
        }
        "26.2.6-39866-duplicate" => {
            // `JpaUpdate26_2_6_RemoveDuplicateMigrationModelVersion`: of the rows with one `VERSION`, the newest stays.
            let ids = column(
                client,
                "SELECT m1.ID FROM MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM MIGRATION_MODEL m2 \
                 WHERE m2.VERSION = m1.VERSION AND (m2.UPDATE_TIME > m1.UPDATE_TIME \
                 OR (m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID > m1.ID)))",
            )
            .await?;
            let ids = model_upgrade::java_hash_order(ids, |id| id.as_str());
            return Ok(delete_models(ids, q));
        }
        "26.2.6-40088-duplicate" => {
            let rows = table(
                client,
                "SELECT m1.ID, m1.VERSION FROM MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM MIGRATION_MODEL m2 \
                 WHERE m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID <> m1.ID)",
            )
            .await?;
            let rows: Vec<(String, String)> = rows
                .into_iter()
                .map(|r| (r[0].clone().unwrap_or_default(), r[1].clone().unwrap_or_default()))
                .collect();
            return Ok(delete_models(model_upgrade::duplicate_time_removals(rows), q));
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

/// Liquibase `update` on a database whose changelog is behind: the change sets that have not run, in order, each in
/// one transaction with its `DATABASECHANGELOG` row. Returns the change sets run and the ones the changelog knew.
pub(crate) async fn update(client: &mut Client) -> Result<(usize, usize), Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Updating database. Using changelog {CHANGELOG}"),
    );
    let ran = ran_changesets(client).await;
    let known = super::init::changesets();
    let previously = known.iter().filter(|c| ran.contains(*c)).count();
    let mut recorded: std::collections::HashMap<ChangeSet, Row> =
        rows().into_iter().map(|r| (r.key.clone(), r)).collect();
    let deployment = crate::storage::postgres::deployment_id();
    let mut order = next_order(client).await?;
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
            Some(p) => holds(client, p, &executed).await?,
            None => true,
        };
        if pre.is_some() {
            r.exectype = if holds { "EXECUTED" } else { "MARK_RAN" }.into();
        }
        let drops = drop_changes(&key.0);
        run(client, "SET XACT_ABORT ON;\nBEGIN TRANSACTION").await?;
        let result = change_set(
            client,
            &block.text,
            &key.0,
            &r,
            holds,
            &drops,
            order,
            &deployment,
        )
        .await;
        if let Err(f) = result {
            let _ = run(client, "IF @@TRANCOUNT > 0 ROLLBACK").await;
            return Err(f);
        }
        order += 1;
        run_count += 1;
        executed.insert(key);
    }
    Ok((run_count, previously))
}

#[allow(clippy::too_many_arguments)]
async fn change_set(
    client: &mut Client,
    text: &str,
    id: &str,
    r: &Row,
    holds: bool,
    drops: &[String],
    order: i32,
    deployment: &str,
) -> Result<(), Failure> {
    if holds {
        let mut sql = String::new();
        let body = if r.exectype == "EXECUTED" || !drops.is_empty() {
            batches(text)
        } else {
            Vec::new()
        };
        for batch in body.into_iter().chain(drops.iter().cloned()) {
            sql.push_str(&format!("EXEC sp_executesql {};\n", literal(&batch)));
        }
        if !sql.is_empty() {
            run(client, &sql).await?;
        }
        // The custom change runs after the generated statements of its change set.
        for statement in custom_statements(client, id, "").await? {
            run(client, &statement).await?;
        }
    }
    let exectype = r.exectype.as_str();
    run(
        client,
        &format!(
            "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) VALUES ({}, {}, {}, GETDATE(), {}, {}, {}, {}, {}, {}, {}, {}, {}, {});\nCOMMIT TRANSACTION;",
            literal(&r.key.0),
            literal(&r.key.1),
            literal(&r.key.2),
            order,
            literal(&r.md5),
            literal(&r.description),
            literal(&r.comments),
            literal(exectype),
            nullable(&r.contexts),
            nullable(&r.labels),
            literal(&r.liquibase),
            literal(deployment),
            nullable(&r.tag),
        ),
    )
    .await
}

/// The update script of a database whose changelog is behind: the creation script's change sets that have not run, in
/// order, as Liquibase's `updateSQL` writes them against that database (`full` is the rendered creation script).
/// Preconditions are evaluated against the database as it is (nothing of the script has run; `changeSetExecuted`
/// counts the change sets earlier in the script), `ORDEREXECUTED` continues the table's, and the custom changes'
/// statements are written from the rows as they are.
pub(crate) async fn incremental(client: &mut Client, full: &str) -> Result<String, Failure> {
    let (header, blocks) = blocks(full);
    // The update script's banner, without the creation script's.
    let lines: Vec<&str> = header.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .position(|l| *l == "-- Update Database Script\n")
        .map_or(0, |i| i.saturating_sub(1));
    let mut out: String = lines[at..].concat();
    let ran = ran_changesets(client).await;
    let mut order = next_order(client).await?;
    let mut executed = ran.clone();
    for block in blocks {
        if ran.contains(&block.key) {
            continue;
        }
        let key = block.key.clone();
        let id = key.0.clone();
        let pre = precondition(&id);
        // Only the preconditions marked `onSqlOutput="TEST"` are evaluated when a script is written.
        let holds = match pre {
            Some(p) if id != "26.1.0-34013" => holds(client, p, &executed).await?,
            _ => true,
        };
        executed.insert(key);
        let mut statements: Vec<String> = Vec::new();
        let mut text = block.text;
        if !holds {
            text = without_statements(&text)
                .replace("', 'EXECUTED', NULL, NULL", "', 'MARK_RAN', NULL, NULL");
        } else {
            let drops = drop_changes(&id);
            if !drops.is_empty() {
                statements.extend(drops);
                text = text.replace("', 'MARK_RAN', NULL, NULL", "', 'EXECUTED', NULL, NULL");
            }
            statements.extend(custom_statements(client, &id, "dbo.").await?);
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
    let mut unit = String::new();
    for line in text.split_inclusive('\n') {
        unit.push_str(line);
        if line.trim_end() == "GO" {
            let (comments, rest): (Vec<&str>, Vec<&str>) = unit
                .split_inclusive('\n')
                .partition(|l| l.starts_with("--"));
            let rest = rest.concat();
            out.push_str(&comments.concat());
            if rest.starts_with("INSERT INTO DATABASECHANGELOG (") {
                out.push_str(&rest);
                out.push('\n');
            }
            unit.clear();
        } else if line.trim().is_empty() && unit.trim().is_empty() {
            unit.clear();
        }
    }
    out
}

/// `text` with `statements` written, each as a batch, before its `DATABASECHANGELOG` insert.
fn with_statements(text: &str, statements: &[String]) -> String {
    if statements.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 256);
    for line in text.split_inclusive('\n') {
        if line.starts_with("INSERT INTO DATABASECHANGELOG (") {
            for s in statements {
                out.push_str(&format!("{s};\nGO\n\n"));
            }
        }
        out.push_str(line);
    }
    out
}

/// `text` with the `ORDEREXECUTED` of its `DATABASECHANGELOG` insert (the number after `GETDATE(), `) set to `order`.
fn set_order(text: &str, order: i32) -> String {
    let Some(at) = text.find("GETDATE(), ") else {
        return text.to_owned();
    };
    let from = at + "GETDATE(), ".len();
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

/// The `MigrateTo*` migrators newer than `stored`, on every realm of the database (as `mysql::init::migrate_data`, whose
/// doc lists them; 26.4.3's admin permissions reset is refused, not carried out).
pub(crate) async fn migrate_data(client: &mut Client, stored: ModelVersion) -> Result<(), Failure> {
    let realms: Vec<(String, String)> = table(client, "SELECT ID, NAME FROM REALM ORDER BY NAME")
        .await?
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
                "24.0.0" => migrate_to_24_0_0(client, id, name, stored).await?,
                "24.0.3" => add_delete_credential(client, id).await?,
                "25.0.0" => add_basic_scope(client, id).await?,
                "26.0.0" => lightweight_admin_clients(client, id).await?,
                "26.1.0" => add_service_account_scope(client, id).await?,
                "26.3.0" => add_idp_link(client, id).await?,
                "26.4.3" => {
                    let enabled = one(
                        client,
                        &format!("SELECT VALUE FROM REALM_ATTRIBUTE WHERE REALM_ID = {} AND NAME = 'adminPermissionsClientId'", literal(id)),
                    )
                    .await?;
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
async fn migrate_to_24_0_0(
    client: &mut Client,
    realm: &str,
    name: &str,
    stored: ModelVersion,
) -> Result<(), Failure> {
    let r = literal(realm);
    // `updateUserProfileSettings`: the attribute goes; without it set to true, unmanaged attributes stay enabled.
    let enabled = one(
        client,
        &format!(
            "SELECT VALUE FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'userProfileEnabled'"
        ),
    )
    .await?;
    run(
        client,
        &format!(
            "DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'userProfileEnabled'"
        ),
    )
    .await?;
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        let component = one(
            client,
            &format!("SELECT ID FROM COMPONENT WHERE REALM_ID = {r} AND PARENT_ID = {r} AND PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider'"),
        )
        .await?;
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
            client,
            &format!("INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ({}, NULL, {r}, 'declarative-user-profile', 'org.keycloak.userprofile.UserProfileProvider', {r}, NULL)", literal(&id)),
        )
        .await?;
        run(
            client,
            &format!("INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ({}, {}, 'kc.user.profile.config', {})", literal(&uuid()), literal(&id), literal(model_upgrade::UNMANAGED_USER_PROFILE)),
        )
        .await?;
    }
    // `updateLdapProviderConfig`.
    run(
        client,
        &format!("UPDATE COMPONENT_CONFIG SET VALUE = 'always' WHERE NAME = 'useTruststoreSpi' AND VALUE = 'ldapsOnly' AND COMPONENT_ID IN (SELECT ID FROM COMPONENT WHERE PARENT_ID = {r} AND PROVIDER_TYPE = 'org.keycloak.storage.UserStorageProvider')"),
    )
    .await?;
    // `createHS512ComponentModelKey`: `DefaultKeyProviders.createSecretProvider`, unless the realm has one.
    let hs512 = one(
        client,
        &format!("SELECT c.ID FROM COMPONENT c JOIN COMPONENT_CONFIG a ON a.COMPONENT_ID = c.ID AND a.NAME = 'algorithm' AND a.VALUE = 'HS512' WHERE c.PARENT_ID = {r} AND c.PROVIDER_TYPE = 'org.keycloak.keys.KeyProvider' AND c.PROVIDER_ID = 'hmac-generated'"),
    )
    .await?;
    if hs512.is_none() {
        let id = uuid();
        run(
            client,
            &format!("INSERT INTO COMPONENT (ID, NAME, PARENT_ID, PROVIDER_ID, PROVIDER_TYPE, REALM_ID, SUB_TYPE) VALUES ({}, 'hmac-generated-hs512', {r}, 'hmac-generated', 'org.keycloak.keys.KeyProvider', {r}, NULL)", literal(&id)),
        )
        .await?;
        // The provider's `onCreate`: a 128-byte secret and its key id, after the configured priority and algorithm.
        let secret = crate::crypto::b64url(&crate::crypto::random_bytes(128));
        for (key, value) in [
            ("priority", "100".to_owned()),
            ("algorithm", "HS512".to_owned()),
            ("secret", secret),
            ("kid", uuid()),
        ] {
            run(
                client,
                &format!("INSERT INTO COMPONENT_CONFIG (ID, COMPONENT_ID, NAME, VALUE) VALUES ({}, {}, {}, {})", literal(&uuid()), literal(&id), literal(key), literal(&value)),
            )
            .await?;
        }
    }
    // `bindFirstBrokerLoginFlow`.
    let flow = one(
        client,
        &format!("SELECT ID FROM AUTHENTICATION_FLOW WHERE REALM_ID = {r} AND ALIAS = 'first broker login'"),
    )
    .await?;
    if let Some(flow) = flow {
        run(
            client,
            &format!("DELETE FROM REALM_ATTRIBUTE WHERE REALM_ID = {r} AND NAME = 'firstBrokerLoginFlowId'"),
        )
        .await?;
        run(
            client,
            &format!("INSERT INTO REALM_ATTRIBUTE (NAME, REALM_ID, VALUE) VALUES ('firstBrokerLoginFlowId', {r}, {})", literal(&flow)),
        )
        .await?;
    }
    Ok(())
}

async fn add_required_action(
    client: &mut Client,
    realm: &str,
    alias: &str,
    name: &str,
    priority: i32,
) -> Result<(), Failure> {
    let present = one(
        client,
        &format!(
            "SELECT ID FROM REQUIRED_ACTION_PROVIDER WHERE REALM_ID = {} AND ALIAS = '{alias}'",
            literal(realm)
        ),
    )
    .await?;
    if present.is_none() {
        run(
            client,
            &format!("INSERT INTO REQUIRED_ACTION_PROVIDER (ID, ALIAS, NAME, REALM_ID, ENABLED, DEFAULT_ACTION, PROVIDER_ID, PRIORITY) VALUES ({}, '{alias}', '{name}', {}, 1, 0, '{alias}', {priority})", literal(&uuid()), literal(realm)),
        )
        .await?;
    }
    Ok(())
}

/// `DefaultRequiredActions.addDeleteCredentialAction`, unless the realm has the action.
async fn add_delete_credential(client: &mut Client, realm: &str) -> Result<(), Failure> {
    add_required_action(client, realm, "delete_credential", "Delete Credential", 110).await
}

/// `DefaultRequiredActions.addIdpLink`, unless the realm has the action.
async fn add_idp_link(client: &mut Client, realm: &str) -> Result<(), Failure> {
    add_required_action(client, realm, "idp_link", "Linking Identity Provider", 120).await
}

async fn scope_attributes(client: &mut Client, scope: &str) -> Result<(), Failure> {
    for (name, value) in model_upgrade::SCOPE_ATTRIBUTES {
        run(
            client,
            &format!(
                "INSERT INTO CLIENT_SCOPE_ATTRIBUTES (SCOPE_ID, VALUE, NAME) VALUES ({}, {}, {})",
                literal(scope),
                literal(value),
                literal(name)
            ),
        )
        .await?;
    }
    Ok(())
}

async fn mapper(
    client: &mut Client,
    scope: &str,
    name: &str,
    kind: &str,
    config: &[(&str, &str)],
) -> Result<(), Failure> {
    let id = uuid();
    run(
        client,
        &format!("INSERT INTO PROTOCOL_MAPPER (ID, NAME, PROTOCOL, PROTOCOL_MAPPER_NAME, CLIENT_ID, CLIENT_SCOPE_ID) VALUES ({}, {}, 'openid-connect', {}, NULL, {})", literal(&id), literal(name), literal(kind), literal(scope)),
    )
    .await?;
    for (key, value) in config {
        run(
            client,
            &format!("INSERT INTO PROTOCOL_MAPPER_CONFIG (PROTOCOL_MAPPER_ID, VALUE, NAME) VALUES ({}, {}, {})", literal(&id), literal(value), literal(key)),
        )
        .await?;
    }
    Ok(())
}

/// `MigrateTo25_0_0.migrateRealm`: `OIDCLoginProtocolFactory.addBasicClientScope` (the scope with its `auth_time` and
/// `sub` mappers, a default scope of the realm) and the scope as a default one of every OpenID Connect client that
/// is not bearer-only; nothing when the realm has a scope of that name.
async fn add_basic_scope(client: &mut Client, realm: &str) -> Result<(), Failure> {
    let r = literal(realm);
    let present = one(
        client,
        &format!("SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = {r} AND NAME = 'basic'"),
    )
    .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = uuid();
    run(
        client,
        &format!("INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ({}, 'basic', {r}, 'OpenID Connect scope for add all basic claims to the token', 'openid-connect')", literal(&scope)),
    )
    .await?;
    scope_attributes(client, &scope).await?;
    for (name, kind, config) in model_upgrade::BASIC_SCOPE_MAPPERS {
        mapper(client, &scope, name, kind, config).await?;
    }
    run(
        client,
        &format!("INSERT INTO DEFAULT_CLIENT_SCOPE (REALM_ID, SCOPE_ID, DEFAULT_SCOPE) VALUES ({r}, {}, 1)", literal(&scope)),
    )
    .await?;
    run(
        client,
        &format!("INSERT INTO CLIENT_SCOPE_CLIENT (CLIENT_ID, SCOPE_ID, DEFAULT_SCOPE) SELECT ID, {}, 1 FROM CLIENT WHERE REALM_ID = {r} AND BEARER_ONLY = 0 AND PROTOCOL = 'openid-connect'", literal(&scope)),
    )
    .await
}

/// `MigrateTo26_0_0.migrateRealm`: `FULL_SCOPE_ALLOWED` and the lightweight access token attribute on the realm's
/// `security-admin-console` and `admin-cli` clients.
async fn lightweight_admin_clients(client: &mut Client, realm: &str) -> Result<(), Failure> {
    let clients = column(
        client,
        &format!("SELECT ID FROM CLIENT WHERE REALM_ID = {} AND CLIENT_ID IN ('security-admin-console', 'admin-cli') ORDER BY CLIENT_ID", literal(realm)),
    )
    .await?;
    for id in clients {
        let i = literal(&id);
        run(
            client,
            &format!("UPDATE CLIENT SET FULL_SCOPE_ALLOWED = 1 WHERE ID = {i}"),
        )
        .await?;
        run(
            client,
            &format!("DELETE FROM CLIENT_ATTRIBUTES WHERE CLIENT_ID = {i} AND NAME = 'client.use.lightweight.access.token.enabled'"),
        )
        .await?;
        run(
            client,
            &format!("INSERT INTO CLIENT_ATTRIBUTES (CLIENT_ID, NAME, VALUE) VALUES ({i}, 'client.use.lightweight.access.token.enabled', 'true')"),
        )
        .await?;
    }
    Ok(())
}

/// `OIDCLoginProtocolFactory.addServiceAccountClientScope`, unless the realm has the scope.
async fn add_service_account_scope(client: &mut Client, realm: &str) -> Result<(), Failure> {
    let r = literal(realm);
    let present = one(
        client,
        &format!("SELECT ID FROM CLIENT_SCOPE WHERE REALM_ID = {r} AND NAME = 'service_account'"),
    )
    .await?;
    if present.is_some() {
        return Ok(());
    }
    let scope = uuid();
    run(
        client,
        &format!("INSERT INTO CLIENT_SCOPE (ID, NAME, REALM_ID, DESCRIPTION, PROTOCOL) VALUES ({}, 'service_account', {r}, 'Specific scope for a client enabled for service accounts', 'openid-connect')", literal(&scope)),
    )
    .await?;
    scope_attributes(client, &scope).await?;
    // `UserSessionNoteMapper.createClaimMapper(name, note, claim, "String", true, true, true)`.
    for (name, claim) in [
        ("Client ID", "client_id"),
        ("Client Host", "clientHost"),
        ("Client IP Address", "clientAddress"),
    ] {
        mapper(
            client,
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
        )
        .await?;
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
            "26.5.0-idp-config-allow-null-fixed-drop-mssql-index",
            "26.5.0-idp-config-allow-null-fixed-create-mssql-index",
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
}
