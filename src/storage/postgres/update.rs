//! Updating an outdated PostgreSQL schema: a database a Keycloak 23.0.0-26.5.2 initialised gets
//! the change sets of the 26.5.3 changelog it has not run, as Liquibase's `update` runs them, and its model is migrated
//! by [`super::migrate_model`].
//!
//! The change sets come from the oracle's recorded update script (`golden/update-script.sql`, [`super::export`]): the
//! statements of each `-- Changeset` block, then the change set's `DATABASECHANGELOG` row, which is written from the
//! recorded rows (checksum, description, `EXECTYPE`) with the order continuing the table's. The script was rendered
//! against an empty database, where `onSqlOutput="TEST"` preconditions are judged on what is there, so a change set
//! whose precondition failed has no statements in it. What a run on a database that holds data does differently is
//! carried out here:
//!
//! - [`precondition`] and [`extra_changes`]: the preconditions of the change sets such a database has not run, judged
//!   against the database and the change sets run so far (`MARK_RAN` when they fail), and the statements the script
//!   lacks for the ones that hold;
//! - [`custom_statements`]: the custom changes (`customChange` classes) of those change sets, which generate their
//!   statements from the database when they run and only when it holds a realm (`CustomKeycloakTask.isApplicable`):
//!   the federated terms and conditions alias (24.0.2), the consent constraint cleanup (25.0.0), the organization
//!   group type and the identity provider attributes (26.0.0), the duplicate `MIGRATION_MODEL` rows (26.2.6) and the
//!   SAML encryption attributes (26.4.0). `FederatedUserAttributeTextColumnMigration` (24.0.0) acts on MySQL only.

use std::collections::HashSet;

use tokio_postgres::{Client, GenericClient};

use super::url::Datasource;
use super::{CHANGELOG, Failure, ModelVersion, UPDATER, debug, deployment_id, snapshot};
use crate::logging;
use crate::storage::model_upgrade;

/// A change set's key: `(ID, AUTHOR, FILENAME)`.
pub(crate) type Key = (String, String, String);

/// The oldest model version whose database this update carries out: the first the model migrators and change sets
/// here cover (the ones before it are not recorded against the oracle).
pub(crate) const FIRST_SUPPORTED: ModelVersion = ModelVersion(23, 0, 0);

const SCRIPT: &str = super::export::SCRIPT;
const FILE_20: &str = "META-INF/jpa-changelog-20.0.0.xml";
const FILE_24: &str = "META-INF/jpa-changelog-24.0.0.xml";
const FILE_25: &str = "META-INF/jpa-changelog-25.0.0.xml";

/// A change set of the recorded script: its key and the text from its `-- Changeset` line on.
struct Block {
    key: Key,
    text: String,
}

/// The script split at its `-- Changeset <file>::<id>::<author>` lines, in execution order.
fn blocks() -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    for line in SCRIPT.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("-- Changeset ") {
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
        if let Some(b) = out.last_mut() {
            b.text.push_str(line);
        }
    }
    out
}

/// The statements of a script block outside quotes, comment lines dropped, without the `DATABASECHANGELOG` inserts.
fn statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for line in text.split_inclusive('\n') {
        if quote.is_none() && current.trim().is_empty() && line.trim_start().starts_with("--") {
            continue;
        }
        for c in line.chars() {
            match (quote, c) {
                (Some(q), c) if c == q => {
                    quote = None;
                    current.push(c);
                }
                (None, '\'' | '"') => {
                    quote = Some(c);
                    current.push(c);
                }
                (None, ';') => {
                    let s = current.trim();
                    if !s.is_empty() {
                        out.push(s.to_owned());
                    }
                    current.clear();
                }
                _ => current.push(c),
            }
        }
    }
    let s = current.trim();
    if !s.is_empty() {
        out.push(s.to_owned());
    }
    out.retain(|s| !s.starts_with("INSERT INTO public.databasechangelog "));
    out
}

/// What a precondition looks at (`liquibase.precondition.core`).
enum Cond {
    /// `<dbms type="postgresql"/>`: always true here.
    Postgres,
    Executed(&'static str, &'static str),
    Index(&'static str, &'static str),
    Column(&'static str, &'static str),
    Table(&'static str),
    Unique(&'static str, &'static str),
    Not(Box<Cond>),
    And(Vec<Cond>),
}

fn not(c: Cond) -> Cond {
    Cond::Not(Box::new(c))
}

/// The preconditions (`onFail="MARK_RAN"`) of the change sets a 23.0.0 or later database has not run and that look at
/// the database, from the changelog files (`upstream/.../META-INF/jpa-changelog-*.xml`).
fn precondition(id: &str) -> Option<Cond> {
    let index = |t, i| Cond::Index(t, i);
    Some(match id {
        "18.0.15-30992-index-consent" => {
            not(index("USER_CONSENT_CLIENT_SCOPE", "IDX_USCONSENT_SCOPE_ID"))
        }
        "20.0.0-12964-supported-dbs-edb-migration" => Cond::And(vec![
            Cond::Postgres,
            Cond::Executed("20.0.0-12964-supported-dbs", FILE_20),
            index("GROUP_ATTRIBUTE", "IDX_GROUP_ATT_BY_NAME_VALUE"),
        ]),
        "client-attributes-string-accomodation-fixed-pre-drop-index"
        | "client-attributes-string-accomodation-fixed-post-create-index" => not(Cond::Executed(
            "client-attributes-string-accomodation-fixed",
            FILE_20,
        )),
        "24.0.0-26618-drop-index-if-present" => {
            index("CLIENT_ATTRIBUTES", "IDX_CLIENT_ATT_BY_NAME_VALUE")
        }
        "24.0.0-26618-edb-migration" => Cond::And(vec![
            Cond::Postgres,
            index("CLIENT_ATTRIBUTES", "IDX_CLIENT_ATT_BY_NAME_VALUE"),
            Cond::Executed("24.0.0-26618-drop-index-if-present", FILE_24),
            Cond::Executed("24.0.0-26618-reindex", FILE_24),
        ]),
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
        "unique-consentuser-edb-migration" => Cond::And(vec![
            Cond::Postgres,
            Cond::Executed("unique-consentuser", FILE_25),
            Cond::Unique("USER_CONSENT", "UK_JKUWUVD56ONTGSUHOGM8UEWRT"),
        ]),
        "26.0.0-32583-drop-redundant-index-on-client-session" => {
            index("OFFLINE_CLIENT_SESSION", "IDX_US_SESS_ID_ON_CL_SESS")
        }
        "26.1.0-34013" => not(Cond::Column("ADMIN_EVENT_ENTITY", "DETAILS_JSON")),
        "26.5.0-index-offline-css-by-client" => {
            not(index("OFFLINE_CLIENT_SESSION", "IDX_OFFLINE_CSS_BY_CLIENT"))
        }
        "26.5.0-index-offline-css-by-client-storage-provider" => not(index(
            "OFFLINE_CLIENT_SESSION",
            "IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER",
        )),
        "26.5.0-remove-workflow-provider-id-column" => Cond::And(vec![
            Cond::Column("WORKFLOW_STATE", "WORKFLOW_PROVIDER_ID"),
            index("WORKFLOW_STATE", "IDX_WORKFLOW_STATE_PROVIDER"),
        ]),
        "26.5.0-add-remember-me" => not(Cond::Column("OFFLINE_USER_SESSION", "REMEMBER_ME")),
        "26.5.0-add-sess-refresh-idx" => not(index(
            "OFFLINE_USER_SESSION",
            "IDX_USER_SESSION_EXPIRATION_CREATED",
        )),
        "26.5.0-add-sess-create-idx" => not(index(
            "OFFLINE_USER_SESSION",
            "IDX_USER_SESSION_EXPIRATION_LAST_REFRESH",
        )),
        "26.5.0-drop-sess-refresh-idx" => index(
            "OFFLINE_USER_SESSION",
            "IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH",
        ),
        "26.5.0-invitations-table-fixed2" => not(Cond::Table("ORG_INVITATION")),
        "26.6.0-45009-broker-link-user-id" => not(index("BROKER_LINK", "IDX_BROKER_LINK_USER_ID")),
        "26.6.0-45009-broker-link-identity-provider" => {
            not(index("BROKER_LINK", "IDX_BROKER_LINK_IDENTITY_PROVIDER"))
        }
        _ => return None,
    })
}

/// The statements of a change set whose precondition holds that the recorded script lacks (it was rendered on a
/// database where the precondition failed), with table names under `q`.
fn extra_changes(id: &str, q: &str) -> Vec<String> {
    let drop = |index: &str| vec![format!("DROP INDEX {q}{index}")];
    match id {
        "20.0.0-12964-supported-dbs-edb-migration" => vec![
            format!("DROP INDEX {q}IDX_GROUP_ATT_BY_NAME_VALUE"),
            format!(
                "CREATE INDEX IDX_GROUP_ATT_BY_NAME_VALUE ON {q}GROUP_ATTRIBUTE(NAME, (value::varchar(250)))"
            ),
        ],
        "24.0.0-26618-drop-index-if-present" => drop("IDX_CLIENT_ATT_BY_NAME_VALUE"),
        "24.0.0-26618-edb-migration" => vec![
            format!("DROP INDEX {q}IDX_CLIENT_ATT_BY_NAME_VALUE"),
            format!(
                "CREATE INDEX IDX_CLIENT_ATT_BY_NAME_VALUE ON {q}CLIENT_ATTRIBUTES(NAME, substr(VALUE,1,255))"
            ),
        ],
        "client-attributes-string-accomodation-fixed-pre-drop-index" => {
            drop("IDX_CLIENT_ATT_BY_NAME_VALUE")
        }
        "25.0.0-28265-index-cleanup-uss-createdon" => drop("IDX_OFFLINE_USS_CREATEDON"),
        "25.0.0-28265-index-cleanup-uss-preload" => drop("IDX_OFFLINE_USS_PRELOAD"),
        "25.0.0-28265-index-cleanup-uss-by-usersess" => drop("IDX_OFFLINE_USS_BY_USERSESS"),
        "25.0.0-28265-index-cleanup-css-preload" => drop("IDX_OFFLINE_CSS_PRELOAD"),
        "26.0.0-32583-drop-redundant-index-on-client-session" => drop("IDX_US_SESS_ID_ON_CL_SESS"),
        // The script lacks the constraint statements, which its run skipped with the precondition.
        "unique-consentuser-edb-migration" => vec![
            format!("ALTER TABLE {q}USER_CONSENT DROP CONSTRAINT UK_JKUWUVD56ONTGSUHOGM8UEWRT"),
            format!(
                "ALTER TABLE {q}USER_CONSENT ADD CONSTRAINT UK_LOCAL_CONSENT UNIQUE (CLIENT_ID, USER_ID)"
            ),
            format!(
                "ALTER TABLE {q}USER_CONSENT ADD CONSTRAINT UK_EXTERNAL_CONSENT UNIQUE (CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID)"
            ),
        ],
        "26.5.0-remove-workflow-provider-id-column" => vec![
            format!("DROP INDEX {q}IDX_WORKFLOW_STATE_PROVIDER"),
            format!("CREATE INDEX IDX_WORKFLOW_STATE_PROVIDER ON {q}WORKFLOW_STATE(RESOURCE_ID)"),
            format!("ALTER TABLE {q}WORKFLOW_STATE DROP COLUMN WORKFLOW_PROVIDER_ID"),
        ],
        "26.5.0-drop-sess-refresh-idx" => drop("IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH"),
        _ => Vec::new(),
    }
}

/// Liquibase's lower-case catalogue lookups (Keycloak creates every name unquoted).
async fn holds(
    tx: &impl GenericClient,
    schema: Option<&str>,
    executed: &HashSet<Key>,
    cond: &Cond,
) -> Result<bool, tokio_postgres::Error> {
    Box::pin(async move {
        Ok(match cond {
            Cond::Postgres => true,
            Cond::Executed(id, file) => executed
                .iter()
                .any(|k| k.0 == *id && k.1 == "keycloak" && k.2 == *file),
            Cond::Index(table, index) => tx
                .query_opt(
                    "SELECT 1 FROM pg_indexes WHERE schemaname = COALESCE($1::text, current_schema()) \
                     AND tablename = $2 AND indexname = $3",
                    &[&schema, &table.to_lowercase(), &index.to_lowercase()],
                )
                .await?
                .is_some(),
            Cond::Column(table, column) => tx
                .query_opt(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = COALESCE($1::text, current_schema()) \
                     AND table_name = $2 AND column_name = $3",
                    &[&schema, &table.to_lowercase(), &column.to_lowercase()],
                )
                .await?
                .is_some(),
            Cond::Table(table) => tx
                .query_opt(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema = COALESCE($1::text, current_schema()) \
                     AND table_name = $2",
                    &[&schema, &table.to_lowercase()],
                )
                .await?
                .is_some(),
            Cond::Unique(table, name) => tx
                .query_opt(
                    "SELECT 1 FROM information_schema.table_constraints WHERE constraint_type = 'UNIQUE' \
                     AND table_schema = COALESCE($1::text, current_schema()) AND table_name = $2 AND constraint_name = $3",
                    &[&schema, &table.to_lowercase(), &name.to_lowercase()],
                )
                .await?
                .is_some(),
            Cond::Not(c) => !holds(tx, schema, executed, c).await?,
            Cond::And(cs) => {
                for c in cs {
                    if !holds(tx, schema, executed, c).await? {
                        return Ok(false);
                    }
                }
                true
            }
        })
    })
    .await
}

/// The change sets `DATABASECHANGELOG` records (`classpath:` dropped).
pub(crate) async fn ran(client: &Client, q: &str) -> HashSet<Key> {
    client
        .query(
            &format!("SELECT ID, AUTHOR, FILENAME FROM {q}DATABASECHANGELOG"),
            &[],
        )
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let file: String = r.get(2);
            let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
            (r.get(0), r.get(1), file)
        })
        .collect()
}

/// Liquibase `update` on a database whose changelog is behind: the change sets that have not run, in order, each in
/// a transaction of its own with its changelog row. Returns the change sets run and the ones already recorded.
pub(crate) async fn update(
    client: &mut Client,
    ds: &Datasource,
    q: &str,
) -> Result<(usize, usize), Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Updating database. Using changelog {CHANGELOG}"),
    );
    let mut executed = ran(client, q).await;
    let known = snapshot::changesets();
    let previously = known
        .iter()
        .filter(|c| executed.contains(&(c.id.clone(), c.author.clone(), c.filename.clone())))
        .count();
    let next: i32 = client
        .query_one(
            &format!("SELECT coalesce(max(ORDEREXECUTED), 0) FROM {q}DATABASECHANGELOG"),
            &[],
        )
        .await
        .map_err(|e| Failure::sql(&e))?
        .get(0);
    let mut order = next + 1;
    let deployment = deployment_id();
    let schema = ds.schema.as_deref();
    let mut run = 0;
    for block in blocks() {
        if executed.contains(&block.key) {
            continue;
        }
        let key = block.key;
        let Some(set) = known
            .iter()
            .find(|c| (&c.id, &c.author, &c.filename) == (&key.0, &key.1, &key.2))
        else {
            return Err(Failure(vec![format!(
                "Failed to update database.\nchange set {} is not in the recorded changelog",
                key.0
            )]));
        };
        let tx = client.transaction().await.map_err(|e| Failure::sql(&e))?;
        let cond = precondition(&key.0);
        let ok = match &cond {
            Some(c) => holds(&tx, schema, &executed, c)
                .await
                .map_err(|e| Failure::sql(&e))?,
            None => true,
        };
        let mut exectype = set.exectype.clone();
        if cond.is_some() {
            exectype = if ok { "EXECUTED" } else { "MARK_RAN" }.into();
        }
        if ok {
            let (leading, trailing) = custom_statements(&tx, q, &key.0)
                .await
                .map_err(|e| Failure::sql(&e))?;
            let mut all = leading;
            all.extend(
                statements(&block.text)
                    .into_iter()
                    .map(|s| s.replace(" public.", &format!(" {q}"))),
            );
            if cond.is_some() {
                all.extend(extra_changes(&key.0, q));
            }
            all.extend(trailing);
            for statement in all {
                tx.batch_execute(&statement)
                    .await
                    .map_err(|e| Failure::sql(&e))?;
            }
        }
        tx.execute(
            &format!(
                "INSERT INTO {q}DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, \
                 DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) \
                 VALUES ($1, $2, $3, clock_timestamp()::timestamp, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
            ),
            &[
                &set.id,
                &set.author,
                &set.filename,
                &order,
                &set.md5sum,
                &set.description,
                &set.comments,
                &exectype,
                &set.contexts,
                &set.labels,
                &set.liquibase,
                &deployment,
                &set.tag,
            ],
        )
        .await
        .map_err(|e| Failure::sql(&e))?;
        tx.commit().await.map_err(|e| Failure::sql(&e))?;
        order += 1;
        run += 1;
        executed.insert(key);
    }
    debug(UPDATER, || {
        format!("Completed database update for changelog {CHANGELOG}")
    });
    Ok((run, previously))
}

/// `CustomKeycloakTask.isApplicable`: `SELECT ID FROM REALM` returns a row.
async fn realms_exist(tx: &impl GenericClient, q: &str) -> Result<bool, tokio_postgres::Error> {
    Ok(tx
        .query_opt(&format!("SELECT ID FROM {q}REALM LIMIT 1"), &[])
        .await?
        .is_some())
}

/// `JpaUpdate26_2_6_RemoveDuplicateMigrationModelVersion`: of the rows with one `VERSION`, the newest (by
/// `UPDATE_TIME`, then `ID`) stays. The ids in the order of the change set's `HashSet`.
async fn older_duplicate_versions(
    tx: &impl GenericClient,
    q: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let ids: Vec<String> = tx
        .query(
            &format!(
                "SELECT m1.ID FROM {q}MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM {q}MIGRATION_MODEL m2 \
                 WHERE m2.VERSION = m1.VERSION AND (m2.UPDATE_TIME > m1.UPDATE_TIME \
                 OR (m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID > m1.ID)))"
            ),
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    Ok(model_upgrade::java_hash_order(ids, |id| id.as_str()))
}

/// `JpaUpdate26_2_6_RemoveDuplicateMigrationModelTime`: of the rows sharing an `UPDATE_TIME` with another, all but the
/// one of the highest version go; the first of the change set's `HashMap` order wins a tie.
async fn duplicate_update_times(
    tx: &impl GenericClient,
    q: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let rows: Vec<(String, String)> = tx
        .query(
            &format!(
                "SELECT m1.ID, m1.VERSION FROM {q}MIGRATION_MODEL m1 WHERE EXISTS (SELECT m2.ID FROM {q}MIGRATION_MODEL m2 \
                 WHERE m2.UPDATE_TIME = m1.UPDATE_TIME AND m2.ID <> m1.ID)"
            ),
            &[],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    Ok(model_upgrade::duplicate_time_removals(rows))
}

/// The change sets delete their ids in chunks of 20, as the statements Liquibase writes for them.
fn delete_migration_models(q: &str, ids: Vec<String>) -> Vec<String> {
    ids.chunks(20)
        .map(|chunk| {
            let list: Vec<String> = chunk
                .iter()
                .map(|i| format!("'{}'", i.replace('\'', "''")))
                .collect();
            format!(
                "DELETE FROM {q}MIGRATION_MODEL WHERE id IN ({})",
                list.join(",")
            )
        })
        .collect()
}

/// The script `migration-strategy=manual` writes for a database whose changelog is behind: the unrun
/// change sets in order, as `update` would run them, but every judgement (preconditions, custom changes) made on the
/// database as it is, since nothing runs. The `DATABASECHANGELOG` inserts carry `ORDEREXECUTED` continuing the table's,
/// the `EXECTYPE` the precondition gives and `deployment`.
pub(crate) async fn script(
    client: &Client,
    ds: &Datasource,
    q: &str,
    header: &str,
    deployment: &str,
) -> Result<String, Failure> {
    let mut executed = ran(client, q).await;
    let known = snapshot::changesets();
    let next: i32 = client
        .query_one(
            &format!("SELECT coalesce(max(ORDEREXECUTED), 0) FROM {q}DATABASECHANGELOG"),
            &[],
        )
        .await
        .map_err(|e| Failure::sql(&e))?
        .get(0);
    let mut order = next + 1;
    let schema = ds.schema.as_deref();
    let mut out = header.to_owned();
    for block in blocks() {
        if executed.contains(&block.key) {
            continue;
        }
        let key = &block.key;
        let Some(set) = known
            .iter()
            .find(|c| (&c.id, &c.author, &c.filename) == (&key.0, &key.1, &key.2))
        else {
            return Err(Failure(vec![format!(
                "Failed to update database.\nchange set {} is not in the recorded changelog",
                key.0
            )]));
        };
        let cond = precondition(&key.0);
        let ok = match &cond {
            Some(c) => holds(client, schema, &executed, c)
                .await
                .map_err(|e| Failure::sql(&e))?,
            None => true,
        };
        // The change set's comment lines (`-- Changeset`), then what it does. Liquibase writes its `-- WARNING` before the
        // statements a custom change generates, wherever the custom change stands among the change set's changes.
        let custom = custom_change_leads(&key.0);
        for line in block.text.split_inclusive('\n') {
            if !line.starts_with("--") {
                break;
            }
            if custom.is_none() || !line.starts_with("-- WARNING") {
                out.push_str(line);
            }
        }
        if ok {
            let (leading, trailing) = custom_statements(client, q, &key.0)
                .await
                .map_err(|e| Failure::sql(&e))?;
            let mut push = |out: &mut String, statements: Vec<String>| {
                for s in statements {
                    out.push_str(&s);
                    out.push_str(";\n\n");
                }
            };
            if custom == Some(true) {
                out.push_str(CUSTOM_WARNING);
                push(&mut out, leading);
            }
            push(
                &mut out,
                statements(&block.text)
                    .into_iter()
                    .map(|s| s.replace(" public.", &format!(" {q}")))
                    .collect(),
            );
            if cond.is_some() {
                push(&mut out, extra_changes(&key.0, q));
            }
            if custom == Some(false) {
                out.push_str(CUSTOM_WARNING);
                push(&mut out, trailing);
            }
        }
        let exectype = if cond.is_some() {
            if ok { "EXECUTED" } else { "MARK_RAN" }
        } else {
            set.exectype.as_str()
        };
        let insert = block
            .text
            .lines()
            .find(|l| l.starts_with("INSERT INTO public.databasechangelog "))
            .unwrap_or_default();
        out.push_str(&changelog_insert(insert, q, order, exectype, deployment));
        out.push_str("\n\n");
        order += 1;
        // Liquibase's `changeSetExecuted` sees the change sets earlier in the same run, even in an SQL output.
        executed.insert(block.key.clone());
    }
    Ok(out)
}

/// The recorded `DATABASECHANGELOG` insert of a change set with its order, execution type and deployment id replaced.
fn changelog_insert(line: &str, q: &str, order: i32, exectype: &str, deployment: &str) -> String {
    let line = line.replace(" public.", &format!(" {q}"));
    let (head, tail) = line.split_once("NOW(), ").unwrap_or((&line, ""));
    let rest = tail.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = if rest.contains("'MARK_RAN'") {
        rest.replacen("'MARK_RAN'", &format!("'{exectype}'"), 1)
    } else {
        rest.replacen("'EXECUTED'", &format!("'{exectype}'"), 1)
    };
    let mut line = format!("{head}NOW(), {order}{rest}");
    if let Some(i) = line.rfind(", '") {
        line.truncate(i);
        line.push_str(&format!(", '{deployment}');"));
    }
    line
}

/// The federated users' legacy terms and conditions alias (`JpaUpdate24_0_2_FederatedTermsAndConditionsRequiredAction`).
fn federated_terms_statement(q: &str) -> String {
    format!(
        "UPDATE {q}fed_user_required_action SET REQUIRED_ACTION = 'TERMS_AND_CONDITIONS' WHERE REQUIRED_ACTION='terms_and_conditions'"
    )
}

/// `JpaUpdate25_0_0_ConsentConstraints` (change sets `unique-consentuser` and `unique-consentuser-edb-migration`): the
/// consent rows the new unique constraints would refuse go before the constraints are added; the statements as the
/// oracle's script writes them, tables under `@Q@`.
const CONSENT_CONSTRAINT_STATEMENTS: [&str; 4] = [
    r#"DELETE FROM @Q@USER_CONSENT_CLIENT_SCOPE WHERE USER_CONSENT_ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_ID = max_dates.CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE)"#,
    r#"DELETE FROM @Q@USER_CONSENT WHERE ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_ID = max_dates.CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE )"#,
    r#"DELETE FROM @Q@USER_CONSENT_CLIENT_SCOPE WHERE USER_CONSENT_ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_STORAGE_PROVIDER = max_dates.CLIENT_STORAGE_PROVIDER AND uc.EXTERNAL_CLIENT_ID = max_dates.EXTERNAL_CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE )"#,
    r#"DELETE FROM @Q@USER_CONSENT WHERE ID IN ( SELECT uc.ID FROM @Q@USER_CONSENT uc INNER JOIN ( SELECT CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID, MAX(LAST_UPDATED_DATE) AS MAX_UPDATED_DATE FROM @Q@USER_CONSENT GROUP BY CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, USER_ID HAVING COUNT(*) > 1 ) max_dates ON uc.CLIENT_STORAGE_PROVIDER = max_dates.CLIENT_STORAGE_PROVIDER AND uc.EXTERNAL_CLIENT_ID = max_dates.EXTERNAL_CLIENT_ID AND uc.USER_ID = max_dates.USER_ID AND uc.LAST_UPDATED_DATE = max_dates.MAX_UPDATED_DATE )"#,
];

/// `JpaUpdate26_0_0_OrganizationGroupType`: the groups of organizations (named by the organization id) get type 1.
fn organization_group_statement(q: &str) -> String {
    format!("UPDATE {q}KEYCLOAK_GROUP SET TYPE = 1 WHERE NAME IN (SELECT ID FROM {q}ORG)")
}

/// `JpaUpdate26_0_0_IdentityProviderAttributesMigration` (change set `26.0.0-idps-for-login`): the organization id and
/// the hide-on-login flags move from `IDENTITY_PROVIDER_CONFIG` to `IDENTITY_PROVIDER`, then the three config names
/// are deleted. Generated from the rows as they are, in the order of the oracle's own queries (no `ORDER BY`).
async fn idps_for_login_statements(
    tx: &impl GenericClient,
    q: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let literal = |v: &str| format!("'{}'", v.replace('\'', "''"));
    let mut out = Vec::new();
    // (config name, the column it sets, whether the stored boolean is inverted)
    for (name, column, inverted) in [
        ("kc.org", "ORGANIZATION_ID", false),
        ("hideOnLoginPage", "HIDE_ON_LOGIN", false),
        ("kc.org.broker.public", "HIDE_ON_LOGIN", true),
    ] {
        let rows = tx
            .query(
                &format!(
                    "SELECT c.IDENTITY_PROVIDER_ID, c.VALUE FROM {q}IDENTITY_PROVIDER_CONFIG c WHERE c.NAME = '{name}'"
                ),
                &[],
            )
            .await?;
        for row in rows {
            let (id, value): (String, Option<String>) = (row.get(0), row.get(1));
            let new = if column == "ORGANIZATION_ID" {
                value.as_deref().map_or("NULL".to_owned(), literal)
            } else {
                let flag = value.is_some_and(|v| v.eq_ignore_ascii_case("true")) != inverted;
                if flag { "TRUE" } else { "FALSE" }.to_owned()
            };
            out.push(format!(
                "UPDATE {q}identity_provider SET {column} = {new} WHERE INTERNAL_ID={}",
                literal(&id)
            ));
        }
        out.push(format!(
            "DELETE FROM {q}identity_provider_config WHERE NAME={}",
            literal(name)
        ));
    }
    Ok(out)
}

/// What Liquibase writes ahead of the statements a custom change generates.
const CUSTOM_WARNING: &str = "-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:\n";

/// Whether the change set `id` has a custom change of those [`custom_statements`] carries out, and if so whether it is
/// the change set's first change (its statements come before the others') or the last one's.
fn custom_change_leads(id: &str) -> Option<bool> {
    match id {
        "unique-consentuser" | "unique-consentuser-edb-migration" => Some(true),
        "24.0.2-27228"
        | "26.0.0-org-group"
        | "26.0.0-idps-for-login"
        | "26.2.6-39866-duplicate"
        | "26.2.6-40088-duplicate"
        | "26.4.0-40933-saml-encryption-attributes" => Some(false),
        _ => None,
    }
}

/// What the custom changes (`customChange` classes) of the change set `id` generate on the database as it is: the
/// statements that run before the change set's own, and the ones that run after. A custom change applies only to a
/// database that holds a realm (`CustomKeycloakTask.isApplicable`). Tables are under `q`.
async fn custom_statements(
    tx: &impl GenericClient,
    q: &str,
    id: &str,
) -> Result<(Vec<String>, Vec<String>), tokio_postgres::Error> {
    if custom_change_leads(id).is_none() || !realms_exist(tx, q).await? {
        return Ok((Vec::new(), Vec::new()));
    }
    Ok(match id {
        "24.0.2-27228" => (Vec::new(), vec![federated_terms_statement(q)]),
        "unique-consentuser" | "unique-consentuser-edb-migration" => (
            CONSENT_CONSTRAINT_STATEMENTS
                .iter()
                .map(|s| s.replace("@Q@", q))
                .collect(),
            Vec::new(),
        ),
        "26.0.0-org-group" => (Vec::new(), vec![organization_group_statement(q)]),
        "26.0.0-idps-for-login" => (Vec::new(), idps_for_login_statements(tx, q).await?),
        "26.2.6-39866-duplicate" => (
            Vec::new(),
            delete_migration_models(q, older_duplicate_versions(tx, q).await?),
        ),
        "26.2.6-40088-duplicate" => (
            Vec::new(),
            delete_migration_models(q, duplicate_update_times(tx, q).await?),
        ),
        _ => (Vec::new(), model_upgrade::saml_statements(q)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_splits_into_the_179_change_sets_in_order() {
        let b = blocks();
        assert_eq!(b.len(), snapshot::changesets().len());
        for (block, set) in b.iter().zip(snapshot::changesets()) {
            assert_eq!(
                block.key,
                (set.id.clone(), set.author.clone(), set.filename.clone())
            );
        }
    }

    #[test]
    fn statements_split_outside_quotes_and_skip_inserts() {
        let b = blocks();
        let invitations = b
            .iter()
            .find(|b| b.key.0 == "26.5.0-invitations-table-fixed2")
            .unwrap();
        let s = statements(&invitations.text);
        assert_eq!(s.len(), 6, "{s:#?}");
        assert!(s[0].starts_with("CREATE TABLE public.ORG_INVITATION"));
        let css = b
            .iter()
            .find(|b| b.key.0 == "26.5.0-index-offline-css-by-client")
            .unwrap();
        assert_eq!(
            statements(&css.text),
            [
                "CREATE INDEX IDX_OFFLINE_CSS_BY_CLIENT ON public.OFFLINE_CLIENT_SESSION(CLIENT_ID, OFFLINE_FLAG)WHERE CLIENT_ID != 'external'"
            ]
        );
    }
}
