//! The golden snapshot of an empty database initialised by Keycloak 26.5.3 on PostgreSQL, recorded from the oracle by
//! `KEYCLOAK_RS_RECORD=1 cargo test --test postgres record_golden_snapshot` (persistence research §1.6
//! option B): `pg_dump --schema-only`, and Liquibase's own `DATABASECHANGELOG` rows with their checksums.

use serde_json::Value;
use std::sync::OnceLock;

const SCHEMA: &str = include_str!("golden/schema.sql");
const CHANGELOG: &str = include_str!("golden/databasechangelog.json");
/// What the old suite JAR's example JPA entity provider adds, recorded from the oracle with the JAR by
/// `KEYCLOAK_RS_RECORD=1 cargo test --test postgres record_golden_example_changelog`: the statements its dump has
/// beyond [`SCHEMA`], and its changelog table's rows.
const EXAMPLE_SCHEMA: &str = include_str!("golden/example-schema.sql");
const EXAMPLE_CHANGELOG: &str = include_str!("golden/databasechangelog_example_en.json");

/// The lock table Keycloak's `CustomLockService` creates on its own, before Liquibase runs.
pub const LOCK_TABLE: &str = "databasechangeloglock";

/// One `DATABASECHANGELOG` row as Liquibase wrote it; `dateexecuted` and `deployment_id` are per run.
#[derive(Debug, Clone)]
pub struct ChangeSet {
    pub id: String,
    pub author: String,
    pub filename: String,
    pub orderexecuted: i32,
    pub exectype: String,
    pub md5sum: Option<String>,
    pub description: Option<String>,
    pub comments: Option<String>,
    pub tag: Option<String>,
    pub liquibase: Option<String>,
    pub contexts: Option<String>,
    pub labels: Option<String>,
}

/// The 179 changesets of the 26.5.3 master changelog, in execution order.
pub fn changesets() -> &'static [ChangeSet] {
    static SETS: OnceLock<Vec<ChangeSet>> = OnceLock::new();
    SETS.get_or_init(|| parse_changesets(CHANGELOG))
}

/// The example changelog's changesets (its one, `example-1.0`), in execution order.
pub fn example_changesets() -> &'static [ChangeSet] {
    static SETS: OnceLock<Vec<ChangeSet>> = OnceLock::new();
    SETS.get_or_init(|| parse_changesets(EXAMPLE_CHANGELOG))
}

fn parse_changesets(json: &str) -> Vec<ChangeSet> {
    let rows: Vec<Value> = serde_json::from_str(json).expect("golden changelog");
    let s = |row: &Value, k: &str| row[k].as_str().map(str::to_owned);
    rows.iter()
        .map(|row| ChangeSet {
            id: s(row, "id").expect("id"),
            author: s(row, "author").expect("author"),
            filename: s(row, "filename").expect("filename"),
            orderexecuted: row["orderexecuted"].as_i64().expect("orderexecuted") as i32,
            exectype: s(row, "exectype").expect("exectype"),
            md5sum: s(row, "md5sum"),
            description: s(row, "description"),
            comments: s(row, "comments"),
            tag: s(row, "tag"),
            liquibase: s(row, "liquibase"),
            contexts: s(row, "contexts"),
            labels: s(row, "labels"),
        })
        .collect()
}

/// One DDL statement of the dump and the table it belongs to.
#[derive(Debug, Clone)]
pub struct Statement {
    pub table: String,
    /// The statement with every `public.` qualifier replaced by the placeholder `{schema}`.
    pub sql: String,
}

/// The dump's DDL statements in dump order, without psql meta-commands, `SET`s and comments.
pub fn statements() -> &'static [Statement] {
    static STATEMENTS: OnceLock<Vec<Statement>> = OnceLock::new();
    STATEMENTS.get_or_init(|| parse_statements(SCHEMA))
}

/// The statements the example JPA entity provider's changelog adds, in dump order.
pub fn example_statements() -> &'static [Statement] {
    static STATEMENTS: OnceLock<Vec<Statement>> = OnceLock::new();
    STATEMENTS.get_or_init(|| parse_statements(EXAMPLE_SCHEMA))
}

fn parse_statements(dump: &str) -> Vec<Statement> {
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
            let sql = current.trim().to_owned();
            current.clear();
            let table = sql
                .split("public.")
                .nth(1)
                .and_then(|rest| {
                    rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .next()
                })
                .expect("every statement names a public table")
                .to_owned();
            out.push(Statement {
                table,
                sql: sql.replace("public.", "{schema}"),
            });
        }
    }
    assert!(
        current.trim().is_empty(),
        "unterminated statement in the dump"
    );
    out
}

impl Statement {
    pub fn for_schema(&self, qualifier: &str) -> String {
        self.sql.replace("{schema}", qualifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_snapshot_has_the_whole_chain() {
        let sets = changesets();
        assert_eq!(sets.len(), 179);
        assert_eq!(
            sets.last().unwrap().id,
            "26.6.0-45009-broker-link-identity-provider"
        );
        assert!(
            sets.iter()
                .enumerate()
                .all(|(i, c)| c.orderexecuted == i as i32 + 1)
        );
    }

    #[test]
    fn the_dump_splits_into_table_statements() {
        let st = statements();
        let tables: std::collections::BTreeSet<&str> = st
            .iter()
            .filter(|s| s.sql.starts_with("CREATE TABLE"))
            .map(|s| s.table.as_str())
            .collect();
        assert_eq!(tables.len(), 90);
        assert!(tables.contains(LOCK_TABLE));
        assert!(st.iter().all(|s| !s.sql.contains("public.")));
    }

    #[test]
    fn the_example_changelog_adds_its_two_tables() {
        let tables: Vec<&str> = example_statements()
            .iter()
            .filter(|s| s.sql.starts_with("CREATE TABLE"))
            .map(|s| s.table.as_str())
            .collect();
        assert_eq!(tables, ["databasechangelog_example_en", "example_company"]);
        let sets = example_changesets();
        assert_eq!(sets.len(), 1);
        assert_eq!(
            (
                sets[0].id.as_str(),
                sets[0].author.as_str(),
                sets[0].filename.as_str()
            ),
            crate::providers::example_entity::CHANGESET
        );
    }
}
