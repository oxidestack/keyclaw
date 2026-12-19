//! The read model's rows on PostgreSQL: the model tables (`realm::MODEL_TABLES`) in one statement, either
//! whole or restricted to the rows a few realms' models are built from. Before this, every admin write re-read every
//! model table of every realm with two round trips per table (its columns, then its rows), so a role create cost
//! ~0.5 s at one realm on a loaded host and grew with every realm stored.
//!
//! Rows come back in physical order (`ORDER BY ctid`), the order a sequential scan of the whole table returns them in,
//! so a realm built from the restricted rows reads its side tables in the same order as one built from the whole
//! tables.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio_postgres::Client;

use crate::realm::{Table, Tables};

/// The rows of `table` that the models of the realms in CTE `r` read (`Realm::build` and what it calls: every
/// `rows_where` there is keyed by one of these owners), as a predicate over the CTEs of [`scoped_sql`]. Each CTE is one
/// array (`a`), so every predicate is `column = ANY(array)`: an index scan on the owner column, never a hash join over
/// a whole table.
fn scope(table: &str) -> &'static str {
    match table {
        "realm" => "id = ANY((SELECT a FROM r)::text[])",
        "realm_attribute"
        | "component"
        | "client_scope"
        | "client"
        | "required_action_provider"
        | "authentication_flow"
        | "realm_events_listeners"
        | "realm_enabled_event_types"
        | "realm_required_credential"
        | "realm_smtp_config"
        | "realm_supported_locales"
        | "realm_default_groups"
        | "identity_provider"
        | "identity_provider_mapper" => "realm_id = ANY((SELECT a FROM r)::text[])",
        "component_config" => "component_id = ANY((SELECT a FROM co)::text[])",
        "client_scope_attributes" | "client_scope_role_mapping" => {
            "scope_id = ANY((SELECT a FROM cs)::text[])"
        }
        "client_attributes"
        | "client_auth_flow_bindings"
        | "web_origins"
        | "redirect_uris"
        | "client_scope_client"
        | "scope_mapping" => "client_id = ANY((SELECT a FROM cl)::text[])",
        // The CTEs' own predicates (`pm`, `ro`), not a second lookup of every row by id.
        "protocol_mapper" => PROTOCOL_MAPPERS,
        "protocol_mapper_config" => "protocol_mapper_id = ANY((SELECT a FROM pm)::text[])",
        "keycloak_role" => ROLES,
        "composite_role" => "composite = ANY((SELECT a FROM ro)::text[])",
        "authentication_execution" => "flow_id = ANY((SELECT a FROM fl)::text[])",
        // The default groups and their ancestors (their paths), not every group of the realm.
        "keycloak_group" => "id = ANY((SELECT a FROM gr)::text[])",
        "identity_provider_config" => "identity_provider_id = ANY((SELECT a FROM ip)::text[])",
        "idp_mapper_config" => "idp_mapper_id = ANY((SELECT a FROM im)::text[])",
        other => panic!("model table {other} has no realm scope"),
    }
}

/// The realms' clients' and client scopes' protocol mappers.
const PROTOCOL_MAPPERS: &str = "client_id = ANY((SELECT a FROM cl)::text[]) \
     OR client_scope_id = ANY((SELECT a FROM cs)::text[])";

/// The realms' roles: see [`scoped_sql`].
const ROLES: &str = "client = ANY((SELECT a FROM cl)::text[]) \
     OR (client IS NULL AND realm_id = ANY((SELECT a FROM r)::text[]))";

/// Column lists of the model tables per schema, read once: the schema does not change while the server runs.
static COLUMNS: Mutex<Option<HashMap<String, Arc<Vec<Vec<String>>>>>> = Mutex::new(None);

async fn columns(
    client: &Client,
    schema: &str,
) -> Result<Arc<Vec<Vec<String>>>, tokio_postgres::Error> {
    if let Some(found) = COLUMNS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|m| m.get(schema).cloned())
    {
        return Ok(found);
    }
    let names: Vec<String> = crate::realm::MODEL_TABLES
        .iter()
        .map(|t| t.to_string())
        .collect();
    let rows = client
        .query(
            "SELECT table_name::text, column_name::text FROM information_schema.columns WHERE table_schema = \
             coalesce(nullif($1, ''), current_schema()) AND table_name = ANY($2) ORDER BY table_name, ordinal_position",
            &[&schema, &names],
        )
        .await?;
    let mut by_table: HashMap<String, Vec<String>> = HashMap::new();
    for r in &rows {
        by_table.entry(r.get(0)).or_default().push(r.get(1));
    }
    let found = Arc::new(
        crate::realm::MODEL_TABLES
            .iter()
            .map(|t| by_table.remove(*t).unwrap_or_default())
            .collect::<Vec<_>>(),
    );
    COLUMNS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(schema.to_owned(), found.clone());
    Ok(found)
}

/// One `json_agg` per model table; `filter` maps a table to its `WHERE` predicate (`None`: the whole table).
fn aggregates(
    q: &str,
    columns: &[Vec<String>],
    filter: impl Fn(&str) -> Option<&'static str>,
) -> Vec<String> {
    crate::realm::MODEL_TABLES
        .iter()
        .zip(columns)
        .map(|(name, cols)| {
            let select = cols.join(", ");
            match filter(name) {
                Some(predicate) => format!(
                    "(SELECT json_agg(json_build_array({select}) ORDER BY ctid) FROM {q}{name} WHERE {predicate})::text"
                ),
                None => format!("(SELECT json_agg(json_build_array({select})) FROM {q}{name})::text"),
            }
        })
        .collect()
}

/// The statement of [`load_realms`]: `$1` the realm ids, `$2` whether master is included.
///
/// `KEYCLOAK_ROLE` has no index on `REALM_ID` (the schema is Keycloak's), so the realms' roles are their
/// clients' roles (`CLIENT`, indexed) plus their realm roles found through the `CLIENT IS NULL` entries of that index;
/// a client role's `REALM_ID` is its client's realm, so this is every role whose `REALM_ID` is one of the realms (the
/// default role among them). Debug builds check the whole scoped load against the whole tables
/// (`realm::check_scoped_build`).
fn scoped_sql(q: &str, columns: &[Vec<String>]) -> String {
    let ids = |sql: String| format!("(SELECT coalesce(array_agg(id), '{{}}') a FROM {q}{sql})");
    let mut sql = format!(
        "WITH RECURSIVE \
         r AS {r}, cl AS {cl}, cs AS {cs}, co AS {co}, pm AS {pm}, ro AS {ro}, fl AS {fl}, \
         ip AS (SELECT coalesce(array_agg(internal_id), '{{}}') a FROM {q}identity_provider \
                WHERE realm_id = ANY((SELECT a FROM r)::text[])), \
         im AS {im}, \
         grs AS (SELECT id, parent_group FROM {q}keycloak_group \
                 WHERE id = ANY((SELECT coalesce(array_agg(group_id), '{{}}') \
                 FROM {q}realm_default_groups WHERE realm_id = ANY((SELECT a FROM r)::text[]))::text[]) \
                 UNION SELECT g.id, g.parent_group FROM {q}keycloak_group g JOIN grs ON g.id = grs.parent_group), \
         gr AS (SELECT coalesce(array_agg(id), '{{}}') a FROM grs) \
         SELECT (SELECT json_agg(id ORDER BY ctid) FROM {q}realm)::text",
        r = ids("realm WHERE id = ANY($1::text[]) OR ($2 AND name = 'master')".to_owned()),
        cl = ids("client WHERE realm_id = ANY((SELECT a FROM r)::text[])".to_owned()),
        cs = ids("client_scope WHERE realm_id = ANY((SELECT a FROM r)::text[])".to_owned()),
        co = ids("component WHERE realm_id = ANY((SELECT a FROM r)::text[])".to_owned()),
        pm = ids(format!("protocol_mapper WHERE {PROTOCOL_MAPPERS}")),
        ro = ids(format!("keycloak_role WHERE {ROLES}")),
        fl = ids("authentication_flow WHERE realm_id = ANY((SELECT a FROM r)::text[])".to_owned()),
        im = ids(
            "identity_provider_mapper WHERE realm_id = ANY((SELECT a FROM r)::text[])".to_owned()
        ),
    );
    for a in aggregates(q, columns, |t| Some(scope(t))) {
        sql.push_str(", ");
        sql.push_str(&a);
    }
    sql
}

fn tables(row: &tokio_postgres::Row, first: usize, columns: &[Vec<String>]) -> Tables {
    Tables(
        crate::realm::MODEL_TABLES
            .iter()
            .zip(columns)
            .enumerate()
            .map(|(i, (name, cols))| {
                let json: Option<String> = row.get(first + i);
                Table {
                    name: (*name).to_owned(),
                    columns: cols.clone(),
                    rows: json
                        .and_then(|j| serde_json::from_str::<Vec<Vec<Value>>>(&j).ok())
                        .unwrap_or_default(),
                }
            })
            .collect(),
    )
}

/// Every row of every model table, in one statement.
pub async fn load(client: &Client, q: &str, schema: &str) -> Result<Tables, tokio_postgres::Error> {
    let columns = columns(client, schema).await?;
    let sql = format!("SELECT {}", aggregates(q, &columns, |_| None).join(", "));
    let row = client.query_one(&sql, &[]).await?;
    Ok(tables(&row, 0, &columns))
}

/// [`scoped_sql`] prepared once (it is ~8 kB and costs milliseconds to parse and plan; a prepared statement settles on
/// a generic plan), per schema qualifier.
static SCOPED: Mutex<Option<(String, tokio_postgres::Statement)>> = Mutex::new(None);

async fn prepared(
    client: &Client,
    q: &str,
    columns: &[Vec<String>],
) -> Result<tokio_postgres::Statement, tokio_postgres::Error> {
    if let Some((cached, statement)) = SCOPED.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && cached == q
    {
        return Ok(statement.clone());
    }
    let statement = client.prepare(&scoped_sql(q, columns)).await?;
    *SCOPED.lock().unwrap_or_else(|e| e.into_inner()) = Some((q.to_owned(), statement.clone()));
    Ok(statement)
}

/// The rows the models of the realms `ids` (and master's with `master`) are built from, plus every realm's id in
/// physical order (`JpaRealmProvider.getRealmsStream`'s order), in one statement.
pub async fn load_realms(
    client: &Client,
    q: &str,
    schema: &str,
    ids: &[&str],
    master: bool,
) -> Result<(Vec<String>, Tables), tokio_postgres::Error> {
    let columns = columns(client, schema).await?;
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    let statement = prepared(client, q, &columns).await?;
    let row = match client.query_one(&statement, &[&ids, &master]).await {
        Ok(row) => row,
        // A statement prepared on a connection that is gone: prepare it again once.
        Err(_) => {
            *SCOPED.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let statement = prepared(client, q, &columns).await?;
            client.query_one(&statement, &[&ids, &master]).await?
        }
    };
    let order: Option<String> = row.get(0);
    let order = order
        .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
        .unwrap_or_default();
    Ok((order, tables(&row, 1, &columns)))
}

/// Debug builds: [`load_realms`] and [`load`] read in one statement, so both see one snapshot and
/// `realm::check_scoped_build` compares them exactly. Read as two statements, a writer committing between them made
/// the whole tables differ from the scoped rows.
#[cfg(debug_assertions)]
pub async fn load_realms_and_all(
    client: &Client,
    q: &str,
    schema: &str,
    ids: &[&str],
    master: bool,
) -> Result<(Vec<String>, Tables, Tables), tokio_postgres::Error> {
    let columns = columns(client, schema).await?;
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    let mut sql = scoped_sql(q, &columns);
    for a in aggregates(q, &columns, |_| None) {
        sql.push_str(", ");
        sql.push_str(&a);
    }
    let row = client.query_one(&sql, &[&ids, &master]).await?;
    let order: Option<String> = row.get(0);
    let order = order
        .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
        .unwrap_or_default();
    let scoped = tables(&row, 1, &columns);
    let full = tables(&row, 1 + crate::realm::MODEL_TABLES.len(), &columns);
    Ok((order, scoped, full))
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_model_table_has_a_realm_scope() {
        for t in crate::realm::MODEL_TABLES {
            assert!(!super::scope(t).is_empty(), "{t}");
        }
    }
}
