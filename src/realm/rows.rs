//! Rows staged on top of a realm's rows before they are written in one transaction: what an import and the
//! admin resources that create a realm's parts (013 groups and roles, 014 clients and client scopes) build with.
//!
//! [`Staging`] holds the base rows (a new realm's template rows, or the stored rows a request reads) and appends new
//! rows by column name; lookups see both. [`Staging::finish`] hands back the base rows (changed in place where a step
//! changed them) and the new rows as [`Write::Insert`]s in the order they were staged, each with only the columns the
//! step gave, so PostgreSQL fills the others from their defaults as Hibernate's inserts leave them.

use serde_json::Value;
use std::collections::HashMap;

use super::{Row, Table, Tables};
use crate::store::Write;

/// A column name as the `&'static str` a [`Write`] holds: each distinct name is leaked once (the schema bounds them).
fn intern(name: &str) -> &'static str {
    static NAMES: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
    let mut names = NAMES.lock().unwrap();
    if let Some(n) = names.iter().find(|n| **n == name) {
        return n;
    }
    let n: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(n);
    n
}

/// A realm's rows with new rows staged on top.
#[derive(Debug, Clone, Default)]
pub struct Staging {
    pub tables: Tables,
    /// Row and column count of each table before staging began.
    base: HashMap<String, (usize, usize)>,
    /// Every staged row: table, row index, the columns given (in the order given).
    staged: Vec<(&'static str, usize, Vec<&'static str>)>,
    /// With [`Staging::stored`]: the base rows are stored ones, and changing or removing one is a write of its own.
    track: bool,
    /// Those writes, in the order they were made.
    changes: Vec<Write>,
}

impl Staging {
    pub fn new(tables: Tables) -> Staging {
        let base = tables
            .0
            .iter()
            .map(|t| (t.name.clone(), (t.rows.len(), t.columns.len())))
            .collect();
        Staging {
            tables,
            base,
            staged: Vec::new(),
            track: false,
            changes: Vec::new(),
        }
    }

    /// Staging over rows read from the store (an admin request): [`Staging::finish`] also returns an `Update` for
    /// every change to a base row and a `Delete` for every base row removed, keyed by the row's non-null values, ahead
    /// of the inserts.
    pub fn stored(tables: Tables) -> Staging {
        Staging {
            track: true,
            ..Staging::new(tables)
        }
    }

    fn is_base(&self, table: &str, index: usize) -> bool {
        self.base.get(table).is_some_and(|(rows, _)| index < *rows)
    }

    /// The non-null values of a row, as the key of a write to it.
    fn key(&self, table: &str, index: usize) -> Vec<(&'static str, Value)> {
        let t = self.tables.table(table).unwrap();
        t.columns
            .iter()
            .zip(&t.rows[index])
            .filter(|(_, v)| !v.is_null())
            .map(|(c, v)| (intern(c), v.clone()))
            .collect()
    }

    fn table_mut(&mut self, table: &str) -> &mut Table {
        if self.tables.table(table).is_none() {
            self.tables.0.push(Table {
                name: table.to_owned(),
                columns: Vec::new(),
                rows: Vec::new(),
            });
        }
        self.tables.table_mut(table).unwrap()
    }

    /// Appends one row; returns its index in the table.
    pub fn insert(&mut self, table: &'static str, values: Vec<(&'static str, Value)>) -> usize {
        let t = self.table_mut(table);
        for (c, _) in &values {
            if !t.columns.iter().any(|x| x == c) {
                t.columns.push((*c).to_owned());
                for r in &mut t.rows {
                    r.push(Value::Null);
                }
            }
        }
        let row: Vec<Value> = t
            .columns
            .iter()
            .map(|c| {
                values
                    .iter()
                    .find(|(k, _)| k == c)
                    .map_or(Value::Null, |(_, v)| v.clone())
            })
            .collect();
        t.rows.push(row);
        let index = t.rows.len() - 1;
        self.staged
            .push((table, index, values.iter().map(|(c, _)| *c).collect()));
        index
    }

    /// Sets one column of one row (a base row or a staged one).
    pub fn set(&mut self, table: &'static str, index: usize, column: &'static str, value: Value) {
        if self.track && self.is_base(table, index) {
            let key = self.key(table, index);
            self.changes.push(Write::Update {
                table,
                key,
                set: vec![(column, value.clone())],
            });
        }
        let t = self.table_mut(table);
        if !t.columns.iter().any(|x| x == column) {
            t.columns.push(column.to_owned());
            for r in &mut t.rows {
                r.push(Value::Null);
            }
        }
        let i = t.column(column);
        t.rows[index][i] = value;
        if let Some((_, _, given)) = self
            .staged
            .iter_mut()
            .find(|(n, r, _)| *n == table && *r == index)
            && !given.contains(&column)
        {
            given.push(column);
        }
    }

    /// Removes one row (a base row or a staged one); later rows of the table move up by one.
    pub fn remove(&mut self, table: &'static str, index: usize) {
        if self.tables.table(table).is_none() {
            return;
        }
        if self.track && self.is_base(table, index) {
            let key = self.key(table, index);
            self.changes.push(Write::Delete { table, key });
        }
        let Some(t) = self.tables.table_mut(table) else {
            return;
        };
        t.rows.remove(index);
        if let Some((rows, _)) = self.base.get_mut(table)
            && index < *rows
        {
            *rows -= 1;
        }
        self.staged
            .retain(|(n, r, _)| !(*n == table && *r == index));
        for (n, r, _) in &mut self.staged {
            if *n == table && *r > index {
                *r -= 1;
            }
        }
    }

    pub fn rows(&self, table: &str) -> Vec<Row<'_>> {
        self.tables.rows(table)
    }

    /// The index of the first row of `table` that `matches`.
    pub fn position(&self, table: &str, matches: impl Fn(&Row) -> bool) -> Option<usize> {
        self.tables.rows(table).iter().position(|r| matches(r))
    }

    /// The first row of `table` whose columns equal `key` (compared as strings).
    pub fn find(&self, table: &str, key: &[(&str, &str)]) -> Option<Row<'_>> {
        self.tables
            .rows(table)
            .into_iter()
            .find(|r| key.iter().all(|(c, v)| r.value(c).as_str() == Some(*v)))
    }

    /// The base rows (with any changes made to them) and the staged rows as inserts, in staging order.
    pub fn finish(self) -> (Tables, Vec<Write>) {
        let base = self
            .tables
            .0
            .iter()
            .filter_map(|t| {
                let &(rows, columns) = self.base.get(&t.name)?;
                Some(Table {
                    name: t.name.clone(),
                    columns: t.columns.iter().take(columns).cloned().collect(),
                    rows: t
                        .rows
                        .iter()
                        .take(rows)
                        .map(|r| r.iter().take(columns).cloned().collect())
                        .collect(),
                })
            })
            .collect();
        let inserts: Vec<Write> = self
            .staged
            .iter()
            .map(|(table, index, given)| {
                let t = self.tables.table(table).unwrap();
                Write::Insert {
                    table,
                    values: given
                        .iter()
                        .map(|c| (*c, t.rows[*index][t.column(c)].clone()))
                        .collect(),
                }
            })
            .collect();
        let mut writes = self.changes;
        writes.extend(inserts);
        (Tables(base), writes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn table(rows: &[(&str, &str)]) -> Tables {
        Tables(vec![Table {
            name: "web_origins".into(),
            columns: vec!["client_id".into(), "value".into()],
            rows: rows.iter().map(|(c, v)| vec![json!(c), json!(v)]).collect(),
        }])
    }

    #[test]
    fn stored_staging_writes_changes_to_base_rows_ahead_of_inserts() {
        let mut st = Staging::stored(table(&[("c", "a"), ("c", "b")]));
        st.insert(
            "web_origins",
            vec![("client_id", json!("c")), ("value", json!("n"))],
        );
        st.set("web_origins", 1, "value", json!("b2"));
        st.remove("web_origins", 0);
        let (_, writes) = st.finish();
        assert_eq!(writes.len(), 3);
        assert!(matches!(&writes[0], Write::Update { key, set, .. }
            if key.contains(&("value", json!("b"))) && set == &vec![("value", json!("b2"))]));
        assert!(
            matches!(&writes[1], Write::Delete { key, .. } if key.contains(&("value", json!("a"))))
        );
        assert!(
            matches!(&writes[2], Write::Insert { values, .. } if values.contains(&("value", json!("n"))))
        );
    }

    #[test]
    fn plain_staging_changes_base_rows_in_place_only() {
        let mut st = Staging::new(table(&[("c", "a")]));
        st.set("web_origins", 0, "value", json!("z"));
        let (base, writes) = st.finish();
        assert!(writes.is_empty());
        assert_eq!(base.rows("web_origins")[0].str("value"), "z");
    }
}
